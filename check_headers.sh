#!/usr/bin/env bash
#
# check_headers.sh - audit HTTP security headers for a list of domains.
#
# Writes two reports to the current directory:
#   header_check_report_<timestamp>.txt   plain-text log of the scan
#   header_check_report_<timestamp>.xlsx  Excel workbook (needs python3 + openpyxl)
#
# Usage: ./check_headers.sh <domains_file>

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
XLSX_HELPER="$SCRIPT_DIR/xlsx_report.py"

# ---- Config ----------------------------------------------------------
HEADERS=(
  "Strict-Transport-Security"
  "X-Frame-Options"
  "X-Content-Type-Options"
  "Referrer-Policy"
  "Content-Security-Policy"
  "Permissions-Policy"
)
TIMEOUT=10
MAX_REDIRECTS=10        # same-host redirects only; other hosts are never followed
REPORT_BASE="header_check_report_$(date +%Y%m%d_%H%M%S)"
OUTFILE="${REPORT_BASE}.txt"
XLSX_FILE="${REPORT_BASE}.xlsx"
HSTS_MIN_AGE=31536000   # 1 year, the commonly recommended minimum

# CSP directives whose source lists are checked for weak tokens.
CSP_SENSITIVE_DIRECTIVES=("script-src" "object-src" "base-uri" "frame-ancestors" "default-src" "style-src" "form-action")

# ---- Header knowledge base -------------------------------------------
# Used for the "Missing Headers" and "Found Headers" sheets.
declare -A MISSING_SEVERITY=(
  ["Strict-Transport-Security"]="Medium"
  ["X-Frame-Options"]="Medium"
  ["X-Content-Type-Options"]="Low"
  ["Referrer-Policy"]="Low"
  ["Content-Security-Policy"]="High"
  ["Permissions-Policy"]="Low"
)
declare -A MISSING_RISK=(
  ["Strict-Transport-Security"]="Browsers will still accept plain-HTTP connections, so a network attacker (e.g. on public Wi-Fi) can SSL-strip the connection and read or modify traffic, including session cookies."
  ["X-Frame-Options"]="The page can be embedded in an <iframe> on any site, enabling clickjacking: users are tricked into clicking hidden buttons or forms on this site."
  ["X-Content-Type-Options"]="Browsers may MIME-sniff responses and treat, for example, an uploaded text file as HTML or JavaScript, which can lead to XSS."
  ["Referrer-Policy"]="The browser default policy applies; on older browsers full URLs (paths and query strings that can contain tokens or IDs) leak to third-party sites in the Referer header."
  ["Content-Security-Policy"]="Nothing limits which scripts, objects or frames the page may load or run, so any XSS or HTML-injection flaw is fully exploitable."
  ["Permissions-Policy"]="Powerful browser features (camera, microphone, geolocation, payment, ...) are not explicitly restricted, so injected or embedded third-party content may request them."
)
declare -A MISSING_FIX=(
  ["Strict-Transport-Security"]="Strict-Transport-Security: max-age=31536000; includeSubDomains"
  ["X-Frame-Options"]="X-Frame-Options: DENY (or SAMEORIGIN), and/or CSP frame-ancestors 'self'"
  ["X-Content-Type-Options"]="X-Content-Type-Options: nosniff"
  ["Referrer-Policy"]="Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)"
  ["Content-Security-Policy"]="Start with: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self' - then tighten script-src with nonces or hashes"
  ["Permissions-Policy"]="Permissions-Policy: camera=(), microphone=(), geolocation=() - disable every feature the site does not use"
)
declare -A HEADER_PURPOSE=(
  ["Strict-Transport-Security"]="Forces browsers to use HTTPS for this host, preventing SSL-stripping and downgrade attacks."
  ["X-Frame-Options"]="Controls whether the page may be framed by other sites; protects against clickjacking."
  ["X-Content-Type-Options"]="Stops browsers from MIME-sniffing responses away from the declared Content-Type."
  ["Referrer-Policy"]="Controls how much of the URL is sent in the Referer header to other sites."
  ["Content-Security-Policy"]="Restricts where scripts, styles, frames and other content may load from; the main defence-in-depth against XSS."
  ["Permissions-Policy"]="Allows or denies browser features (camera, microphone, geolocation, ...) for the page and embedded frames."
)

# ---- Colors (fallback to plain if not a tty) --------------------------
if [ -t 1 ]; then
  GREEN=$'\033[0;32m'; RED=$'\033[0;31m'; YELLOW=$'\033[1;33m'; CYAN=$'\033[0;36m'; NC=$'\033[0m'
else
  GREEN=""; RED=""; YELLOW=""; CYAN=""; NC=""
fi

# ---- Helpers ----------------------------------------------------------
# Print to the terminal (with colors) and to the text report (without).
log() {
  printf '%s\n' "$1"
  printf '%s\n' "$1" | sed -E 's/\x1b\[[0-9;]*m//g' >> "$OUTFILE"
}

trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

# Lower-case host part of a URL (no scheme, userinfo, port or path).
url_host() {
  local h="${1#*://}"
  h="${h%%[/?#]*}"
  h="${h##*@}"
  h="${h%:*}"
  printf '%s' "${h,,}"
}

# Append one tab-separated row to a data file; tabs/newlines in values
# are flattened so every record stays on one line.
tsv_row() {
  local file="$1"; shift
  local out="" x first=1
  for x in "$@"; do
    x="${x//$'\t'/ }"; x="${x//$'\n'/ }"; x="${x//$'\r'/}"
    if (( first )); then out="$x"; first=0; else out+=$'\t'"$x"; fi
  done
  printf '%s\n' "$out" >> "$file"
}

# Record one weakness for the Excel report (no terminal output).
# args: header, issue, current value, severity, why weak, recommendation
record_weak() {
  local header="$1" issue="$2" value="$3" sev="$4" why="$5" fix="$6"
  tsv_row "$WEAK_TSV" "$CUR_DOMAIN" "$CUR_URL" "$header" "$issue" "$value" "$sev" "$why" "$fix"
  WEAK_ISSUES_TOTAL=$((WEAK_ISSUES_TOTAL+1))
}

# Record one weakness and print it.
add_weak() {
  record_weak "$@"
  log "${RED}    - [${4}] ${2}${NC}: ${3}"
  log "        ${YELLOW}why weak:${NC} ${5}"
}

# ---- CSP analysis -----------------------------------------------------
# Parses a Content-Security-Policy value and prints weaknesses + reasons.
# Logic:
#  - Split into directives (semicolon separated).
#  - For script-src / object-src / base-uri / frame-ancestors: if the
#    directive is absent, check whether default-src covers it; if
#    default-src is also absent or itself weak, flag it.
#  - Check each present sensitive directive's source list for known-weak
#    tokens (unsafe-inline, unsafe-eval, wildcards, bare data:/http:, etc).
# Each reason is also recorded as one row for the Excel "Weak Headers" sheet.

# Collect one reason (used by csp_eval_sources via dynamic scope).
# args: token, severity, why weak, recommendation
_csp_reason() {
  tags+=("$1"); sevs+=("$2"); reasons+=("$3"); fixes+=("$4")
}

# helper: evaluate a directive's source list for weak tokens
# args: directive-name, full "directive value1 value2..." string
csp_eval_sources() {
  local dname="$1"
  local val="$2"
  local reasons=() sevs=() tags=() fixes=()
  local srcs i
  srcs=$(echo "$val" | sed -E "s/^[^ \t]+[ \t]*//")

  if echo "$val" | grep -qi "'unsafe-inline'"; then
    _csp_reason "'unsafe-inline'" "High" \
      "allows 'unsafe-inline' -> inline <script>/<style> or on* handlers execute, which is exactly what CSP is meant to block; defeats XSS mitigation almost entirely" \
      "Remove 'unsafe-inline'; allow required inline code with nonces ('nonce-...') or hashes."
  fi
  if echo "$val" | grep -qi "'unsafe-eval'"; then
    _csp_reason "'unsafe-eval'" "High" \
      "allows 'unsafe-eval' -> eval()/Function()/setTimeout(string) can run attacker-supplied strings as code" \
      "Refactor code to avoid eval-style functions and remove 'unsafe-eval'."
  fi
  if echo "$val" | grep -qi "'unsafe-hashes'"; then
    _csp_reason "'unsafe-hashes'" "Medium" \
      "allows 'unsafe-hashes' -> permits inline event handlers matching a hash, widening the inline-execution surface" \
      "Move inline event handlers into script files and remove 'unsafe-hashes'."
  fi
  if echo "$val" | grep -Eqi "(^| )\*( |$)"; then
    _csp_reason "wildcard '*'" "High" \
      "wildcard '*' source -> any domain can host allowed content (script/object/etc.), so an attacker just needs one open host to inject" \
      "Replace '*' with an explicit list of trusted origins (or 'self' / 'none')."
  fi
  if echo "$val" | grep -Eqi "(^| )https:( |$)"; then
    _csp_reason "bare 'https:'" "Medium" \
      "bare 'https:' scheme source -> allows content from ANY https domain, not just trusted ones" \
      "List specific trusted hosts instead of the whole https: scheme."
  fi
  if echo "$val" | grep -Eqi "(^| )http:( |$)"; then
    _csp_reason "bare 'http:'" "High" \
      "bare 'http:' scheme source -> allows loading over plaintext HTTP from any host, enabling MITM injection" \
      "Remove http: and load resources over HTTPS from specific hosts."
  fi
  if echo "$val" | grep -Eqi "(^| )data:( |$)" && [[ "$dname" == "script-src" || "$dname" == "default-src" || "$dname" == "object-src" ]]; then
    _csp_reason "'data:'" "High" \
      "allows 'data:' URIs for scripts/objects -> attacker can smuggle a payload as a data: URI to bypass host allowlisting" \
      "Remove data: from $dname."
  fi

  if [ "${#reasons[@]}" -gt 0 ]; then
    log "${RED}    - ${dname}${NC}: ${srcs}"
    for i in "${!reasons[@]}"; do
      log "        ${YELLOW}why weak:${NC} ${reasons[$i]}"
      record_weak "Content-Security-Policy" "${dname}: ${tags[$i]}" "$val" "${sevs[$i]}" "${reasons[$i]}" "${fixes[$i]}"
    done
  fi
}

# Print + record a missing/fallback directive problem.
# args: directive, label, why weak, severity, recommendation
csp_missing() {
  log "${RED}    - ${1}${NC}: ${2}"
  log "        ${YELLOW}why weak:${NC} ${3}"
  record_weak "Content-Security-Policy" "${1}: ${2}" "(directive not set)" "$4" "$3" "$5"
}

analyze_csp() {
  local csp="$1"
  local -A directive_value=()
  local parts part dname

  # Normalize and split on ';' (read -a: no glob expansion of '*')
  IFS=';' read -ra parts <<< "$csp"
  for part in "${parts[@]}"; do
    part=$(echo "$part" | sed -E 's/^[ \t]+|[ \t]+$//g')
    [ -z "$part" ] && continue
    dname=$(echo "$part" | awk '{print tolower($1)}')
    directive_value["$dname"]="$part"
  done

  log "${CYAN}  [CSP ANALYSIS]${NC}"
  local before=$WEAK_ISSUES_TOTAL

  for dname in "${CSP_SENSITIVE_DIRECTIVES[@]}"; do
    if [ -n "${directive_value[$dname]:-}" ]; then
      csp_eval_sources "$dname" "${directive_value[$dname]}"
    fi
  done

  # Missing-directive checks: only meaningful if there's no safe fallback.
  if [ -z "${directive_value[script-src]:-}" ]; then
    if [ -z "${directive_value[default-src]:-}" ]; then
      csp_missing "script-src" "MISSING, and no default-src fallback" \
        "no restriction on where scripts can load from -> equivalent to script-src *" \
        "High" "Add script-src (or default-src) 'self' and use nonces/hashes for inline scripts."
    elif echo "${directive_value[default-src]}" | grep -Eqi "'unsafe-inline'|'unsafe-eval'|(^| )\*( |$)"; then
      csp_missing "script-src" "MISSING, falls back to a weak default-src" \
        "script execution is governed by the same permissive default-src listed above" \
        "High" "Add a strict script-src, or remove the unsafe sources from default-src."
    fi
  fi

  if [ -z "${directive_value[object-src]:-}" ] && [ -z "${directive_value[default-src]:-}" ]; then
    csp_missing "object-src" "MISSING, and no default-src fallback" \
      "<object>/<embed>/<applet> can load plugins (e.g. Flash) that execute outside normal script restrictions" \
      "Medium" "Add object-src 'none'."
  fi

  if [ -z "${directive_value[base-uri]:-}" ]; then
    csp_missing "base-uri" "MISSING" \
      "without it, an injected <base href> tag can hijack all relative script/resource URLs on the page" \
      "Low" "Add base-uri 'self' (or 'none')."
  fi

  if [ -z "${directive_value[frame-ancestors]:-}" ]; then
    csp_missing "frame-ancestors" "MISSING" \
      "page can be framed by any site -> clickjacking risk (this is CSP's modern replacement for X-Frame-Options)" \
      "Medium" "Add frame-ancestors 'self' (or 'none')."
  fi

  if (( WEAK_ISSUES_TOTAL == before )); then
    log "${GREEN}    No weak CSP patterns detected in the checked directives.${NC}"
  fi
}

# ---- Other header analysis -------------------------------------------
check_hsts() {
  local v="${1,,}" age days H="Strict-Transport-Security"
  local re='max-age[[:space:]]*=[[:space:]]*"?([0-9]+)'
  if [[ "$v" =~ $re ]]; then
    age="${BASH_REMATCH[1]}"
    (( ${#age} > 15 )) && age=999999999999999
    age=$((10#$age))
    if (( age == 0 )); then
      add_weak "$H" "max-age=0" "$1" "High" \
        "max-age=0 tells browsers to forget the HSTS policy, so it gives no protection (it is used to switch HSTS off)." \
        "Set max-age=31536000 (1 year) or more."
    elif (( age < HSTS_MIN_AGE )); then
      days=$((age / 86400))
      if (( days > 0 )); then days="$days days"; else days="$age seconds"; fi
      add_weak "$H" "max-age too short (${days})" "$1" "Medium" \
        "max-age=$age (~$days) is below the recommended 1 year; protection lapses if the user does not revisit in time, and it is too short for HSTS preload." \
        "Set max-age=31536000 (1 year) or more."
    fi
  else
    add_weak "$H" "no valid max-age" "$1" "High" \
      "Without a valid max-age directive browsers ignore the whole header." \
      "Strict-Transport-Security: max-age=31536000; includeSubDomains"
  fi
  if [[ "$v" != *includesubdomains* ]]; then
    add_weak "$H" "includeSubDomains not set" "$1" "Low" \
      "Subdomains are not covered, so they can be used for SSL-stripping or cookie-injection attacks against the main domain." \
      "Add includeSubDomains once every subdomain supports HTTPS."
  fi
  if [[ "${CUR_URL,,}" == http://* ]]; then
    add_weak "$H" "sent over plain HTTP" "$1" "Medium" \
      "The final response was served over HTTP; browsers ignore HSTS received over an insecure connection." \
      "Serve the site over HTTPS and redirect all HTTP requests to HTTPS."
  fi
}

# 0 if the X-Frame-Options value is a single valid DENY/SAMEORIGIN.
xfo_is_valid() {
  local toks t uniq=""
  IFS=',' read -ra toks <<< "${1^^}"
  for t in "${toks[@]}"; do
    t="$(trim "$t")"; [ -z "$t" ] && continue
    [[ " $uniq " == *" $t "* ]] || uniq="$(trim "$uniq $t")"
  done
  [[ "$uniq" == "DENY" || "$uniq" == "SAMEORIGIN" ]]
}

check_xfo() {
  local H="X-Frame-Options" sev="Medium" note=""
  xfo_is_valid "$1" && return
  if (( CSP_HAS_FA )); then
    sev="Low"; note=" (Mitigated: CSP frame-ancestors is set and modern browsers use it instead.)"
  fi
  if [[ "${1^^}" == *ALLOW-FROM* ]]; then
    add_weak "$H" "obsolete ALLOW-FROM value" "$1" "$sev" \
      "ALLOW-FROM is obsolete and ignored by modern browsers, so the page can be framed by any site.$note" \
      "Use CSP frame-ancestors <origin> for allow-lists, plus X-Frame-Options: SAMEORIGIN."
  elif [[ "$1" == *,* ]]; then
    add_weak "$H" "multiple conflicting values" "$1" "$sev" \
      "Browsers treat conflicting values as invalid and ignore the header, leaving the page frameable.$note" \
      "Send a single X-Frame-Options header: DENY or SAMEORIGIN."
  else
    add_weak "$H" "invalid value" "$1" "$sev" \
      "Only DENY and SAMEORIGIN are valid; browsers ignore other values, leaving the page frameable.$note" \
      "X-Frame-Options: DENY (or SAMEORIGIN)"
  fi
}

check_xcto() {
  local first; first="$(trim "${1%%,*}")"
  [[ "${first,,}" == "nosniff" ]] && return
  add_weak "X-Content-Type-Options" "value is not 'nosniff'" "$1" "Medium" \
    "Browsers only honour the exact value nosniff, so MIME sniffing stays enabled." \
    "X-Content-Type-Options: nosniff"
}

check_referrer() {
  local H="Referrer-Policy" toks t eff=""
  local valid=" no-referrer no-referrer-when-downgrade origin origin-when-cross-origin same-origin strict-origin strict-origin-when-cross-origin unsafe-url "
  # Browsers use the last value they recognise.
  IFS=',' read -ra toks <<< "${1,,}"
  for t in "${toks[@]}"; do
    t="$(trim "$t")"
    [[ -n "$t" && "$valid" == *" $t "* ]] && eff="$t"
  done
  case "$eff" in
    "")
      add_weak "$H" "no recognised policy value" "$1" "Low" \
        "Browsers ignore unknown values and fall back to their default policy." \
        "Referrer-Policy: strict-origin-when-cross-origin" ;;
    unsafe-url)
      add_weak "$H" "unsafe-url" "$1" "Medium" \
        "The full URL (path and query string, which may contain tokens or IDs) is sent to every site, even over plain HTTP." \
        "Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)" ;;
    no-referrer-when-downgrade)
      add_weak "$H" "no-referrer-when-downgrade" "$1" "Low" \
        "The full URL (path and query string) is sent to every other HTTPS site, leaking potentially sensitive URLs to third parties." \
        "Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)" ;;
  esac
}

check_permissions() {
  local H="Permissions-Policy" items it feat allow wild=()
  if [[ "$1" != *=* ]]; then
    add_weak "$H" "legacy Feature-Policy syntax" "$1" "Low" \
      "The value has no 'feature=allowlist' pairs (old Feature-Policy syntax), so browsers ignore it as a Permissions-Policy." \
      "Use the structured syntax, e.g. camera=(), microphone=(), geolocation=()"
    return
  fi
  IFS=',' read -ra items <<< "$1"
  for it in "${items[@]}"; do
    it="$(trim "$it")"; [[ "$it" != *=* ]] && continue
    feat="$(trim "${it%%=*}")"; allow="${it#*=}"
    [[ " ${allow//[()]/ } " == *" * "* ]] && wild+=("$feat")
  done
  if [ "${#wild[@]}" -gt 0 ]; then
    add_weak "$H" "wildcard (*) allowlist" "$1" "Medium" \
      "Any embedded origin may use these features: ${wild[*]}" \
      "Restrict each feature to () (disabled), (self) or specific trusted origins."
  fi
}

check_header() {
  case "$1" in
    "Strict-Transport-Security") check_hsts "$2" ;;
    "X-Frame-Options")           check_xfo "$2" ;;
    "X-Content-Type-Options")    check_xcto "$2" ;;
    "Referrer-Policy")           check_referrer "$2" ;;
    "Content-Security-Policy")   analyze_csp "$2" ;;
    "Permissions-Policy")        check_permissions "$2" ;;
  esac
}

# ---- Input check --------------------------------------------------------
if [ $# -lt 1 ]; then
  echo "Usage: $0 <domains_file>"
  exit 1
fi

DOMAIN_FILE="$1"
if [ ! -f "$DOMAIN_FILE" ]; then
  echo "Error: file not found: $DOMAIN_FILE"
  exit 1
fi

# Working files for the Excel report (removed on exit).
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
FOUND_TSV="$WORKDIR/found.tsv"
MISSING_TSV="$WORKDIR/missing.tsv"
WEAK_TSV="$WORKDIR/weak.tsv"
DOMAINS_TSV="$WORKDIR/domains.tsv"
PER_HEADER_TSV="$WORKDIR/per_header.tsv"
META_TSV="$WORKDIR/meta.tsv"
CURL_ERR="$WORKDIR/curl_err"
touch "$FOUND_TSV" "$MISSING_TSV" "$WEAK_TSV" "$DOMAINS_TSV"

: > "$OUTFILE"

SCAN_DATE="$(date '+%Y-%m-%d %H:%M:%S %Z')"
log "Security Header Check Report - $SCAN_DATE"
log "========================================="

# ---- Run counters -------------------------------------------------------
TOTAL_SCANNED=0
TOTAL_FAILED=0
DUPLICATES_SKIPPED=0
FAILED_LIST=()
HEADERS_FOUND_TOTAL=0
HEADERS_MISSING_TOTAL=0
WEAK_HEADERS_TOTAL=0
WEAK_ISSUES_TOTAL=0
WEAK_CSP_TOTAL=0
FULLY_SECURE_DOMAINS=0

declare -A PER_HEADER_FOUND PER_HEADER_MISSING PER_HEADER_WEAK SEEN VALS
for H in "${HEADERS[@]}"; do
  PER_HEADER_FOUND["$H"]=0
  PER_HEADER_MISSING["$H"]=0
  PER_HEADER_WEAK["$H"]=0
done

FA_RE='(^|;)[[:space:]]*frame-ancestors([[:space:]]|;|$)'

# ---- Main loop -----------------------------------------------------------
while IFS= read -r RAW_DOMAIN || [ -n "$RAW_DOMAIN" ]; do
  LINE="${RAW_DOMAIN//$'\xc2\xa0'/ }"        # non-breaking spaces from copy/paste
  LINE="$(trim "$LINE")"

  # skip blanks/comments, strip trailing "   # comment"
  [ -z "$LINE" ] && continue
  [[ "$LINE" == \#* ]] && continue
  DOMAIN="$(trim "${LINE%%[[:space:]]#*}")"
  [ -z "$DOMAIN" ] && continue

  if [ -n "${SEEN[${DOMAIN,,}]+x}" ]; then
    log "${YELLOW}[skip] duplicate entry: $DOMAIN${NC}"
    DUPLICATES_SKIPPED=$((DUPLICATES_SKIPPED+1))
    continue
  fi
  SEEN["${DOMAIN,,}"]=1

  TOTAL_SCANNED=$((TOTAL_SCANNED+1))

  # add scheme if missing (default https)
  if [[ ! "$DOMAIN" =~ ^https?:// ]]; then
    URL="https://$DOMAIN"
  else
    URL="$DOMAIN"
  fi

  log ""
  log "${CYAN}==> Checking: $URL${NC}"

  # Follow redirects ourselves, one hop at a time, and only while they stay
  # on the SAME host. A redirect to another host (e.g. an SSO/login
  # provider) is not followed: the domain's own response is what we audit.
  START_HOST="$(url_host "$URL")"
  FINAL_URL="$URL"
  OFFSITE_REDIRECT=""
  HOP=0
  while :; do
    RAW_RESPONSE=$(curl -sS -I --max-time "$TIMEOUT" \
      -w '\n__REDIRECT_URL__:%{redirect_url}\n' "$FINAL_URL" 2>"$CURL_ERR")
    CURL_EXIT=$?
    (( CURL_EXIT != 0 )) && break
    NEXT_URL=$(printf '%s\n' "$RAW_RESPONSE" | sed -n 's/^__REDIRECT_URL__://p' | tail -1 | tr -d '\r')
    [ -z "$NEXT_URL" ] && break
    if [ "$(url_host "$NEXT_URL")" != "$START_HOST" ]; then
      OFFSITE_REDIRECT="$NEXT_URL"
      break
    fi
    HOP=$((HOP+1))
    (( HOP > MAX_REDIRECTS )) && break
    FINAL_URL="$NEXT_URL"
  done

  # Keep only the last response block (drops any "100 Continue" etc.).
  RESPONSE=$(printf '%s\n' "$RAW_RESPONSE" | grep -v '^__REDIRECT_URL__:' | tr -d '\r' \
    | awk '/^HTTP\//{buf=""} {buf = buf $0 "\n"} END{printf "%s", buf}')

  if [ $CURL_EXIT -ne 0 ] || [[ "$RESPONSE" != HTTP/* ]]; then
    ERR="$(trim "$(tr '\n' ' ' < "$CURL_ERR" 2>/dev/null)")"
    log "${RED}  [!] Could not connect (curl exit code: $CURL_EXIT)${NC}"
    [ -n "$ERR" ] && log "  curl error: $ERR"
    TOTAL_FAILED=$((TOTAL_FAILED+1))
    FAILED_LIST+=("$DOMAIN (curl exit $CURL_EXIT)")
    tsv_row "$DOMAINS_TSV" "$DOMAIN" "$URL" "" "Failed" "" "" "" "" "curl exit $CURL_EXIT${ERR:+: $ERR}"
    continue
  fi

  HTTP_STATUS=$(printf '%s\n' "$RESPONSE" | awk 'NR==1{print $2}')
  [ "${FINAL_URL%/}" != "${URL%/}" ] && log "  (final URL after same-host redirects: $FINAL_URL)"
  NOTE=""
  if [ -n "$OFFSITE_REDIRECT" ]; then
    NOTE="Redirects to another host (not followed): $OFFSITE_REDIRECT"
    log "${YELLOW}  (redirect to another host NOT followed: $(url_host "$OFFSITE_REDIRECT")) - scanning this host's own HTTP $HTTP_STATUS response${NC}"
  fi

  CUR_DOMAIN="$DOMAIN"
  CUR_URL="$FINAL_URL"

  # Read every header value first: some checks depend on other headers.
  VALS=()
  for HEADER in "${HEADERS[@]}"; do
    VALS["$HEADER"]=$(printf '%s\n' "$RESPONSE" | grep -i "^${HEADER}:" | tail -1 | sed -E "s/^[^:]+:[ \t]*//")
  done
  CSP_HAS_FA=0
  [[ "${VALS[Content-Security-Policy],,}" =~ $FA_RE ]] && CSP_HAS_FA=1

  MISSING=()
  D_FOUND=0; D_MISSING=0; D_WEAK=0

  for HEADER in "${HEADERS[@]}"; do
    VALUE="${VALS[$HEADER]}"

    if [ -n "$VALUE" ]; then
      HEADERS_FOUND_TOTAL=$((HEADERS_FOUND_TOTAL+1))
      PER_HEADER_FOUND["$HEADER"]=$((PER_HEADER_FOUND["$HEADER"]+1))
      D_FOUND=$((D_FOUND+1))
      log "${GREEN}  [FOUND] ${HEADER}${NC}: $VALUE"

      BEFORE=$WEAK_ISSUES_TOTAL
      check_header "$HEADER" "$VALUE"
      ISSUES=$((WEAK_ISSUES_TOTAL - BEFORE))

      # A header with several issues still counts as ONE weak header.
      if (( ISSUES > 0 )); then
        STATUS="Weak"
        WEAK_HEADERS_TOTAL=$((WEAK_HEADERS_TOTAL+1))
        PER_HEADER_WEAK["$HEADER"]=$((PER_HEADER_WEAK["$HEADER"]+1))
        D_WEAK=$((D_WEAK+1))
        [ "$HEADER" == "Content-Security-Policy" ] && WEAK_CSP_TOTAL=$((WEAK_CSP_TOTAL+1))
      else
        STATUS="Good"
      fi
      tsv_row "$FOUND_TSV" "$DOMAIN" "$FINAL_URL" "$HEADER" "$VALUE" "$STATUS" "$ISSUES" "${HEADER_PURPOSE[$HEADER]}"
    else
      MISSING+=("$HEADER")
      HEADERS_MISSING_TOTAL=$((HEADERS_MISSING_TOTAL+1))
      PER_HEADER_MISSING["$HEADER"]=$((PER_HEADER_MISSING["$HEADER"]+1))
      D_MISSING=$((D_MISSING+1))

      # The Missing Headers sheet lists only headers that are completely
      # absent, always with their standard risk text. Configuration problems
      # of headers that ARE present go to the Weak Headers sheet instead.
      SEV="${MISSING_SEVERITY[$HEADER]}"
      FIX="${MISSING_FIX[$HEADER]}"
      if [ "$HEADER" == "X-Frame-Options" ] && (( CSP_HAS_FA )); then
        # CSP frame-ancestors already covers modern browsers; the header is
        # still missing, but the remaining exposure is legacy browsers only.
        SEV="Low"
        FIX="X-Frame-Options: DENY (or SAMEORIGIN). CSP frame-ancestors is already set, so this mainly protects older browsers."
      fi
      tsv_row "$MISSING_TSV" "$DOMAIN" "$FINAL_URL" "$HEADER" "$SEV" "${MISSING_RISK[$HEADER]}" "$FIX"
    fi
  done

  if [ ${#MISSING[@]} -gt 0 ]; then
    log "${RED}  [MISSING]${NC} ${MISSING[*]}"
  else
    log "${YELLOW}  All checked headers present.${NC}"
  fi

  D_GOOD=$((D_FOUND - D_WEAK))
  (( D_GOOD == ${#HEADERS[@]} )) && FULLY_SECURE_DOMAINS=$((FULLY_SECURE_DOMAINS+1))
  tsv_row "$DOMAINS_TSV" "$DOMAIN" "$FINAL_URL" "$HTTP_STATUS" "Scanned" "$D_FOUND" "$D_MISSING" "$D_WEAK" "$D_GOOD" "$NOTE"

done < "$DOMAIN_FILE"

TOTAL_REACHABLE=$((TOTAL_SCANNED - TOTAL_FAILED))

# ---- Text summary -------------------------------------------------------
log ""
log "========================================="
log "${CYAN}                     SCAN SUMMARY${NC}"
log "========================================="

log "  Domains scanned          : ${CYAN}${TOTAL_SCANNED}${NC}"
log "  Domains failed to scan   : ${RED}${TOTAL_FAILED}${NC}"
for F in "${FAILED_LIST[@]}"; do
  log "      - ${YELLOW}${F}${NC}"
done
(( DUPLICATES_SKIPPED > 0 )) && log "  Duplicate lines skipped  : ${DUPLICATES_SKIPPED}"

log ""
log "  Security headers found   : ${GREEN}${HEADERS_FOUND_TOTAL}${NC}"
log "  Security headers missing : ${RED}${HEADERS_MISSING_TOTAL}${NC}"
log "  Headers present but weak : ${YELLOW}${WEAK_HEADERS_TOTAL}${NC}  (${WEAK_ISSUES_TOTAL} individual issues)"
log "  Fully protected domains  : ${GREEN}${FULLY_SECURE_DOMAINS}${NC}  (all ${#HEADERS[@]} headers present and none weak)"

log ""
log "  Per-header breakdown:"
log "$(printf '    %-6s %-6s %-6s %s' "FOUND" "MISS" "WEAK" "HEADER")"
for H in "${HEADERS[@]}"; do
  log "$(printf '    %-6s %-6s %-6s %s' "${PER_HEADER_FOUND[$H]}" "${PER_HEADER_MISSING[$H]}" "${PER_HEADER_WEAK[$H]}" "$H")"
  tsv_row "$PER_HEADER_TSV" "$H" "${PER_HEADER_FOUND[$H]}" "${PER_HEADER_MISSING[$H]}" "${PER_HEADER_WEAK[$H]}"
done

log ""
log "  Weak CSP found           : ${YELLOW}${WEAK_CSP_TOTAL}${NC}  (one CSP counts once, no matter how many issues)"
log "========================================="
echo "Report saved to: $OUTFILE"

# ---- Excel report -------------------------------------------------------
{
  tsv_row "$META_TSV" "Report generated" "$SCAN_DATE"
  tsv_row "$META_TSV" "Input file" "$DOMAIN_FILE"
  tsv_row "$META_TSV" "Domains scanned" "$TOTAL_SCANNED"
  tsv_row "$META_TSV" "Domains reachable" "$TOTAL_REACHABLE"
  tsv_row "$META_TSV" "Domains failed to scan" "$TOTAL_FAILED"
  tsv_row "$META_TSV" "Duplicate lines skipped" "$DUPLICATES_SKIPPED"
  tsv_row "$META_TSV" "Headers checked per domain" "${#HEADERS[@]}"
  tsv_row "$META_TSV" "Total header checks" "$((TOTAL_REACHABLE * ${#HEADERS[@]}))"
  tsv_row "$META_TSV" "Security headers found" "$HEADERS_FOUND_TOTAL"
  tsv_row "$META_TSV" "Security headers missing" "$HEADERS_MISSING_TOTAL"
  tsv_row "$META_TSV" "Headers present but weak" "$WEAK_HEADERS_TOTAL"
  tsv_row "$META_TSV" "Headers present and good" "$((HEADERS_FOUND_TOTAL - WEAK_HEADERS_TOTAL))"
  tsv_row "$META_TSV" "Individual weak issues" "$WEAK_ISSUES_TOTAL"
  tsv_row "$META_TSV" "Weak CSP found" "$WEAK_CSP_TOTAL"
  tsv_row "$META_TSV" "Fully protected domains" "$FULLY_SECURE_DOMAINS"
}

if ! command -v python3 >/dev/null 2>&1; then
  echo "${YELLOW}Excel report skipped: python3 not found.${NC}"
elif ! python3 -c 'import openpyxl' >/dev/null 2>&1; then
  echo "${YELLOW}Excel report skipped: Python module 'openpyxl' not installed.${NC}"
  echo "  Install it with:  sudo apt install python3-openpyxl   (or: pip install openpyxl)"
elif [ ! -f "$XLSX_HELPER" ]; then
  echo "${YELLOW}Excel report skipped: helper not found at $XLSX_HELPER${NC}"
elif python3 "$XLSX_HELPER" "$WORKDIR" "$XLSX_FILE"; then
  echo "Excel report saved to: $XLSX_FILE"
else
  echo "${RED}Excel report failed (see error above).${NC}"
fi
