# Security Header Checker

![Bash](https://img.shields.io/badge/bash-4%2B-green) ![Python](https://img.shields.io/badge/python-3-blue) ![License: MIT](https://img.shields.io/badge/license-MIT-yellow)

A lightweight bash script that audits the HTTP security headers of one or more
domains. It checks which important response headers are present, analyses the
values of the ones that are found for weak or dangerous settings, and writes
both a plain-text report and an **Excel (.xlsx) report**.

> **Disclaimer:** Only run this against domains you own or have explicit
> permission to test. You are responsible for how you use this tool.

## Quick start

```bash
# 1. Clone the repository
git clone https://github.com/rashedtech1/Security-Header-Checker.git
cd Security-Header-Checker

# 2. Install dependencies (Debian / Ubuntu / Kali)
sudo apt install curl python3 python3-openpyxl

# 3. Put the domains you want to check in domains.txt (one per line)
nano domains.txt

# 4. Run the scanner
chmod +x check_headers.sh
./check_headers.sh domains.txt
```

The `.txt` and `.xlsx` reports appear in the folder you ran the command from.

## Table of contents

- [Features](#features)
- [Requirements](#requirements)
- [Files](#files)
- [Usage](#usage)
- [Excel report](#excel-report)
- [Weakness checks](#weakness-checks)
- [Counting rules](#counting-rules)
- [Adding domains](#adding-domains)
- [Notes](#notes)
- [Contributing](#contributing)
- [License](#license)

## Features

- Checks the following response headers:
  - `Strict-Transport-Security`
  - `X-Frame-Options`
  - `X-Content-Type-Options`
  - `Referrer-Policy`
  - `Content-Security-Policy`
  - `Permissions-Policy`
- **Stays on the domain you list.** Redirects are followed only while they stay
  on the same host (e.g. `http://` → `https://`, `/` → `/en/`). A redirect to
  a different host (an SSO/login provider, `example.com` → `www.example.com`, ...)
  is **not** followed: the domain's own response (e.g. its `302`) is analysed, and
  the redirect target is noted in the *Notes* column of the Domain Overview sheet.
- Analyses **only the last response on that host**, so a header sent only by an
  earlier same-host redirect is not counted as present.
- Flags **weak** values of every header found (see [Weakness checks](#weakness-checks)),
  each with a severity (High / Medium / Low), the reason it is weak, and a
  recommended fix.
- Two reports per run:
  - `header_check_report_<timestamp>.txt` — plain-text scan log
  - `header_check_report_<timestamp>.xlsx` — Excel workbook with summary and
    detail sheets
- Color-coded terminal output (the text report itself is kept free of color codes).
- One domain per line; blanks, `#` comments, trailing `# comments`, stray
  non-breaking spaces and duplicate entries are handled.

## Requirements

- `bash` (v4+ for associative arrays)
- `curl`
- For the Excel report: `python3` with `openpyxl`

  ```bash
  sudo apt install python3-openpyxl     # Debian / Kali / Ubuntu
  # or
  pip install -r requirements.txt       # or: pip install openpyxl
  ```

  If `openpyxl` is missing, the scan still runs and the text report is still
  written; only the `.xlsx` file is skipped (the script tells you how to install it).

## Files

| File               | Purpose                                                   |
|--------------------|-----------------------------------------------------------|
| `check_headers.sh` | The scanner. Run this.                                    |
| `xlsx_report.py`   | Builds the Excel workbook; called by `check_headers.sh`. Keep it in the same folder. |
| `domains.txt`      | Example input list.                                       |
| `requirements.txt` | Python dependency (`openpyxl`) for the Excel report.      |
| `.gitignore`       | Keeps generated reports out of the repository.            |
| `LICENSE`          | MIT license.                                              |

## Usage

```bash
chmod +x check_headers.sh
./check_headers.sh <domains_file>
```

Both reports are written to the current directory:

```
Report saved to: header_check_report_20261124_070422.txt
Excel report saved to: header_check_report_20261124_070422.xlsx
```

### Example

```bash
./check_headers.sh domains.txt
```

Sample terminal / text output:

```
==> Checking: https://example.com
  [FOUND] Strict-Transport-Security: max-age=3600
    - [Medium] max-age too short (3600 seconds): max-age=3600
        why weak: max-age=3600 (~3600 seconds) is below the recommended 1 year; ...
    - [Low] includeSubDomains not set: max-age=3600
        why weak: Subdomains are not covered, ...
  [FOUND] X-Frame-Options: DENY
  [FOUND] Content-Security-Policy: script-src 'self' 'unsafe-inline'
  [CSP ANALYSIS]
    - script-src: 'self' 'unsafe-inline'
        why weak: allows 'unsafe-inline' -> inline <script>/<style> or on* handlers execute, ...
    - object-src: MISSING, and no default-src fallback
        why weak: <object>/<embed>/<applet> can load plugins (e.g. Flash) that execute outside normal script restrictions
    - base-uri: MISSING
        why weak: without it, an injected <base href> tag can hijack all relative script/resource URLs on the page
    - frame-ancestors: MISSING
        why weak: page can be framed by any site -> clickjacking risk (this is CSP's modern replacement for X-Frame-Options)
  [MISSING] X-Content-Type-Options Referrer-Policy Permissions-Policy
```

At the end of every run, a **SCAN SUMMARY** shows the totals and a
per-header found / missing / weak table.

## Excel report

The workbook contains five sheets. Every detail sheet has a frozen header row
and filters on every column, and severity/status cells are color-coded.

### 1. Summary

- **Overview** — report date, input file, domains scanned / reachable / failed,
  duplicate lines skipped, total header checks, headers found, headers missing,
  headers present but weak, headers present and good, individual weak issues,
  weak CSP count, and fully protected domains.
- **Issues by severity** — High / Medium / Low / Info counts for missing
  headers and weak issues.
- **Per-header breakdown** — for each header: found, missing, weak,
  found & good, and good coverage (%).
- **Domains that failed to scan** — with the curl error.

### 2. Domain Overview

One row per domain:

| Domain | Final URL | HTTP Status | Scan Status | Headers Found | Headers Missing | Weak Headers | Found & Good | Notes |
|--------|-----------|-------------|-------------|---------------|-----------------|--------------|--------------|-------|

### 3. Missing Headers

One row per missing header per domain:

| Domain | Final URL | Missing Header | Severity | Description (Risk) | Recommendation |
|--------|-----------|----------------|----------|--------------------|----------------|

Default severities: `Content-Security-Policy` High; `Strict-Transport-Security`
and `X-Frame-Options` Medium; the others Low. A missing `X-Frame-Options` is
marked **Info** when the CSP already sets `frame-ancestors`.

### 4. Weak Headers

One row per weakness (a header can have several):

| Domain | Final URL | Header | Issue | Current Value | Severity | Description (Why Weak) | Recommendation |
|--------|-----------|--------|-------|---------------|----------|------------------------|----------------|

### 5. Found Headers

One row per header present:

| Domain | Final URL | Header | Value | Status (Good / Weak) | Weak Issues | Description |
|--------|-----------|--------|-------|----------------------|-------------|-------------|

## Weakness checks

| Header | Flagged as weak when |
|--------|----------------------|
| `Strict-Transport-Security` | no valid `max-age`; `max-age=0`; `max-age` below 1 year; no `includeSubDomains`; final response served over plain HTTP (browsers ignore HSTS there) |
| `X-Frame-Options` | anything other than a single `DENY` / `SAMEORIGIN` (e.g. obsolete `ALLOW-FROM`, conflicting values) — downgraded to Low if CSP `frame-ancestors` is set |
| `X-Content-Type-Options` | value is not `nosniff` |
| `Referrer-Policy` | `unsafe-url` (Medium), `no-referrer-when-downgrade` (Low), or no recognised value |
| `Permissions-Policy` | a feature allows `*` (any origin); old Feature-Policy syntax that browsers ignore |
| `Content-Security-Policy` | see below |

### CSP analysis

The sensitive directives (`script-src`, `object-src`, `base-uri`,
`frame-ancestors`, `default-src`, `style-src`, `form-action`) are checked for:

- `unsafe-inline`, `unsafe-eval`, `unsafe-hashes`
- Wildcard sources (`*`)
- Bare scheme sources (`https:`, `http:`, and `data:` for `script-src` /
  `default-src` / `object-src`)
- Missing `script-src` / `object-src` with no `default-src` fallback
- Missing `script-src` that falls back to a weak `default-src`
- Missing `base-uri` / `frame-ancestors`

Output format (text report and terminal):

```
  [CSP ANALYSIS]
    - script-src: 'self' 'unsafe-inline' *
        why weak: allows 'unsafe-inline' -> inline <script>/<style> or on* handlers execute, ...
        why weak: wildcard '*' source -> any domain can host allowed content ...
    - base-uri: MISSING
        why weak: without it, an injected <base href> tag can hijack all relative script/resource URLs on the page
```

In the Excel *Weak Headers* sheet, each `why weak` line becomes its own row
(Issue = `directive: token`, e.g. `script-src: 'unsafe-inline'`), with a
severity and a recommendation added.

## Counting rules

- **Domains scanned** — every unique, non-blank, non-comment line in the
  input file, including ones that then fail to connect. Duplicate lines are
  skipped and counted separately.
- **Domains failed to scan** — the failed subset, each listed with its curl
  exit code and error.
- **Headers found / missing** — individual checks across all reachable
  domains. With 3 reachable domains and 6 headers, the denominator is 18.
- **Headers present but weak** — headers that exist *and* have at least one
  weakness. A header with several issues counts **once** here; every issue
  gets its own row in the *Weak Headers* sheet and is counted in
  **individual weak issues**.
- **Weak CSP found** — the same rule for `Content-Security-Policy` alone. A
  domain with no CSP at all is counted under **headers missing**, not here, so
  "absent" and "present but weak" stay separate.
- **Fully protected domains** — all 6 headers present and none weak.

## Adding domains

Open `domains.txt` (or any text file you choose to use) and add one domain per
line. The script automatically prepends `https://` if no scheme is provided.

```
example.com
github.com
# this is a comment and will be skipped
https://another-site.org   # scheme is optional
```

Rules:
- One domain per line.
- Lines starting with `#` are comments and are skipped; text after ` #` on a
  line is ignored.
- Empty lines and duplicate entries are skipped.
- `http://` or `https://` may be included explicitly; otherwise `https://`
  is assumed.

## Notes

- The script reads only response headers (`curl -I`, a HEAD request), so it
  does not download page bodies. A few servers answer HEAD differently from GET.
- If a header appears more than once in the final response, the last
  occurrence is analysed.
- A 10-second timeout is applied per request.
- Generated reports (`header_check_report_*.txt` / `.xlsx`) are listed in
  `.gitignore` so scan results are not committed by accident.

## Contributing

Issues and pull requests are welcome. To add a new header check:

1. Add the header name to the `HEADERS` array in `check_headers.sh`.
2. Add entries for it to `MISSING_SEVERITY`, `MISSING_RISK`, `MISSING_FIX` and
   `HEADER_PURPOSE`.
3. Write a `check_<name>` function that calls `add_weak` for weak values, and
   wire it into `check_header()`.
4. Run `bash -n check_headers.sh` and test against a domain you control.

## License

Released under the [MIT License](LICENSE).
