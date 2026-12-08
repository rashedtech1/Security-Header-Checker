#!/usr/bin/env python3
"""Build the Excel report for check_headers.sh.

check_headers.sh collects its results into tab-separated files in a work
directory, then runs:

    python3 xlsx_report.py <work_dir> <output.xlsx>

Sheets produced:
    Summary          overall counts, severity breakdown, per-header table, failed domains
    Domain Overview  one row per domain with found / missing / weak counts
    Missing Headers  one row per missing header per domain, with risk + fix
    Weak Headers     one row per weakness, with why it is weak + fix
    Found Headers    one row per header present, with its value and status
"""

import sys
from collections import Counter
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

HEADER_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FONT = Font(bold=True, color="FFFFFF")
TITLE_FONT = Font(bold=True, size=16, color="1F3864")
SECTION_FONT = Font(bold=True, size=12, color="1F3864")
THIN = Side(style="thin", color="BFBFBF")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
WRAP = Alignment(wrap_text=True, vertical="top")
CENTER = Alignment(horizontal="center", vertical="top")

# (fill, font colour) per status / severity value
STATUS_STYLES = {
    "High": ("FFC7CE", "9C0006"),
    "Medium": ("FFEB9C", "9C5700"),
    "Low": ("DDEBF7", "1F4E78"),
    "Info": ("EDEDED", "404040"),
    "Good": ("C6EFCE", "006100"),
    "Weak": ("FFEB9C", "9C5700"),
    "Scanned": ("C6EFCE", "006100"),
    "Failed": ("FFC7CE", "9C0006"),
}
SEVERITY_ORDER = ["High", "Medium", "Low", "Info"]


def read_tsv(path):
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            rows.append(line.split("\t"))
    return rows


def to_number(value):
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
    return value if value != "" else None


def style_header(ws, row, ncols, start_col=1):
    for col in range(start_col, start_col + ncols):
        cell = ws.cell(row=row, column=col)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(wrap_text=True, vertical="center")
        cell.border = BORDER


def paint_status(cell):
    style = STATUS_STYLES.get(str(cell.value))
    if style:
        cell.fill = PatternFill("solid", fgColor=style[0])
        cell.font = Font(bold=True, color=style[1])
        cell.alignment = CENTER


def write_table(ws, start_row, columns, rows, numeric=(), status=(), percent=()):
    """Write a header row + data rows. Column indexes in numeric/status/percent are 0-based."""
    for i, name in enumerate(columns, start=1):
        ws.cell(row=start_row, column=i, value=name)
    style_header(ws, start_row, len(columns))
    for r, row in enumerate(rows, start=start_row + 1):
        for c in range(len(columns)):
            value = row[c] if c < len(row) else ""
            if c in numeric:
                value = to_number(value)
            cell = ws.cell(row=r, column=c + 1, value=value)
            cell.border = BORDER
            cell.alignment = CENTER if c in numeric or c in percent else WRAP
            if c in percent:
                cell.number_format = "0.0%"
            if c in status:
                paint_status(cell)
    return start_row + len(rows)


def set_widths(ws, widths):
    for letter, width in zip("ABCDEFGHIJKLMNOP", widths):
        ws.column_dimensions[letter].width = width


def detail_sheet(wb, title, columns, rows, widths, numeric=(), status=(), tab=None):
    ws = wb.create_sheet(title)
    last = write_table(ws, 1, columns, rows, numeric=numeric, status=status)
    set_widths(ws, widths)
    ws.freeze_panes = "B2"
    ws.auto_filter.ref = f"A1:{chr(64 + len(columns))}{max(last, 1)}"
    if tab:
        ws.sheet_properties.tabColor = tab
    if not rows:
        ws.cell(row=2, column=1, value="(none)")
    return ws


def build(work_dir, out_file):
    meta = read_tsv(work_dir / "meta.tsv")
    per_header = read_tsv(work_dir / "per_header.tsv")
    domains = read_tsv(work_dir / "domains.tsv")
    missing = read_tsv(work_dir / "missing.tsv")
    weak = read_tsv(work_dir / "weak.tsv")
    found = read_tsv(work_dir / "found.tsv")

    wb = Workbook()

    # ---- Summary --------------------------------------------------------
    ws = wb.active
    ws.title = "Summary"
    ws.sheet_properties.tabColor = "1F3864"
    ws["A1"] = "Security Header Check Report"
    ws["A1"].font = TITLE_FONT

    row = 3
    ws.cell(row=row, column=1, value="Overview").font = SECTION_FONT
    row = write_table(ws, row + 1, ["Metric", "Value"], meta, numeric=(1,)) + 2

    ws.cell(row=row, column=1, value="Issues by severity").font = SECTION_FONT
    miss_sev = Counter(r[3] for r in missing if len(r) > 3)
    weak_sev = Counter(r[5] for r in weak if len(r) > 5)
    sev_rows = [[s, miss_sev.get(s, 0), weak_sev.get(s, 0), miss_sev.get(s, 0) + weak_sev.get(s, 0)]
                for s in SEVERITY_ORDER]
    sev_rows.append(["Total", sum(miss_sev.values()), sum(weak_sev.values()),
                     sum(miss_sev.values()) + sum(weak_sev.values())])
    row = write_table(ws, row + 1, ["Severity", "Missing headers", "Weak issues", "Total"],
                      sev_rows, numeric=(1, 2, 3), status=(0,)) + 2

    ws.cell(row=row, column=1, value="Per-header breakdown").font = SECTION_FONT
    header_rows = []
    for h in per_header:
        name, f, m, w = h[0], int(h[1]), int(h[2]), int(h[3])
        checked = f + m
        header_rows.append([name, f, m, w, f - w, (f - w) / checked if checked else 0])
    row = write_table(ws, row + 1,
                      ["Header", "Found", "Missing", "Weak", "Found & good", "Good coverage"],
                      header_rows, numeric=(1, 2, 3, 4), percent=(5,)) + 2

    failed = [d for d in domains if len(d) > 3 and d[3] == "Failed"]
    ws.cell(row=row, column=1, value="Domains that failed to scan").font = SECTION_FONT
    if failed:
        write_table(ws, row + 1, ["Domain", "Error"], [[d[0], d[8] if len(d) > 8 else ""] for d in failed])
    else:
        ws.cell(row=row + 1, column=1, value="(none)")

    set_widths(ws, [38, 60, 14, 14, 14, 16])

    # ---- Detail sheets --------------------------------------------------
    detail_sheet(
        wb, "Domain Overview",
        ["Domain", "Final URL", "HTTP Status", "Scan Status", "Headers Found",
         "Headers Missing", "Weak Headers", "Found & Good", "Notes"],
        domains, [34, 42, 12, 13, 13, 15, 13, 13, 50],
        numeric=(2, 4, 5, 6, 7), status=(3,), tab="5B9BD5",
    )
    detail_sheet(
        wb, "Missing Headers",
        ["Domain", "Final URL", "Missing Header", "Severity", "Description (Risk)", "Recommendation"],
        missing, [34, 40, 28, 11, 70, 60],
        status=(3,), tab="C00000",
    )
    detail_sheet(
        wb, "Weak Headers",
        ["Domain", "Final URL", "Header", "Issue", "Current Value", "Severity",
         "Description (Why Weak)", "Recommendation"],
        weak, [34, 40, 26, 38, 50, 11, 70, 55],
        status=(5,), tab="ED7D31",
    )
    detail_sheet(
        wb, "Found Headers",
        ["Domain", "Final URL", "Header", "Value", "Status", "Weak Issues", "Description"],
        found, [34, 40, 28, 70, 10, 12, 60],
        numeric=(5,), status=(4,), tab="70AD47",
    )

    wb.save(out_file)


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage: xlsx_report.py <work_dir> <output.xlsx>")
    build(Path(sys.argv[1]), sys.argv[2])


if __name__ == "__main__":
    main()
