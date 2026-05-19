#!/usr/bin/env python3
"""
IVA Multi-Dataset Report Generator  (V2)
=========================================
Fills an IVA Word template (.docx) from THREE separate XLSX/CSV findings files:
  1. OS-Level / Cloud Agent Vulnerabilities
  2. Server (Unauthenticated Scan) Vulnerabilities
  3. Network Devices Vulnerabilities

How table discovery works
--------------------------
The script locates each table by finding the subheading paragraph that precedes it
in the document XML, then grabbing the FIRST <w:tbl> that appears after that
paragraph.  This mirrors the exact visual structure of the template:

  Executive Summary page
  ───────────────────────────────────────────────────────────────
  subheading: "OS LEVEL VULNERABILITIES"
      ↓  → exec table #1  (OS data, no colour coding)
  subheading: "SERVER VULNERABILITIES"
      ↓  → exec table #2  (Server data, no colour coding)
  subheading: "NETWORK DEVICES VULNERABILITIES"
      ↓  → exec table #3  (Network data, no colour coding)

  Vulnerability Summary Status page
  ───────────────────────────────────────────────────────────────
  subheading: "OS LEVEL VULNERABILITY STATUS"
      ↓  → status table #1  (OS data, colour-coded)
  subheading: "SERVER VULNERABILITY STATUS"
      ↓  → status table #2  (Server data, colour-coded)
  subheading: "NETWORK DEVICES VULNERABILITY STATUS"
      ↓  → status table #3  (Network data, colour-coded)

  Detailed Observations page
  ───────────────────────────────────────────────────────────────
  placeholder: [[INJECT_OBSERVATIONS_HERE]]
      ↓  → all three datasets stitched in one continuous block

Serial numbering
-----------------
S.No is a GLOBAL counter across all three datasets and never resets.
  OS rows    : 1 ... N_os
  Server rows: N_os+1 ... N_os+N_srv
  Network rows: N_os+N_srv+1 ... total

The same counter drives the Detailed Observations block.

Column mapping
--------------
Cloud/OS columns (among others):
  IP, DNS, QG Host ID, IP Interfaces, OS, QID, Title, Vuln Status,
  Type, Severity, CVE ID, Vendor Reference, Threat, Impact, Solution,
  Exploitability, Results, Category

Server & Network columns (among others):
  IP, DNS, NetBIOS, OS, IP Status, QID, Title, Type, Severity, Port,
  Protocol, FQDN, SSL, CVE ID, Vendor Reference, Bugtraq ID, Threat,
  Impact, Solution, Exploitability, Associated Malware, Results,
  PCI Vuln, Instance, Category

Usage
-----
  python iva_generator_multi.py \\
      --cloud   cloud_vulns.xlsx \\
      --server  server_vulns.xlsx \\
      --network network_vulns.xlsx \\
      --template report_template.docx \\
      --output   report_output.docx \\
      [--skip-epss] [--quiet]
"""

import argparse
import re
import shutil
import sys
import time
import zipfile
from collections import Counter
from pathlib import Path

import pandas as pd
import requests

# ═══════════════════════════════════════════════════════════════════
# ███  CONSTANTS
# ═══════════════════════════════════════════════════════════════════

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]

SEVERITY_MAP = {
    "5": "Critical", "critical":      "Critical",
    "4": "High",     "high":          "High",
    "3": "Medium",   "medium":        "Medium",
    "2": "Low",      "low":           "Low",
    "1": "Info",     "info":          "Info",
                     "informational": "Info",
}

SEVERITY_COLORS = {
    "Critical": "C00000",
    "High":     "FF0000",
    "Medium":   "FFC000",
    "Low":      "FFFF00",
    "Info":     "00B0F0",
}

SEVERITY_TEXT = {
    "Critical": "000000",
    "High":     "000000",
    "Medium":   "000000",
    "Low":      "000000",
    "Info":     "000000",
}

OPEN_STATUS_FILL = "FF0000"
OPEN_STATUS_TEXT = "000000"

EPSS_API     = "https://api.first.org/data/v1/epss"
http_session = requests.Session()
http_session.headers.update({"User-Agent": "IVA-ReportGen-Multi/2.0"})

# Human-readable labels used in console output
DATASET_LABELS = {
    "cloud":   "OS LEVEL VULNERABILITIES",
    "server":  "SERVER VULNERABILITIES",
    "network": "NETWORK DEVICES VULNERABILITIES",
}

# Subheading text to search for in the document XML when locating each table.
# These strings must appear (case-insensitively) inside the subheading paragraph
# that sits directly above the target table in the template.
EXEC_SUBHEADINGS = {
    "cloud":   "OS LEVEL VULNERABILITIES",
    "server":  "SERVER VULNERABILITIES",
    "network": "NETWORK DEVICES VULNERABILITIES",
}

STATUS_SUBHEADINGS = {
    "cloud":   "OS LEVEL VULNERABILITY STATUS",
    "server":  "SERVER VULNERABILITY STATUS",
    "network": "NETWORK DEVICES VULNERABILITY STATUS",
}


# ═══════════════════════════════════════════════════════════════════
# ███  DATA LOADING & NORMALISATION
# ═══════════════════════════════════════════════════════════════════

def load_data(path: str, label: str, verbose: bool = True) -> pd.DataFrame:
    """Load a CSV or XLSX file, strip whitespace from all column headers."""
    p = Path(path)
    print(f"\n[LOAD] [{label}]")
    print(f"       Path   : {p.absolute()}")

    if p.suffix.lower() == ".csv":
        df = pd.read_csv(p, dtype=str, on_bad_lines="warn")
    elif p.suffix.lower() in (".xlsx", ".xls"):
        df = pd.read_excel(p, dtype=str)
    else:
        sys.exit(f"[ERROR] Unsupported file type for '{label}': {p.suffix}")

    df.fillna("", inplace=True)
    df.columns = df.columns.str.strip()

    if verbose:
        print(f"       Columns: {list(df.columns)}")
        print(f"       Rows   : {len(df)}")
    return df


def normalize_severity(raw: str) -> str:
    return SEVERITY_MAP.get(str(raw).strip().lower(), str(raw).strip() or "Info")


def get_col(row: dict, *candidates: str, default: str = "") -> str:
    """Return the first non-empty value found under any of the candidate column names."""
    for col in candidates:
        val = row.get(col, "").strip()
        if val:
            return val
    return default


def clean_cve(raw: str) -> str:
    if not raw or str(raw).strip().lower() in ("", "nan", "n/a"):
        return ""
    m = re.search(r"CVE-\d{4}-\d{4,}", str(raw), re.IGNORECASE)
    return m.group(0).upper() if m else ""


def nvd_link(cve_raw: str) -> str:
    cve = clean_cve(cve_raw)
    return f"https://nvd.nist.gov/vuln/detail/{cve}" if cve else "N/A"


# ═══════════════════════════════════════════════════════════════════
# ███  SEVERITY STATISTICS & CONSOLE REPORTING
# ═══════════════════════════════════════════════════════════════════

def severity_counts(rows: list) -> Counter:
    c: Counter = Counter()
    for row in rows:
        sev = normalize_severity(row.get("Severity", ""))
        c[sev] += 1
    for s in SEVERITY_ORDER:          # ensure every key exists even if count is 0
        _ = c[s]
    return c


def format_severity_summary(counts: Counter) -> str:
    """
    Produces a line like:
      '8 Critical, 19 High, 112 Medium, 82 Low and 42 Info severities were raised.'
    """
    parts = []
    for i, sev in enumerate(SEVERITY_ORDER):
        n = counts[sev]
        connector = "and " if i == len(SEVERITY_ORDER) - 1 else ""
        parts.append(f"{connector}{n} {sev}")
    return ", ".join(parts) + " severities were raised."


def print_dataset_stats(label: str, rows: list) -> Counter:
    counts = severity_counts(rows)
    total  = sum(counts.values())
    print(f"\n{'─' * 64}")
    print(f"  [{label}]")
    print(f"  Total findings : {total}")
    for sev in SEVERITY_ORDER:
        bar = "█" * min(counts[sev], 40)
        print(f"    {sev:<10}: {counts[sev]:>5}  {bar}")
    print(f"\n  ► {format_severity_summary(counts)}")
    print(f"{'─' * 64}")
    return counts


def print_combined_stats(all_counts: dict) -> None:
    combined: Counter = Counter()
    for counts in all_counts.values():
        combined.update(counts)
    print(f"\n{'═' * 64}")
    print("  COMBINED TOTALS ACROSS ALL THREE DATASETS")
    print(f"  Total findings : {sum(combined.values())}")
    for sev in SEVERITY_ORDER:
        bar = "█" * min(combined[sev], 40)
        print(f"    {sev:<10}: {combined[sev]:>5}  {bar}")
    print(f"\n  ► {format_severity_summary(combined)}")
    print(f"{'═' * 64}\n")


# ═══════════════════════════════════════════════════════════════════
# ███  EPSS LOOKUP
# ═══════════════════════════════════════════════════════════════════

def get_epss(cve_raw: str, retries: int = 2) -> str:
    cve = clean_cve(cve_raw)
    if not cve:
        return "N/A"
    for attempt in range(retries + 1):
        try:
            resp = http_session.get(EPSS_API, params={"cve": cve}, timeout=6)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "OK" and data.get("data"):
                    return f"{float(data['data'][0]['epss']) * 100:.2f}%"
            return "N/A"
        except Exception:
            if attempt < retries:
                time.sleep(1)
    return "N/A"


def fetch_all_epss(df: pd.DataFrame, label: str, verbose: bool = True) -> dict:
    cache: dict = {}
    if "CVE ID" not in df.columns:
        if verbose:
            print(f"[EPSS] [{label}] 'CVE ID' column not found — skipping.")
        return cache
    cves  = df["CVE ID"].unique()
    total = len(cves)
    print(f"[EPSS] [{label}] Fetching scores for {total} unique CVEs...")
    for i, cve in enumerate(cves, 1):
        if verbose:
            print(f"         [{i:>4}/{total}] {cve or '(empty)'}   ", end="\r")
        cache[str(cve)] = get_epss(str(cve))
    if verbose:
        print()
    return cache


# ═══════════════════════════════════════════════════════════════════
# ███  XML PRIMITIVES
# ═══════════════════════════════════════════════════════════════════

def xe(text: str) -> str:
    """XML-escape a string."""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


# Paragraph properties reused across all observation paragraphs
OBS_PPR = (
    '<w:pPr>'
    '<w:rPr>'
    '<w:rFonts w:hint="default" w:asciiTheme="minorAscii"'
    ' w:hAnsiTheme="minorAscii" w:cstheme="minorHAnsi"/>'
    '<w:color w:val="000000"/>'
    '<w:spacing w:val="-2"/>'
    '<w:sz w:val="22"/><w:szCs w:val="22"/>'
    '<w:lang w:val="en-IN" w:eastAsia="en-IN"/>'
    '</w:rPr>'
    '</w:pPr>'
)


def calibri_run(text: str, bold: bool = False, color: str = "000000") -> str:
    b_xml   = "<w:b/><w:bCs/>" if bold else ""
    escaped = xe(text)
    space   = ' xml:space="preserve"' if escaped.startswith(" ") or escaped.endswith(" ") else ""
    return (
        "<w:r>"
        "<w:rPr>"
        '<w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri" w:eastAsia="Calibri"/>'
        f"{b_xml}"
        f'<w:color w:val="{color}"/>'
        '<w:sz w:val="22"/><w:szCs w:val="22"/>'
        '<w:lang w:val="en-IN" w:eastAsia="en-IN"/>'
        "</w:rPr>"
        f"<w:t{space}>{escaped}</w:t>"
        "</w:r>"
    )


def courier_run(text: str) -> str:
    escaped = xe(text)
    space   = ' xml:space="preserve"' if escaped.startswith(" ") or escaped.endswith(" ") else ""
    return (
        "<w:r>"
        "<w:rPr>"
        '<w:rFonts w:hint="default" w:ascii="Courier New"'
        ' w:hAnsi="Courier New" w:cs="Courier New"/>'
        "<w:b/><w:bCs/>"
        '<w:color w:val="FFFFFF"/>'
        '<w:sz w:val="22"/><w:szCs w:val="22"/>'
        '<w:vertAlign w:val="baseline"/>'
        '<w:lang w:val="en-IN" w:eastAsia="en-IN"/>'
        '<w:shd w:val="clear" w:color="auto" w:fill="000000"/>'
        "</w:rPr>"
        f"<w:t{space}>{escaped}</w:t>"
        "</w:r>"
    )


# ═══════════════════════════════════════════════════════════════════
# ███  TABLE CELL / ROW BUILDERS
# ═══════════════════════════════════════════════════════════════════

def tbl_cell(
    text: str,
    width_pct: str,
    fill: str = "FFFFFF",
    text_color: str = "000000",
    bold: bool = False,
    center: bool = True,
) -> str:
    """Build a single <w:tc> element using percentage-based width."""
    jc_xml  = '<w:jc w:val="center"/>' if center else ""
    b_xml   = "<w:b/><w:bCs/>" if bold else ""
    escaped = xe(text)
    space   = ' xml:space="preserve"' if escaped.startswith(" ") or escaped.endswith(" ") else ""
    run = (
        "<w:r><w:rPr>"
        '<w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri" w:eastAsia="Calibri"/>'
        f"{b_xml}<w:color w:val=\"{text_color}\"/>"
        '<w:sz w:val="22"/><w:szCs w:val="22"/>'
        f"</w:rPr><w:t{space}>{escaped}</w:t></w:r>"
    )
    border_sides = ["top", "left", "bottom", "right"]
    borders = "".join(
        f'<w:{s} w:val="single" w:color="000000" w:sz="6" w:space="0"/>'
        for s in border_sides
    )
    return (
        f"<w:tc><w:tcPr>"
        f"<w:tcW w:w=\"{width_pct}\" w:type=\"pct\"/>"
        f"<w:tcBorders>{borders}</w:tcBorders>"
        f"<w:shd w:val=\"clear\" w:color=\"{fill}\" w:fill=\"{fill}\"/>"
        f"<w:noWrap w:val=\"0\"/><w:vAlign w:val=\"center\"/></w:tcPr>"
        f"<w:p><w:pPr>{jc_xml}</w:pPr>{run}</w:p></w:tc>"
    )


def tbl_row(cells: list, min_height: int = 400) -> str:
    return (
        f"<w:tr>"
        f"<w:trPr><w:trHeight w:val=\"{min_height}\" w:hRule=\"atLeast\"/></w:trPr>"
        f"{''.join(cells)}"
        f"</w:tr>"
    )


# ═══════════════════════════════════════════════════════════════════
# ███  OBSERVATION PARAGRAPH BUILDERS  (verbatim from original V5)
# ═══════════════════════════════════════════════════════════════════

def obs_para_label_value(label: str, value: str, value_color: str = "000000") -> str:
    return (
        f"<w:p>{OBS_PPR}"
        f"{calibri_run(label, bold=True)}"
        f"{calibri_run(' ' + value, bold=False, color=value_color)}"
        f"</w:p>"
    )


def obs_para_heading(index: int, ip: str) -> str:
    return (
        f"<w:p>{OBS_PPR}"
        f"{calibri_run(str(index) + '. ', bold=True)}"
        f"{calibri_run('Affected Asset:', bold=True)}"
        f"{calibri_run(' ' + ip, bold=False)}"
        f"</w:p>"
    )


def obs_para_poc_label() -> str:
    return f"<w:p>{OBS_PPR}{calibri_run('Proof of Concept:', bold=True)}</w:p>"


def obs_para_empty() -> str:
    return f"<w:p>{OBS_PPR}</w:p>"


def obs_para_divider() -> str:
    return f"<w:p>{OBS_PPR}{calibri_run('-' * 80)}</w:p>"


def build_poc_table(poc_text: str) -> str:
    """Black-background Courier New PoC evidence block — verbatim from original V5."""
    cell_ppr = (
        "<w:pPr><w:rPr>"
        '<w:rFonts w:hint="default" w:cs="Courier New"'
        ' w:asciiTheme="minorAscii" w:hAnsiTheme="minorAscii"/>'
        "<w:b/><w:bCs/>"
        '<w:color w:val="FFFFFF"/>'
        '<w:spacing w:val="-2"/>'
        '<w:sz w:val="22"/><w:szCs w:val="22"/>'
        '<w:vertAlign w:val="baseline"/>'
        '<w:lang w:val="en-IN" w:eastAsia="en-IN"/>'
        '<w:shd w:val="clear" w:color="auto" w:fill="000000"/>'
        "</w:rPr></w:pPr>"
    )
    lines      = str(poc_text).split("\n") if poc_text else [""]
    cell_paras = "".join(f"<w:p>{cell_ppr}{courier_run(line)}</w:p>" for line in lines)

    border_attrs = 'w:val="single" w:color="auto" w:sz="4" w:space="0"'
    borders_xml  = (
        f'<w:top {border_attrs}/><w:left {border_attrs}/>'
        f'<w:bottom {border_attrs}/><w:right {border_attrs}/>'
        f'<w:insideH {border_attrs}/><w:insideV {border_attrs}/>'
    )
    cell_mar = (
        '<w:top w:w="0" w:type="dxa"/><w:left w:w="108" w:type="dxa"/>'
        '<w:bottom w:w="0" w:type="dxa"/><w:right w:w="108" w:type="dxa"/>'
    )
    return (
        "<w:tbl><w:tblPr>"
        '<w:tblStyle w:val="37"/>'
        '<w:tblW w:w="0" w:type="auto"/>'
        '<w:tblInd w:w="0" w:type="dxa"/>'
        f"<w:tblBorders>{borders_xml}</w:tblBorders>"
        '<w:tblLayout w:type="autofit"/>'
        f"<w:tblCellMar>{cell_mar}</w:tblCellMar></w:tblPr>"
        '<w:tblGrid><w:gridCol w:w="10540"/></w:tblGrid>'
        "<w:tr><w:tblPrEx>"
        f"<w:tblBorders>{borders_xml}</w:tblBorders>"
        f"<w:tblCellMar>{cell_mar}</w:tblCellMar>"
        "</w:tblPrEx>"
        "<w:tc><w:tcPr>"
        '<w:tcW w:w="10540" w:type="dxa"/>'
        '<w:shd w:val="clear" w:color="auto" w:fill="000000"/>'
        f"</w:tcPr>{cell_paras}</w:tc></w:tr></w:tbl>"
    )


def build_observation(obs: dict, index: int) -> str:
    """
    Builds one detailed observation block.
    Logic is verbatim from original V5 — zero changes except it accepts
    a pre-computed global index rather than computing its own.

    obs keys: ip, title, threat, cve_id, severity, references, solution,
              new_obs, poc
    """
    sev_val        = obs["severity"]
    sev_font_color = SEVERITY_COLORS.get(sev_val, "000000")

    return "".join([
        obs_para_heading(index, obs["ip"]),
        obs_para_label_value("Observation/Vulnerability type:",           obs["title"]),
        obs_para_label_value("Detailed Observation/Vulnerability Point:", obs["threat"]),
        obs_para_empty(),
        obs_para_label_value("CWE ID/CVE ID:",                           obs["cve_id"]),
        obs_para_empty(),
        obs_para_label_value("Severity:", sev_val, value_color=sev_font_color),
        obs_para_empty(),
        obs_para_label_value("References:",                               obs["references"]),
        obs_para_empty(),
        obs_para_label_value("Recommendation:",                           obs["solution"]),
        obs_para_empty(),
        obs_para_label_value("New or Repeated observation:",              obs["new_obs"]),
        obs_para_empty(),
        obs_para_poc_label(),
        obs_para_empty(),
        build_poc_table(obs["poc"]),
        obs_para_empty(),
        obs_para_divider(),
    ])


# ═══════════════════════════════════════════════════════════════════
# ███  EXEC SUMMARY TABLE ROW BUILDER  (no colour coding)
# ═══════════════════════════════════════════════════════════════════

def build_exec_rows_from_template(
    doc_xml:     str,
    table_pos:   tuple,
    rows:        list,
    start_index: int,
    label:       str,
    verbose:     bool = True,
) -> str:
    """
    Clones the header row's column geometry from the template and emits
    one plain (colour-free) data row per finding.

    start_index — global serial number assigned to the first row of this dataset.
                  Rows are numbered start_index, start_index+1, ... continuously.
    """
    s, e = table_pos
    tbl  = doc_xml[s:e]

    # ── Pull the first row as the geometry source ─────────────────────
    m = re.search(r"<w:tr[\s>].*?</w:tr>", tbl, re.DOTALL | re.IGNORECASE)
    if not m:
        raise ValueError(f"[{label}] Could not locate header row in exec table.")
    template_row = m.group(0)

    # ── Strip <w:tblHeader> so cloned rows do not repeat as page headers ─
    trPr_m = re.search(r"<w:trPr>.*?</w:trPr>", template_row, re.DOTALL | re.IGNORECASE)
    trPr   = trPr_m.group(0) if trPr_m else ""
    trPr   = re.sub(r"<w:tblHeader[^>]*>", "", trPr, flags=re.IGNORECASE)

    # ── Extract per-cell <w:tcPr> blocks to lock column widths ───────
    cell_matches = list(
        re.finditer(r"<w:tc[\s>].*?</w:tc>", template_row, re.DOTALL | re.IGNORECASE)
    )
    print(f"[EXEC] [{label}] Header row columns detected: {len(cell_matches)}")

    cell_props = []
    for cm in cell_matches:
        pr_m = re.search(r"<w:tcPr>.*?</w:tcPr>", cm.group(0), re.DOTALL | re.IGNORECASE)
        cell_props.append(pr_m.group(0) if pr_m else "")

    all_rows_xml = ""
    for local_i, row in enumerate(rows):
        global_i = start_index + local_i          # never-resetting serial number
        sev      = normalize_severity(row.get("Severity", ""))
        cve      = clean_cve(get_col(row, "CVE ID")) or "N/A"

        # Columns match the template header:
        # S No | IP | Title | CVE ID | Audit Requirement | Severity | Recommendation | Obs Status
        values = [
            str(global_i),
            get_col(row, "IP"),
            get_col(row, "Title"),
            cve,
            sev,
            get_col(row, "Solution"),
            "New Observation",
        ]

        new_cells_xml = ""
        for col_idx, val in enumerate(values):
            tcPr = cell_props[col_idx] if col_idx < len(cell_props) else ""
            run  = calibri_run(val, bold=False, color="000000")   # black only, no sev colour
            new_cells_xml += (
                f"<w:tc>{tcPr}"
                f"<w:p><w:pPr><w:jc w:val=\"center\"/></w:pPr>{run}</w:p>"
                f"</w:tc>"
            )
        all_rows_xml += f"<w:tr>{trPr}{new_cells_xml}</w:tr>"

    if verbose:
        end_idx = start_index + len(rows) - 1
        print(f"       S.No range : {start_index} – {end_idx}")
        print(f"       Rows built : {len(rows)}  (no colour coding)")
    return all_rows_xml


# ═══════════════════════════════════════════════════════════════════
# ███  VULNERABILITY STATUS ROW BUILDER  (colour-coded)
# ═══════════════════════════════════════════════════════════════════

def build_vuln_status_row(global_index: int, row: dict, epss: str) -> str:
    """
    Colour-coded row:
      S No | IP | Title | Severity (bg = severity colour) | EPSS | Open (red bg)
    """
    sev      = normalize_severity(row.get("Severity", ""))
    sev_fill = SEVERITY_COLORS.get(sev, "FFFFFF")
    sev_text = SEVERITY_TEXT.get(sev, "000000")

    return tbl_row([
        tbl_cell(str(global_index),       "519"),
        tbl_cell(get_col(row, "IP"),      "666"),
        tbl_cell(get_col(row, "Title"),   "2040", center=False),
        tbl_cell(sev,                     "682",  fill=sev_fill,         text_color=sev_text),
        tbl_cell(epss,                    "614"),
        tbl_cell("Open",                  "477",  fill=OPEN_STATUS_FILL, text_color=OPEN_STATUS_TEXT),
    ], min_height=256)


# ═══════════════════════════════════════════════════════════════════
# ███  TEMPLATE XML SURGERY HELPERS
# ═══════════════════════════════════════════════════════════════════

def find_table_after_subheading(
    doc_xml: str,
    keyword: str,
    verbose: bool = True,
) -> tuple | None:
    """
    Locate the FIRST <w:tbl>...</w:tbl> that appears AFTER the paragraph whose
    plain-text content contains `keyword` (case-insensitive).

    Strategy
    --------
    1. Walk every <w:p> element in document order.
    2. Strip all XML tags to get the visible text of each paragraph.
    3. When `keyword` is found, record the END position of that paragraph.
    4. From that position, find the very next <w:tbl> opening tag.
    5. Return the (start, end) byte span of the table element.
    """
    if verbose:
        print(f"\n[FIND] Searching for table after subheading: '{keyword}'")

    para_pattern = re.compile(r"<w:p[\s>].*?</w:p>", re.DOTALL | re.IGNORECASE)
    heading_end  = None

    for pm in para_pattern.finditer(doc_xml):
        para_text = re.sub(r"<[^>]+>", "", pm.group(0))
        if keyword.lower() in para_text.lower():
            heading_end = pm.end()
            snippet     = para_text.strip()[:70].replace("\n", " ")
            if verbose:
                print(f"       Subheading found at pos {pm.start()} → '{snippet}'")
            break

    if heading_end is None:
        print(f"[FIND] ✗  Subheading '{keyword}' NOT found in template XML.")
        return None

    # Find the next opening <w:tbl> after the subheading paragraph
    tbl_start_m = re.search(r"<w:tbl>", doc_xml[heading_end:])
    if tbl_start_m is None:
        print(f"[FIND] ✗  No <w:tbl> found after subheading '{keyword}'.")
        return None

    abs_start = heading_end + tbl_start_m.start()
    abs_end   = doc_xml.find("</w:tbl>", abs_start) + len("</w:tbl>")

    if verbose:
        print(f"       Table span   : [{abs_start} : {abs_end}]")
    return abs_start, abs_end


def inject_rows(doc_xml: str, table_pos: tuple, new_rows_xml: str) -> str:
    """Append new_rows_xml just before the closing </w:tbl> of the located table."""
    s, e    = table_pos
    tbl     = doc_xml[s:e]
    cut     = tbl.rfind("</w:tbl>")
    new_tbl = tbl[:cut] + new_rows_xml + "</w:tbl>"
    return doc_xml[:s] + new_tbl + doc_xml[e:]


def replace_observation_block(doc_xml: str, all_obs_xml: str) -> str:
    """Replace the [[INJECT_OBSERVATIONS_HERE]] placeholder paragraph."""
    pattern = re.compile(
        r"<w:p(?:(?!<w:p>)[\s\S])*?\[\[\s*INJECT_OBSERVATIONS_HERE\s*\]\][\s\S]*?</w:p>",
        re.IGNORECASE,
    )
    match = pattern.search(doc_xml)
    if not match:
        raise ValueError(
            "Placeholder [[INJECT_OBSERVATIONS_HERE]] not found in template. "
            "Ensure it exists as plain text in the Detailed Observations section."
        )
    return doc_xml[:match.start()] + all_obs_xml + doc_xml[match.end():]


# ═══════════════════════════════════════════════════════════════════
# ███  MAIN PIPELINE
# ═══════════════════════════════════════════════════════════════════

def generate_report(
    cloud_path:    str,
    server_path:   str,
    network_path:  str,
    template_path: str,
    output_path:   str,
    skip_epss:     bool = False,
    verbose:       bool = True,
) -> None:

    SEP  = "=" * 64
    SEP2 = "-" * 64

    # ── STEP 1: Load all three datasets ─────────────────────────────
    print(f"\n{SEP}")
    print("  STEP 1/6 — Loading raw data files")
    print(SEP)

    cloud_df   = load_data(cloud_path,   DATASET_LABELS["cloud"],   verbose)
    server_df  = load_data(server_path,  DATASET_LABELS["server"],  verbose)
    network_df = load_data(network_path, DATASET_LABELS["network"], verbose)

    cloud_rows   = cloud_df.to_dict(orient="records")
    server_rows  = server_df.to_dict(orient="records")
    network_rows = network_df.to_dict(orient="records")

    n_cloud   = len(cloud_rows)
    n_server  = len(server_rows)
    n_network = len(network_rows)

    # ── Compute global serial number ranges (never reset) ────────────
    idx_cloud_start   = 1
    idx_server_start  = idx_cloud_start  + n_cloud
    idx_network_start = idx_server_start + n_server

    print(f"\n[INFO] Global serial number allocation (continuous across all datasets):")
    print(f"       {DATASET_LABELS['cloud']:<44}: "
          f"S.No {idx_cloud_start} – {idx_cloud_start + n_cloud - 1}   ({n_cloud} rows)")
    print(f"       {DATASET_LABELS['server']:<44}: "
          f"S.No {idx_server_start} – {idx_server_start + n_server - 1}   ({n_server} rows)")
    print(f"       {DATASET_LABELS['network']:<44}: "
          f"S.No {idx_network_start} – {idx_network_start + n_network - 1}   ({n_network} rows)")
    print(f"       {'Total':<44}: {n_cloud + n_server + n_network} findings")

    # ── STEP 2: Severity statistics ───────────────────────────────────
    print(f"\n{SEP}")
    print("  STEP 2/6 — Severity analysis per dataset")
    print(SEP)

    all_counts = {
        "cloud":   print_dataset_stats(DATASET_LABELS["cloud"],   cloud_rows),
        "server":  print_dataset_stats(DATASET_LABELS["server"],  server_rows),
        "network": print_dataset_stats(DATASET_LABELS["network"], network_rows),
    }
    print_combined_stats(all_counts)

    # ── STEP 3: EPSS lookups ──────────────────────────────────────────
    print(f"\n{SEP}")
    print("  STEP 3/6 — EPSS score lookups")
    print(SEP)

    if skip_epss:
        print("[EPSS] --skip-epss flag set.  All EPSS values will be 'N/A'.")
        epss: dict = {
            "cloud":   {str(r.get("CVE ID", "")): "N/A" for r in cloud_rows},
            "server":  {str(r.get("CVE ID", "")): "N/A" for r in server_rows},
            "network": {str(r.get("CVE ID", "")): "N/A" for r in network_rows},
        }
    else:
        epss = {
            "cloud":   fetch_all_epss(cloud_df,   DATASET_LABELS["cloud"],   verbose),
            "server":  fetch_all_epss(server_df,  DATASET_LABELS["server"],  verbose),
            "network": fetch_all_epss(network_df, DATASET_LABELS["network"], verbose),
        }

    # ── STEP 4: Read template ─────────────────────────────────────────
    print(f"\n{SEP}")
    print(f"  STEP 4/6 — Reading template: {template_path}")
    print(SEP)

    shutil.copy2(template_path, output_path)
    with zipfile.ZipFile(output_path, "r") as z:
        doc_xml     = z.read("word/document.xml").decode("utf-8")
        other_files = {n: z.read(n) for n in z.namelist() if n != "word/document.xml"}

    print(f"[TEMPLATE] Loaded successfully.  XML size: {len(doc_xml):,} characters.")

    # ── STEP 5: Inject data ───────────────────────────────────────────
    print(f"\n{SEP}")
    print("  STEP 5/6 — Injecting data into template")
    print(SEP)

    # Ordered list of (dataset_key, rows, global_start_idx, exec_subheading, status_subheading)
    datasets = [
        ("cloud",   cloud_rows,   idx_cloud_start,
         EXEC_SUBHEADINGS["cloud"],   STATUS_SUBHEADINGS["cloud"]),
        ("server",  server_rows,  idx_server_start,
         EXEC_SUBHEADINGS["server"],  STATUS_SUBHEADINGS["server"]),
        ("network", network_rows, idx_network_start,
         EXEC_SUBHEADINGS["network"], STATUS_SUBHEADINGS["network"]),
    ]

    # ── 5A: Executive Summary tables — no colour coding ───────────────
    print(f"\n{SEP2}")
    print("  5A — Executive Summary Tables  (no colour coding)")
    print(SEP2)

    for key, rows, start_idx, exec_sh, _ in datasets:
        label   = DATASET_LABELS[key]
        tbl_pos = find_table_after_subheading(doc_xml, exec_sh, verbose)

        if tbl_pos:
            rows_xml = build_exec_rows_from_template(
                doc_xml, tbl_pos, rows, start_idx, label, verbose
            )
            doc_xml = inject_rows(doc_xml, tbl_pos, rows_xml)
            print(f"       [OK] [{label}] {len(rows)} rows injected successfully.")
        else:
            print(f"[WARNING] [{label}] Exec table not found — skipping.")

    # ── 5B: Vulnerability Status tables — colour-coded ────────────────
    print(f"\n{SEP2}")
    print("  5B — Vulnerability Status Tables  (colour-coded)")
    print(SEP2)

    for key, rows, start_idx, _, status_sh in datasets:
        label   = DATASET_LABELS[key]
        tbl_pos = find_table_after_subheading(doc_xml, status_sh, verbose)

        if tbl_pos:
            rows_xml = "".join(
                build_vuln_status_row(
                    start_idx + i,
                    row,
                    epss[key].get(str(row.get("CVE ID", "")), "N/A"),
                )
                for i, row in enumerate(rows)
            )
            doc_xml = inject_rows(doc_xml, tbl_pos, rows_xml)
            end_idx = start_idx + len(rows) - 1
            print(f"\n       [OK] [{label}] {len(rows)} colour-coded rows injected "
                  f"(S.No {start_idx}–{end_idx}).")
        else:
            print(f"[WARNING] [{label}] Status table not found — skipping.")

    # ── 5C: Detailed Observations — continuous single block ───────────
    print(f"\n{SEP2}")
    print("  5C — Detailed Observations  (all datasets, continuous numbering)")
    print(SEP2)

    all_obs_parts = []

    for key, rows, start_idx, _, _ in datasets:
        label = DATASET_LABELS[key]
        print(f"\n[OBS] Building observation blocks for [{label}]...")
        for local_i, row in enumerate(rows):
            global_i = start_idx + local_i
            all_obs_parts.append(
                build_observation(
                    {
                        "ip":         get_col(row, "IP"),
                        "title":      get_col(row, "Title"),
                        "threat":     get_col(row, "Threat", "Impact"),
                        "cve_id":     clean_cve(get_col(row, "CVE ID")) or "N/A",
                        "severity":   normalize_severity(row.get("Severity", "")),
                        "references": nvd_link(get_col(row, "CVE ID")),
                        "solution":   get_col(row, "Solution"),
                        "new_obs":    "New Observation",
                        "poc":        get_col(row, "Results"),
                    },
                    global_i,
                )
            )
        print(f"       [OK] {len(rows)} observation blocks built "
              f"(S.No {start_idx}–{start_idx + len(rows) - 1}).")

    all_obs_xml  = "".join(all_obs_parts)
    total_obs    = n_cloud + n_server + n_network

    try:
        doc_xml = replace_observation_block(doc_xml, all_obs_xml)
        print(f"\n       [OK] Placeholder replaced with {total_obs} continuous blocks.")
    except ValueError as exc:
        print(f"\n[WARNING] {exc}")

    # ── STEP 6: Write output ──────────────────────────────────────────
    print(f"\n{SEP}")
    print(f"  STEP 6/6 — Writing output file")
    print(SEP)

    tmp = Path(output_path).with_suffix(".tmp.docx")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
        zout.writestr("word/document.xml", doc_xml.encode("utf-8"))
        for name, data in other_files.items():
            zout.writestr(name, data)
    tmp.replace(output_path)

    total = n_cloud + n_server + n_network
    print(f"\n  [SUCCESS]  {output_path}")
    print(f"\n  {'Dataset':<46}  {'Rows':>6}  S.No range")
    print(f"  {'─' * 46}  {'─' * 6}  {'─' * 20}")
    print(f"  {DATASET_LABELS['cloud']:<46}  {n_cloud:>6}  "
          f"{idx_cloud_start} – {idx_cloud_start + n_cloud - 1}")
    print(f"  {DATASET_LABELS['server']:<46}  {n_server:>6}  "
          f"{idx_server_start} – {idx_server_start + n_server - 1}")
    print(f"  {DATASET_LABELS['network']:<46}  {n_network:>6}  "
          f"{idx_network_start} – {idx_network_start + n_network - 1}")
    print(f"  {'─' * 46}  {'─' * 6}")
    print(f"  {'TOTAL':<46}  {total:>6}\n")


# ═══════════════════════════════════════════════════════════════════
# ███  CLI
# ═══════════════════════════════════════════════════════════════════

def main() -> None:
    ap = argparse.ArgumentParser(
        description="IVA Multi-Dataset Report Generator V2",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Template subheadings required above each table\n"
            "─────────────────────────────────────────────\n"
            "Executive Summary page:\n"
            "  'OS LEVEL VULNERABILITIES'\n"
            "  'SERVER VULNERABILITIES'\n"
            "  'NETWORK DEVICES VULNERABILITIES'\n\n"
            "Vulnerability Summary Status page:\n"
            "  'OS LEVEL VULNERABILITY STATUS'\n"
            "  'SERVER VULNERABILITY STATUS'\n"
            "  'NETWORK DEVICES VULNERABILITY STATUS'\n\n"
            "Detailed Observations page:\n"
            "  [[INJECT_OBSERVATIONS_HERE]]  (plain text placeholder)\n\n"
            "Example:\n"
            "  python iva_generator_multi.py \\\n"
            "      --cloud   cloud_data.xlsx \\\n"
            "      --server  server_data.xlsx \\\n"
            "      --network network_data.xlsx \\\n"
            "      --template report_template.docx \\\n"
            "      --output   report_final.docx"
        ),
    )
    ap.add_argument("--cloud",    "-c", required=True,
                    help="OS-level / cloud agent findings  (.xlsx or .csv)")
    ap.add_argument("--server",   "-s", required=True,
                    help="Unauthenticated server scan findings  (.xlsx or .csv)")
    ap.add_argument("--network",  "-n", required=True,
                    help="Network devices findings  (.xlsx or .csv)")
    ap.add_argument("--template", "-t", required=True,
                    help="Word template  (.docx)")
    ap.add_argument("--output",   "-o", required=True,
                    help="Output report path  (.docx)")
    ap.add_argument("--skip-epss", action="store_true",
                    help="Skip all EPSS API lookups (set all EPSS values to N/A)")
    ap.add_argument("--quiet",    "-q", action="store_true",
                    help="Suppress verbose debug output")
    args = ap.parse_args()

    for path, lbl in [
        (args.cloud,    "Cloud/OS data"),
        (args.server,   "Server data"),
        (args.network,  "Network data"),
        (args.template, "Template"),
    ]:
        if not Path(path).exists():
            sys.exit(f"[ERROR] {lbl} file not found: {path}")

    generate_report(
        cloud_path    = args.cloud,
        server_path   = args.server,
        network_path  = args.network,
        template_path = args.template,
        output_path   = args.output,
        skip_epss     = args.skip_epss,
        verbose       = not args.quiet,
    )


if __name__ == "__main__":
    main()
