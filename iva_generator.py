#!/usr/bin/env python3
"""
IVA Report Generator (Verbose Debug Edition - V5)
=================================================
Fills an IVA Word template (.docx) from a CSV or XLSX findings file.

Updates in this version:
  - Table Cell Property Extraction: Completely bypasses text-tag fragmentation by extracting raw <w:tcPr> geometry.
  - Header Tag Stripping: Prevents WPS Writer from hiding cloned rows.
"""

import argparse
import re
import shutil
import sys
import time
import zipfile
from pathlib import Path

import pandas as pd
import requests

# ─────────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────────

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
    "Low":      "92D050",
    "Info":     "00B0F0",
}

SEVERITY_TEXT = {
    "Critical": "000000",
    "High":     "000000",
    "Medium":   "000000",
    "Low":      "000000",
    "Info":     "000000",
}

EPSS_API     = "https://api.first.org/data/v1/epss"
http_session = requests.Session()
http_session.headers.update({"User-Agent": "IVA-ReportGen/5.0"})

# ─────────────────────────────────────────────────────────────────
# Data helpers
# ─────────────────────────────────────────────────────────────────

def load_data(path, verbose=True):
    p = Path(path)
    if verbose: print(f"[DEBUG] Attempting to load: {p.absolute()}")
    
    if p.suffix.lower() == ".csv":
        df = pd.read_csv(p, dtype=str, on_bad_lines="warn")
    elif p.suffix.lower() in (".xlsx", ".xls"):
        df = pd.read_excel(p, dtype=str)
    else:
        sys.exit(f"[ERROR] Unsupported file type: {p.suffix}")
    
    df.fillna("", inplace=True)
    df.columns = df.columns.str.strip()
    
    if verbose: 
        print(f"[DEBUG] Found {len(df)} rows.")
    return df

def normalize_severity(raw):
    return SEVERITY_MAP.get(str(raw).strip().lower(), str(raw).strip() or "Info")

def clean_cve(raw):
    if not raw or str(raw).strip().lower() in ("", "nan", "n/a"):
        return ""
    m = re.search(r"CVE-\d{4}-\d{4,}", str(raw), re.IGNORECASE)
    return m.group(0).upper() if m else ""

def nvd_link(cve_raw):
    cve = clean_cve(cve_raw)
    return f"https://nvd.nist.gov/vuln/detail/{cve}" if cve else "N/A"

def get_epss(cve_raw, retries=2):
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

def fetch_all_epss(df, verbose=True):
    cache = {}
    if "CVE ID" not in df.columns:
        if verbose: print("[DEBUG] 'CVE ID' column missing, skipping EPSS.")
        return cache
    cves  = df["CVE ID"].unique()
    total = len(cves)
    for i, cve in enumerate(cves, 1):
        if verbose:
            print(f"  EPSS [{i}/{total}]: {cve or '(empty)'}   ", end="\r")
        cache[str(cve)] = get_epss(str(cve))
    if verbose:
        print()
    return cache

# ─────────────────────────────────────────────────────────────────
# XML primitives
# ─────────────────────────────────────────────────────────────────

def xe(text):
    return (str(text)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;"))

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

def calibri_run(text, bold=False, color="000000"):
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

def courier_run(text):
    escaped = xe(text)
    space   = ' xml:space="preserve"' if escaped.startswith(" ") or escaped.endswith(" ") else ""
    return (
        "<w:r>"
        "<w:rPr>"
        '<w:rFonts w:hint="default" w:ascii="Courier New" w:hAnsi="Courier New" w:cs="Courier New"/>'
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

# ─────────────────────────────────────────────────────────────────
# Observation paragraph builders
# ─────────────────────────────────────────────────────────────────

def obs_para_label_value(label, value, value_color="000000"):
    return f"<w:p>{OBS_PPR}{calibri_run(label, bold=True)}{calibri_run(' ' + value, bold=False, color=value_color)}</w:p>"

def obs_para_heading(index, ip):
    return f"<w:p>{OBS_PPR}{calibri_run(str(index) + '. ', bold=True)}{calibri_run('Affected Asset:', bold=True)}{calibri_run(' ' + ip, bold=False)}</w:p>"

def obs_para_poc_label():
    return f"<w:p>{OBS_PPR}{calibri_run('Proof of Concept:', bold=True)}</w:p>"

def obs_para_empty():
    return f"<w:p>{OBS_PPR}</w:p>"

def obs_para_divider():
    return f"<w:p>{OBS_PPR}{calibri_run('-' * 80)}</w:p>"

def build_poc_table(poc_text):
    cell_ppr = (
        "<w:pPr><w:rPr>"
        '<w:rFonts w:hint="default" w:cs="Courier New" w:asciiTheme="minorAscii" w:hAnsiTheme="minorAscii"/>'
        "<w:b/><w:bCs/>"
        '<w:color w:val="FFFFFF"/>'
        '<w:spacing w:val="-2"/>'
        '<w:sz w:val="22"/><w:szCs w:val="22"/>'
        '<w:vertAlign w:val="baseline"/>'
        '<w:lang w:val="en-IN" w:eastAsia="en-IN"/>'
        '<w:shd w:val="clear" w:color="auto" w:fill="000000"/>'
        "</w:rPr></w:pPr>"
    )

    lines = str(poc_text).split("\n") if poc_text else [""]
    cell_paras = "".join(f"<w:p>{cell_ppr}{courier_run(line)}</w:p>" for line in lines)

    border_attrs = 'w:val="single" w:color="auto" w:sz="4" w:space="0"'
    borders_xml  = f'<w:top {border_attrs}/><w:left {border_attrs}/><w:bottom {border_attrs}/><w:right {border_attrs}/><w:insideH {border_attrs}/><w:insideV {border_attrs}/>'
    cell_mar = '<w:top w:w="0" w:type="dxa"/><w:left w:w="108" w:type="dxa"/><w:bottom w:w="0" w:type="dxa"/><w:right w:w="108" w:type="dxa"/>'

    return (
        "<w:tbl><w:tblPr><w:tblStyle w:val=\"37\"/><w:tblW w:w=\"0\" w:type=\"auto\"/>"
        f"<w:tblInd w:w=\"0\" w:type=\"dxa\"/><w:tblBorders>{borders_xml}</w:tblBorders>"
        f"<w:tblLayout w:type=\"autofit\"/><w:tblCellMar>{cell_mar}</w:tblCellMar></w:tblPr>"
        "<w:tblGrid><w:gridCol w:w=\"10540\"/></w:tblGrid><w:tr><w:tblPrEx>"
        f"<w:tblBorders>{borders_xml}</w:tblBorders><w:tblCellMar>{cell_mar}</w:tblCellMar>"
        "</w:tblPrEx><w:tc><w:tcPr><w:tcW w:w=\"10540\" w:type=\"dxa\"/>"
        "<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"000000\"/></w:tcPr>"
        f"{cell_paras}</w:tc></w:tr></w:tbl>"
    )

def build_observation(obs, index):
    sev_val = obs["severity"]
    sev_font_color = SEVERITY_COLORS.get(sev_val, "000000")

    return "".join([
        obs_para_heading(index, obs["ip"]),
        obs_para_label_value("Observation/Vulnerability type:", obs["title"]),
        obs_para_label_value("Detailed Observation/Vulnerability Point:", obs["threat"]),
        obs_para_empty(),
        obs_para_label_value("CWE ID/CVE ID:", obs["cve_id"]),
        obs_para_empty(),
        obs_para_label_value("Severity:", sev_val, value_color=sev_font_color),
        obs_para_empty(),
        obs_para_label_value("References:", obs["references"]),
        obs_para_empty(),
        obs_para_label_value("Recommendation:", obs["solution"]),
        obs_para_empty(),
        obs_para_label_value("New or Repeated observation:", obs["new_obs"]),
        obs_para_empty(),
        obs_para_poc_label(),
        obs_para_empty(),
        build_poc_table(obs["poc"]),
        obs_para_empty(),
        obs_para_divider(),
    ])

# ─────────────────────────────────────────────────────────────────
# Vulnerability Summary Row Builder
# ─────────────────────────────────────────────────────────────────

def tbl_cell(text, width_pct, fill="FFFFFF", text_color="000000", bold=False, center=True):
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
    border_sides = "top left bottom right".split()
    borders = "".join(f'<w:{s} w:val="single" w:color="000000" w:sz="6" w:space="0"/>' for s in border_sides)
    return (
        f"<w:tc><w:tcPr><w:tcW w:w=\"{width_pct}\" w:type=\"pct\"/>"
        f"<w:tcBorders>{borders}</w:tcBorders><w:shd w:val=\"clear\" w:color=\"{fill}\" w:fill=\"{fill}\"/>"
        f"<w:noWrap w:val=\"0\"/><w:vAlign w:val=\"center\"/></w:tcPr>"
        f"<w:p><w:pPr>{jc_xml}</w:pPr>{run}</w:p></w:tc>"
    )

def tbl_row(cells, min_height=400):
    return f"<w:tr><w:trPr><w:trHeight w:val=\"{min_height}\" w:hRule=\"atLeast\"/></w:trPr>{''.join(cells)}</w:tr>"

def build_vuln_row(index, row, epss):
    sev = normalize_severity(row.get("Severity", ""))
    sev_fill = SEVERITY_COLORS.get(sev, "FFFFFF")
    sev_text = SEVERITY_TEXT.get(sev, "000000")
    return tbl_row([
        tbl_cell(str(index), "519"),
        tbl_cell(row.get("IP", ""), "666"),
        tbl_cell(row.get("Title", ""), "2040", center=False),
        tbl_cell(sev, "682", fill=sev_fill, text_color=sev_text),
        tbl_cell(epss, "614"),
        tbl_cell("Open", "477", fill="FF0000", text_color="000000"),
    ], min_height=256)

# ─────────────────────────────────────────────────────────────────
# Executive Summary Template Row Cloner (V5 - Bulletproof)
# ─────────────────────────────────────────────────────────────────

def build_exec_rows_from_template(doc_xml, table_pos, rows):
    """
    Extracts the first row's geometry (<w:tcPr>) to lock column widths,
    strips header flags, and injects clean paragraph data.
    """
    s, e = table_pos
    tbl = doc_xml[s:e]

    # 1. Grab the first row (usually the header)
    m = re.search(r"<w:tr[\s>].*?</w:tr>", tbl, re.DOTALL | re.IGNORECASE)
    if not m:
        raise ValueError("Could not extract template row")
    template_row = m.group(0)

    # 2. Extract Row Properties, STRIPPING the <w:tblHeader> flag 
    trPr_match = re.search(r"<w:trPr>.*?</w:trPr>", template_row, re.DOTALL | re.IGNORECASE)
    trPr = trPr_match.group(0) if trPr_match else ""
    trPr = re.sub(r"<w:tblHeader[^>]*>", "", trPr, flags=re.IGNORECASE)

    # 3. Extract all Cell Properties (<w:tcPr>) to keep exact column widths
    cell_matches = list(re.finditer(r"<w:tc[\s>].*?</w:tc>", template_row, re.DOTALL | re.IGNORECASE))
    print(f"[DEBUG] Cloner: Found {len(cell_matches)} actual columns in template row.")
    
    cell_props = []
    for cell_m in cell_matches:
        pr_match = re.search(r"<w:tcPr>.*?</w:tcPr>", cell_m.group(0), re.DOTALL | re.IGNORECASE)
        cell_props.append(pr_match.group(0) if pr_match else "")

    all_rows_xml = ""

    # 4. Build the new rows cleanly
    for i, r in enumerate(rows, 1):
        sev = normalize_severity(r.get("Severity", ""))
        cve = clean_cve(r.get("CVE ID", "")) or "N/A"

        values = [
            str(i),
            r.get("IP", ""),
            r.get("Title", ""),
            cve,
            "PCI DSS",
            sev,
            r.get("Solution", ""),
            "New Observation"
        ]

        new_cells_xml = ""
        for col_idx, val in enumerate(values):
            # Fallback to empty properties if template has fewer columns
            tcPr = cell_props[col_idx] if col_idx < len(cell_props) else ""
            
            # Construct a pristine cell using the template's geometry
            run_xml = calibri_run(val, bold=False)
            new_cells_xml += (
                f"<w:tc>{tcPr}"
                f"<w:p><w:pPr><w:jc w:val=\"center\"/></w:pPr>{run_xml}</w:p>"
                f"</w:tc>"
            )
        
        all_rows_xml += f"<w:tr>{trPr}{new_cells_xml}</w:tr>"

    return all_rows_xml

# ─────────────────────────────────────────────────────────────────
# Template XML surgery helpers
# ─────────────────────────────────────────────────────────────────

def find_table(doc_xml, name_for_logging, *keywords):
    print(f"[DEBUG] Searching for {name_for_logging} table using keywords: {keywords}")
    for m in re.finditer(r"<w:tbl>", doc_xml):
        s = m.start()
        e = doc_xml.find("</w:tbl>", s) + len("</w:tbl>")
        t = re.sub(r"<[^>]+>", "", doc_xml[s:e]).lower()
        if all(k.lower() in t for k in keywords):
            print(f"[DEBUG] {name_for_logging} match found! Start idx: {s}, End idx: {e}")
            return s, e
    print(f"[-] [DEBUG] {name_for_logging} match FAILED.")
    return None

def inject_rows(doc_xml, table_pos, new_rows_xml):
    s, e = table_pos
    tbl = doc_xml[s:e]
    cut = tbl.rfind("</w:tbl>")
    new_tbl = tbl[:cut] + new_rows_xml + "</w:tbl>"
    return doc_xml[:s] + new_tbl + doc_xml[e:]

def replace_observation_block(doc_xml, all_obs_xml):
    pattern = re.compile(
        r"<w:p(?:(?!<w:p>)[\s\S])*?\[\[\s*INJECT_OBSERVATIONS_HERE\s*\]\][\s\S]*?</w:p>",
        re.IGNORECASE
    )
    match = pattern.search(doc_xml)
    if not match:
        raise ValueError("Placeholder [[INJECT_OBSERVATIONS_HERE]] not found")

    start, end = match.span()
    return doc_xml[:start] + all_obs_xml + doc_xml[end:]

# ─────────────────────────────────────────────────────────────────
# Main pipeline
# ─────────────────────────────────────────────────────────────────

def generate_report(input_path, template_path, output_path, skip_epss=False, verbose=True):
    print("\n[1/5] Loading data...")
    df = load_data(input_path, verbose=verbose)
    rows = df.to_dict(orient="records")

    if skip_epss:
        print("\n[2/5] Skipping EPSS lookups.")
        epss_cache = {str(r.get("CVE ID", "")): "N/A" for r in rows}
    else:
        print("\n[2/5] Fetching EPSS scores…")
        epss_cache = fetch_all_epss(df, verbose=verbose)

    print(f"\n[3/5] Reading template: {template_path}...")
    shutil.copy2(template_path, output_path)
    with zipfile.ZipFile(output_path, "r") as z:
        doc_xml = z.read("word/document.xml").decode("utf-8")
        other_files = {n: z.read(n) for n in z.namelist() if n != "word/document.xml"}

    print("\n[4/5] Injecting data…")

    # Executive Summary table
    exec_pos = find_table(doc_xml, "s no", "ip", "title", "cve id", "audit requirement", "recommendation")
    if exec_pos:
        rows_xml = build_exec_rows_from_template(doc_xml, exec_pos, rows)
        doc_xml = inject_rows(doc_xml, exec_pos, rows_xml)
        if verbose: print(f"[+] Executive Summary: {len(rows)} rows cloned and added successfully.")
    else:
        print("[-] [WARNING] Executive Summary table not found.")

    # Vulnerability Summary Status table
    vuln_pos = find_table(doc_xml, "Vulnerability Summary", "s no", "severity", "epss", "status")
    if vuln_pos:
        rows_xml = "".join(build_vuln_row(i + 1, r, epss_cache.get(str(r.get("CVE ID", "")), "N/A")) for i, r in enumerate(rows))
        doc_xml = inject_rows(doc_xml, vuln_pos, rows_xml)
        if verbose: print(f"[+] Vulnerability Summary: {len(rows)} rows generated and added successfully.")
    else:
        print("[-] [WARNING] Vulnerability Summary table not found.")

    # Detailed Observations
    all_obs = "".join(
        build_observation({
            "ip": r.get("IP", ""), "title": r.get("Title", ""), "threat": r.get("Threat", ""),
            "cve_id": clean_cve(r.get("CVE ID", "")) or "N/A", "severity": normalize_severity(r.get("Severity", "")),
            "references": nvd_link(r.get("CVE ID", "")), "solution": r.get("Solution", ""),
            "new_obs": "New Observation", "poc": r.get("Results", ""),
        }, i + 1) for i, r in enumerate(rows)
    )

    try:
        doc_xml = replace_observation_block(doc_xml, all_obs)
        if verbose: print(f"[+] Detailed Observations: {len(rows)} blocks injected successfully.")
    except ValueError as e:
        print(f"[-] [WARNING] {e}")

    print("\n[5/5] Writing output…")
    tmp = Path(output_path).with_suffix(".tmp.docx")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
        zout.writestr("word/document.xml", doc_xml.encode("utf-8"))
        for name, data in other_files.items():
            zout.writestr(name, data)
    tmp.replace(output_path)
    
    print(f"\n[+] SUCCESS! Document generated → {output_path}\n")

# ─────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(
        description="Generate an IVA Word report from a CSV/XLSX findings file.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--input", "-i", required=True)
    ap.add_argument("--template", "-t", required=True)
    ap.add_argument("--output", "-o", required=True)
    ap.add_argument("--skip-epss", action="store_true")
    ap.add_argument("--quiet", "-q", action="store_true")
    args = ap.parse_args()

    for p, lbl in [(args.input, "Input"), (args.template, "Template")]:
        if not Path(p).exists():
            sys.exit(f"[ERROR] {lbl} not found: {p}")

    generate_report(args.input, args.template, args.output, args.skip_epss, not args.quiet)

if __name__ == "__main__":
    main()
