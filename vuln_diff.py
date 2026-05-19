#!/usr/bin/env python3
"""
vuln_diff.py — Auth-Only Vulnerability Extractor
-------------------------------------------------
Performs a modified left join between two vulnerability scan exports.

Output: rows present in AUTH but NOT in UNAUTH, matched on composite key IP+QID.

Usage:
    python3 vuln_diff.py <auth.xlsx> <unauth.xlsx> [-o <result.xlsx>]
"""

import sys
import argparse
import pandas as pd
from pathlib import Path


# ─── ANSI colours ─────────────────────────────────────────────────────────────
BOLD   = "\033[1m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RED    = "\033[91m"
DIM    = "\033[2m"
RESET  = "\033[0m"

def banner(msg):  print(f"\n{BOLD}{CYAN}{'─'*60}{RESET}\n{BOLD}{CYAN}  {msg}{RESET}\n{BOLD}{CYAN}{'─'*60}{RESET}")
def info(msg):    print(f"  {CYAN}ℹ{RESET}  {msg}")
def ok(msg):      print(f"  {GREEN}✔{RESET}  {msg}")
def warn(msg):    print(f"  {YELLOW}⚠{RESET}  {msg}")
def section(msg): print(f"\n{BOLD}{DIM}  ── {msg}{RESET}")
def error(msg):   print(f"  {RED}✘{RESET}  {msg}"); sys.exit(1)


# ─── CLI ──────────────────────────────────────────────────────────────────────
def parse_args():
    p = argparse.ArgumentParser(
        description="Extract vulnerabilities present in AUTH scan but absent in UNAUTH scan.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("auth",   help="Path to the authenticated scan .xlsx file")
    p.add_argument("unauth", help="Path to the unauthenticated scan .xlsx file")
    p.add_argument(
        "--output", "-o",
        default=None,
        help="Output .xlsx filename (default: auth_only_<auth_stem>.xlsx)",
    )
    return p.parse_args()


# ─── HELPERS ──────────────────────────────────────────────────────────────────
def load_excel(path: str, label: str) -> pd.DataFrame:
    p = Path(path)
    if not p.exists():
        error(f"File not found: {path}")
    if p.suffix.lower() not in (".xlsx", ".xls", ".xlsm"):
        warn(f"{path} does not have a recognised Excel extension — attempting anyway.")

    info(f"Loading {BOLD}{label}{RESET} scan  →  {p.name}")
    try:
        df = pd.read_excel(path, sheet_name=0, dtype=str)
    except Exception as e:
        error(f"Could not read '{path}': {e}")

    ok(f"Loaded {len(df):,} rows  |  {len(df.columns)} columns")
    return df


def validate_columns(df: pd.DataFrame, required: list, label: str):
    missing = [c for c in required if c not in df.columns]
    if missing:
        error(
            f"[{label}] Missing required column(s): {missing}\n"
            f"     Available columns: {list(df.columns)}"
        )
    ok(f"[{label}] Required columns found: {required}")


def build_key(df: pd.DataFrame, key_cols: list) -> pd.Series:
    """Concatenate key columns into a normalised composite key."""
    return df[key_cols].apply(
        lambda row: "||".join(str(v).strip().lower() for v in row), axis=1
    )


# ─── MAIN ─────────────────────────────────────────────────────────────────────
def main():
    args = parse_args()

    KEY_COLS = ["IP", "QID"]

    # ── 1. Load ────────────────────────────────────────────────────────────────
    banner("STEP 1 — Loading scan files")
    df_auth   = load_excel(args.auth,   "AUTH")
    df_unauth = load_excel(args.unauth, "UNAUTH")

    # ── 2. Validate columns ────────────────────────────────────────────────────
    banner("STEP 2 — Validating required columns")
    validate_columns(df_auth,   KEY_COLS, "AUTH")
    validate_columns(df_unauth, KEY_COLS, "UNAUTH")

    # ── 3. Build composite keys ────────────────────────────────────────────────
    banner("STEP 3 — Building composite identifier  [IP || QID]")
    df_auth["_key"]   = build_key(df_auth,   KEY_COLS)
    df_unauth["_key"] = build_key(df_unauth, KEY_COLS)

    info(f"Distinct IP+QID keys  |  AUTH: {df_auth['_key'].nunique():,}  |  UNAUTH: {df_unauth['_key'].nunique():,}")

    # ── 4. Set membership ──────────────────────────────────────────────────────
    banner("STEP 4 — Computing set membership")
    unauth_keys = set(df_unauth["_key"])
    auth_keys   = set(df_auth["_key"])
    shared      = auth_keys & unauth_keys
    auth_only   = auth_keys - unauth_keys

    section("Set statistics")
    info(f"Vulnerabilities in AUTH            : {len(auth_keys):>8,}")
    info(f"Vulnerabilities in UNAUTH          : {len(unauth_keys):>8,}")
    info(f"Shared in BOTH (to be removed)     : {len(shared):>8,}  {DIM}<- filtered out{RESET}")
    info(f"AUTH-ONLY (not present in UNAUTH)  : {len(auth_only):>8,}  {GREEN}<- your output{RESET}")

    # ── 5. Filter ──────────────────────────────────────────────────────────────
    banner("STEP 5 — Filtering AUTH rows (left-join exclusion)")
    df_result = (
        df_auth[~df_auth["_key"].isin(unauth_keys)]
        .drop(columns=["_key"])
        .reset_index(drop=True)
    )
    ok(f"Result set: {len(df_result):,} rows retained out of {len(df_auth):,} AUTH rows")

    if len(df_result) == 0:
        warn("No auth-only vulnerabilities found — output file will be empty.")

    # ── 6. Write output ────────────────────────────────────────────────────────
    banner("STEP 6 — Writing output")
    out_path = Path(args.output) if args.output else Path(f"auth_only_{Path(args.auth).stem}.xlsx")
    try:
        df_result.to_excel(out_path, index=False)
    except Exception as e:
        error(f"Could not write output file: {e}")
    ok(f"Output saved  ->  {BOLD}{out_path}{RESET}")

    # ── 7. Summary ─────────────────────────────────────────────────────────────
    banner("DONE — Summary")
    print(f"""
  {BOLD}Auth scan file   :{RESET}  {args.auth}
  {BOLD}Unauth scan file :{RESET}  {args.unauth}
  {BOLD}Composite key    :{RESET}  IP + QID
  {BOLD}Auth total rows  :{RESET}  {len(df_auth):,}
  {BOLD}Unauth total rows:{RESET}  {len(df_unauth):,}
  {BOLD}Shared (removed) :{RESET}  {len(shared):,}
  {BOLD}Auth-only (kept) :{RESET}  {GREEN}{len(df_result):,}{RESET}
  {BOLD}Output file      :{RESET}  {GREEN}{out_path}{RESET}
""")


if __name__ == "__main__":
    main()
