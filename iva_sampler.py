#!/usr/bin/env python3
"""
IVA Raw Data Sampler & Aggregator
=================================
Reduces massive raw vulnerability datasets by clubbing identical 
vulnerabilities (QIDs) and merging their affected IPs.

Core Logic:
  1. Strips whitespace from IP and QID columns to prevent false mismatches.
  2. Drops duplicate IP + QID combinations (effectively ignoring multiple 
     ports for the same vulnerability on the same host).
  3. Groups the dataset by QID (and Title).
  4. Merges all unique IPs into a comma-separated string in the 'IP' column.
  5. Preserves all other columns exactly as they are by keeping the first 
     occurrence's data (CVEs, PoCs, Solutions, etc.).

Usage:
  python iva_sampler.py -i raw_cloud.xlsx -o sampled_cloud.xlsx
"""

import argparse
import sys
from pathlib import Path
import pandas as pd

def process_file(input_path: str, output_path: str, verbose: bool):
    p_in = Path(input_path)
    if not p_in.exists():
        print(f"[ERROR] Input file not found: {p_in.absolute()}")
        sys.exit(1)

    print(f"\n{'=' * 64}")
    print(f"  PROCESSING: {p_in.name}")
    print(f"{'=' * 64}")

    # ── 1. Load Data ────────────────────────────────────────────────────────
    try:
        if p_in.suffix.lower() == '.csv':
            df = pd.read_csv(p_in, dtype=str, on_bad_lines='warn')
        elif p_in.suffix.lower() in ['.xlsx', '.xls']:
            df = pd.read_excel(p_in, dtype=str)
        else:
            print(f"[ERROR] Unsupported file format: {p_in.suffix}. Use CSV or XLSX.")
            sys.exit(1)
    except Exception as e:
        print(f"[ERROR] Failed to read file: {e}")
        sys.exit(1)

    # Standardize empty values and column headers
    df.fillna("", inplace=True)
    df.columns = df.columns.str.strip()
    original_count = len(df)

    if verbose:
        print(f"[INFO] Loaded {original_count} rows.")
        print(f"[INFO] Columns detected: {len(df.columns)}")

    if 'QID' not in df.columns or 'IP' not in df.columns:
        print("[ERROR] Required columns 'QID' and/or 'IP' not found in the dataset.")
        print(f"Available columns: {list(df.columns)}")
        sys.exit(1)

    # Clean the crucial columns to prevent false duplicates due to trailing spaces
    df['QID'] = df['QID'].str.strip()
    df['IP'] = df['IP'].str.strip()

    # ── 2. Deduplicate Ports / Instances ────────────────────────────────────
    # By dropping duplicates on QID + IP, we keep only the first Port/Instance 
    # encountered, satisfying the requirement to remove different port instances.
    if verbose:
        print("\n[STEP 1] Deduplicating identical IP + QID entries (ignoring extra ports)...")
    
    df_dedup = df.drop_duplicates(subset=['QID', 'IP'], keep='first').copy()
    dedup_count = len(df_dedup)
    
    if verbose:
        print(f"         Rows after deduplication: {dedup_count} "
              f"(Dropped {original_count - dedup_count} duplicate port/instance rows)")

    # ── 3. Group by QID and Club IPs ────────────────────────────────────────
    if verbose:
        print("\n[STEP 2] Grouping by QID and clubbing unique IPs...")

    # Group by QID. We include Title as a fallback safety net just in case 
    # there are rows with blank QIDs that shouldn't be merged together.
    group_keys = ['QID']
    if 'Title' in df.columns:
        group_keys.append('Title')

    # Build the aggregation rules dynamically based on the input columns
    agg_dict = {}
    for col in df.columns:
        if col in group_keys:
            continue
        if col == 'IP':
            # Extract unique IPs, sort them, and join with a comma
            agg_dict[col] = lambda x: ', '.join(sorted(list(set(filter(None, x)))))
        else:
            # For every other column (Severity, Port, CVE, PoC, Solution), 
            # preserve the data from the first occurrence.
            agg_dict[col] = 'first'

    # Execute the aggregation
    df_sampled = df_dedup.groupby(group_keys, as_index=False).agg(agg_dict)

    # Reorder columns to exactly match the original raw file
    df_sampled = df_sampled[df.columns]
    final_count = len(df_sampled)

    if verbose:
        print(f"         Rows after clubbing IPs: {final_count} "
              f"(Merged {dedup_count - final_count} rows)")

    # ── 4. Save Output ──────────────────────────────────────────────────────
    print(f"\n[SUMMARY] Total Row Reduction: {original_count} -> {final_count}")
    print(f"          Saving out to: {output_path}")
    
    try:
        if output_path.lower().endswith('.csv'):
            df_sampled.to_csv(output_path, index=False)
        else:
            df_sampled.to_excel(output_path, index=False)
        print("[SUCCESS] Sampling complete.\n")
    except Exception as e:
        print(f"[ERROR] Failed to write output file: {e}")
        sys.exit(1)

def main():
    parser = argparse.ArgumentParser(
        description="IVA Raw Data Sampler - Clubs IPs by QID and deduplicates ports."
    )
    parser.add_argument("-i", "--input", required=True, help="Path to the raw XLSX/CSV file.")
    parser.add_argument("-o", "--output", required=True, help="Path to save the sampled XLSX/CSV file.")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress verbose console output.")
    
    args = parser.parse_args()
    process_file(args.input, args.output, not args.quiet)

if __name__ == "__main__":
    main()