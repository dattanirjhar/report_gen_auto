import pandas as pd
import argparse
import sys
import os

def generate_vuln_report(input_file, output_file):
    if not os.path.exists(input_file):
        print(f"CRITICAL ERROR: The file '{input_file}' was not found.")
        sys.exit(1)

    print(f"[*] Loading data from {input_file}...")
    
    try:
        if input_file.endswith('.csv'):
            df = pd.read_csv(input_file, encoding='latin1', low_memory=False)
        else:
            df = pd.read_excel(input_file)
    except Exception as e:
        print(f"CRITICAL ERROR reading file: {e}")
        sys.exit(1)

    df.columns = df.columns.str.strip()

    col_ip = 'IP'
    col_cve = 'CVE ID'
    col_title = 'Title'
    col_sev = 'Severity'

    missing_cols = [col for col in [col_ip, col_cve, col_title, col_sev] if col not in df.columns]
    if missing_cols:
        print(f"CRITICAL ERROR: Missing expected columns in raw data: {missing_cols}")
        sys.exit(1)

    df = df.dropna(subset=[col_cve]).copy()
    
    df[col_cve] = df[col_cve].astype(str)
    df[col_ip] = df[col_ip].astype(str)

    severity_mapping = {
        1: 'Info', 2: 'Low', 3: 'Medium', 4: 'High', 5: 'Critical',
        '1': 'Info', '2': 'Low', '3': 'Medium', '4': 'High', '5': 'Critical'
    }
    
    df[col_sev] = df[col_sev].map(severity_mapping).fillna(df[col_sev])

    print("[*] Processing and deduplicating vulnerabilities...")

    report_df = df.groupby(col_cve).agg(
        Title=(col_title, 'first'),          
        Severity=(col_sev, 'first'),         
        Affected_IPs=(col_ip, lambda x: ', '.join(x.unique())),  
        Cumulative_Count=(col_ip, 'nunique') 
    ).reset_index()

    report_df.rename(columns={
        col_cve: 'CVE IDs',
        'Affected_IPs': 'Affected IPs',
        'Cumulative_Count': 'Cumulative Count'
    }, inplace=True)

    final_columns = ['CVE IDs', 'Title', 'Cumulative Count', 'Severity', 'Affected IPs']
    report_df = report_df[final_columns]

    sort_order = {'Critical': 1, 'High': 2, 'Medium': 3, 'Low': 4, 'Info': 5}
    report_df['Sort_Order'] = report_df['Severity'].map(sort_order).fillna(99)
    report_df = report_df.sort_values(by=['Sort_Order', 'Cumulative Count'], ascending=[True, False])
    report_df = report_df.drop(columns=['Sort_Order'])

    print(f"[*] Exporting clean report to {output_file}...")
    try:
        report_df.to_excel(output_file, index=False)
        print("[+] Done! Report generated successfully.")
    except Exception as e:
        print(f"CRITICAL ERROR saving file: {e}")
        sys.exit(1)

def main():
    # Set up the CLI argument parser
    parser = argparse.ArgumentParser(
        description="IVA Report Generator: Parses raw vulnerability scans and outputs a deduplicated Excel report.",
        epilog="Example usage: python iva_parser.py -i raw_scan.csv -o Final_Report.xlsx"
    )
    
    # Add the arguments
    parser.add_argument(
        '-i', '--input', 
        type=str, 
        required=True, 
        help="Path to the raw CSV or Excel scan file (Required)"
    )
    
    parser.add_argument(
        '-o', '--output', 
        type=str, 
        default="Parsed_Vulnerability_Report.xlsx", 
        help="Path and filename for the final Excel output (Default: Parsed_Vulnerability_Report.xlsx)"
    )

    # Parse the arguments
    args = parser.parse_args()

    # Run the main function with the provided arguments
    generate_vuln_report(args.input, args.output)

if __name__ == "__main__":
    main()
