import os
import json
import csv
import glob
from pathlib import Path
from collections import defaultdict

def process_reports(base_dir):
    base_path = Path(base_dir)
    print(f"[*] Scanning for reports in: {base_dir}")
    
    # 1. Gather all CSVs (Batch Analysis & Scan Reports)
    csv_files = glob.glob(str(base_path / "**" / "*.csv"), recursive=True)
    json_files = glob.glob(str(base_path / "**" / "*.json"), recursive=True)
    
    print(f"[+] Found {len(csv_files)} CSV files and {len(json_files)} JSON files.")

    total_samples_scanned = 0
    high_risk_samples = 0
    zero_api_calls = 0
    
    combined_csv_data = []
    
    for csv_file in csv_files:
        try:
            with open(csv_file, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    combined_csv_data.append(row)
                    total_samples_scanned += 1
                    
                    if row.get('Risk_Level', '').upper() == 'HIGH' or row.get('threat_level', '').upper() == 'HIGH':
                        high_risk_samples += 1
                        
                    if row.get('API_Calls') == '0':
                        zero_api_calls += 1
        except Exception as e:
            print(f"[-] Error reading {csv_file}: {e}")

    # Gather JSON insights
    vt_detected = 0
    crashed_samples = 0
    
    for json_file in json_files:
        try:
            with open(json_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                
                # If it's a batch master_report
                if isinstance(data, dict) and "statistics" in data:
                    crashed_samples += data["statistics"].get("crashed", 0)
                
                # If it's a scan report array
                elif isinstance(data, list):
                    for entry in data:
                        if entry.get("vt_result") and entry["vt_result"].get("positives", 0) > 0:
                            vt_detected += 1
        except Exception as e:
            print(f"[-] Error reading {json_file}: {e}")

    print("\n" + "="*50)
    print("CONSOLIDATED RESULTS REPORT")
    print("="*50)
    print(f"Total CSV Entries / Samples Scanned : {total_samples_scanned}")
    print(f"Total High Risk Samples             : {high_risk_samples}")
    print(f"Total Crashed Executions (Batch)    : {crashed_samples}")
    print(f"Total Samples with 0 API Calls      : {zero_api_calls}")
    print(f"Total VirusTotal Detections         : {vt_detected}")
    print("="*50)
    
    output_summary = base_path / "unified_summary_report.txt"
    with open(output_summary, "w") as f:
        f.write("CONSOLIDATED RESULTS REPORT\n")
        f.write("==================================================\n")
        f.write(f"Total CSV Entries / Samples Scanned : {total_samples_scanned}\n")
        f.write(f"Total High Risk Samples             : {high_risk_samples}\n")
        f.write(f"Total Crashed Executions (Batch)    : {crashed_samples}\n")
        f.write(f"Total Samples with 0 API Calls      : {zero_api_calls}\n")
        f.write(f"Total VirusTotal Detections         : {vt_detected}\n")
        f.write("==================================================\n")
        
    print(f"\n[+] Unified report saved to: {output_summary}")

if __name__ == "__main__":
    process_reports("/home/delicate_medic/Documents/Project/evoganv2")
