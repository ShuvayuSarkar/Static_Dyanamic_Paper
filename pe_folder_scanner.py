import pefile
import math
import os
import csv
import hashlib
import time
import requests
import json
from datetime import datetime
from pathlib import Path

"""
PE Folder Scanner - Holistic PE Analysis Tool
==============================================

This tool performs comprehensive static analysis of PE (Portable Executable) files,
with optional VirusTotal integration for threat intelligence.

PE HEADER REFERENCE:
--------------------
MZ Header (DOS Header):
    - First 64 bytes of any PE file
    - Starts with "MZ" (0x5A4D)
    - Contains DOS stub program for backwards compatibility
    - Key field: e_lfanew (offset to PE header)

PE Signature:
    - 4 bytes: "PE\0\0" (0x50450000)
    - Located at offset pointed to by e_lfanew in MZ header
    - Followed by FILE_HEADER and OPTIONAL_HEADER

FILE_HEADER (COFF Header):
    - Machine: 0x14c (x86), 0x8664 (x64)
    - NumberOfSections: count of sections
    - TimeDateStamp: compilation time (Unix timestamp)
    - Characteristics: flags (executable, DLL, etc.)

OPTIONAL_HEADER:
    - Standard fields (all PE files):
        - Magic: 0x10b (PE32) or 0x20b (PE32+)
        - AddressOfEntryPoint: RVA where execution starts
        - ImageBase: preferred load address
        - SectionAlignment, FileAlignment: memory/file alignment
        - SizeOfImage, SizeOfHeaders: total sizes
    - Windows-specific fields:
        - Subsystem: 2=GUI, 3=Console, 5=Boot
        - DllCharacteristics: NXcompat, ASLR, etc.

SECTIONS:
    - .text: executable code
    - .data: initialized data
    - .bss: uninitialized data
    - .rdata: read-only data (constants)
    - .reloc: relocation info
    - .rsrc: resources (icons, manifests, etc.)
    - .tls: thread local storage
    - .upx, .packed: common packer section names

DIRECTORY ENTRIES (Data Directories):
    - DIRECTORY_ENTRY_IMPORT: imported DLLs and functions
    - DIRECTORY_ENTRY_EXPORT: exported functions (DLLs)
    - DIRECTORY_ENTRY_RESOURCE: resources (icons, dialogs, etc.)
    - DIRECTORY_ENTRY_TLS: thread local storage (anti-debug)
    - DIRECTORY_ENTRY_DEBUG: debug information
    - DIRECTORY_ENTRY_DELAY_IMPORT: delayed imports

RICH HEADER:
    - Microsoft internal header, not documented
    - Contains build info (tool versions, timestamps)
    - Can indicate compiler/packer used

ENTROPY:
    - 0-8 scale (8 = maximum randomness)
    - < 6.0: normal executable
    - 6.0-7.0: possibly packed/encrypted
    - > 7.0: likely packed or obfuscated

SUSPICIOUS APIS (Common Malware):
    - VirtualAlloc/VirtualAllocEx: memory allocation
    - WriteProcessMemory: process injection
    - CreateRemoteThread: thread injection
    - GetProcAddress: dynamic function resolution
    - LoadLibrary: dynamic library loading
    - URLDownloadToFile: downloader capability
    - WinExec/ShellExecute: command execution
    - NtCreateSection/RtlCreateUserThread: advanced injection
"""

VT_API_KEY = "af80c9f5f9b8048d6da9bf52e191791f3aad62c74a23ddbb891b90a78c949f0c"  # Hardcoded for testing

SUSPICIOUS_APIS = {
    "VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", "WinExec",
    "URLDownloadToFileA", "URLDownloadToFileW", "LoadLibraryA", "LoadLibraryW",
    "GetProcAddress", "CreateProcessA", "CreateProcessW", "ShellExecuteA",
    "ShellExecuteW", "VirtualAllocEx", "CreateProcessEx", "OpenProcess",
    "WriteFile", "ReadFile", "DeleteFileA", "MoveFileA", "GetTempPathA",
    "GetSystemDirectoryA", "GetWindowsDirectoryA", "RegOpenKeyExA", "RegSetValueExA",
    "RegCreateKeyExA", "NtCreateSection", "NtMapViewOfSection", "RtlCreateUserThread"
}

DANGEROUS_IMPORTS = {
    "VirtualAlloc": "Memory allocation (potential injection)",
    "WriteProcessMemory": "Process memory write (injection)",
    "CreateRemoteThread": "Remote thread creation (injection)",
    "WinExec": "Command execution",
    "URLDownloadToFileA": "Download from internet",
    "LoadLibraryA": "Dynamic library loading",
    "GetProcAddress": "Dynamic function resolution",
    "CreateProcessA": "Process creation",
    "ShellExecuteA": "Shell command execution",
    "OpenProcess": "Open process handle",
    "NtCreateSection": "NT kernel section creation (advanced injection)",
    "RtlCreateUserThread": "Undocumented thread creation"
}

def calculate_entropy(data):
    if not data:
        return 0
    byte_counts = [0] * 256
    for byte in data:
        byte_counts[byte] += 1
    entropy = 0
    for count in byte_counts:
        if count > 0:
            p_x = count / len(data)
            entropy -= p_x * math.log2(p_x)
    return entropy

def get_file_hashes(file_path):
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()

def analyze_pe(file_path):
    try:
        pe = pefile.PE(file_path)
    except Exception as e:
        return None

    result = {
        "file_path": file_path,
        "file_name": os.path.basename(file_path),
        "file_size": os.path.getsize(file_path),
        "md5": "",
        "sha1": "",
        "sha256": ""
    }

    result["md5"], result["sha1"], result["sha256"] = get_file_hashes(file_path)

    try:
        result["compile_timestamp"] = datetime.utcfromtimestamp(pe.FILE_HEADER.TimeDateStamp).strftime("%Y-%m-%d %H:%M:%S")
        result["machine"] = pe.FILE_HEADER.Machine
        result["num_sections"] = pe.FILE_HEADER.NumberOfSections
        result["timestamp"] = pe.FILE_HEADER.TimeDateStamp

        result["entry_point"] = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        result["image_base"] = pe.OPTIONAL_HEADER.ImageBase
        result["section_alignment"] = pe.OPTIONAL_HEADER.SectionAlignment
        result["file_alignment"] = pe.OPTIONAL_HEADER.FileAlignment
        result["size_of_image"] = pe.OPTIONAL_HEADER.SizeOfImage
        result["size_of_headers"] = pe.OPTIONAL_HEADER.SizeOfHeaders
        result["subsystem"] = pe.OPTIONAL_HEADER.Subsystem

        result["subsystem_name"] = "CONSOLE" if pe.OPTIONAL_HEADER.Subsystem == 3 else "GUI" if pe.OPTIONAL_HEADER.Subsystem == 2 else "UNKNOWN"
    except AttributeError as e:
        result["compile_timestamp"] = "Unknown"
        result["machine"] = 0
        result["num_sections"] = 0
        result["timestamp"] = 0
        result["entry_point"] = 0
        result["image_base"] = 0
        result["section_alignment"] = 0
        result["file_alignment"] = 0
        result["size_of_image"] = 0
        result["size_of_headers"] = 0
        result["subsystem"] = 0
        result["subsystem_name"] = "UNKNOWN"

    suspicious_found = []
    high_entropy_sections = []
    section_info = []

    for section in pe.sections:
        try:
            section_name = section.Name.decode(errors='ignore').strip('\x00')
        except:
            section_name = "unknown"
        entropy = calculate_entropy(section.get_data())
        virtual_size = section.Misc_VirtualSize
        raw_size = section.SizeOfRawData
        virtual_address = section.VirtualAddress

        section_info.append({
            "name": section_name,
            "entropy": round(entropy, 2),
            "virtual_size": virtual_size,
            "raw_size": raw_size,
            "virtual_address": virtual_address
        })

        if entropy > 7.0:
            high_entropy_sections.append(section_name)

    result["section_info"] = section_info
    result["num_high_entropy_sections"] = len(high_entropy_sections)
    result["high_entropy_sections"] = ", ".join(high_entropy_sections) if high_entropy_sections else "None"

    imports_info = []
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            try:
                dll_name = entry.dll.decode(errors='ignore')
            except:
                dll_name = "unknown"
            imports = []
            for imp in entry.imports:
                if imp.name:
                    try:
                        api_name = imp.name.decode(errors='ignore')
                        imports.append(api_name)
                        if api_name in SUSPICIOUS_APIS:
                            suspicious_found.append(api_name)
                    except:
                        pass
            imports_info.append({"dll": dll_name, "apis": imports})

    result["imports_info"] = imports_info
    result["num_imports"] = len(imports_info)
    result["suspicious_apis"] = ", ".join(set(suspicious_found)) if suspicious_found else "None"
    result["num_suspicious_apis"] = len(set(suspicious_found))

    result["has_rich_header"] = hasattr(pe, 'RICH_HEADER')
    result["has_resources"] = hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE')
    result["has_debug"] = hasattr(pe, 'DIRECTORY_ENTRY_DEBUG')
    result["has_tls"] = hasattr(pe, 'DIRECTORY_ENTRY_TLS')

    total_entropy = calculate_entropy(Path(file_path).read_bytes())
    result["overall_entropy"] = round(total_entropy, 2)

    risk_score = len(set(suspicious_found)) * 2 + len(high_entropy_sections) * 3
    if result["num_imports"] == 0:
        risk_score += 2
    if total_entropy > 7.0:
        risk_score += 2

    result["risk_score"] = risk_score

    if risk_score == 0:
        result["verdict"] = "Likely Clean"
    elif risk_score < 5:
        result["verdict"] = "Low Suspicion"
    elif risk_score < 10:
        result["verdict"] = "Moderate Suspicion"
    else:
        result["verdict"] = "High Suspicion"

    pe.close()
    return result

class VirusTotalScanner:
    def __init__(self, api_key=None):
        self.api_key = api_key or VT_API_KEY or os.environ.get("VT_API_KEY")
        self.base_url = "https://www.virustotal.com/api/v3"
        self.headers = {"x-apikey": self.api_key} if self.api_key else None
        self.request_count = 0
        self.last_request_time = 0
        self._has_internet = None

    def check_internet(self):
        if self._has_internet is not None:
            return self._has_internet
        try:
            import socket
            socket.create_connection(("8.8.8.8", 53), timeout=3)
            self._has_internet = True
        except OSError:
            self._has_internet = False
        return self._has_internet

    def rate_limit(self):
        if not self.api_key:
            return False
        now = time.time()
        elapsed = now - self.last_request_time
        if elapsed < 15:
            time.sleep(15 - elapsed)
        self.last_request_time = time.time()
        self.request_count += 1
        return True

    def check_hash(self, hash_value):
        if not self.api_key:
            return {"error": "No API key"}

        if not self.check_internet():
            return {"error": "No internet connection", "vt_positives": 0, "vt_total": 0}

        self.rate_limit()

        url = f"{self.base_url}/files/{hash_value}"
        try:
            response = requests.get(url, headers=self.headers, timeout=30)
            if response.status_code == 200:
                data = response.json()["data"]["attributes"]
                stats = data.get("last_analysis_stats", {})
                return {
                    "vt_positives": stats.get("malicious", 0),
                    "vt_total": sum(stats.values()),
                    "vt_scan_date": data.get("last_analysis_date", "N/A"),
                    "vt_names": data.get("meaningful_name", "N/A"),
                    "vt_submissions": data.get("times_submitted", 0),
                    "vt_unique_sources": data.get("unique_sources", 0),
                    "vt_intel": data.get("threat_labels", []),
                    "creation_date": data.get("creation_date", "N/A"),
                    "last_modification": data.get("last_modification_date", "N/A"),
                    "extension": data.get("extension", "N/A"),
                    "type_description": data.get("type_description", "N/A"),
                    "magic": data.get("magic", "N/A"),
                    "trid": data.get("trid", []),
                    "detection_ratio": f"{stats.get('malicious', 0)}/{sum(stats.values())}"
                }
            elif response.status_code == 404:
                return {"error": "Not found in VT", "vt_positives": 0, "vt_total": 0}
            else:
                return {"error": f"VT error: {response.status_code}"}
        except Exception as e:
            return {"error": str(e)}

def scan_folder(folder_path, vt_scanner=None, skip_vt=False):
    results = []
    exe_files = []

    for root, _, files in os.walk(folder_path):
        for file in files:
            if file.lower().endswith(".exe"):
                exe_files.append(os.path.join(root, file))

    print(f"[+] Found {len(exe_files)} .exe files")

    for i, full_path in enumerate(exe_files):
        print(f"[{i+1}/{len(exe_files)}] Scanning: {full_path}")
        result = analyze_pe(full_path)

        if result:
            if not skip_vt and vt_scanner and vt_scanner.api_key:
                print(f"    [*] Checking VirusTotal...")
                vt_result = vt_scanner.check_hash(result["sha256"])
                result.update(vt_result)
            else:
                result["vt_positives"] = "N/A"
                result["vt_total"] = "N/A"
                result["vt_scan_date"] = "N/A"
                result["vt_detection_ratio"] = "N/A"

            results.append(result)

    return results

def generate_csv_report(results, output_path="scan_report.csv"):
    if not results:
        print("[!] No results to export")
        return

    fieldnames = [
        "file_name", "file_path", "file_size", "md5", "sha1", "sha256",
        "compile_timestamp", "subsystem_name", "entry_point", "image_base",
        "num_sections", "num_imports", "num_suspicious_apis", "suspicious_apis",
        "num_high_entropy_sections", "high_entropy_sections", "overall_entropy",
        "has_rich_header", "has_resources", "has_debug", "has_tls",
        "risk_score", "verdict",
        "vt_positives", "vt_total", "vt_detection_ratio", "vt_scan_date",
        "vt_submissions", "vt_unique_sources", "vt_intel", "creation_date",
        "type_description", "magic"
    ]

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for r in results:
            row = {k: r.get(k, "N/A") for k in fieldnames}
            if isinstance(row.get("vt_intel"), list):
                row["vt_intel"] = ", ".join(row["vt_intel"][:10]) if row["vt_intel"] else "None"
            writer.writerow(row)

    print(f"[+] CSV report saved to: {output_path}")

def print_summary(results):
    print("\n" + "=" * 70)
    print("SCAN SUMMARY")
    print("=" * 70)

    high_risk = [r for r in results if r.get("risk_score", 0) >= 10]
    mod_risk = [r for r in results if 5 <= r.get("risk_score", 0) < 10]
    low_risk = [r for r in results if 0 < r.get("risk_score", 0) < 5]
    clean = [r for r in results if r.get("risk_score", 0) == 0]

    print(f"\nTotal files scanned: {len(results)}")
    print(f"  High Suspicion:    {len(high_risk)}")
    print(f"  Moderate:          {len(mod_risk)}")
    print(f"  Low:               {len(low_risk)}")
    print(f"  Likely Clean:      {len(clean)}")

    vt_results = [r for r in results if isinstance(r.get("vt_positives"), int) and r["vt_positives"] > 0]
    if vt_results:
        print(f"\nFiles flagged by VirusTotal: {len(vt_results)}")
        for r in sorted(vt_results, key=lambda x: x.get("vt_positives", 0), reverse=True)[:5]:
            print(f"  [{r['vt_positives']}/{r.get('vt_total', '?')}] {r['file_name']}")

    print("\n" + "-" * 70)
    print("DETAILED RESULTS:")
    print("-" * 70)

    for r in results:
        print(f"\nFile: {r['file_name']}")
        print(f"  Size: {r['file_size']:,} bytes | Entropy: {r['overall_entropy']}")
        print(f"  SHA256: {r['sha256'][:32]}...")
        print(f"  Sections: {r['num_sections']} | Imports: {r['num_imports']}")
        print(f"  Suspicious APIs: {r['num_suspicious_apis']} - {r['suspicious_apis']}")
        print(f"  Risk Score: {r['risk_score']} ({r['verdict']})")

        if isinstance(r.get("vt_positives"), int):
            print(f"  VT Detection: {r['vt_positives']}/{r.get('vt_total', '?')}")
        else:
            print(f"  VT Detection: {r.get('vt_positives', 'Not checked')}")

    print("\n" + "=" * 70)

def main():
    print("=" * 70)
    print("PE FOLDER SCANNER - Holistic Analysis with VirusTotal")
    print("=" * 70)

    folder_path = input("\nEnter folder path to scan: ").strip()
    if not os.path.isdir(folder_path):
        print(f"[!] Invalid folder: {folder_path}")
        return

    vt_scanner = VirusTotalScanner()
    
    if vt_scanner.api_key and vt_scanner.api_key != "YOUR_API_KEY_HERE":
        print(f"[+] VirusTotal enabled. Rate-limited to ~4 requests/minute")
    else:
        print("[*] No valid API key configured, skipping VirusTotal")
        print("    Set VT_API_KEY or hardcode in source")

    skip_vt = not (vt_scanner.api_key and vt_scanner.api_key != "YOUR_API_KEY_HERE")
    results = scan_folder(folder_path, vt_scanner, skip_vt)

    if not results:
        print("[!] No valid PE files found")
        return

    print_summary(results)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = f"scan_report_{timestamp}.csv"
    generate_csv_report(results, csv_path)

    json_path = f"scan_report_{timestamp}.json"
    with open(json_path, "w") as f:
        json.dump(results, f, indent=2, default=str)
    print(f"[+] JSON report saved to: {json_path}")

if __name__ == "__main__":
    main()
