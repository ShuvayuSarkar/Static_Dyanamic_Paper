import os
import glob
import math
import struct
from pathlib import Path
try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    PEFILE_AVAILABLE = False

def calculate_entropy(data):
    if not data:
        return 0.0
    entropy = 0.0
    for x in range(256):
        p_x = data.count(x) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return entropy

def check_sample(filepath):
    results = {
        "filename": os.path.basename(filepath),
        "size": os.path.getsize(filepath),
        "has_mz": False,
        "has_pe": False,
        "entropy": 0.0,
        "sections": 0,
        "imports": 0,
        "imported_dlls": [],
        "error": None
    }
    
    try:
        with open(filepath, 'rb') as f:
            data = f.read()
            
        results["entropy"] = calculate_entropy(data)
        
        if len(data) >= 64:
            results["has_mz"] = data[:2] == b"MZ"
            pe_offset = struct.unpack('<I', data[60:64])[0]
            if pe_offset < len(data) - 4:
                results["has_pe"] = data[pe_offset:pe_offset+4] == b"PE\x00\x00"
                
        if PEFILE_AVAILABLE and results["has_mz"]:
            try:
                pe = pefile.PE(filepath)
                results["sections"] = len(pe.sections)
                
                if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                    for entry in pe.DIRECTORY_ENTRY_IMPORT:
                        dll_name = entry.dll.decode('utf-8', 'ignore') if entry.dll else "UNKNOWN"
                        results["imported_dlls"].append(dll_name)
                        results["imports"] += len(entry.imports)
            except Exception as e:
                results["error"] = f"pefile error: {str(e)}"
    except Exception as e:
        results["error"] = str(e)
        
    return results

def evaluate_samples(target_dir):
    print(f"[*] Evaluating PE samples in: {target_dir}")
    exe_files = glob.glob(os.path.join(target_dir, "*.exe"))
    
    if not exe_files:
        print("[-] No .exe files found.")
        return
        
    print(f"[+] Found {len(exe_files)} samples.")
    print("-" * 100)
    print(f"{'Filename':<25} | {'Size(B)':<8} | {'MZ':<5} | {'PE':<5} | {'Entropy':<7} | {'Sections':<8} | {'Imports':<7} | DLLs")
    print("-" * 100)
    
    total_valid_mz = 0
    total_valid_pe = 0
    total_imports = 0
    
    # Sort files naturally
    exe_files.sort()
    
    for exe in exe_files:
        res = check_sample(exe)
        
        if res["has_mz"]: total_valid_mz += 1
        if res["has_pe"]: total_valid_pe += 1
        if res["imports"] > 0: total_imports += 1
        
        dll_str = ",".join(res["imported_dlls"])[:30] + ("..." if len(",".join(res["imported_dlls"])) > 30 else "")
        err_idx = f"! {res['error'][:15]}" if res["error"] else ""
        
        mz_str = "Yes" if res["has_mz"] else "No"
        pe_str = "Yes" if res["has_pe"] else "No"
        
        print(f"{res['filename']:<25} | {res['size']:<8} | {mz_str:<5} | {pe_str:<5} | {res['entropy']:<7.2f} | {res['sections']:<8} | {res['imports']:<7} | {dll_str} {err_idx}")

    print("-" * 100)
    print("SUMMARY:")
    print(f"Total Samples: {len(exe_files)}")
    print(f"Valid MZ Headers: {total_valid_mz}/{len(exe_files)}")
    print(f"Valid PE Signatures: {total_valid_pe}/{len(exe_files)}")
    print(f"Samples with >0 Imports: {total_imports}/{len(exe_files)}")
    
    if total_imports == 0:
        print("\n[!] WARNING: Chaff problem detected. 100% of samples have 0 imports and will not execute dynamically.")
        print("[!] Suggestion: Run chaff_fixer.py to repair the IAT.")

if __name__ == "__main__":
    import sys
    base_dir = "/home/delicate_medic/Documents/Project/evoganv2/generated"
    if len(sys.argv) > 1:
        base_dir = sys.argv[1]
    evaluate_samples(base_dir)
