import ctypes
import struct
import time
import os
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field
from pathlib import Path

try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    pefile = None
    PEFILE_AVAILABLE = False


@dataclass
class ProbeResults:
    debugger_detected: bool = False
    hooks_detected: List[str] = field(default_factory=list)
    etw_detected: bool = False
    sandbox_detected: bool = False
    vm_detected: bool = False


class EnvironmentProbe:
    CRITICAL_APIS = [
        "CreateRemoteThread",
        "VirtualAllocEx",
        "WriteProcessMemory",
        "QueueUserAPC",
        "ResumeThread",
        "NtQueueApcWorkItem",
        "RtlCreateUserThread"
    ]
    
    HOOK_BYTES = [0xE9, 0x68, 0xCC]
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.critical_apis = self.config.get('critical_apis', self.CRITICAL_APIS)
        self.hook_bytes = self.config.get('hook_bytes', self.HOOK_BYTES)
        self.timing_threshold_ms = self.config.get('timing_rdtsc_threshold_ms', 100)
        self.etw_timeout_ms = self.config.get('etw_query_timeout_ms', 5000)
        
    def detect_vm(self) -> bool:
        if hasattr(ctypes, 'windll') and hasattr(ctypes.windll, 'kernel32'):
            try:
                cpu_brand = ctypes.create_string_buffer(48)
                ctypes.windll.kernel32.GetCPGBrandStringW(cpu_brand, 48)
                
                hyperv_vendor_ids = [
                    b'VMwareVMware', b'XenVMMXenVMM', b'KVMKVMKVM',
                    b'HyperHyperHyper', b'prl hyperv', b'VBoxVBoxVBox'
                ]
                for vendor_id in hyperv_vendor_ids:
                    if cpu_brand.value[:12] == vendor_id.rstrip(b'\x00'):
                        return True
            except Exception:
                pass
            
            try:
                ecx = ctypes.c_uint()
                ctypes.windll.ntdll.RtlCpuid(ctypes.c_int(1), ctypes.byref(ecx))
                if ecx.value & (1 << 31):
                    return True
            except Exception:
                pass
        
        vm_files = [
            r"C:\windows\system32\drivers\vmmouse.sys",
            r"C:\windows\system32\drivers\vmhgfs.sys",
        ]
        for path in vm_files:
            if os.path.exists(path):
                return True
                
        return False
    
    def detect_debugger(self) -> bool:
        if not hasattr(ctypes, 'windll') or not hasattr(ctypes.windll, 'kernel32'):
            return False
            
        try:
            if ctypes.windll.kernel32.IsDebuggerPresent():
                return True
        except Exception:
            pass
            
        try:
            peb = ctypes.c_void_p()
            if hasattr(ctypes.windll.kernel32, 'NtQueryInformationProcess'):
                process_basic_info = 0
                result = ctypes.windll.kernel32.NtQueryInformationProcess(
                    -1, process_basic_info, ctypes.byref(peb), ctypes.sizeof(peb), None
                )
                if result == 0 and peb.value:
                    being_debugged = ctypes.c_ubyte()
                    ctypes.windll.ntdll.NtQueryInformationProcess(
                        -1, 31, ctypes.byref(being_debugged), 1, None
                    )
                    if being_debugged.value:
                        return True
        except Exception:
            pass
            
        try:
            is_debugger_present = ctypes.c_bool()
            ctypes.windll.kernel32.CheckRemoteDebuggerPresent(
                -1, ctypes.byref(is_debugger_present)
            )
            if is_debugger_present.value:
                return True
        except Exception:
            pass
            
        return False
    
    def _parse_imports(self, pe_path: str) -> List[str]:
        imports = []
        if not PEFILE_AVAILABLE:
            return imports
        try:
            pe = pefile.PE(pe_path)
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    if entry.dll:
                        try:
                            imports.append(entry.dll.decode('utf-8'))
                        except Exception:
                            pass
            pe.close()
        except Exception:
            pass
        return imports
    
    def _check_iat_hook(self, module_handle: int, function_name: str) -> bool:
        try:
            get_proc_addr = ctypes.windll.kernel32.GetProcAddress
            addr = get_proc_addr(module_handle, function_name.encode('ascii'))
            if addr:
                first_byte = ctypes.c_ubyte()
                ctypes.memmove(ctypes.byref(first_byte), addr, 1)
                return first_byte.value in self.hook_bytes
        except Exception:
            pass
        return False
    
    def _check_eat_hook(self, module_handle: int, function_name: str) -> bool:
        try:
            get_proc_addr = ctypes.windll.kernel32.GetProcAddress
            addr = get_proc_addr(module_handle, function_name.encode('ascii'))
            if addr:
                first_bytes = (ctypes.c_ubyte * 4)()
                ctypes.memmove(ctypes.byref(first_bytes), addr, 4)
                for i in range(4):
                    if first_bytes[i] in self.hook_bytes:
                        return True
        except Exception:
            pass
        return False
    
    def detect_hooks(self, target_pid: int, target_module: Optional[str] = None) -> List[str]:
        hooked_apis = []
        
        if not hasattr(ctypes, 'windll') or not hasattr(ctypes.windll, 'kernel32'):
            return hooked_apis
            
        try:
            process_handle = ctypes.windll.kernel32.OpenProcess(
                0x0400 | 0x0010, False, target_pid
            )
            if not process_handle:
                return hooked_apis
                
            if target_module:
                module_handle = ctypes.windll.kernel32.GetModuleHandleW(target_module)
            else:
                module_handle = ctypes.windll.kernel32.GetModuleHandleW(None)
                
            if module_handle:
                for api_name in self.critical_apis:
                    if self._check_iat_hook(module_handle, api_name):
                        hooked_apis.append(api_name)
                    elif self._check_eat_hook(module_handle, api_name):
                        hooked_apis.append(api_name)
                        
            ctypes.windll.kernel32.CloseHandle(process_handle)
        except Exception:
            pass
            
        return hooked_apis
    
    def detect_etw(self, target_pid: int) -> bool:
        if not hasattr(ctypes, 'windll') or not hasattr(ctypes.windll, 'ntdll'):
            return False
            
        try:
            class SYSTEM_TRACE_CONTROL_HEADER(ctypes.Structure):
                _fields_ = [
                    ("EventTraceHandle", ctypes.c_uint64),
                    ("BufferSize", ctypes.c_uint32),
                    ("Finished", ctypes.c_ubyte),
                    ("Reserved", ctypes.c_ubyte * 3)
                ]
            
            etw_info_class = 0x10
            buffer_size = 1024
            buffer = ctypes.create_string_buffer(buffer_size)
            result_length = ctypes.c_ulong()
            
            status = ctypes.windll.ntdll.NtQuerySystemInformation(
                etw_info_class,
                buffer,
                buffer_size,
                ctypes.byref(result_length)
            )
            
            if status == 0xC0000004:
                return True
                
            if buffer.raw[:4] == b'ETW\x00':
                return True
                
        except Exception:
            pass
            
        try:
            reg_path = r"SYSTEM\CurrentControlSet\Services\EventLog\System"
            import winreg
            winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path)
            return True
        except Exception:
            pass
            
        return False
    
    def detect_sandbox(self) -> bool:
        return self._detect_sandbox_timing()
    
    def _detect_sandbox_timing(self) -> bool:
        try:
            if not hasattr(ctypes, 'windll') or not hasattr(ctypes.windll, 'kernel32'):
                return False
                
            rdtsc = ctypes.windll.ntdll.__getattr__('__cpuid')
            
            class CPUIDResult(ctypes.Structure):
                _fields_ = [("eax", ctypes.c_uint32), ("ebx", ctypes.c_uint32), 
                           ("ecx", ctypes.c_uint32), ("edx", ctypes.c_uint32)]
            
            iterations = 100
            deltas = []
            
            for _ in range(iterations):
                before = time.perf_counter()
                
                result = CPUIDResult()
                ctypes.windll.ntdll.RtlCpuid(0, ctypes.byref(result))
                
                after = time.perf_counter()
                delta = (after - before) * 1000
                deltas.append(delta)
                
            avg_delta = sum(deltas) / len(deltas)
            
            if avg_delta > self.timing_threshold_ms:
                return True
                
            for i in range(1, len(deltas)):
                if abs(deltas[i] - deltas[0]) > self.timing_threshold_ms:
                    return True
                    
        except Exception:
            pass
        return False
    
    def _detect_sandbox_user_interaction(self) -> bool:
        try:
            import winreg
            sandbox_keys = [
                (winreg.HKEY_CURRENT_USER, r"Software\Sandbox"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Sandbox"),
            ]
            for hkey, subkey in sandbox_keys:
                try:
                    winreg.OpenKey(hkey, subkey)
                    return True
                except WindowsError:
                    continue
        except Exception:
            pass
        return False
    
    def get_scrutiny_score(self, target_pid: int) -> int:
        score = 0
        
        if self.detect_debugger():
            score += 3
            
        hooks = self.detect_hooks(target_pid)
        if hooks:
            score += min(len(hooks), 2)
            
        if self.detect_etw(target_pid):
            score += 2
            
        if self.detect_sandbox():
            score += 1
            
        return min(score, 10)
    
    def full_probe(self, target_pid: int) -> ProbeResults:
        results = ProbeResults()
        results.vm_detected = self.detect_vm()
        results.debugger_detected = self.detect_debugger()
        results.hooks_detected = self.detect_hooks(target_pid)
        results.etw_detected = self.detect_etw(target_pid)
        results.sandbox_detected = self.detect_sandbox()
        return results
    
    def get_probe_dict(self, target_pid: int) -> Dict[str, Any]:
        results = self.full_probe(target_pid)
        return {
            "debugger_detected": results.debugger_detected,
            "hooks_detected": results.hooks_detected,
            "etw_detected": results.etw_detected,
            "sandbox_detected": results.sandbox_detected,
            "vm_detected": results.vm_detected
        }


def create_probe(config: Optional[Dict[str, Any]] = None) -> EnvironmentProbe:
    return EnvironmentProbe(config)
