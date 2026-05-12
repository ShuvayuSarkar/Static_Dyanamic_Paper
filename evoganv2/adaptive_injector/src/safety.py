import sys
import os
import ctypes
import subprocess
import signal
import time
import threading
from typing import Optional, List, Callable, Any
from pathlib import Path


class SafetyError(Exception):
    pass


def is_hypervisor_present() -> bool:
    try:
        cpuBrand = ctypes.create_string_buffer(48)
        ctypes.windll.kernel32.GetCPGBrandStringW(cpuBrand, 48)
        
        result = ctypes.c_ulong()
        ctypes.windll.kernel32.IsProcessorFeaturePresent(15, ctypes.byref(result))
        
        ecx = ctypes.c_uint()
        try:
            ctypes.windll.ntdll.RtlCpuid(ctypes.c_int(1), ctypes.byref(ecx))
            if ecx.value & 0x80000000:
                return True
        except Exception:
            pass
        
        hyperv_vendor_ids = [
            b'VMwareVMware', b'XenVMMXenVMM', b'KVMKVMKVM',
            b'HyperHyperHyper', b'prl hyperv', b'VBoxVBoxVBox',
            b'MicrosoftHv', b'ACRNACRNACRN', b'QNXQVMBS'
        ]
        
        for vendor_id in hyperv_vendor_ids:
            if cpuBrand.value[:12] == vendor_id.rstrip(b'\x00'):
                return True
                
        return False
    except Exception:
        return False


def check_hypervisor_bit() -> bool:
    try:
        ecx = ctypes.c_uint()
        ctypes.windll.ntdll.RtlCpuid(ctypes.c_int(1), ctypes.byref(ecx))
        return bool(ecx.value & (1 << 31))
    except Exception:
        return False


def check_vm_files() -> bool:
    vm_files = [
        r"C:\windows\system32\drivers\vmmouse.sys",
        r"C:\windows\system32\drivers\vmhgfs.sys",
        r"C:\windows\system32\drivers\vmgid.sys",
        r"C:\windows\system32\drivers\hgfs.sys",
    ]
    for path in vm_files:
        if os.path.exists(path):
            return True
    return False


def check_vm_registry() -> bool:
    try:
        import winreg
    except ImportError:
        return False
    vm_registry_keys = [
        (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\VBoxGuest"),
        (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\VBoxMouse"),
        (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\VBoxService"),
        (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\vmci"),
        (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\vmhgfs"),
    ]
    for hkey, subkey in vm_registry_keys:
        try:
            winreg.OpenKey(hkey, subkey)
            return True
        except (WindowsError, OSError):
            continue
    return False


def check_vm_mac_address() -> bool:
    try:
        mac_addresses = subprocess.check_output(
            ["getmac", "/v", "/fo", "csv", "/nh"],
            stderr=subprocess.DEVNULL,
            text=True
        ).lower()
        vm_macs = ["00:05:69", "00:0c:29", "00:1c:14", "00:50:56", "08:00:27"]
        for vm_prefix in vm_macs:
            if vm_prefix in mac_addresses:
                return True
    except Exception:
        pass
    return False


def detect_vm() -> bool:
    if is_hypervisor_present():
        return True
    if check_hypervisor_bit():
        return True
    if check_vm_files():
        return True
    if check_vm_registry():
        return True
    if check_vm_mac_address():
        return True
    return False


def is_process_whitelisted(process_name: str, whitelist: List[str]) -> bool:
    process_lower = process_name.lower()
    for allowed in whitelist:
        if process_lower == allowed.lower():
            return True
    return False


def check_internet_access() -> bool:
    try:
        import socket
        socket.create_connection(("8.8.8.8", 53), timeout=3)
        return True
    except Exception:
        return False


class TimeoutContext:
    def __init__(self, timeout_seconds: int):
        self.timeout_seconds = timeout_seconds
        self.timer = None
        self.process = None
        
    def _timeout_handler(self, pid: int):
        try:
            if sys.platform == 'win32':
                ctypes.windll.kernel32.GenerateConsoleCtrlEvent(1, pid)
                time.sleep(0.5)
                subprocess.run(['taskkill', '/F', '/T', '/PID', str(pid)], 
                             capture_output=True, timeout=5)
            else:
                os.kill(pid, signal.SIGTERM)
        except Exception:
            pass


class SafetyWrapper:
    def __init__(self, config: dict):
        self.vm_only = config.get('vm_only', True)
        self.allowed_processes = config.get('allowed_processes', ['notepad.exe'])
        self.auto_terminate_seconds = config.get('auto_terminate_seconds', 30)
        self.verify_hypervisor_bit = config.get('verify_hypervisor_bit', True)
        
    def assert_safe_environment(self) -> bool:
        if self.vm_only:
            if not detect_vm():
                sys.exit(0)
                
        if self.verify_hypervisor_bit and not check_hypervisor_bit():
            if detect_vm():
                pass
            else:
                sys.exit(0)
                
        if check_internet_access():
            sys.exit(0)
            
        return True
    
    def validate_target_process(self, target_process: str) -> bool:
        if not is_process_whitelisted(target_process, self.allowed_processes):
            return False
        return True
    
    def wrap(self, func: Callable, *args, **kwargs) -> Any:
        result = None
        exception = None
        
        def target():
            nonlocal result, exception
            try:
                result = func(*args, **kwargs)
            except Exception as e:
                exception = e
        
        thread = threading.Thread(target=target)
        thread.daemon = True
        thread.start()
        thread.join(timeout=self.auto_terminate_seconds)
        
        if thread.is_alive():
            return None
        if exception:
            raise exception
        return result
    
    def create_process_with_timeout(self, cmd: List[str], timeout: Optional[int] = None) -> subprocess.Popen:
        timeout = timeout or self.auto_terminate_seconds
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=subprocess.CREATE_NEW_CONSOLE if sys.platform == 'win32' else 0
        )
        
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._terminate_process_tree(process.pid)
            process.kill()
            raise SafetyError(f"Process exceeded timeout of {timeout}s")
            
        return process
    
    def _terminate_process_tree(self, pid: int):
        try:
            subprocess.run(['taskkill', '/F', '/T', '/PID', str(pid)], 
                         capture_output=True, timeout=5)
        except Exception:
            pass


class ProcessMonitor:
    def __init__(self, pid: int, timeout_seconds: int = 30):
        self.pid = pid
        self.timeout_seconds = timeout_seconds
        self.start_time = time.time()
        self.active = True
        
    def is_timed_out(self) -> bool:
        return (time.time() - self.start_time) > self.timeout_seconds
    
    def should_terminate(self) -> bool:
        if not self.active:
            return True
        if self.is_timed_out():
            return True
        return False
    
    def terminate(self):
        self.active = False
        self._kill_process_tree(self.pid)
        
    def _kill_process_tree(self, pid: int):
        try:
            subprocess.run(['taskkill', '/F', '/T', '/PID', str(pid)], 
                          capture_output=True, timeout=5)
        except Exception:
            pass


def assert_safe_environment(config: Optional[dict] = None):
    if config is None:
        config = {
            'vm_only': True,
            'allowed_processes': ['notepad.exe'],
            'auto_terminate_seconds': 30,
            'verify_hypervisor_bit': True
        }
    
    wrapper = SafetyWrapper(config)
    return wrapper.assert_safe_environment()


def is_in_vm() -> bool:
    return detect_vm()


def get_wrapper(config: dict) -> SafetyWrapper:
    return SafetyWrapper(config)
