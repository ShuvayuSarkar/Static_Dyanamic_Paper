import unittest
from unittest.mock import patch, MagicMock
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))


class TestSafetyModule(unittest.TestCase):
    
    def test_is_process_whitelisted_exact_match(self):
        from src.safety import is_process_whitelisted
        whitelist = ["notepad.exe", "calc.exe"]
        
        self.assertTrue(is_process_whitelisted("notepad.exe", whitelist))
        self.assertTrue(is_process_whitelisted("notepad.EXE", whitelist))
        self.assertTrue(is_process_whitelisted("CALC.exe", whitelist))
    
    def test_is_process_whitelisted_no_match(self):
        from src.safety import is_process_whitelisted
        whitelist = ["notepad.exe", "calc.exe"]
        
        self.assertFalse(is_process_whitelisted("explorer.exe", whitelist))
        self.assertFalse(is_process_whitelisted("chrome.exe", whitelist))
    
    def test_is_windows(self):
        from src.utils import is_windows
        
        result = is_windows()
        self.assertIsInstance(result, bool)
    
    def test_detect_vm_returns_bool(self):
        from src.safety import detect_vm
        result = detect_vm()
        self.assertIsInstance(result, bool)
    
    def test_is_in_vm_function(self):
        from src.safety import is_in_vm
        result = is_in_vm()
        self.assertIsInstance(result, bool)


class TestSafetyWrapper(unittest.TestCase):
    
    def test_default_config(self):
        from src.safety import SafetyWrapper
        
        wrapper = SafetyWrapper({})
        self.assertTrue(wrapper.vm_only)
        self.assertEqual(wrapper.allowed_processes, ['notepad.exe'])
        self.assertEqual(wrapper.auto_terminate_seconds, 30)
        self.assertTrue(wrapper.verify_hypervisor_bit)
    
    def test_custom_config(self):
        from src.safety import SafetyWrapper
        
        config = {
            'vm_only': False,
            'allowed_processes': ['notepad.exe', 'calc.exe'],
            'auto_terminate_seconds': 60,
            'verify_hypervisor_bit': False
        }
        wrapper = SafetyWrapper(config)
        
        self.assertFalse(wrapper.vm_only)
        self.assertEqual(wrapper.allowed_processes, ['notepad.exe', 'calc.exe'])
        self.assertEqual(wrapper.auto_terminate_seconds, 60)
        self.assertFalse(wrapper.verify_hypervisor_bit)
    
    def test_validate_target_process(self):
        from src.safety import SafetyWrapper
        
        wrapper = SafetyWrapper({'allowed_processes': ['notepad.exe']})
        
        self.assertTrue(wrapper.validate_target_process("notepad.exe"))
        self.assertFalse(wrapper.validate_target_process("explorer.exe"))
    
    def test_validate_target_process_case_insensitive(self):
        from src.safety import SafetyWrapper
        
        wrapper = SafetyWrapper({'allowed_processes': ['notepad.exe']})
        
        self.assertTrue(wrapper.validate_target_process("NOTEPAD.EXE"))
        self.assertTrue(wrapper.validate_target_process("Notepad.Exe"))


class TestSafetyError(unittest.TestCase):
    
    def test_safety_error(self):
        from src.safety import SafetyError
        
        error = SafetyError("Test error message")
        self.assertEqual(str(error), "Test error message")
        self.assertIsInstance(error, Exception)


class TestProcessMonitor(unittest.TestCase):
    
    def test_process_monitor_initialization(self):
        from src.safety import ProcessMonitor
        
        monitor = ProcessMonitor(pid=1234, timeout_seconds=30)
        
        self.assertEqual(monitor.pid, 1234)
        self.assertEqual(monitor.timeout_seconds, 30)
        self.assertTrue(monitor.active)
    
    def test_is_timed_out_immediate(self):
        from src.safety import ProcessMonitor
        
        monitor = ProcessMonitor(pid=1234, timeout_seconds=0)
        self.assertTrue(monitor.is_timed_out())
    
    def test_is_not_timed_out_yet(self):
        from src.safety import ProcessMonitor
        
        monitor = ProcessMonitor(pid=1234, timeout_seconds=10)
        self.assertFalse(monitor.is_timed_out())
    
    def test_should_terminate_when_inactive(self):
        from src.safety import ProcessMonitor
        
        monitor = ProcessMonitor(pid=1234, timeout_seconds=30)
        monitor.active = False
        self.assertTrue(monitor.should_terminate())


if __name__ == '__main__':
    unittest.main()
