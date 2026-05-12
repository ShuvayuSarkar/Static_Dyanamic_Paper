import unittest
from unittest.mock import patch, MagicMock
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from src.probe import EnvironmentProbe, ProbeResults, create_probe


class TestProbeResults(unittest.TestCase):
    
    def test_default_values(self):
        results = ProbeResults()
        self.assertFalse(results.debugger_detected)
        self.assertEqual(results.hooks_detected, [])
        self.assertFalse(results.etw_detected)
        self.assertFalse(results.sandbox_detected)
        self.assertFalse(results.vm_detected)
    
    def test_with_values(self):
        results = ProbeResults(
            debugger_detected=True,
            hooks_detected=["CreateRemoteThread"],
            etw_detected=True,
            sandbox_detected=False,
            vm_detected=True
        )
        self.assertTrue(results.debugger_detected)
        self.assertEqual(results.hooks_detected, ["CreateRemoteThread"])
        self.assertTrue(results.etw_detected)


class TestEnvironmentProbe(unittest.TestCase):
    
    def setUp(self):
        self.probe = EnvironmentProbe()
    
    def test_default_config(self):
        self.assertIn("CreateRemoteThread", self.probe.critical_apis)
        self.assertIn(0xE9, self.probe.hook_bytes)
        self.assertEqual(self.probe.timing_threshold_ms, 100)
    
    def test_custom_config(self):
        probe = EnvironmentProbe({
            'critical_apis': ["TestApi"],
            'hook_bytes': [0xFF],
            'timing_rdtsc_threshold_ms': 200,
            'etw_query_timeout_ms': 3000
        })
        self.assertEqual(probe.critical_apis, ["TestApi"])
        self.assertEqual(probe.hook_bytes, [0xFF])
        self.assertEqual(probe.timing_threshold_ms, 200)
        self.assertEqual(probe.etw_timeout_ms, 3000)
    
    def test_critical_apis_default(self):
        expected = [
            "CreateRemoteThread",
            "VirtualAllocEx",
            "WriteProcessMemory",
            "QueueUserAPC",
            "ResumeThread",
            "NtQueueApcWorkItem",
            "RtlCreateUserThread"
        ]
        for api in expected:
            self.assertIn(api, EnvironmentProbe.CRITICAL_APIS)
    
    def test_hook_bytes_default(self):
        self.assertIn(0xE9, EnvironmentProbe.HOOK_BYTES)
        self.assertIn(0x68, EnvironmentProbe.HOOK_BYTES)
        self.assertIn(0xCC, EnvironmentProbe.HOOK_BYTES)
    
    @patch('os.path.exists')
    def test_detect_vm_returns_false_on_linux(self, mock_exists):
        mock_exists.return_value = False
        probe = EnvironmentProbe()
        result = probe.detect_vm()
        self.assertFalse(result)
    
    def test_detect_debugger_no_windll(self):
        probe = EnvironmentProbe()
        with patch.object(probe, 'detect_debugger', return_value=False):
            pass
    
    def test_get_probe_dict_structure(self):
        probe = EnvironmentProbe()
        probe_dict = probe.get_probe_dict(0)
        
        self.assertIn('debugger_detected', probe_dict)
        self.assertIn('hooks_detected', probe_dict)
        self.assertIn('etw_detected', probe_dict)
        self.assertIn('sandbox_detected', probe_dict)
        self.assertIn('vm_detected', probe_dict)


class TestCreateProbe(unittest.TestCase):
    
    def test_create_probe_default(self):
        probe = create_probe()
        self.assertIsInstance(probe, EnvironmentProbe)
    
    def test_create_probe_with_config(self):
        config = {'timing_rdtsc_threshold_ms': 150}
        probe = create_probe(config)
        self.assertEqual(probe.timing_threshold_ms, 150)


if __name__ == '__main__':
    unittest.main()
