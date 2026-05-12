import unittest
from unittest.mock import patch, MagicMock
import sys
from pathlib import Path
from dataclasses import asdict

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))


class TestInjectionResult(unittest.TestCase):
    
    def test_injection_result_creation(self):
        from src.injector import InjectionResult
        
        result = InjectionResult(
            success=True,
            technique_used="APC",
            scrutiny_score=3,
            probe_details={"debugger_detected": False},
            error_message=None,
            execution_time_ms=150
        )
        
        self.assertTrue(result.success)
        self.assertEqual(result.technique_used, "APC")
        self.assertEqual(result.scrutiny_score, 3)
        self.assertIsNone(result.error_message)
        self.assertEqual(result.execution_time_ms, 150)
    
    def test_injection_result_to_dict(self):
        from src.injector import InjectionResult
        
        result = InjectionResult(
            success=False,
            technique_used="Abort",
            scrutiny_score=7,
            probe_details={},
            error_message="High scrutiny",
            execution_time_ms=50
        )
        
        result_dict = asdict(result)
        
        self.assertIn('success', result_dict)
        self.assertIn('technique_used', result_dict)
        self.assertIn('scrutiny_score', result_dict)
        self.assertIn('probe_details', result_dict)
        self.assertIn('error_message', result_dict)
        self.assertIn('execution_time_ms', result_dict)


class TestInjectionEngine(unittest.TestCase):
    
    def test_engine_initialization_standard(self):
        from src.injector import InjectionEngine
        from src.decision import InjectionTechnique
        
        engine = InjectionEngine("Standard")
        
        self.assertEqual(engine.technique_name, "Standard")
        self.assertEqual(engine.technique, InjectionTechnique.STANDARD)
    
    def test_engine_initialization_apc(self):
        from src.injector import InjectionEngine
        from src.decision import InjectionTechnique
        
        engine = InjectionEngine("APC")
        
        self.assertEqual(engine.technique_name, "APC")
        self.assertEqual(engine.technique, InjectionTechnique.APC)
    
    def test_engine_initialization_abort(self):
        from src.injector import InjectionEngine
        from src.decision import InjectionTechnique
        
        engine = InjectionEngine("Abort")
        
        self.assertEqual(engine.technique_name, "Abort")
        self.assertEqual(engine.technique, InjectionTechnique.ABORT)
    
    def test_cleanup(self):
        from src.injector import InjectionEngine
        
        engine = InjectionEngine("Standard")
        engine.cleanup()


class TestCreateDefaultConfig(unittest.TestCase):
    
    def test_default_config_structure(self):
        from src.injector import create_default_config
        
        config = create_default_config()
        
        self.assertIn('safety', config)
        self.assertIn('detection', config)
        self.assertIn('decision', config)
    
    def test_safety_config(self):
        from src.injector import create_default_config
        
        config = create_default_config()
        
        self.assertEqual(config['safety']['allowed_processes'], ['notepad.exe'])
        self.assertTrue(config['safety']['vm_only'])
        self.assertEqual(config['safety']['auto_terminate_seconds'], 30)
    
    def test_decision_config(self):
        from src.injector import create_default_config
        
        config = create_default_config()
        
        self.assertEqual(config['decision']['standard_max_score'], 2)
        self.assertEqual(config['decision']['apc_max_score'], 5)
        self.assertEqual(config['decision']['abort_min_score'], 6)
    
    def test_detection_config(self):
        from src.injector import create_default_config
        
        config = create_default_config()
        
        self.assertIn('critical_apis', config['detection'])
        self.assertIn('CreateRemoteThread', config['detection']['critical_apis'])


class TestRunInjection(unittest.TestCase):
    
    def test_run_injection_file_not_found(self):
        from src.injector import run_injection
        
        result = run_injection(
            pe_file_path="/nonexistent/file.exe",
            target_process="notepad.exe"
        )
        
        self.assertFalse(result.success)
        self.assertIn("not found", result.error_message.lower())
    
    def test_run_injection_process_not_in_whitelist(self):
        from src.injector import run_injection
        
        result = run_injection(
            pe_file_path="/tmp/test.exe",
            target_process="explorer.exe"
        )
        
        self.assertFalse(result.success)


class TestLoadConfig(unittest.TestCase):
    
    @patch('os.path.exists')
    def test_load_config_file_not_found(self, mock_exists):
        from src.injector import load_config, create_default_config
        
        mock_exists.return_value = False
        
        config = load_config('/nonexistent/config.yaml')
        default_config = create_default_config()
        
        self.assertEqual(config, default_config)


if __name__ == '__main__':
    unittest.main()
