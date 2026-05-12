import unittest
from unittest.mock import patch, MagicMock
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from src.decision import (
    DecisionEngine, 
    InjectionTechnique, 
    select_technique, 
    should_inject,
    create_engine
)


class TestDecisionEngine(unittest.TestCase):
    
    def setUp(self):
        self.engine = DecisionEngine()
    
    def test_default_config(self):
        self.assertEqual(self.engine.standard_max_score, 2)
        self.assertEqual(self.engine.apc_max_score, 5)
        self.assertEqual(self.engine.abort_min_score, 6)
    
    def test_custom_config(self):
        engine = DecisionEngine({
            'standard_max_score': 3,
            'apc_max_score': 6,
            'abort_min_score': 7
        })
        self.assertEqual(engine.standard_max_score, 3)
        self.assertEqual(engine.apc_max_score, 6)
        self.assertEqual(engine.abort_min_score, 7)
    
    def test_select_technique_standard_low_score(self):
        result = self.engine.select_technique(0)
        self.assertEqual(result, InjectionTechnique.STANDARD)
        
        result = self.engine.select_technique(1)
        self.assertEqual(result, InjectionTechnique.STANDARD)
        
        result = self.engine.select_technique(2)
        self.assertEqual(result, InjectionTechnique.STANDARD)
    
    def test_select_technique_apc_medium_score(self):
        result = self.engine.select_technique(3)
        self.assertEqual(result, InjectionTechnique.APC)
        
        result = self.engine.select_technique(4)
        self.assertEqual(result, InjectionTechnique.APC)
        
        result = self.engine.select_technique(5)
        self.assertEqual(result, InjectionTechnique.APC)
    
    def test_select_technique_abort_high_score(self):
        result = self.engine.select_technique(6)
        self.assertEqual(result, InjectionTechnique.ABORT)
        
        result = self.engine.select_technique(10)
        self.assertEqual(result, InjectionTechnique.ABORT)
    
    def test_select_technique_force_standard(self):
        result = self.engine.select_technique(10, force_technique="Standard")
        self.assertEqual(result, InjectionTechnique.STANDARD)
    
    def test_select_technique_force_apc(self):
        result = self.engine.select_technique(0, force_technique="APC")
        self.assertEqual(result, InjectionTechnique.APC)
    
    def test_select_technique_force_abort(self):
        result = self.engine.select_technique(0, force_technique="Abort")
        self.assertEqual(result, InjectionTechnique.ABORT)
    
    def test_select_technique_unknown_force(self):
        result = self.engine.select_technique(0, force_technique="Unknown")
        self.assertEqual(result, InjectionTechnique.UNKNOWN)
    
    def test_should_inject_true(self):
        self.assertTrue(self.engine.should_inject(0))
        self.assertTrue(self.engine.should_inject(2))
        self.assertTrue(self.engine.should_inject(5))
    
    def test_should_inject_false(self):
        self.assertFalse(self.engine.should_inject(6))
        self.assertFalse(self.engine.should_inject(10))
    
    def test_get_decision_reason_low(self):
        reason = self.engine.get_decision_reason(1)
        self.assertIn("Low scrutiny", reason)
        self.assertIn("Standard", reason)
    
    def test_get_decision_reason_medium(self):
        reason = self.engine.get_decision_reason(4)
        self.assertIn("Medium scrutiny", reason)
        self.assertIn("APC", reason)
    
    def test_get_decision_reason_high(self):
        reason = self.engine.get_decision_reason(7)
        self.assertIn("High scrutiny", reason)
        self.assertIn("abort", reason.lower())
    
    def test_calculate_adaptive_params_low_score(self):
        params = self.engine.calculate_adaptive_params(1)
        self.assertEqual(params['injection_delay_ms'], 0)
        self.assertEqual(params['queue_mode'], 'normal')
    
    def test_calculate_adaptive_params_high_score(self):
        params = self.engine.calculate_adaptive_params(5)
        self.assertEqual(params['injection_delay_ms'], 200)
        self.assertEqual(params['queue_mode'], 'apc_only')


class TestModuleFunctions(unittest.TestCase):
    
    def test_select_technique_function(self):
        self.assertEqual(select_technique(1), "Standard")
        self.assertEqual(select_technique(4), "APC")
        self.assertEqual(select_technique(7), "Abort")
    
    def test_should_inject_function(self):
        self.assertTrue(should_inject(3))
        self.assertFalse(should_inject(6))
    
    def test_create_engine(self):
        engine = create_engine({'standard_max_score': 1})
        self.assertEqual(engine.standard_max_score, 1)


class TestInjectionTechniqueEnum(unittest.TestCase):
    
    def test_technique_values(self):
        self.assertEqual(InjectionTechnique.STANDARD.value, "Standard")
        self.assertEqual(InjectionTechnique.APC.value, "APC")
        self.assertEqual(InjectionTechnique.ABORT.value, "Abort")
        self.assertEqual(InjectionTechnique.UNKNOWN.value, "Unknown")


if __name__ == '__main__':
    unittest.main()
