from typing import Dict, Any, Optional
from enum import Enum


class InjectionTechnique(Enum):
    STANDARD = "Standard"
    APC = "APC"
    ABORT = "Abort"
    UNKNOWN = "Unknown"


class DecisionEngine:
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.standard_max_score = self.config.get('standard_max_score', 2)
        self.apc_max_score = self.config.get('apc_max_score', 5)
        self.abort_min_score = self.config.get('abort_min_score', 6)
        
    def select_technique(self, score: int, force_technique: Optional[str] = None) -> InjectionTechnique:
        if force_technique:
            technique_upper = force_technique.upper()
            if technique_upper == "STANDARD":
                return InjectionTechnique.STANDARD
            elif technique_upper == "APC":
                return InjectionTechnique.APC
            elif technique_upper == "ABORT":
                return InjectionTechnique.ABORT
            else:
                return InjectionTechnique.UNKNOWN
        
        if score <= self.standard_max_score:
            return InjectionTechnique.STANDARD
        elif score <= self.apc_max_score:
            return InjectionTechnique.APC
        else:
            return InjectionTechnique.ABORT
    
    def should_inject(self, score: int) -> bool:
        return score <= self.apc_max_score
    
    def get_decision_reason(self, score: int) -> str:
        if score <= self.standard_max_score:
            return f"Low scrutiny (score={score}), using Standard injection"
        elif score <= self.apc_max_score:
            return f"Medium scrutiny (score={score}), using APC injection"
        else:
            return f"High scrutiny (score={score}), aborting injection"
    
    def calculate_adaptive_params(self, score: int) -> Dict[str, Any]:
        params = {
            "injection_delay_ms": 0,
            "thread_state": 0,
            "queue_mode": "normal"
        }
        
        if score >= 4:
            params["injection_delay_ms"] = 100 * (score - 3)
            params["queue_mode"] = "stealth"
            
        if score >= 5:
            params["thread_state"] = 0
            params["queue_mode"] = "apc_only"
            
        return params


def select_technique(score: int, force: Optional[str] = None) -> str:
    engine = DecisionEngine()
    technique = engine.select_technique(score, force)
    return technique.value


def should_inject(score: int) -> bool:
    engine = DecisionEngine()
    return engine.should_inject(score)


def get_technique_name(technique: InjectionTechnique) -> str:
    return technique.value


def create_engine(config: Optional[Dict[str, Any]] = None) -> DecisionEngine:
    return DecisionEngine(config)
