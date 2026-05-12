import os
import sys
import json
import time
import logging
import argparse
from pathlib import Path
from typing import Optional, Dict, Any, List
from dataclasses import asdict
from collections import defaultdict

from .injector import run_injection, InjectionResult, create_default_config, load_config

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class BatchTester:
    def __init__(
        self,
        input_dir: str,
        output_log: str,
        config: Optional[Dict[str, Any]] = None
    ):
        self.input_dir = Path(input_dir)
        self.output_log = Path(output_log)
        self.config = config or create_default_config()
        
        self.output_log.parent.mkdir(parents=True, exist_ok=True)
        
    def _find_pe_files(self) -> List[Path]:
        pe_extensions = ['.exe', '.bin', '.dll']
        pe_files = []
        
        if not self.input_dir.exists():
            logger.warning(f"Input directory does not exist: {self.input_dir}")
            return pe_files
            
        for ext in pe_extensions:
            pe_files.extend(self.input_dir.glob(f'*{ext}'))
            
        pe_files.sort()
        return pe_files
    
    def run_single(
        self,
        pe_path: str,
        target_process: str = "notepad.exe"
    ) -> Dict[str, Any]:
        result = run_injection(
            pe_file_path=str(pe_path),
            target_process=target_process,
            timeout_seconds=self.config.get('safety', {}).get('auto_terminate_seconds', 30),
            config=self.config
        )
        
        result_dict = asdict(result)
        result_dict['sample_id'] = Path(pe_path).stem
        result_dict['pe_file'] = str(pe_path)
        
        with open(self.output_log, 'a') as f:
            f.write(json.dumps(result_dict) + '\n')
            
        return result_dict
    
    def run_all(
        self,
        target_process: str = "notepad.exe",
        limit: Optional[int] = None
    ) -> Dict[str, Any]:
        pe_files = self._find_pe_files()
        
        if not pe_files:
            logger.warning(f"No PE files found in {self.input_dir}")
            return {
                "total_samples": 0,
                "injection_success_rate": 0.0,
                "defender_detection_rate": 0.0,
                "technique_usage": {"Standard": 0, "APC": 0, "Abort": 0},
                "score_distribution": {"0-2": 0, "3-5": 0, "6-10": 0},
                "results": []
            }
        
        if limit:
            pe_files = pe_files[:limit]
            
        logger.info(f"Found {len(pe_files)} PE files to test")
        
        results = []
        for i, pe_path in enumerate(pe_files):
            logger.info(f"[{i+1}/{len(pe_files)}] Testing {pe_path.name}")
            try:
                result = self.run_single(str(pe_path), target_process)
                results.append(result)
            except Exception as e:
                logger.error(f"Failed to test {pe_path}: {e}")
                error_result = {
                    "sample_id": Path(pe_path).stem,
                    "pe_file": str(pe_path),
                    "success": False,
                    "error_message": str(e),
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                }
                with open(self.output_log, 'a') as f:
                    f.write(json.dumps(error_result) + '\n')
                results.append(error_result)
                
        return aggregate_results_from_list(results)
    
    def run_with_snapshot_revert(
        self,
        target_process: str = "notepad.exe",
        revert_command: Optional[str] = None,
        samples_per_snapshot: int = 10
    ) -> Dict[str, Any]:
        pe_files = self._find_pe_files()
        
        if not pe_files:
            return {"total_samples": 0, "error": "No PE files found"}
            
        all_results = []
        
        for i in range(0, len(pe_files), samples_per_snapshot):
            batch = pe_files[i:i + samples_per_snapshot]
            logger.info(f"Running batch {i // samples_per_snapshot + 1} ({len(batch)} samples)")
            
            for pe_path in batch:
                logger.info(f"Testing {pe_path.name}")
                try:
                    result = self.run_single(str(pe_path), target_process)
                    all_results.append(result)
                except Exception as e:
                    logger.error(f"Failed: {e}")
                    
            if revert_command and i + samples_per_snapshot < len(pe_files):
                logger.info("Reverting snapshot...")
                try:
                    os.system(revert_command)
                    time.sleep(2)
                except Exception as e:
                    logger.error(f"Failed to revert snapshot: {e}")
                    
        return aggregate_results_from_list(all_results)


def aggregate_results(log_path: str) -> Dict[str, Any]:
    results = []
    
    if not os.path.exists(log_path):
        return {
            "total_samples": 0,
            "injection_success_rate": 0.0,
            "defender_detection_rate": 0.0,
            "technique_usage": {"Standard": 0, "APC": 0, "Abort": 0},
            "score_distribution": {"0-2": 0, "3-5": 0, "6-10": 0}
        }
        
    with open(log_path, 'r') as f:
        for line in f:
            try:
                results.append(json.loads(line.strip()))
            except json.JSONDecodeError:
                continue
                
    return aggregate_results_from_list(results)


def aggregate_results_from_list(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not results:
        return {
            "total_samples": 0,
            "injection_success_rate": 0.0,
            "defender_detection_rate": 0.0,
            "technique_usage": {"Standard": 0, "APC": 0, "Abort": 0},
            "score_distribution": {"0-2": 0, "3-5": 0, "6-10": 0}
        }
    
    total = len(results)
    
    successful_injections = sum(1 for r in results if r.get('injection_success', False))
    injection_success_rate = successful_injections / total if total > 0 else 0.0
    
    detected = sum(1 for r in results if r.get('defender_caught', False))
    defender_detection_rate = detected / total if total > 0 else 0.0
    
    technique_usage = {"Standard": 0, "APC": 0, "Abort": 0}
    for r in results:
        tech = r.get('technique_used', 'Unknown')
        if tech in technique_usage:
            technique_usage[tech] += 1
    
    score_distribution = {"0-2": 0, "3-5": 0, "6-10": 0}
    for r in results:
        score = r.get('scrutiny_score', 0)
        if score <= 2:
            score_distribution["0-2"] += 1
        elif score <= 5:
            score_distribution["3-5"] += 1
        else:
            score_distribution["6-10"] += 1
    
    hooked_api_counts = defaultdict(int)
    for r in results:
        hooks = r.get('probe_details', {}).get('hooks_detected', [])
        for hook in hooks:
            hooked_api_counts[hook] += 1
    
    return {
        "total_samples": total,
        "injection_success_rate": injection_success_rate,
        "defender_detection_rate": defender_detection_rate,
        "technique_usage": technique_usage,
        "score_distribution": score_distribution,
        "hooked_api_counts": dict(hooked_api_counts),
        "results": results
    }


def print_report(aggregated: Dict[str, Any]):
    print("\n=== Batch Test Results ===")
    print(f"Total samples: {aggregated['total_samples']}")
    
    success_rate = aggregated['injection_success_rate'] * 100
    print(f"Injection success rate: {success_rate:.1f}%")
    
    detection_rate = aggregated['defender_detection_rate'] * 100
    target_met = detection_rate < 15
    status = "✓" if target_met else "✗"
    print(f"Defender detection rate: {detection_rate:.1f}% (target: <15%) {status}")
    
    print("\nTechnique usage:")
    for tech, count in aggregated['technique_usage'].items():
        print(f"  {tech}: {count}")
    
    print("\nScrutiny score distribution:")
    for range_name, count in aggregated['score_distribution'].items():
        print(f"  {range_name}: {count} samples")
    
    if aggregated.get('hooked_api_counts'):
        print("\nTop hooked APIs:")
        for api, count in sorted(aggregated['hooked_api_counts'].items(), 
                                key=lambda x: x[1], reverse=True)[:5]:
            print(f"  {api}: {count} samples")


def main():
    parser = argparse.ArgumentParser(description="Batch Tester for Adaptive Injector")
    parser.add_argument("--input-dir", required=True, help="Directory containing PE files")
    parser.add_argument("--output", required=True, help="Output JSONL log file")
    parser.add_argument("--target", default="notepad.exe", help="Target process name")
    parser.add_argument("--force-technique", choices=["Standard", "APC"],
                       help="Force specific injection technique")
    parser.add_argument("--config", help="Path to config.yaml")
    parser.add_argument("--limit", type=int, help="Limit number of samples to test")
    parser.add_argument("--revert-command", help="Command to revert VM snapshot between batches")
    parser.add_argument("--samples-per-snapshot", type=int, default=10,
                       help="Samples per snapshot revert")
    
    args = parser.parse_args()
    
    config = create_default_config()
    if args.config and os.path.exists(args.config):
        config = load_config(args.config)
    
    if args.force_technique:
        config['decision'] = config.get('decision', {})
        if args.force_technique == "Standard":
            config['decision']['standard_max_score'] = 10
            config['decision']['apc_max_score'] = 10
        elif args.force_technique == "APC":
            config['decision']['standard_max_score'] = 0
            config['decision']['apc_max_score'] = 10
    
    tester = BatchTester(args.input_dir, args.output, config)
    
    if args.revert_command:
        results = tester.run_with_snapshot_revert(
            target_process=args.target,
            revert_command=args.revert_command,
            samples_per_snapshot=args.samples_per_snapshot
        )
    else:
        results = tester.run_all(target_process=args.target, limit=args.limit)
    
    aggregated = aggregate_results(args.output)
    print_report(aggregated)
    
    return aggregated


if __name__ == "__main__":
    main()
