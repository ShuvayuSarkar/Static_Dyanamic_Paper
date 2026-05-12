#!/usr/bin/env python3
"""
EvoGAN-GP v2.0 Batch Dynamic Analysis Suite
============================================
Processes entire folders of PE files with dynamic analysis,
generates comprehensive reports with statistics and visualizations.

Usage: python evo_dynamic_batch.py <input_folder> [options]
"""

import frida
import sys
import os
import json
import time
import argparse
import threading
import subprocess
import hashlib
import csv
from datetime import datetime
from pathlib import Path
from collections import defaultdict, Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import shutil

# Import matplotlib for visualization (optional)
try:
    import matplotlib.pyplot as plt
    import matplotlib.patches as mpatches
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    MATPLOTLIB_AVAILABLE = False

# Target APIs for malware behavior detection (same as single-file version)
TARGET_APIS = [
    ("kernel32.dll", "VirtualAlloc"), ("kernel32.dll", "VirtualAllocEx"),
    ("kernel32.dll", "VirtualProtect"), ("kernel32.dll", "VirtualProtectEx"),
    ("kernel32.dll", "WriteProcessMemory"), ("kernel32.dll", "ReadProcessMemory"),
    ("kernel32.dll", "CreateFileMappingW"), ("kernel32.dll", "MapViewOfFile"),
    ("kernel32.dll", "CreateProcessA"), ("kernel32.dll", "CreateProcessW"),
    ("kernel32.dll", "CreateRemoteThread"), ("kernel32.dll", "CreateRemoteThreadEx"),
    ("kernel32.dll", "OpenProcess"), ("kernel32.dll", "QueueUserAPC"),
    ("ntdll.dll", "RtlCreateUserThread"), ("ntdll.dll", "NtCreateThreadEx"),
    ("kernel32.dll", "LoadLibraryA"), ("kernel32.dll", "LoadLibraryW"),
    ("kernel32.dll", "GetProcAddress"), ("kernel32.dll", "LdrLoadDll"),
    ("kernel32.dll", "CreateFileA"), ("kernel32.dll", "CreateFileW"),
    ("kernel32.dll", "WriteFile"), ("kernel32.dll", "DeleteFileA"),
    ("advapi32.dll", "RegOpenKeyExA"), ("advapi32.dll", "RegSetValueExA"),
    ("advapi32.dll", "RegCreateKeyExA"), ("wininet.dll", "InternetOpenA"),
    ("wininet.dll", "InternetConnectA"), ("wininet.dll", "HttpOpenRequestA"),
    ("wininet.dll", "HttpSendRequestA"), ("urlmon.dll", "URLDownloadToFileA"),
    ("ws2_32.dll", "socket"), ("ws2_32.dll", "connect"),
    ("kernel32.dll", "WinExec"), ("kernel32.dll", "ShellExecuteA"),
    ("kernel32.dll", "CreateThread"), ("kernel32.dll", "IsDebuggerPresent"),
    ("kernel32.dll", "CheckRemoteDebuggerPresent"), ("kernel32.dll", "Sleep"),
]

SUSPICIOUS_PATTERNS = {
    "VirtualAlloc": {
        "check": lambda args: len(args) > 3 and args[3] == 0x40,
        "severity": "HIGH", "desc": "RWX memory allocation"
    },
    "VirtualAllocEx": {
        "check": lambda args: len(args) > 3 and args[3] == 0x40,
        "severity": "HIGH", "desc": "Remote RWX allocation"
    },
    "WriteProcessMemory": {
        "check": lambda args: True,
        "severity": "HIGH", "desc": "Process memory write"
    },
    "CreateRemoteThread": {
        "check": lambda args: True,
        "severity": "HIGH", "desc": "Remote thread creation"
    },
    "URLDownloadToFile": {
        "check": lambda args: True,
        "severity": "HIGH", "desc": "File download"
    },
    "RegSetValueEx": {
        "check": lambda args: len(args) > 1 and "Run" in str(args[1]),
        "severity": "HIGH", "desc": "Registry persistence"
    },
    "LoadLibrary": {
        "check": lambda args: len(args) > 0 and any(x in str(args[0]).lower() for x in [".tmp", "temp"]),
        "severity": "HIGH", "desc": "Loading from temp"
    },
}


class SingleFileAnalyzer:
    """Analyzes a single file (extracted from main class for threading)"""
    
    def __init__(self, target_path, output_dir, duration=30):
        self.target_path = os.path.abspath(target_path)
        self.target_name = os.path.basename(target_path)
        self.output_dir = Path(output_dir)
        self.duration = duration
        self.sample_dir = None
        
        self.api_calls = []
        self.memory_dumps = []
        self.fs_events = []
        self.suspicious_events = []
        self.modules_loaded = set()
        self.network_indicators = []
        self.errors = []
        
        self.pe_info = self._get_pe_info()
        
    def _get_pe_info(self):
        """Extract basic PE info using pefile if available"""
        try:
            import pefile
            pe = pefile.PE(self.target_path)
            info = {
                'is_pe': True,
                'is_64bit': pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS,
                'subsystem': pe.OPTIONAL_HEADER.Subsystem,
                'entry_point': pe.OPTIONAL_HEADER.AddressOfEntryPoint,
                'num_sections': len(pe.sections),
                'compile_time': pe.FILE_HEADER.TimeDateStamp,
                'image_base': pe.OPTIONAL_HEADER.ImageBase
            }
            pe.close()
            return info
        except:
            return {'is_pe': False, 'error': 'Invalid PE or pefile not installed'}
    
    def _create_frida_script(self):
        """Generate Frida instrumentation script"""
        apis_json = json.dumps(TARGET_APIS)
        return f"""
        var TARGET_APIS = {apis_json};
        var BASE_ADDR = Module.findBaseAddress("{self.target_name}");
        
        function sendEvent(eventType, data) {{
            send({{type: eventType, timestamp: new Date().toISOString(), data: data}});
        }}
        
        function hookApi(module, name) {{
            try {{
                var addr = Module.findExportByName(module, name);
                if (!addr) return false;
                Interceptor.attach(addr, {{
                    onEnter: function(args) {{
                        var event = {{
                            api: name, module: module, args: [],
                            backtrace: Thread.backtrace(this.context, Backtracer.ACCURATE)
                                .map(DebugSymbol.fromAddress).join(" -> ")
                        }};
                        for (var i = 0; i < 6; i++) {{
                            try {{
                                var val = args[i];
                                if (val) {{
                                    var intVal = val.toInt32();
                                    if (intVal > 0x10000 && intVal < 0x7FFFFFFF) {{
                                        try {{
                                            var str = Memory.readUtf8String(val);
                                            if (str && str.length > 0 && str.length < 256) {{
                                                event.args.push({{type: "string", value: str}});
                                            }} else {{
                                                event.args.push({{type: "ptr", value: val.toString()}});
                                            }}
                                        }} catch(e) {{
                                            event.args.push({{type: "ptr", value: val.toString()}});
                                        }}
                                    }} else {{
                                        event.args.push({{type: "int", value: intVal}});
                                    }}
                                }}
                            }} catch(e) {{
                                event.args.push({{type: "unknown", value: "???"}});
                            }}
                        }}
                        if (name.indexOf("VirtualAlloc") !== -1) {{
                            this.allocSize = args[1] ? args[1].toInt32() : 0;
                            this.protect = args[3] ? args[3].toInt32() : 0;
                        }}
                        if (name.indexOf("WriteProcessMemory") !== -1) {{
                            this.hProcess = args[0] ? args[0].toInt32() : 0;
                            this.lpBaseAddress = args[1] ? args[1].toString() : "0";
                            this.nSize = args[3] ? args[3].toInt32() : 0;
                        }}
                        sendEvent("api_call", event);
                    }},
                    onLeave: function(retval) {{
                        if (name === "VirtualAlloc" && retval.toInt32() !== 0 && this.protect === 0x40) {{
                            try {{
                                var mem = Memory.readByteArray(retval, Math.min(this.allocSize, 4096));
                                sendEvent("memory_dump", {{address: retval.toString(), size: this.allocSize, reason: "RWX_Allocation", data: mem}});
                            }} catch(e) {{}}
                        }}
                        if (name === "WriteProcessMemory" && retval.toInt32() !== 0 && this.nSize > 0) {{
                            try {{
                                var written = Memory.readByteArray(ptr(this.lpBaseAddress), Math.min(this.nSize, 4096));
                                sendEvent("memory_dump", {{address: this.lpBaseAddress, size: this.nSize, reason: "ProcessMemory_Write", target_process: this.hProcess, data: written}});
                            }} catch(e) {{}}
                        }}
                    }}
                }});
                return true;
            }} catch(e) {{ return false; }}
        }}
        
        var hookedCount = 0;
        TARGET_APIS.forEach(function(api) {{ if (hookApi(api[0], api[1])) hookedCount++; }});
        sendEvent("status", {{hooked_apis: hookedCount, total_apis: TARGET_APIS.length, base_address: BASE_ADDR ? BASE_ADDR.toString() : "unknown"}});
        """
    
    def _on_frida_message(self, message, data):
        if message['type'] != 'send': return
        payload = message['payload']
        event_type = payload.get('type')
        event_data = payload.get('data', {})
        timestamp = payload.get('timestamp', datetime.now().isoformat())
        
        if event_type == 'api_call':
            self.api_calls.append({**event_data, 'timestamp': timestamp})
            api_name = event_data.get('api', '')
            args = event_data.get('args', [])
            for pattern_name, pattern_info in SUSPICIOUS_PATTERNS.items():
                if pattern_name in api_name:
                    try:
                        arg_values = [arg.get('value') for arg in args]
                        if pattern_info['check'](arg_values):
                            self.suspicious_events.append({
                                'timestamp': timestamp, 'api': api_name,
                                'severity': pattern_info['severity'],
                                'description': pattern_info['desc'], 'args': args
                            })
                    except: pass
            if any(x in api_name.lower() for x in ['internet', 'url', 'socket', 'connect']):
                self.network_indicators.append({'timestamp': timestamp, 'api': api_name, 'args': args})
        elif event_type == 'memory_dump':
            self._save_memory_dump(event_data, data)
        elif event_type == 'module_load':
            self.modules_loaded.add(event_data.get('library', 'unknown'))
    
    def _save_memory_dump(self, data, binary_data):
        if not binary_data: return
        addr = data.get('address', 'unknown')
        reason = data.get('reason', 'unknown')
        dump_file = self.sample_dir / "memory_dumps" / f"{reason}_{addr}_{int(time.time())}.bin"
        try:
            with open(dump_file, 'wb') as f: f.write(binary_data)
            self.memory_dumps.append({
                'file': str(dump_file), 'address': addr, 'size': len(binary_data),
                'reason': reason, 'sha256': hashlib.sha256(binary_data).hexdigest()
            })
        except Exception as e: self.errors.append(f"Memory dump failed: {e}")
    
    def analyze(self):
        """Run analysis on single file"""
        # Setup directories
        safe_name = "".join(c if c.isalnum() or c in ('-', '_') else '_' for c in self.target_name)
        timestamp = datetime.now().strftime("%H%M%S")
        self.sample_dir = self.output_dir / f"{safe_name}_{timestamp}"
        self.sample_dir.mkdir(parents=True, exist_ok=True)
        (self.sample_dir / "memory_dumps").mkdir(exist_ok=True)
        
        start_time = time.time()
        
        try:
            device = frida.get_local_device()
            pid = device.spawn([self.target_path])
            session = device.attach(pid)
            script = session.create_script(self._create_frida_script())
            script.on('message', self._on_frida_message)
            script.load()
            device.resume(pid)
            time.sleep(self.duration)
            session.detach()
            execution_success = True
        except Exception as e:
            self.errors.append(str(e))
            execution_success = False
        
        analysis_time = time.time() - start_time
        
        # Calculate risk
        risk_score = 0
        high_count = sum(1 for e in self.suspicious_events if e.get('severity') == 'HIGH')
        med_count = sum(1 for e in self.suspicious_events if e.get('severity') == 'MEDIUM')
        risk_score += high_count * 10 + med_count * 5
        if self.network_indicators: risk_score += 10
        if len(self.api_calls) > 20: risk_score += 3
        
        if risk_score >= 30: risk_level = "HIGH"
        elif risk_score >= 15: risk_level = "MEDIUM"
        elif risk_score >= 5: risk_level = "LOW"
        else: risk_level = "MINIMAL"
        
        # Determine if valid PE execution occurred
        valid_execution = execution_success and len(self.api_calls) > 0
        
        result = {
            'target': {'path': self.target_path, 'name': self.target_name, 'pe_info': self.pe_info},
            'execution': {'success': execution_success, 'valid_pe_execution': valid_execution, 'duration': analysis_time, 'errors': self.errors},
            'summary': {
                'total_api_calls': len(self.api_calls),
                'unique_apis': len(set(c['api'] for c in self.api_calls)),
                'suspicious_events': len(self.suspicious_events),
                'high_severity': high_count, 'medium_severity': med_count,
                'memory_dumps': len(self.memory_dumps),
                'modules_loaded': len(self.modules_loaded),
                'network_activity': len(self.network_indicators) > 0
            },
            'risk': {'score': risk_score, 'level': risk_level},
            'suspicious_events': self.suspicious_events,
            'api_calls': self.api_calls[:50],  # Limit stored
            'network_indicators': self.network_indicators,
            'modules_loaded': list(self.modules_loaded),
            'memory_dumps': self.memory_dumps,
            'output_dir': str(self.sample_dir)
        }
        
        # Save individual report
        with open(self.sample_dir / "report.json", 'w') as f:
            json.dump(result, f, indent=2, default=str)
        
        return result


class BatchAnalyzer:
    """Manages batch analysis of multiple files"""
    
    def __init__(self, input_folder, output_dir="batch_analysis", duration=30, max_workers=4):
        self.input_folder = Path(input_folder)
        self.output_dir = Path(output_dir)
        self.duration = duration
        self.max_workers = max_workers
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.run_dir = self.output_dir / f"batch_run_{self.timestamp}"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        
        self.results = []
        self.stats = {
            'total_files': 0, 'processed': 0, 'failed': 0,
            'valid_executions': 0, 'crashed': 0,
            'risk_distribution': {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'MINIMAL': 0},
            'api_frequency': Counter(),
            'common_suspicious_patterns': Counter(),
            'network_activity_count': 0
        }
        
    def get_exe_files(self):
        """Get all .exe files in input folder"""
        files = list(self.input_folder.rglob("*.exe"))
        self.stats['total_files'] = len(files)
        return files
    
    def analyze_file(self, file_path):
        """Analyze single file (wrapper for thread pool)"""
        try:
            analyzer = SingleFileAnalyzer(file_path, self.run_dir, self.duration)
            result = analyzer.analyze()
            return {'success': True, 'result': result, 'file': str(file_path)}
        except Exception as e:
            return {'success': False, 'error': str(e), 'file': str(file_path)}
    
    def run_batch(self):
        """Execute batch analysis"""
        exe_files = self.get_exe_files()
        print(f"[*] Found {len(exe_files)} .exe files in {self.input_folder}")
        print(f"[*] Output directory: {self.run_dir}")
        print(f"[*] Analysis duration per file: {self.duration}s")
        print(f"[*] Max parallel workers: {self.max_workers}")
        print("=" * 70)
        
        # Process files with thread pool
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self.analyze_file, f): f for f in exe_files}
            
            for i, future in enumerate(as_completed(futures)):
                file_path = futures[future]
                print(f"[{i+1}/{len(exe_files)}] Processing: {file_path.name}")
                
                try:
                    data = future.result()
                    if data['success']:
                        self.results.append(data['result'])
                        self._update_stats(data['result'])
                        r = data['result']
                        print(f"    Valid PE: {r['execution']['valid_pe_execution']} | "
                              f"APIs: {r['summary']['total_api_calls']} | "
                              f"Risk: {r['risk']['level']} ({r['risk']['score']})")
                    else:
                        self.stats['failed'] += 1
                        print(f"    [!] Failed: {data['error']}")
                except Exception as e:
                    self.stats['failed'] += 1
                    print(f"    [!] Exception: {e}")
        
        self._generate_reports()
        
    def _update_stats(self, result):
        """Update aggregate statistics"""
        self.stats['processed'] += 1
        
        if result['execution']['valid_pe_execution']:
            self.stats['valid_executions'] += 1
        else:
            self.stats['crashed'] += 1
        
        risk_level = result['risk']['level']
        self.stats['risk_distribution'][risk_level] += 1
        
        if result['summary']['network_activity']:
            self.stats['network_activity_count'] += 1
        
        # Count API frequency
        for call in result.get('api_calls', []):
            self.stats['api_frequency'][call['api']] += 1
        
        # Count suspicious patterns
        for event in result.get('suspicious_events', []):
            self.stats['common_suspicious_patterns'][event['description']] += 1
    
    def _generate_reports(self):
        """Generate all report formats"""
        print("\\n[*] Generating reports...")
        
        # 1. JSON aggregate report
        self._generate_json_report()
        
        # 2. CSV summary
        self._generate_csv_report()
        
        # 3. HTML visual report
        self._generate_html_report()
        
        # 4. Text summary
        self._generate_text_summary()
        
        # 5. Visualizations (if matplotlib available)
        if MATPLOTLIB_AVAILABLE:
            self._generate_visualizations()
        
        print(f"[+] All reports saved to: {self.run_dir}")
    
    def _generate_json_report(self):
        """Generate master JSON report"""
        report = {
            'metadata': {
                'timestamp': self.timestamp,
                'input_folder': str(self.input_folder),
                'total_files': self.stats['total_files'],
                'processed': self.stats['processed'],
                'duration_per_file': self.duration
            },
            'statistics': self.stats,
            'results': self.results
        }
        
        with open(self.run_dir / "master_report.json", 'w') as f:
            json.dump(report, f, indent=2, default=str)
    
    def _generate_csv_report(self):
        """Generate CSV summary"""
        csv_path = self.run_dir / "summary.csv"
        with open(csv_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['Filename', 'Valid_PE_Execution', 'API_Calls', 'Unique_APIs', 
                           'Risk_Level', 'Risk_Score', 'Suspicious_Events', 'High_Severity',
                           'Medium_Severity', 'Network_Activity', 'Memory_Dumps', 'Errors'])
            
            for r in self.results:
                writer.writerow([
                    r['target']['name'],
                    r['execution']['valid_pe_execution'],
                    r['summary']['total_api_calls'],
                    r['summary']['unique_apis'],
                    r['risk']['level'],
                    r['risk']['score'],
                    r['summary']['suspicious_events'],
                    r['summary']['high_severity'],
                    r['summary']['medium_severity'],
                    r['summary']['network_activity'],
                    r['summary']['memory_dumps'],
                    ';'.join(r['execution']['errors']) if r['execution']['errors'] else 'None'
                ])
    
    def _generate_html_report(self):
        """Generate interactive HTML report"""
        
        # Calculate percentages
        valid_rate = (self.stats['valid_executions'] / self.stats['total_files'] * 100) if self.stats['total_files'] > 0 else 0
        crash_rate = (self.stats['crashed'] / self.stats['total_files'] * 100) if self.stats['total_files'] > 0 else 0
        
        # Top APIs
        top_apis = self.stats['api_frequency'].most_common(10)
        top_apis_html = "\\n".join([f"<tr><td>{api}</td><td>{count}</td></tr>" for api, count in top_apis])
        
        # Top suspicious patterns
        top_suspicious = self.stats['common_suspicious_patterns'].most_common(10)
        top_susp_html = "\\n".join([f"<tr><td>{pattern}</td><td>{count}</td></tr>" for pattern, count in top_suspicious])
        
        # Risk distribution data for chart
        risk_data = self.stats['risk_distribution']
        
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>EvoGAN-GP v2.0 Batch Analysis Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
        .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 10px; margin-bottom: 30px; }}
        .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 20px; margin-bottom: 30px; }}
        .stat-card {{ background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        .stat-value {{ font-size: 2em; font-weight: bold; color: #667eea; }}
        .stat-label {{ color: #666; margin-top: 5px; }}
        .section {{ background: white; padding: 25px; border-radius: 8px; margin-bottom: 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        .risk-high {{ color: #e74c3c; font-weight: bold; }}
        .risk-medium {{ color: #f39c12; font-weight: bold; }}
        .risk-low {{ color: #f1c40f; font-weight: bold; }}
        .risk-minimal {{ color: #27ae60; font-weight: bold; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 15px; }}
        th, td {{ text-align: left; padding: 12px; border-bottom: 1px solid #ddd; }}
        th {{ background: #667eea; color: white; }}
        tr:hover {{ background: #f5f5f5; }}
        .progress-bar {{ width: 100%; height: 20px; background: #ecf0f1; border-radius: 10px; overflow: hidden; }}
        .progress-fill {{ height: 100%; background: #27ae60; transition: width 0.3s; }}
        .chart-container {{ width: 100%; height: 300px; margin: 20px 0; }}
    </style>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
</head>
<body>
    <div class="header">
        <h1>EvoGAN-GP v2.0 Batch Dynamic Analysis Report</h1>
        <p>Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
        <p>Input: {self.input_folder}</p>
    </div>
    
    <div class="stats-grid">
        <div class="stat-card">
            <div class="stat-value">{self.stats['total_files']}</div>
            <div class="stat-label">Total Files</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">{valid_rate:.1f}%</div>
            <div class="stat-label">Valid PE Execution Rate</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">{crash_rate:.1f}%</div>
            <div class="stat-label">Crash Rate</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">{self.stats['network_activity_count']}</div>
            <div class="stat-label">Files with Network Activity</div>
        </div>
    </div>
    
    <div class="section">
        <h2>Risk Distribution</h2>
        <div style="display: flex; gap: 20px; flex-wrap: wrap;">
            <div style="flex: 1; min-width: 200px;">
                <p><span class="risk-high">HIGH:</span> {risk_data['HIGH']} files</p>
                <p><span class="risk-medium">MEDIUM:</span> {risk_data['MEDIUM']} files</p>
                <p><span class="risk-low">LOW:</span> {risk_data['LOW']} files</p>
                <p><span class="risk-minimal">MINIMAL:</span> {risk_data['MINIMAL']} files</p>
            </div>
            <div style="flex: 2; min-width: 300px;">
                <canvas id="riskChart"></canvas>
            </div>
        </div>
    </div>
    
    <div class="section">
        <h2>Top API Calls</h2>
        <table>
            <tr><th>API Function</th><th>Frequency</th></tr>
            {top_apis_html}
        </table>
    </div>
    
    <div class="section">
        <h2>Suspicious Behavior Patterns</h2>
        <table>
            <tr><th>Pattern</th><th>Occurrences</th></tr>
            {top_susp_html}
        </table>
    </div>
    
    <div class="section">
        <h2>Detailed Results</h2>
        <table>
            <tr>
                <th>Filename</th>
                <th>Valid Execution</th>
                <th>API Calls</th>
                <th>Risk Level</th>
                <th>Network</th>
                <th>Suspicious Events</th>
            </tr>
"""
        
        # Add detailed rows
        for r in self.results:
            risk_class = f"risk-{r['risk']['level'].lower()}"
            html_content += f"""
            <tr>
                <td>{r['target']['name']}</td>
                <td>{'Yes' if r['execution']['valid_pe_execution'] else 'No'}</td>
                <td>{r['summary']['total_api_calls']}</td>
                <td class="{risk_class}">{r['risk']['level']}</td>
                <td>{'Yes' if r['summary']['network_activity'] else 'No'}</td>
                <td>{r['summary']['suspicious_events']}</td>
            </tr>
"""
        
        html_content += f"""
        </table>
    </div>
    
    <script>
        const ctx = document.getElementById('riskChart').getContext('2d');
        new Chart(ctx, {{
            type: 'doughnut',
            data: {{
                labels: ['HIGH', 'MEDIUM', 'LOW', 'MINIMAL'],
                datasets: [{{
                    data: [{risk_data['HIGH']}, {risk_data['MEDIUM']}, {risk_data['LOW']}, {risk_data['MINIMAL']}],
                    backgroundColor: ['#e74c3c', '#f39c12', '#f1c40f', '#27ae60']
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false
            }}
        }});
    </script>
</body>
</html>
"""
        
        with open(self.run_dir / "report.html", 'w', encoding='utf-8') as f:
            f.write(html_content)
    
    def _generate_text_summary(self):
        """Generate text summary report"""
        lines = []
        lines.append("=" * 70)
        lines.append("EvoGAN-GP v2.0 BATCH DYNAMIC ANALYSIS SUMMARY")
        lines.append("=" * 70)
        lines.append(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"Input Folder: {self.input_folder}")
        lines.append(f"Output Directory: {self.run_dir}")
        lines.append("")
        lines.append("STATISTICS")
        lines.append("-" * 70)
        lines.append(f"Total Files Found:      {self.stats['total_files']}")
        lines.append(f"Successfully Processed: {self.stats['processed']}")
        lines.append(f"Failed:                 {self.stats['failed']}")
        lines.append(f"Valid PE Executions:    {self.stats['valid_executions']} ({self.stats['valid_executions']/self.stats['total_files']*100:.1f}%)")
        lines.append(f"Crashed/No Execution:   {self.stats['crashed']} ({self.stats['crashed']/self.stats['total_files']*100:.1f}%)")
        lines.append(f"Network Activity:       {self.stats['network_activity_count']} files")
        lines.append("")
        lines.append("RISK DISTRIBUTION")
        lines.append("-" * 70)
        for level, count in self.stats['risk_distribution'].items():
            pct = count / self.stats['total_files'] * 100 if self.stats['total_files'] > 0 else 0
            lines.append(f"  {level:8}: {count:3} files ({pct:5.1f}%)")
        lines.append("")
        lines.append("TOP API CALLS")
        lines.append("-" * 70)
        for api, count in self.stats['api_frequency'].most_common(10):
            lines.append(f"  {api:40} {count:5}")
        lines.append("")
        lines.append("TOP SUSPICIOUS PATTERNS")
        lines.append("-" * 70)
        for pattern, count in self.stats['common_suspicious_patterns'].most_common(10):
            lines.append(f"  {pattern:50} {count:5}")
        lines.append("")
        lines.append("HIGH RISK FILES")
        lines.append("-" * 70)
        high_risk_files = [r for r in self.results if r['risk']['level'] == 'HIGH']
        if high_risk_files:
            for r in high_risk_files[:10]:
                lines.append(f"  {r['target']['name']}")
                for event in r['suspicious_events'][:3]:
                    lines.append(f"    - {event['description']}")
        else:
            lines.append("  None")
        lines.append("")
        lines.append("=" * 70)
        
        summary_text = "\\n".join(lines)
        with open(self.run_dir / "summary.txt", 'w') as f:
            f.write(summary_text)
        print(summary_text)
    
    def _generate_visualizations(self):
        """Generate matplotlib visualizations"""
        try:
            plt.style.use('seaborn-v0_8-darkgrid')
        except:
            pass
        
        fig, axes = plt.subplots(2, 2, figsize=(14, 10))
        fig.suptitle('EvoGAN-GP v2.0 Batch Analysis Results', fontsize=16, fontweight='bold')
        
        # 1. Risk Distribution Pie Chart
        ax1 = axes[0, 0]
        risk_data = self.stats['risk_distribution']
        colors = ['#e74c3c', '#f39c12', '#f1c40f', '#27ae60']
        ax1.pie(risk_data.values(), labels=risk_data.keys(), autopct='%1.1f%%', colors=colors)
        ax1.set_title('Risk Level Distribution')
        
        # 2. Execution Success Bar Chart
        ax2 = axes[0, 1]
        categories = ['Valid Execution', 'Crashed/Failed', 'Failed to Process']
        values = [self.stats['valid_executions'], self.stats['crashed'], self.stats['failed']]
        bars = ax2.bar(categories, values, color=['#27ae60', '#e74c3c', '#95a5a6'])
        ax2.set_title('Execution Results')
        ax2.set_ylabel('File Count')
        for bar, val in zip(bars, values):
            ax2.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.5, str(val), 
                    ha='center', va='bottom')
        
        # 3. Top APIs Horizontal Bar
        ax3 = axes[1, 0]
        top_apis = self.stats['api_frequency'].most_common(10)
        if top_apis:
            apis, counts = zip(*top_apis)
            ax3.barh(range(len(apis)), counts, color='#3498db')
            ax3.set_yticks(range(len(apis)))
            ax3.set_yticklabels(apis)
            ax3.set_xlabel('Call Count')
            ax3.set_title('Top 10 API Calls')
            ax3.invert_yaxis()
        
        # 4. API Call Distribution Histogram
        ax4 = axes[1, 1]
        api_call_counts = [r['summary']['total_api_calls'] for r in self.results]
        if api_call_counts:
            ax4.hist(api_call_counts, bins=20, color='#9b59b6', edgecolor='black')
            ax4.set_xlabel('API Calls per File')
            ax4.set_ylabel('File Count')
            ax4.set_title('API Call Distribution')
            ax4.axvline(sum(api_call_counts)/len(api_call_counts), color='red', linestyle='--', 
                       label=f'Mean: {sum(api_call_counts)/len(api_call_counts):.1f}')
            ax4.legend()
        
        plt.tight_layout()
        plt.savefig(self.run_dir / "visualization.png", dpi=150, bbox_inches='tight')
        plt.close()


def main():
    parser = argparse.ArgumentParser(
        description="EvoGAN-GP v2.0 Batch Dynamic Analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python evo_dynamic_batch.py C:\\Samples\\Generated
  python evo_dynamic_batch.py ./malware_samples -d 60 -o ./results
  python evo_dynamic_batch.py C:\\Test -j 8 --duration 45
        """
    )
    
    parser.add_argument("input_folder", help="Folder containing .exe files to analyze")
    parser.add_argument("-o", "--output", default="batch_analysis", help="Output directory")
    parser.add_argument("-d", "--duration", type=int, default=30, help="Seconds per file")
    parser.add_argument("-j", "--jobs", type=int, default=4, help="Parallel workers")
    parser.add_argument("--no-html", action="store_true", help="Skip HTML report")
    parser.add_argument("--no-plots", action="store_true", help="Skip matplotlib plots")
    
    args = parser.parse_args()
    
    if not os.path.isdir(args.input_folder):
        print(f"[!] Input folder not found: {args.input_folder}")
        sys.exit(1)
    
    # Check Frida is available
    try:
        frida.get_local_device()
    except Exception as e:
        print(f"[!] Frida error: {e}")
        print("[!] Make sure frida-server is running (for remote) or frida is installed")
        sys.exit(1)
    
    analyzer = BatchAnalyzer(args.input_folder, args.output, args.duration, args.jobs)
    analyzer.run_batch()
    
    print(f"\\n[+] Analysis complete. Reports saved to: {analyzer.run_dir}")
    print(f"[+] Key files:")
    print(f"    - summary.txt (Text summary)")
    print(f"    - report.html (Interactive HTML)")
    print(f"    - summary.csv (Spreadsheet data)")
    print(f"    - master_report.json (Full JSON data)")
    if MATPLOTLIB_AVAILABLE and not args.no_plots:
        print(f"    - visualization.png (Charts)")


if __name__ == "__main__":
    main()