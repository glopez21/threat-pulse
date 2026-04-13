#!/usr/bin/env python3
"""
Threat Detector - Real-time threat detection from log files.
"""

import re
import sys
import time
import signal
import argparse
from datetime import datetime
from collections import deque
import os

THREAT_PATTERNS = [
    {
        'name': 'SQL Injection',
        'pattern': r"(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|')",
        'severity': 'high',
        'threshold': 3,
        'timeframe': 60
    },
    {
        'name': 'XSS Attempt',
        'pattern': r"(<script|javascript:|onerror\w*=)",
        'severity': 'high',
        'threshold': 2,
        'timeframe': 60
    },
    {
        'name': 'Brute Force',
        'pattern': r"(failed|invalid|incorrect).*(password|login|auth)",
        'severity': 'high',
        'threshold': 5,
        'timeframe': 120
    },
    {
        'name': 'Port Scan',
        'pattern': r"(port\s+\d+|scanning|probe)",
        'severity': 'medium',
        'threshold': 10,
        'timeframe': 60
    },
    {
        'name': 'Path Traversal',
        'pattern': r"(\.\./|\.\.\\|%2e%2e)",
        'severity': 'high',
        'threshold': 3,
        'timeframe': 60
    },
    {
        'name': 'Suspicious IP',
        'pattern': r"(10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)",
        'severity': 'info',
        'threshold': 0,
        'timeframe': 0
    }
]

class ThreatDetector:
    def __init__(self):
        self.running = True
        self.alert_history = deque(maxlen=1000)
        self.threat_counts = {}
        
    def signal_handler(self, sig, frame):
        print("\n[!] Stopping threat detector...")
        self.running = False
        
    def detect_threat(self, line):
        """Detect threats in a log line."""
        threats = []
        for threat in THREAT_PATTERNS:
            if re.search(threat['pattern'], line, re.IGNORECASE):
                threats.append(threat)
        return threats
    
    def check_threshold(self, threat_name):
        """Check if threat has exceeded threshold."""
        if threat_name not in self.threat_counts:
            return False
        return self.threat_counts[threat_name] >= 1
    
    def alert(self, threat, line, timestamp):
        """Generate an alert."""
        alert = {
            'timestamp': timestamp,
            'threat': threat['name'],
            'severity': threat['severity'],
            'message': line.strip()[:200]
        }
        self.alert_history.append(alert)
        
        severity_icons = {'high': '⚠️', 'medium': '⚡', 'low': 'ℹ️', 'info': '•'}
        icon = severity_icons.get(threat['severity'], '•')
        
        print(f"\n{icon} [{threat['severity'].upper()}] {threat['name']}")
        print(f"    Time: {timestamp}")
        print(f"    Line: {line.strip()[:100]}")
    
    def monitor_file(self, filepath, watch=False):
        """Monitor a log file for threats."""
        print(f"[*] Starting threat detection on: {filepath}")
        print(f"[*] Watch mode: {watch}")
        print(f"[*] Press Ctrl+C to stop\n")
        
        signal.signal(signal.SIGINT, self.signal_handler)
        
        try:
            if watch:
                self._watch_file(filepath)
            else:
                self._scan_file(filepath)
        except FileNotFoundError:
            print(f"[!] Error: File not found: {filepath}")
        except PermissionError:
            print(f"[!] Error: Permission denied: {filepath}")
    
    def _scan_file(self, filepath):
        """Scan entire file once."""
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                threats = self.detect_threat(line)
                for threat in threats:
                    self.alert(threat, line, timestamp)
        
        print(f"\n[+] Scan complete. Total alerts: {len(self.alert_history)}")
    
    def _watch_file(self, filepath):
        """Watch file for new lines."""
        file_pos = 0
        
        if os.path.exists(filepath):
            file_pos = os.path.getsize(filepath)
        
        while self.running:
            try:
                if not os.path.exists(filepath):
                    time.sleep(1)
                    continue
                
                current_size = os.path.getsize(filepath)
                
                if current_size < file_pos:
                    file_pos = 0
                    
                if current_size > file_pos:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        f.seek(file_pos)
                        for line in f:
                            timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                            threats = self.detect_threat(line)
                            for threat in threats:
                                threat_key = f"{threat['name']}_{int(time.time()) // threat['timeframe']}"
                                self.threat_counts[threat_key] = self.threat_counts.get(threat_key, 0) + 1
                                
                                if self.threat_counts[threat_key] >= threat['threshold']:
                                    self.alert(threat, line, timestamp)
                        file_pos = f.tell()
                        
                time.sleep(1)
                
            except Exception as e:
                print(f"[!] Error: {e}")
                time.sleep(1)

def main():
    parser = argparse.ArgumentParser(description='Real-time threat detection from log files')
    parser.add_argument('--log', '-l', required=True, help='Path to log file')
    parser.add_argument('--watch', '-w', action='store_true', help='Watch file for new entries')
    args = parser.parse_args()
    
    detector = ThreatDetector()
    detector.monitor_file(args.log, args.watch)

if __name__ == '__main__':
    main()
