#!/usr/bin/env python3
"""
Log Analyzer - Analyzes log files for suspicious patterns and security threats.
"""

import re
import sys
import json
import argparse
from collections import defaultdict
from datetime import datetime

THREAT_SIGNATURES = [
    {
        'name': 'SQL Injection',
        'pattern': r"(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|')",
        'severity': 'high',
        'description': 'Potential SQL injection attempt'
    },
    {
        'name': 'XSS Attempt',
        'pattern': r"(<script|javascript:|on\w+\s*=|<img|<svg)",
        'severity': 'high',
        'description': 'Cross-site scripting attempt'
    },
    {
        'name': 'Path Traversal',
        'pattern': r"(\.\./|\.\.\\|%2e%2e)",
        'severity': 'high',
        'description': 'Directory traversal attempt'
    },
    {
        'name': 'Command Injection',
        'pattern': r"(;|\||`|\$\(|&&|\|\|)",
        'severity': 'high',
        'description': 'Potential command injection'
    },
    {
        'name': 'Failed Authentication',
        'pattern': r"(failed|invalid|incorrect).*(password|login|authentication)",
        'severity': 'medium',
        'description': 'Failed login attempt'
    },
    {
        'name': 'Brute Force',
        'pattern': r"(multiple.*fail|brute.force|too.many.attempt)",
        'severity': 'high',
        'description': 'Possible brute force attack'
    },
    {
        'name': 'Port Scan',
        'pattern': r"(port.scan|scanning|probe)",
        'severity': 'medium',
        'description': 'Port scanning activity'
    },
    {
        'name': 'Suspicious File Access',
        'pattern': r"(\.env|\.git|\.conf|\.pem|\.key|\/etc\/passwd)",
        'severity': 'medium',
        'description': 'Access to sensitive file'
    },
    {
        'name': 'DDOS Pattern',
        'pattern': r"(flood|ddos|amplification|reflect)",
        'severity': 'high',
        'description': 'Potential DDoS attack'
    }
]

def analyze_line(line, line_num):
    """Analyze a single log line for threats."""
    threats_found = []
    for signature in THREAT_SIGNATURES:
        if re.search(signature['pattern'], line, re.IGNORECASE):
            threats_found.append({
                'line': line_num,
                'severity': signature['severity'],
                'name': signature['name'],
                'description': signature['description'],
                'matched_text': line.strip()[:200]
            })
    return threats_found

def analyze_log_file(filepath, output=None):
    """Analyze entire log file."""
    print(f"[*] Analyzing: {filepath}")
    
    stats = {
        'total_lines': 0,
        'threats_found': 0,
        'by_severity': defaultdict(int),
        'by_type': defaultdict(int),
        'threats': []
    }
    
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                stats['total_lines'] += 1
                threats = analyze_line(line, line_num)
                
                for threat in threats:
                    stats['threats_found'] += 1
                    stats['by_severity'][threat['severity']] += 1
                    stats['by_type'][threat['name']] += 1
                    stats['threats'].append(threat)
                    
    except FileNotFoundError:
        print(f"[!] Error: File not found: {filepath}")
        return None
    except PermissionError:
        print(f"[!] Error: Permission denied: {filepath}")
        return None
    
    stats['by_severity'] = dict(stats['by_severity'])
    stats['by_type'] = dict(stats['by_type'])
    
    print(f"\n[+] Analysis Complete!")
    print(f"    Total lines analyzed: {stats['total_lines']}")
    print(f"    Threats detected: {stats['threats_found']}")
    print(f"\n    By Severity:")
    for sev, count in stats['by_severity'].items():
        print(f"      {sev.upper()}: {count}")
    print(f"\n    By Type:")
    for name, count in stats['by_type'].items():
        print(f"      {name}: {count}")
    
    if output:
        with open(output, 'w') as f:
            json.dump(stats, f, indent=2)
        print(f"\n[+] Report saved to: {output}")
    
    return stats

def main():
    parser = argparse.ArgumentParser(description='Analyze log files for security threats')
    parser.add_argument('--file', '-f', required=True, help='Path to log file')
    parser.add_argument('--output', '-o', help='Output JSON report path')
    args = parser.parse_args()
    
    analyze_log_file(args.file, args.output)

if __name__ == '__main__':
    main()
