#!/usr/bin/env python3
"""
Vulnerability Scanner - Basic vulnerability scanner for web applications.
"""

import socket
import ssl
import requests
import argparse
import json
from datetime import datetime
from urllib.parse import urlparse

COMMON_VULNS = {
    'ssl_version': {
        'name': 'SSL Version Disclosure',
        'severity': 'medium',
        'check': lambda ctx: hasattr(ctx, 'version') and ctx.version in ['SSLv3', 'TLSv1', 'TLSv1.0', 'TLSv1.1']
    },
    'heartbleed': {
        'name': 'Heartbleed Vulnerability',
        'severity': 'high',
        'check': lambda ctx: False
    },
    'weak_cipher': {
        'name': 'Weak Cipher Suites',
        'severity': 'medium',
        'check': lambda ctx: True
    }
}

def check_ssl(target, port=443):
    """Check SSL/TLS configuration."""
    print(f"[*] Checking SSL/TLS configuration...")
    findings = []
    
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((target, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=target) as ssock:
                version = ssock.version()
                cipher = ssock.cipher()
                
                if version in ['SSLv3', 'TLSv1', 'TLSv1.0', 'TLSv1.1']:
                    findings.append({
                        'vuln': 'Outdated TLS Version',
                        'severity': 'high',
                        'detail': f'Using {version}'
                    })
                
                if cipher and 'RC4' in cipher[0]:
                    findings.append({
                        'vuln': 'Weak Cipher',
                        'severity': 'medium',
                        'detail': f'Cipher: {cipher[0]}'
                    })
                
    except Exception as e:
        findings.append({
            'vuln': 'SSL Error',
            'severity': 'info',
            'detail': str(e)
        })
    
    return findings

def check_http_headers(url):
    """Check for missing security headers."""
    print(f"[*] Checking HTTP security headers...")
    findings = []
    
    required_headers = {
        'Strict-Transport-Security': 'HSTS - Enforces HTTPS',
        'Content-Security-Policy': 'CSP - Prevents XSS',
        'X-Content-Type-Options': 'Prevents MIME sniffing',
        'X-Frame-Options': 'Prevents clickjacking',
        'X-XSS-Protection': 'XSS filter (legacy)',
        'Referrer-Policy': 'Controls referrer info'
    }
    
    try:
        response = requests.get(url, timeout=10, verify=False)
        headers = {k.lower(): v for k, v in response.headers.items()}
        
        missing = []
        for header, desc in required_headers.items():
            if header.lower() not in headers:
                missing.append(f"{header} ({desc})")
        
        if missing:
            findings.append({
                'vuln': 'Missing Security Headers',
                'severity': 'medium',
                'detail': f'Missing: {", ".join(missing)}'
            })
        
        if 'server' in headers:
            findings.append({
                'vuln': 'Server Banner Disclosure',
                'severity': 'low',
                'detail': f'Server: {headers["server"]}'
            })
            
    except Exception as e:
        findings.append({
            'vuln': 'HTTP Check Failed',
            'severity': 'info',
            'detail': str(e)
        })
    
    return findings

def check_common_vulns(url):
    """Check for common web vulnerabilities."""
    print(f"[*] Checking for common vulnerabilities...")
    findings = []
    
    vuln_tests = [
        {
            'name': 'SQL Injection Test',
            'severity': 'high',
            'payloads': ["'", "' OR '1'='1", "' UNION SELECT NULL--"]
        },
        {
            'name': 'XSS Test',
            'severity': 'high',
            'payloads': ['<script>alert(1)</script>', '<img src=x onerror=alert(1)>']
        },
        {
            'name': 'Path Traversal Test',
            'severity': 'high',
            'payloads': ['../etc/passwd', '..\\..\\windows\\system32\\config\\sam']
        }
    ]
    
    for test in vuln_tests:
        try:
            response = requests.get(url, timeout=5)
            error_patterns = ['sql syntax', 'mysql', 'postgresql', 'ORA-', 'syntax error']
            
            for payload in test['payloads']:
                test_url = f"{url}?test={payload}"
                resp = requests.get(test_url, timeout=5, verify=False)
                resp_text = resp.text.lower()
                
                if any(err in resp_text for err in error_patterns):
                    findings.append({
                        'vuln': test['name'],
                        'severity': test['severity'],
                        'detail': f'Possible {test["name"]} with payload: {payload}'
                    })
                    break
                    
        except Exception:
            pass
    
    return findings

def scan_target(target, checks=None):
    """Run vulnerability scan on target."""
    print(f"\n[*] Starting vulnerability scan on: {target}")
    
    if not target.startswith('http'):
        target = f'https://{target}'
    
    parsed = urlparse(target)
    hostname = parsed.hostname
    port = parsed.port or 443
    
    results = {
        'target': target,
        'timestamp': datetime.now().isoformat(),
        'findings': []
    }
    
    check_list = checks.split(',') if checks else ['ssl', 'headers', 'vulns']
    
    if 'ssl' in check_list:
        results['findings'].extend(check_ssl(hostname, port))
    
    if 'headers' in check_list:
        results['findings'].extend(check_http_headers(target))
    
    if 'vulns' in check_list:
        results['findings'].extend(check_common_vulns(target))
    
    print(f"\n[+] Scan complete!")
    print(f"    Total findings: {len(results['findings'])}")
    
    severity_counts = {'high': 0, 'medium': 0, 'low': 0, 'info': 0}
    for f in results['findings']:
        severity_counts[f['severity']] = severity_counts.get(f['severity'], 0) + 1
    
    for sev, count in severity_counts.items():
        if count > 0:
            print(f"    {sev.upper()}: {count}")
    
    if results['findings']:
        print("\n[+] Findings:")
        for f in results['findings']:
            print(f"    [{f['severity'].upper()}] {f['vuln']}")
            print(f"         {f['detail']}")
    
    return results

def main():
    parser = argparse.ArgumentParser(description='Basic vulnerability scanner')
    parser.add_argument('target', help='Target URL or hostname')
    parser.add_argument('--check', default='ssl,headers', help='Checks to run: ssl,headers,vulns')
    parser.add_argument('--output', '-o', help='Output JSON file')
    args = parser.parse_args()
    
    results = scan_target(args.target, args.check)
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n[+] Report saved to: {args.output}")

if __name__ == '__main__':
    main()
