#!/usr/bin/env python3
"""
Port Scanner - Scans target hosts for open ports and identifies services.
"""

import socket
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

COMMON_PORTS = {
    21: 'FTP',
    22: 'SSH',
    23: 'Telnet',
    25: 'SMTP',
    53: 'DNS',
    80: 'HTTP',
    110: 'POP3',
    143: 'IMAP',
    443: 'HTTPS',
    445: 'SMB',
    993: 'IMAPS',
    995: 'POP3S',
    3306: 'MySQL',
    3389: 'RDP',
    5432: 'PostgreSQL',
    5900: 'VNC',
    6379: 'Redis',
    8080: 'HTTP-Proxy',
    8443: 'HTTPS-Alt',
    27017: 'MongoDB'
}

def scan_port(host, port, timeout=1):
    """Scan a single port on a host."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except Exception:
        return False

def parse_port_range(port_spec):
    """Parse port specification like '80,443,8000-8100'."""
    ports = []
    parts = port_spec.split(',')
    for part in parts:
        part = part.strip()
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))

def scan_host(host, ports, threads=100, timeout=1):
    """Scan multiple ports on a host."""
    print(f"[*] Scanning {host} for {len(ports)} ports...")
    start_time = datetime.now()
    
    open_ports = []
    
    with ThreadPoolExecutor(max_workers=threads) as executor:
        future_to_port = {executor.submit(scan_port, host, port, timeout): port for port in ports}
        
        for future in as_completed(future_to_port):
            port = future_to_port[future]
            try:
                if future.result():
                    service = COMMON_PORTS.get(port, 'Unknown')
                    open_ports.append({'port': port, 'service': service})
                    print(f"    [+] Port {port}/tcp OPEN ({service})")
            except Exception as e:
                pass
    
    elapsed = (datetime.now() - start_time).total_seconds()
    return {
        'host': host,
        'scan_time': elapsed,
        'open_ports': open_ports,
        'total_open': len(open_ports)
    }

def main():
    parser = argparse.ArgumentParser(description='Scan target for open ports')
    parser.add_argument('target', help='Target IP or hostname')
    parser.add_argument('--ports', default='1-1000', help='Port range (default: 1-1000)')
    parser.add_argument('--threads', type=int, default=100, help='Number of threads')
    parser.add_argument('--timeout', type=float, default=1.0, help='Connection timeout')
    parser.add_argument('--common', action='store_true', help='Scan only common ports')
    args = parser.parse_args()
    
    if args.common:
        ports = list(COMMON_PORTS.keys())
    else:
        ports = parse_port_range(args.ports)
    
    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[!] Error: Could not resolve {args.target}")
        return
    
    print(f"[*] Target: {args.target} ({target_ip})")
    print(f"[*] Ports: {len(ports)}")
    
    result = scan_host(target_ip, ports, args.threads, args.timeout)
    
    print(f"\n[+] Scan complete in {result['scan_time']:.2f}s")
    print(f"    Total open ports: {result['total_open']}")
    
    if result['open_ports']:
        print("\n[+] Summary:")
        for p in result['open_ports']:
            print(f"    {p['port']}/tcp - {p['service']}")

if __name__ == '__main__':
    main()
