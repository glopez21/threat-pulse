#!/usr/bin/env python3
"""
================================================================================
NETWORK DISCOVERY SCRIPT
================================================================================
Purpose: Learn network scanning and ARP fundamentals

CONCEPTS COVERED:
- ARP (Address Resolution Protocol)
- MAC address manipulation
- Network interface handling
- Concurrent scanning

DISCLAIMER: Only use on networks you own or have permission to scan!
================================================================================
"""

import subprocess
import re
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime


def get_network_info():
    """
    Get local network information using 'ip' command.
    
    ARP CONCEPT:
    - ARP maps IP addresses to MAC addresses
    - When a host wants to communicate, it broadcasts ARP request
    - Target responds with its MAC address
    - Results are cached in ARP table
    
    Returns:
        dict: Network info including interface, subnet, gateway
    """
    result = {
        'interface': 'eth0',
        'subnet': '192.168.1.0/24',
        'gateway': '192.168.1.1',
        'local_ip': '192.168.1.100'
    }
    
    try:
        # Run 'ip addr' to get interface info
        output = subprocess.run(['ip', 'addr', 'show'], capture_output=True, text=True)
        
        # Parse output for IP address
        # This is simplified - real parsing would be more complex
        match = re.search(r'inet (\d+\.\d+\.\d+\.\d+)', output.stdout)
        if match:
            result['local_ip'] = match.group(1)
            
            # Derive subnet from IP (assuming /24)
            ip_parts = result['local_ip'].split('.')
            result['subnet'] = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
            
    except Exception as e:
        print(f"[-] Error getting network info: {e}")
    
    return result


def scan_arp_table():
    """
    Scan local ARP table for already-discovered hosts.
    
    ARP TABLE:
    - Caches IP to MAC mappings
    - Populated by previous network activity
    - Can be viewed with 'arp -a' or 'ip neigh show'
    
    Returns:
        list: List of discovered hosts with IP and MAC
    """
    hosts = []
    
    try:
        # View ARP table using 'ip neigh show'
        output = subprocess.run(['ip', 'neigh', 'show'], capture_output=True, text=True)
        
        # Parse each line
        # Format: IP_ADDRESS STATE MAC_ADDRESS DEV DEVICE
        # States: REACHABLE, STALE, DELAY, FAILED, etc.
        for line in output.stdout.strip().split('\n'):
            if not line:
                continue
                
            parts = line.split()
            if len(parts) < 4:
                continue
                
            ip = parts[0]
            mac = None
            
            # Look for MAC address (lladdr)
            for i, part in enumerate(parts):
                if part == 'lladdr' and i + 1 < len(parts):
                    mac = parts[i + 1]
                    break
            
            # Only include reachable hosts
            if 'REACHABLE' in line or 'STALE' in line:
                hosts.append({
                    'ip': ip,
                    'mac': mac or 'unknown',
                    'state': 'online'
                })
                
    except Exception as e:
        print(f"[-] Error scanning ARP table: {e}")
    
    return hosts


def ping_host(host_ip, timeout=1):
    """
    Ping a single host to check if it's online.
    
    ICMP CONCEPT:
    - ICMP (Internet Control Message Protocol)
    - Ping uses ICMP Echo Request/Reply
    - Type 8 = Echo Request, Type 0 = Echo Reply
    - Many hosts/firewalls block ICMP
    
    Args:
        host_ip: IP address to ping
        timeout: Seconds to wait for reply
        
    Returns:
        bool: True if host responds, False otherwise
    """
    try:
        # -c 1: one packet, -W 1: 1 second timeout
        result = subprocess.run(
            ['ping', '-c', '1', '-W', str(timeout), host_ip],
            capture_output=True,
            text=True
        )
        
        # Return code 0 = success (host responded)
        return result.returncode == 0
        
    except Exception:
        return False


def scan_network(network_cidr, threads=50):
    """
    Scan entire network range concurrently.
    
    NETWORK SCANNING:
    - Ping sweep: Send ICMP to all addresses
    - TCP SYN scan: Send SYN packets (requires root)
    - TCP Connect: Complete 3-way handshake
    - This uses ICMP ping (simplest method)
    
    Args:
        network_cidr: Network in CIDR notation (e.g., '192.168.1.0/24')
        threads: Number of concurrent scans
        
    Returns:
        list: List of online hosts
    """
    print(f"[*] Scanning network: {network_cidr}")
    
    # Parse network
    try:
        network = ipaddress.ip_network(network_cidr, strict=False)
    except ValueError:
        print(f"[-] Invalid network: {network_cidr}")
        return []
    
    # Get all hosts (excluding network/broadcast)
    hosts_to_scan = [str(ip) for ip in network.hosts()]
    
    print(f"[*] Found {len(hosts_to_scan)} hosts to scan")
    
    online_hosts = []
    
    # Use thread pool for concurrent scanning
    with ThreadPoolExecutor(max_workers=threads) as executor:
        # Submit all ping tasks
        future_to_ip = {
            executor.submit(ping_host, ip): ip 
            for ip in hosts_to_scan
        }
        
        # Process results as they complete
        completed = 0
        for future in as_completed(future_to_ip):
            ip = future_to_ip[future]
            completed += 1
            
            try:
                if future.result():
                    online_hosts.append(ip)
                    print(f"    [+] Host online: {ip}")
            except Exception:
                pass
            
            # Progress indicator
            if completed % 10 == 0:
                print(f"    [*] Progress: {completed}/{len(hosts_to_scan)}")
    
    return online_hosts


def get_mac_vendor(mac_address):
    """
    Look up MAC address vendor (manufacturer).
    
    OUI (Organizationally Unique Identifier):
    - First 3 bytes of MAC address
    - Assigned to hardware manufacturers
    - Database maintained by IEEE
    
    Args:
        mac_address: MAC address (e.g., '00:11:22:33:44:55')
        
    Returns:
        str: Vendor name or 'Unknown'
    """
    # Common OUI prefixes (abbreviated list for demo)
    oui_database = {
        '00:11:22': 'Cisco',
        '00:1A:2B': 'Dell',
        '00:1C:42': 'Microsoft',
        '00:25:90': 'Intel',
        '00:50:56': 'VMware',
        '08:00:27': 'VirtualBox',
        'B8:27:EB': 'Raspberry Pi',
        'DC:A6:32': 'Raspberry Pi',
        '00:1B:44': 'Dell',
        '00:14:22': 'Dell',
    }
    
    # Normalize MAC (uppercase, colon-separated)
    mac = mac_address.upper().replace('-', ':')
    
    # Get OUI (first 3 octets)
    oui = ':'.join(mac.split(':')[:3])
    
    return oui_database.get(oui, 'Unknown')


def display_results(hosts):
    """
    Display scan results in formatted table.
    """
    print("\n" + "=" * 60)
    print("SCAN RESULTS")
    print("=" * 60)
    print(f"{'IP Address':<20} {'MAC Address':<20} {'Vendor':<20}")
    print("-" * 60)
    
    for host in hosts:
        mac = host.get('mac', 'N/A')
        vendor = get_mac_vendor(mac) if mac != 'N/A' else 'N/A'
        
        print(f"{host['ip']:<20} {mac:<20} {vendor:<20}")
    
    print("-" * 60)
    print(f"Total hosts found: {len(hosts)}")
    print("=" * 60)


def main():
    """
    Main function - demonstrates network scanning concepts.
    """
    print("=" * 60)
    print("Network Discovery Tool")
    print("Educational Purpose Only - Use on authorized networks!")
    print("=" * 60)
    
    # Get network configuration
    print("\n[*] Gathering network information...")
    net_info = get_network_info()
    
    print(f"    Interface: {net_info['interface']}")
    print(f"    Local IP: {net_info['local_ip']}")
    print(f"    Subnet: {net_info['subnet']}")
    
    # Method 1: Quick ARP scan
    print("\n[*] Checking ARP cache...")
    arp_hosts = scan_arp_table()
    
    if arp_hosts:
        print(f"    [*] Found {len(arp_hosts)} hosts in ARP table")
    
    # Method 2: Full network scan
    print("\n[*] Performing network scan...")
    online_hosts = scan_network(net_info['subnet'], threads=50)
    
    # Combine results
    all_hosts = []
    for ip in online_hosts:
        all_hosts.append({
            'ip': ip,
            'mac': 'unknown',  # Would need ARP to get MAC
            'state': 'online'
        })
    
    # Add ARP-discovered hosts
    all_hosts.extend(arp_hosts)
    
    # Remove duplicates
    seen = set()
    unique_hosts = []
    for host in all_hosts:
        if host['ip'] not in seen:
            seen.add(host['ip'])
            unique_hosts.append(host)
    
    # Display results
    display_results(unique_hosts)


if __name__ == '__main__':
    main()
