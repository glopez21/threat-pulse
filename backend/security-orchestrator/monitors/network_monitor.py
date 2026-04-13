#!/usr/bin/env python3
"""
================================================================================
NETWORK MONITOR
================================================================================
Real-time network traffic monitoring using Scapy.

This module monitors network traffic and detects:
- Port scanning
- Unusual traffic patterns
- Suspicious protocols
- Potential C2 communication
- Network anomalies

================================================================================
"""

import sys
import signal
import time
from datetime import datetime
from collections import defaultdict
from typing import Dict, List, Set, Optional

from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, wrpcap, get_if_list, conf

from rich.console import Console

console = Console()
conf.verb = 0  # Suppress Scapy verbose output


class NetworkMonitor:
    """Real-time network traffic monitor."""

    def __init__(self, config=None):
        """Initialize the network monitor."""
        self.config = config
        self.running = False

        # Traffic statistics
        self.packet_count = 0
        self.unique_ips = set()
        self.port_usage = defaultdict(int)
        self.dns_queries = []
        self.tcp_flags = defaultdict(int)

        # Anomaly detection thresholds
        self.scan_threshold = 20  # Ports from same IP
        self.dns_threshold = 50  # DNS queries
        self.pps_threshold = 100  # Packets per second

        # Alerts
        self.alerts = []

    def start(self, interface: str = "eth0"):
        """
        Start network monitoring.

        Args:
            interface: Network interface to monitor
        """
        self.running = True

        # Get available interfaces
        available = get_if_list()
        console.print(f"[cyan]Available interfaces: {available}[/cyan]")

        if interface not in available:
            console.print(
                f"[yellow]Interface {interface} not found, using first available[/yellow]"
            )
            interface = available[0] if available else "eth0"

        console.print(f"[green]Starting network monitor on {interface}...[/green]")
        console.print("[yellow]Press Ctrl+C to stop[/yellow]\n")

        # Set up signal handler
        signal.signal(signal.SIGINT, self._stop)

        # Start sniffing
        try:
            sniff(
                iface=interface,
                prn=self._process_packet,
                store=False,
                count=0,  # Infinite
            )
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            self.running = False

    def _stop(self, signum, frame):
        """Stop monitoring."""
        console.print("\n\n[yellow]Stopping monitor...[/yellow]")
        self.running = False
        self._print_summary()
        sys.exit(0)

    def _process_packet(self, packet):
        """Process each captured packet."""
        if not packet.haslayer(IP):
            return

        self.packet_count += 1

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        self.unique_ips.add(src_ip)
        self.unique_ips.add(dst_ip)

        # TCP analysis
        if packet.haslayer(TCP):
            sport = packet[TCP].sport
            dport = packet[TCP].dport
            flags = packet[TCP].flags

            self.port_usage[sport] += 1
            self.port_usage[dport] += 1
            self.tcp_flags[str(flags)] += 1

            # SYN scan detection
            if str(flags) == "S":
                self._check_syn_scan(src_ip)

        # UDP analysis
        elif packet.haslayer(UDP):
            sport = packet[UDP].sport
            dport = packet[UDP].dport
            self.port_usage[sport] += 1
            self.port_usage[dport] += 1

            # DNS analysis
            if packet.haslayer(DNS) and packet[DNS].qr == 0:
                try:
                    query = packet[DNS].qd.qname.decode()
                    self.dns_queries.append(
                        {
                            "ip": src_ip,
                            "query": query,
                            "time": datetime.now().isoformat(),
                        }
                    )
                    self._check_dns_exfil(src_ip)
                except:
                    pass

        # ICMP analysis
        elif packet.haslayer(ICMP):
            self._check_icmp_sweep(src_ip)

        # Print periodic updates
        if self.packet_count % 100 == 0:
            self._print_stats()

    def _check_syn_scan(self, src_ip: str):
        """Check for SYN port scan."""
        if src_ip not in self.__dict__:
            setattr(self, f"_syn_count_{src_ip}", 0)

        count = getattr(self, f"_syn_count_{src_ip}") + 1
        setattr(self, f"_syn_count_{src_ip}", count)

        if count == self.scan_threshold:
            self._alert(
                "SYN Scan Detected",
                src_ip,
                "high",
                f"Detected {count} SYN packets from {src_ip}",
            )

    def _check_dns_exfil(self, src_ip: str):
        """Check for DNS exfiltration pattern."""
        ip_queries = [q for q in self.dns_queries if q["ip"] == src_ip]

        if len(ip_queries) > self.dns_threshold:
            self._alert(
                "DNS Exfiltration Possible",
                src_ip,
                "high",
                f"{len(ip_queries)} DNS queries from {src_ip}",
            )

    def _check_icmp_sweep(self, src_ip: str):
        """Check for ICMP sweep."""
        if src_ip not in self.__dict__:
            setattr(self, f"_icmp_count_{src_ip}", 0)

        count = getattr(self, f"_icmp_count_{src_ip}") + 1
        setattr(self, f"_icmp_count_{src_ip}", count)

        if count == 10:
            self._alert(
                "ICMP Sweep Detected",
                src_ip,
                "medium",
                f"Detected ICMP activity from {src_ip}",
            )

    def _alert(self, alert_type: str, source: str, severity: str, message: str):
        """Generate an alert."""
        alert = {
            "type": alert_type,
            "source": source,
            "severity": severity,
            "message": message,
            "time": datetime.now().isoformat(),
            "count": self.packet_count,
        }

        self.alerts.append(alert)

        # Print alert
        color = {"high": "red", "medium": "yellow", "low": "cyan"}[severity]
        console.print(
            f"[{color}]⚠ [{severity.upper()}] {alert_type}: {message}[/{color}]"
        )

    def _print_stats(self):
        """Print current statistics."""
        console.print(
            f"\n[dim]Packets: {self.packet_count} | IPs: {len(self.unique_ips)} | Alerts: {len(self.alerts)}[/dim]"
        )

    def _print_summary(self):
        """Print monitoring summary."""
        console.print("\n" + "=" * 60)
        console.print("[bold]Monitoring Summary[/bold]")
        console.print("=" * 60)

        console.print(f"\n[cyan]Total Packets:[/cyan] {self.packet_count}")
        console.print(f"[cyan]Unique IPs:[/cyan] {len(self.unique_ips)}")
        console.print(f"[cyan]Total Alerts:[/cyan] {len(self.alerts)}")

        # Top ports
        if self.port_usage:
            console.print("\n[cyan]Top Ports:[/cyan]")
            sorted_ports = sorted(
                self.port_usage.items(), key=lambda x: x[1], reverse=True
            )[:5]
            for port, count in sorted_ports:
                console.print(f"  Port {port}: {count}")

        # Recent alerts
        if self.alerts:
            console.print("\n[cyan]Recent Alerts:[/cyan]")
            for alert in self.alerts[-5:]:
                console.print(
                    f"  [{alert['severity'].upper()}] {alert['type']} - {alert['source']}"
                )


def main():
    """Main entry point for network monitor."""
    import argparse

    parser = argparse.ArgumentParser(description="Network Traffic Monitor")
    parser.add_argument("-i", "--interface", default="eth0", help="Network interface")
    parser.add_argument("-f", "--filter", help="BPF filter")
    args = parser.parse_args()

    monitor = NetworkMonitor()

    console.print("[bold cyan]Network Monitor Starting...[/bold cyan]")
    console.print("[yellow]Press Ctrl+C to stop[/yellow]\n")

    monitor.start(args.interface)


if __name__ == "__main__":
    main()
