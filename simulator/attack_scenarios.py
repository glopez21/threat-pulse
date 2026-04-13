#!/usr/bin/env python3
"""
Quick start script for simulating various attack scenarios
"""

import asyncio
import random
from datetime import datetime
from data_generator import (
    DataGenerator,
    Simulator,
    ATTACK_TYPES,
    MALICIOUS_IPS,
    BASE_URL,
    get_endpoints,
)


class AttackSimulator:
    """Simulate specific attack scenarios"""

    def __init__(self, generator: DataGenerator):
        self.generator = generator
        self.simulator = Simulator(generator)

    async def simulate_port_scan(self, target_ip: str, scan_duration: int = 60):
        """Simulate a port scan attack"""
        print(f"\n Simulating port scan against {target_ip}...")
        for port in range(1, 1025):
            flow = {
                "timestamp": datetime.now().isoformat(),
                "source_ip": random.choice(MALICIOUS_IPS),
                "source_port": random.randint(1024, 65535),
                "destination_ip": target_ip,
                "destination_port": port,
                "protocol": "TCP",
                "bytes": random.randint(40, 100),
                "packets": 1,
                "duration": 0,
                "flags": ["SYN"],
                "is_anomalous": port % 100 == 0,
            }
            await self.simulator.send_event(
                f"{BASE_URL}/api/network/api/v1/flows", flow
            )
            await asyncio.sleep(0.1)

        # Generate incident
        incident = {
            "title": f"Port Scan Detected - {target_ip}",
            "description": f"Comprehensive port scan from multiple sources targeting {target_ip}",
            "severity": "medium",
            "status": "new",
            "source_ip": random.choice(MALICIOUS_IPS),
            "target_asset": target_ip,
        }
        await self.simulator.send_event(
            f"{BASE_URL}/api/incident/api/v1/incidents", incident
        )
        print(f"Port scan complete!")

    async def simulate_brute_force(self, target: str, attempts: int = 100):
        """Simulate SSH brute force attack"""
        print(f"\n Simulating SSH brute force against {target}...")
        attacker_ip = random.choice(MALICIOUS_IPS)

        users = [
            "root",
            "admin",
            "administrator",
            "user",
            "test",
            "guest",
            "oracle",
            "postgres",
        ]

        for i in range(attempts):
            log = {
                "timestamp": datetime.now().isoformat(),
                "source": "auth",
                "level": "warning",
                "message": f"Failed login for {random.choice(users)} from {attacker_ip}",
                "category": "authentication",
                "source_ip": attacker_ip,
                "user": random.choice(users),
                "success": False,
                "auth_method": "password",
            }
            await self.simulator.send_event(f"{BASE_URL}/api/siem/api/v1/logs", log)

            if i % 20 == 0:
                await asyncio.sleep(0.5)

        # Generate incident
        incident = {
            "title": f"Brute Force Attack - {attacker_ip}",
            "description": f"SSH brute force attack detected with {attempts} failed login attempts",
            "severity": "high",
            "status": "new",
            "source_ip": attacker_ip,
            "target_asset": target,
        }
        await self.simulator.send_event(
            f"{BASE_URL}/api/incident/api/v1/incidents", incident
        )
        print(f"Brute force simulation complete!")

    async def simulate_ddos(self, target: str, duration: int = 30):
        """Simulate DDoS attack"""
        print(f"\n Simulating DDoS attack against {target}...")

        attacker_ips = [
            fake.ipv4_public() for fake in [__import__("faker").Faker()]
        ] * 50

        start_time = datetime.now()
        while (datetime.now() - start_time).seconds < duration:
            for _ in range(random.randint(10, 50)):
                flow = {
                    "timestamp": datetime.now().isoformat(),
                    "source_ip": random.choice(attacker_ips),
                    "source_port": random.randint(1024, 65535),
                    "destination_ip": target,
                    "destination_port": random.choice([80, 443, 8080]),
                    "protocol": "TCP",
                    "bytes": random.randint(100, 1500),
                    "packets": random.randint(1, 10),
                    "duration": 0,
                    "flags": random.sample(["SYN", "ACK", "FIN"], random.randint(1, 2)),
                    "is_anomalous": True,
                }
                await self.simulator.send_event(
                    f"{BASE_URL}/api/network/api/v1/flows", flow
                )

            log = {
                "timestamp": datetime.now().isoformat(),
                "source": "ids",
                "level": "critical",
                "message": f"DDoS attack in progress - flood detected",
                "category": "intrusion",
                "source_ip": "multiple",
                "alert_type": "DDoS",
                "severity": "critical",
            }
            await self.simulator.send_event(f"{BASE_URL}/api/siem/api/v1/logs", log)
            await asyncio.sleep(1)

        # Generate incident
        incident = {
            "title": f"DDoS Attack - {target}",
            "description": f"Distributed denial of service attack targeting {target}",
            "severity": "critical",
            "status": "new",
            "source_ip": "distributed",
            "target_asset": target,
        }
        await self.simulator.send_event(
            f"{BASE_URL}/api/incident/api/v1/incidents", incident
        )
        print(f"DDoS simulation complete!")

    async def simulate_data_exfil(self, source: str, destination: str):
        """Simulate data exfiltration"""
        print(f"\n  Simulating data exfiltration from {source} to {destination}...")

        # Large outbound transfer
        for i in range(20):
            flow = {
                "timestamp": datetime.now().isoformat(),
                "source_ip": source,
                "source_port": random.randint(1024, 65535),
                "destination_ip": destination,
                "destination_port": 443,
                "protocol": "HTTPS",
                "bytes": random.randint(50000000, 200000000),  # 50-200MB
                "packets": random.randint(10000, 50000),
                "duration": random.randint(30, 120),
                "flags": ["ACK", "PSH"],
                "is_anomalous": True,
            }
            await self.simulator.send_event(
                f"{BASE_URL}/api/network/api/v1/flows", flow
            )

        # Alert
        log = {
            "timestamp": datetime.now().isoformat(),
            "source": "ids",
            "level": "critical",
            "message": f"Potential data exfiltration detected: Large outbound transfer to suspicious destination",
            "category": "data-theft",
            "source_ip": source,
            "destination_ip": destination,
            "bytes_transferred": "1.5GB",
        }
        await self.simulator.send_event(f"{BASE_URL}/api/siem/api/v1/logs", log)

        incident = {
            "title": f"Data Exfiltration Suspected",
            "description": f"Large data transfer from {source} to external IP {destination}",
            "severity": "critical",
            "status": "new",
            "source_ip": source,
            "target_asset": destination,
        }
        await self.simulator.send_event(
            f"{BASE_URL}/api/incident/api/v1/incidents", incident
        )
        print(f"Data exfiltration simulation complete!")

    async def simulate_malware_c2(self, infected_host: str):
        """Simulate malware C2 communication"""
        print(f"\n Simulating malware C2 communication from {infected_host}...")

        c2_servers = ["185.220.101.34", "192.42.116.22", "malicious-c2.net"]

        for _ in range(30):
            c2 = random.choice(c2_servers)

            # Beacon traffic
            flow = {
                "timestamp": datetime.now().isoformat(),
                "source_ip": infected_host,
                "source_port": random.randint(1024, 65535),
                "destination_ip": c2
                if c2[0].isdigit()
                else "93.184.216.34",  # IP or resolved# DNS query
                "destination_port": random.choice([80, 443, 53]),
                "protocol": "HTTPS",
                "bytes": random.randint(100, 500),
                "packets": random.randint(2, 5),
                "duration": 0,
                "flags": ["ACK"],
                "is_anomalous": False,
            }
            await self.simulator.send_event(
                f"{BASE_URL}/api/network/api/v1/flows", flow
            )

            await asyncio.sleep(random.uniform(2, 5))

        incident = {
            "title": f"Malware C2 Detected - {infected_host}",
            "description": f"Host communicating with known command and control servers",
            "severity": "critical",
            "status": "new",
            "source_ip": infected_host,
            "target_asset": ", ".join(c2_servers),
        }
        await self.simulator.send_event(
            f"{BASE_URL}/api/incident/api/v1/incidents", incident
        )
        print(f"Malware C2 simulation complete!")

    async def run_attack_scenario(self, scenario: str):
        """Run a specific attack scenario"""
        target = "10.0.1.50"  # Example internal server

        scenarios = {
            "portscan": lambda: self.simulate_port_scan(target),
            "bruteforce": lambda: self.simulate_brute_force(target, 50),
            "ddos": lambda: self.simulate_ddos("10.0.1.10", 15),
            "exfil": lambda: self.simulate_data_exfil("10.0.1.100", "185.220.101.34"),
            "c2": lambda: self.simulate_malware_c2("10.0.1.25"),
        }

        if scenario in scenarios:
            await scenarios[scenario]()
        else:
            print(f"Unknown scenario: {scenario}")
            print(f"Available scenarios: {', '.join(scenarios.keys())}")


async def main():
    import argparse

    parser = argparse.ArgumentParser(description="CyberSecOps Attack Simulator")
    parser.add_argument(
        "--scenario", "-s", type=str, help="Attack scenario to simulate"
    )
    parser.add_argument(
        "--target", "-t", type=str, default="10.0.1.50", help="Target IP"
    )
    parser.add_argument(
        "--url", type=str, default="http://localhost", help="Base API URL"
    )
    args = parser.parse_args()

    global BASE_URL
    BASE_URL = args.url

    generator = DataGenerator(rate=1.0)
    attack_sim = AttackSimulator(generator)

    if args.scenario:
        await attack_sim.run_attack_scenario(args.scenario)
    else:
        # Interactive mode
        print("\nAvailable Attack Scenarios:")
        print("1. Port Scan")
        print("2. SSH Brute Force")
        print("3. DDoS Attack")
        print("4. Data Exfiltration")
        print("5. Malware C2 Communication")
        print("6. Run All Scenarios")
        print("0. Exit")

        while True:
            choice = input("\nSelect scenario (0-6): ").strip()

            if choice == "0":
                break
            elif choice == "1":
                await attack_sim.simulate_port_scan(args.target)
            elif choice == "2":
                await attack_sim.simulate_brute_force(args.target)
            elif choice == "3":
                await attack_sim.simulate_ddos(args.target)
            elif choice == "4":
                await attack_sim.simulate_data_exfil(args.target, "185.220.101.34")
            elif choice == "5":
                await attack_sim.simulate_malware_c2(args.target)
            elif choice == "6":
                print("\n Running all scenarios...")
                await attack_sim.simulate_port_scan(args.target)
                await asyncio.sleep(2)
                await attack_sim.simulate_brute_force(args.target)
                await asyncio.sleep(2)
                await attack_sim.simulate_ddos(args.target)
                await attack_sim.simulate_malware_c2(args.target)
            else:
                print("Invalid choice")


if __name__ == "__main__":
    asyncio.run(main())
