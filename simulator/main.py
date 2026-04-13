"""
Simulator entry point with CLI
"""

import asyncio
import sys
import os
import random
from data_generator import DataGenerator, Simulator, BASE_URL, get_endpoints
from attack_scenarios import AttackSimulator


def set_base_url(url: str):
    """Update BASE_URL andSERVICES"""
    import data_generator

    data_generator.BASE_URL = url
    data_generator.SERVICES = data_generator.get_endpoints()


def print_banner():
    print("""
╔══════════════════════════════════════════════════════════════╗
║                    ThreatPulse Simulator                      ║
║                    Data & Attack Generator                    ║
╠══════════════════════════════════════════════════════════════╣
║  Generate realistic security data for practice and testing  ║
╚══════════════════════════════════════════════════════════════╝
""")


def print_menu():
    print("""
┌─────────────────────────────────────────────────────────────┐
│ Main Menu                                                    │
├─────────────────────────────────────────────────────────────┤
│  1. Start Normal Traffic Generator                          │
│  2. Attack Scenario Simulation                              │
│  3. Continuous Mixed Mode (normal + random attacks)          │
│  4. Burst Mode (high-volume events)                         │
│  5. Configuration                                            │
│  0. Exit                                                     │
└─────────────────────────────────────────────────────────────┘
""")


async def run_mixed_mode(
    url: str,
    duration: int = 300,
    enable_attacks: bool = True,
    attack_frequency: str = "medium",
):
    """Run mixed mode: normal traffic with random attack injection"""
    print(f"\n🚀 Starting Mixed Mode for {duration} seconds...")
    print(f"Target: {url}")
    print(f"Attacks: {'Enabled' if enable_attacks else 'Disabled'} ({attack_frequency} frequency)")

    generator = DataGenerator(rate=2.0)
    generator.running = True
    simulator = Simulator(generator)
    attack_sim = AttackSimulator(generator)

    set_base_url(url)

    # Start normal generators
    tasks = [
        asyncio.create_task(simulator.run_log_generator()),
        asyncio.create_task(simulator.run_flow_generator()),
    ]

    # Random attack injection
    async def inject_attacks():
        scenarios = ["portscan", "bruteforce", "ddos", "exfil", "c2"]
        frequency_map = {"low": (60, 180), "medium": (30, 90), "high": (10, 30)}
        min_wait, max_wait = frequency_map.get(attack_frequency, (30, 90))

        while generator.running:
            await asyncio.sleep(random.randint(min_wait, max_wait))
            if random.random() < 0.3:  # 30% chance of attack
                scenario = random.choice(scenarios)
                print(f"\n💥 Injecting attack: {scenario}")
                await attack_sim.run_attack_scenario(scenario)

    if enable_attacks:
        tasks.append(asyncio.create_task(inject_attacks()))

    try:
        await asyncio.sleep(duration)
        generator.running = False
        print("\n✅ Mixed mode completed!")
    except KeyboardInterrupt:
        generator.running = False

    for task in tasks:
        task.cancel()

    print(f"📊 Stats: {simulator.stats}")


async def run_burst_mode(url: str, duration: int = 60):
    """Run burst mode: high-volume events"""
    print(f"\n🚀 Starting Burst Mode for {duration} seconds...")
    print("This will generate a high volume of events!")

    generator = DataGenerator(rate=10.0)  # 10x speed
    generator.running = True
    simulator = Simulator(generator)

    set_base_url(url)

    tasks = [
        asyncio.create_task(simulator.run_incident_generator()),
        asyncio.create_task(simulator.run_log_generator()),
        asyncio.create_task(simulator.run_flow_generator()),
    ]

    try:
        await asyncio.sleep(duration)
        generator.running = False
        print("\n✅ Burst mode completed!")
    except KeyboardInterrupt:
        generator.running = False

    for task in tasks:
        task.cancel()

    print(f"📊 Stats: {simulator.stats}")


def get_config():
    """Get configuration from user"""
    config = {
        "url": "http://localhost",
        "rate": 1.0,
        "seed": None,
    }

    print("\n📋 Current Configuration:")
    print(f"  API URL: {config['url']}")
    print(f"  Rate: {config['rate']}x")
    print(f"  Seed: {config['seed'] or 'Random'}")

    change = input("\nChange configuration? (y/n): ").strip().lower()
    if change == "y":
        url = input("Enter API URL (press Enter to keep current): ").strip()
        if url:
            config["url"] = url

        rate = input("Enter rate multiplier (press Enter to keep current): ").strip()
        if rate:
            try:
                config["rate"] = float(rate)
            except ValueError:
                print("Invalid rate, using default")

        seed = input("Enter random seed for reproducibility (press Enter for random): ").strip()
        if seed:
            try:
                config["seed"] = int(seed)
            except ValueError:
                print("Invalid seed, using random")

    return config


async def run_non_interactive():
    """Run simulator in non-interactive mode using environment variables"""
    api_url = os.environ.get("API_URL", "http://traefik")
    simulation_rate = float(os.environ.get("SIMULATION_RATE", "1.0"))
    enable_attacks = os.environ.get("ENABLE_ATTACKS", "true").lower() == "true"
    attack_frequency = os.environ.get("ATTACK_FREQUENCY", "medium")

    # Default to running indefinitely in Docker mode
    duration = 0  # 0 means run forever

    print_banner()
    print("\n🔧 Non-Interactive Mode (Docker)")
    print(f"  API URL: {api_url}")
    print(f"  Rate: {simulation_rate}x")
    print(
        f"  Attacks: {'Enabled' if enable_attacks else 'Disabled'} ({attack_frequency} frequency)"
    )
    print("\n🚀 Starting continuous data generation...")
    print("Press Ctrl+C to stop\n")

    set_base_url(api_url)

    generator = DataGenerator(rate=simulation_rate)
    generator.running = True
    simulator = Simulator(generator)
    attack_sim = AttackSimulator(generator)

    # Start all generators
    tasks = [
        asyncio.create_task(simulator.run_log_generator()),
        asyncio.create_task(simulator.run_flow_generator()),
        asyncio.create_task(simulator.run_incident_generator()),
    ]

    # Attack injection
    async def inject_attacks():
        if not enable_attacks:
            return
        scenarios = ["portscan", "bruteforce", "ddos", "exfil", "c2"]
        frequency_map = {"low": (60, 180), "medium": (30, 90), "high": (10, 30)}
        min_wait, max_wait = frequency_map.get(attack_frequency, (30, 90))

        while generator.running:
            await asyncio.sleep(random.randint(min_wait, max_wait))
            if random.random() < 0.3:  # 30% chance of attack
                scenario = random.choice(scenarios)
                print(f"\n💥 Injecting attack: {scenario}")
                try:
                    await attack_sim.run_attack_scenario(scenario)
                except Exception as e:
                    print(f"⚠️ Attack failed: {e}")

    if enable_attacks:
        tasks.append(asyncio.create_task(inject_attacks()))

    try:
        # Run forever until KeyboardInterrupt
        while generator.running:
            await asyncio.sleep(3600)  # Check every hour
    except KeyboardInterrupt:
        print("\n\n⏹️ Stopping simulator...")
        generator.running = False
        for task in tasks:
            task.cancel()
        print("✅ Simulator stopped")


async def main():
    # Check if running in non-interactive mode (Docker)
    if os.environ.get("API_URL") and not sys.stdin.isatty():
        await run_non_interactive()
        return

    print_banner()

    config = get_config()

    set_base_url(config["url"])

    while True:
        print_menu()
        choice = input("Select option: ").strip()

        if choice == "1":
            print(f"\n🚀 Starting Normal Traffic Generator...")
            print(f"Rate: {config['rate']}x | Seed: {config['seed'] or 'Random'}")

            generator = DataGenerator(rate=config["rate"], seed=config["seed"])
            simulator = Simulator(generator)

            try:
                await simulator.start()
            except KeyboardInterrupt:
                await simulator.stop()

        elif choice == "2":
            print("\n🎯 Attack Scenarios:")
            print("  1. Port Scan")
            print("  2. SSH Brute Force")
            print("  3. DDoS Attack")
            print("  4. Data Exfiltration")
            print("  5. Malware C2")
            print("  6. Run All Sequentially")

            scenario_choice = input("\nSelect scenario (1-6): ").strip()

            scenario_map = {
                "1": "portscan",
                "2": "bruteforce",
                "3": "ddos",
                "4": "exfil",
                "5": "c2",
            }

            generator = DataGenerator(rate=config["rate"])
            attack_sim = AttackSimulator(generator)

            set_base_url(config["url"])

            if scenario_choice == "6":
                print("\n🔄 Running all scenarios...")
                for scenario in scenario_map.values():
                    await attack_sim.run_attack_scenario(scenario)
                    await asyncio.sleep(2)
            elif scenario_choice in scenario_map:
                await attack_sim.run_attack_scenario(scenario_map[scenario_choice])
            else:
                print("Invalid choice")

        elif choice == "3":
            duration = input("Enter duration in seconds (default 300): ").strip()
            duration = int(duration) if duration else 300
            await run_mixed_mode(config["url"], duration)

        elif choice == "4":
            duration = input("Enter duration in seconds (default 60): ").strip()
            duration = int(duration) if duration else 60
            await run_burst_mode(config["url"], duration)

        elif choice == "5":
            config = get_config()

        elif choice == "0":
            print("\n👋 Goodbye!")
            sys.exit(0)

        else:
            print("Invalid option, please try again")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n\n👋 Simulator stopped. Goodbye!")
