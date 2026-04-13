#!/bin/bash
# ThreatPulse Simulator Runner

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "╔════════════════════════════════════════════════════════╗"
echo "║       ThreatPulse Data Simulator                       ║"
echo "╠════════════════════════════════════════════════════════╣"
echo "║                                                        ║"
echo "║  1. Normal Traffic Simulation                          ║"
echo "║  2. Attack Scenario Simulation                         ║"
echo "║  3. Interactive Menu                                   ║"
echo "║  4. Run Both (Background)                              ║"
echo "║  0. Exit                                               ║"
echo "║                                                        ║"
echo "╚════════════════════════════════════════════════════════╝"

read -p "Select option: " option

case $option in
    1)
        echo ""
        read -p "Enter simulation rate (default: 1.0): " rate
        rate=${rate:-1.0}
        read -p "Enter API URL (default: http://localhost): " url
        url=${url:-http://localhost}
        
        echo ""
        echo "Starting normal traffic simulation at ${rate}x speed..."
        echo "Target: ${url}"
        echo ""
        
        cd "$SCRIPT_DIR"
        python3 data_generator.py --rate "$rate" --url "$url"
        ;;
    2)
        echo ""
        echo "Available attack scenarios:"
        echo "  - portscan   : Port scanning attack"
        echo "  - bruteforce : SSH brute force"
        echo "  - ddos       : DDoS attack"
        echo "  - exfil      : Data exfiltration"
        echo "  - c2         : Malware C2 communication"
        echo ""
        read -p "Enter scenario name: " scenario
        read -p "Enter target IP (default: 10.0.1.50): " target
        target=${target:-10.0.1.50}
        read -p "Enter API URL (default: http://localhost): " url
        url=${url:-http://localhost}
        
        echo ""
        echo "Starting ${scenario} attack simulation..."
        
        cd "$SCRIPT_DIR"
        python3 attack_scenarios.py --scenario "$scenario" --target "$target" --url "$url"
        ;;
    3)
        echo ""
        cd "$SCRIPT_DIR"
        python3 attack_scenarios.py
        ;;
    4)
        echo ""
        read -p "Enter API URL (default: http://localhost): " url
        url=${url:-http://localhost}
        
        echo "Starting both simulators in background..."
        
        cd "$SCRIPT_DIR"
        python3 data_generator.py --rate 1.0 --url "$url" > /tmp/sim_normal.log 2>&1 &
        echo "Normal simulator PID: $!"
        
        sleep 2
        
        python3 attack_scenarios.py > /tmp/sim_attack.log 2>&1 &
        echo "Attack simulator PID: $!"
        
        echo ""
        echo "Simulators running in background."
        echo "Logs: /tmp/sim_normal.log, /tmp/sim_attack.log"
        echo ""
        echo "To stop: kill \$(pgrep -f data_generator.py) \$(pgrep -f attack_scenarios.py)"
        ;;
    0)
        echo "Exiting..."
        exit 0
        ;;
    *)
        echo "Invalid option"
        exit 1
        ;;
esac