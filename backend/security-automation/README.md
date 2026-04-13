# Security Automation Scripts

A collection of Python scripts for automating common security operations.

## Scripts

### log_analyzer.py
Analyzes log files for suspicious patterns and potential security threats.

```bash
python log_analyzer.py --file /var/log/auth.log
python log_analyzer.py --file /var/log/nginx/access.log --output report.json
```

### port_scanner.py
Scans target hosts for open ports and identifies services.

```bash
python port_scanner.py 192.168.1.1
python port_scanner.py 192.168.1.1 --ports 1-1000
python port_scanner.py 192.168.1.1 --threads 50
```

### vuln_scanner.py
Basic vulnerability scanner that checks for common vulnerabilities.

```bash
python vuln_scanner.py example.com
python vuln_scanner.py 192.168.1.1 --check ssl,headers
```

### threat_detector.py
Real-time threat detection that monitors log files.

```bash
python threat_detector.py --log /var/log/auth.log --watch
```

### report_generator.py
Generates security reports from scan results.

```bash
python report_generator.py --input scan_results.json --format html
```

## Setup

```bash
pip install -r requirements.txt
```

## Requirements

See requirements.txt for dependencies.
