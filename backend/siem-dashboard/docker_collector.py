#!/usr/bin/env python3
"""
================================================================================
DOCKER LOG COLLECTOR
================================================================================
Purpose: Collect logs from running Docker containers and send to SIEM

CONCEPTS COVERED:
- Docker Engine API
- Container log streaming
- HTTP API communication
- Background processing
- Rate limiting

DISCLAIMER: Only collect logs from containers you own or have permission to monitor!

REQUIREMENTS:
- Docker daemon running
- docker Python package: pip install docker
- SIEM dashboard running

================================================================================
"""

import docker
import requests
import json
import time
import threading
import signal
import sys
from datetime import datetime
from collections import deque
from concurrent.futures import ThreadPoolExecutor

# =============================================================================
# CONFIGURATION
# =============================================================================

# SIEM Dashboard configuration
SIEM_URL = "http://localhost:5000"
API_TOKEN = "docker-collector"  # In production, use proper token

# Collection settings
COLLECTION_INTERVAL = 2  # Seconds between collections
MAX_LOGS_PER_BATCH = 50  # Max logs to send per batch
TAIL_LINES = 100  # Lines to read from each container

# Container filters (only collect from matching containers)
INCLUDE_CONTAINERS = []  # Empty = all containers, or specify names
EXCLUDE_CONTAINERS = ['siem-dashboard', 'collector']  # Skip these

# Log source mapping - map container names to log sources
CONTAINER_SOURCE_MAP = {
    'nginx': 'nginx',
    'apache': 'apache',
    'mysql': 'mysql',
    'postgres': 'postgresql',
    'redis': 'redis',
    'mongo': 'mongodb',
    'elasticsearch': 'elasticsearch',
    'rabbitmq': 'rabbitmq',
    'jenkins': 'jenkins',
    'postgres': 'postgresql',
}

# =============================================================================
# GLOBAL STATE
# =============================================================================

class LogCollector:
    """
    Main class for collecting Docker container logs.
    """
    
    def __init__(self):
        self.running = False
        self.client = None
        self.processed_logs = deque(maxlen=1000)  # Track recent logs
        self.stats = {
            'logs_collected': 0,
            'logs_sent': 0,
            'errors': 0,
            'containers_monitored': 0
        }
        self.lock = threading.Lock()
    
    def connect_docker(self):
        """
        Connect to Docker daemon.
        
        CONCEPTS:
        - Docker client connects via Unix socket (/var/run/docker.sock)
        - Or via TCP (tcp://localhost:2375) for remote hosts
        """
        try:
            # Connect to local Docker daemon
            # This uses the Docker Engine API
            self.client = docker.from_env()
            
            # Test connection by pinging Docker
            self.client.ping()
            
            print("[*] Connected to Docker daemon")
            return True
            
        except docker.errors.DockerException as e:
            print(f"[!] Failed to connect to Docker: {e}")
            print("[*] Make sure Docker is running and you have permissions")
            return False
    
    def get_running_containers(self):
        """
        Get list of currently running containers.
        
        Returns:
            list: Container objects
        """
        try:
            # containers = self.client.containers.list()  # All containers
            containers = self.client.containers.running  # Only running
            return containers
        except Exception as e:
            print(f"[!] Error getting containers: {e}")
            return []
    
    def should_collect(self, container_name):
        """
        Check if we should collect logs from this container.
        """
        # Check exclusion list
        for exclude in EXCLUDE_CONTAINERS:
            if exclude in container_name:
                return False
        
        # Check inclusion list (if specified)
        if INCLUDE_CONTAINERS:
            for include in INCLUDE_CONTAINERS:
                if include in container_name:
                    return True
            return False
        
        return True
    
    def get_log_source(self, container_name):
        """
        Determine log source identifier from container name.
        """
        container_name = container_name.lower()
        
        # Check mapping
        for key, source in CONTAINER_SOURCE_MAP.items():
            if key in container_name:
                return source
        
        # Default: use container name
        return container_name[:20]
    
    def parse_container_log(self, line, container_name, container_id):
        """
        Parse a raw container log line into structured format.
        
        Docker logs have format:
        [timestamp] [stream] message
        
        Where stream is stdout or stderr
        """
        try:
            # Try to parse as JSON (Docker JSON logging driver)
            parsed = json.loads(line)
            
            if isinstance(parsed, dict):
                timestamp = parsed.get('time', datetime.now().isoformat())
                message = parsed.get('log', '')
                stream = parsed.get('stream', 'stdout')
            else:
                timestamp = datetime.now().isoformat()
                message = str(parsed)
                stream = 'stdout'
                
        except (json.JSONDecodeError, TypeError):
            # Not JSON - treat as plain text
            timestamp = datetime.now().isoformat()
            message = line.strip()
            stream = 'stdout'
        
        # Skip empty lines
        if not message:
            return None
        
        # Create log entry
        log_entry = {
            'timestamp': timestamp,
            'source': self.get_log_source(container_name),
            'level': self.detect_log_level(message),
            'message': message[:1000],  # Truncate long messages
            'source_ip': 'container',
            'container_id': container_id[:12],
            'container_name': container_name,
            'stream': stream
        }
        
        return log_entry
    
    def detect_log_level(self, message):
        """
        Detect log level from message content.
        
        Simple heuristic for common log patterns
        """
        message_lower = message.lower()
        
        # Critical patterns
        critical_patterns = ['fatal', 'panic', 'critical', 'exception']
        for pattern in critical_patterns:
            if pattern in message_lower:
                return 'critical'
        
        # Error patterns
        error_patterns = ['error', 'err', 'fail', 'failed', 'exception']
        for pattern in error_patterns:
            if pattern in message_lower:
                return 'error'
        
        # Warning patterns
        warning_patterns = ['warn', 'warning', 'deprecated']
        for pattern in warning_patterns:
            if pattern in message_lower:
                return 'warning'
        
        # Debug patterns
        debug_patterns = ['debug', 'trace']
        for pattern in debug_patterns:
            if pattern in message_lower:
                return 'debug'
        
        return 'info'
    
    def collect_container_logs(self, container):
        """
        Collect logs from a single container.
        
        Methods:
        - logs(): Get all logs (can be huge)
        - tail(): Get last N lines
        - attach(): Stream in real-time
        """
        container_name = container.name
        container_id = container.id
        
        if not self.should_collect(container_name):
            return []
        
        logs = []
        
        try:
            # Get recent logs from container
            # timestamps=True adds timestamps
            # tail=N gets last N lines
            log_lines = container.logs(
                tail=TAIL_LINES,
                timestamps=True,
                since=int(time.time()) - COLLECTION_INTERVAL * 2
            )
            
            # Decode bytes to string
            if isinstance(log_lines, bytes):
                log_lines = log_lines.decode('utf-8', errors='ignore')
            
            # Split into lines
            for line in log_lines.split('\n'):
                if not line.strip():
                    continue
                
                # Parse log entry
                entry = self.parse_container_log(line, container_name, container_id)
                if entry:
                    logs.append(entry)
                    self.stats['logs_collected'] += 1
                    
        except docker.errors.APIError as e:
            print(f"[!] Error collecting from {container_name}: {e}")
            self.stats['errors'] += 1
            
        except Exception as e:
            print(f"[!] Unexpected error: {e}")
            self.stats['errors'] += 1
        
        return logs
    
    def collect_all_logs(self):
        """
        Collect logs from all running containers.
        """
        containers = self.get_running_containers()
        
        if not containers:
            return []
        
        all_logs = []
        
        # Collect from each container
        for container in containers:
            if not self.should_collect(container.name):
                continue
                
            container_logs = self.collect_container_logs(container)
            all_logs.extend(container_logs)
        
        self.stats['containers_monitored'] = len(containers)
        
        return all_logs
    
    def send_to_siem(self, logs):
        """
        Send collected logs to SIEM dashboard.
        
        Uses the batch API endpoint for efficiency
        """
        if not logs:
            return 0
        
        try:
            # Send batch to SIEM
            response = requests.post(
                f"{SIEM_URL}/api/logs/batch",
                json=logs,
                headers={
                    'Content-Type': 'application/json',
                    'X-API-Token': API_TOKEN
                },
                timeout=10
            )
            
            if response.status_code == 201:
                result = response.json()
                sent = result.get('inserted', 0)
                self.stats['logs_sent'] += sent
                return sent
            else:
                print(f"[!] SIEM API error: {response.status_code}")
                return 0
                
        except requests.exceptions.ConnectionError:
            print(f"[!] Cannot connect to SIEM at {SIEM_URL}")
            self.stats['errors'] += 1
            return 0
            
        except Exception as e:
            print(f"[!] Error sending to SIEM: {e}")
            self.stats['errors'] += 1
            return 0
    
    def collection_loop(self):
        """
        Main collection loop - runs in background thread.
        """
        print(f"[*] Starting log collection (interval: {COLLECTION_INTERVAL}s)")
        
        while self.running:
            try:
                # Collect logs from all containers
                logs = self.collect_all_logs()
                
                if logs:
                    # Send to SIEM in batches
                    batch = []
                    for log in logs:
                        batch.append(log)
                        
                        if len(batch) >= MAX_LOGS_PER_BATCH:
                            self.send_to_siem(batch)
                            batch = []
                    
                    # Send remaining
                    if batch:
                        self.send_to_siem(batch)
                
                # Print stats periodically
                if self.stats['logs_collected'] % 100 == 0 and self.stats['logs_collected'] > 0:
                    self.print_stats()
                    
            except Exception as e:
                print(f"[!] Collection error: {e}")
                self.stats['errors'] += 1
            
            # Sleep until next collection
            time.sleep(COLLECTION_INTERVAL)
    
    def print_stats(self):
        """
        Print current statistics.
        """
        print(f"\n[*] Collector Stats:")
        print(f"    Containers: {self.stats['containers_monitored']}")
        print(f"    Logs collected: {self.stats['logs_collected']}")
        print(f"    Logs sent to SIEM: {self.stats['logs_sent']}")
        print(f"    Errors: {self.stats['errors']}")
        print()
    
    def start(self):
        """
        Start the log collector.
        """
        if not self.connect_docker():
            return False
        
        self.running = True
        
        # Start collection in background thread
        self.collection_thread = threading.Thread(target=self.collection_loop)
        self.collection_thread.daemon = True
        self.collection_thread.start()
        
        print("[*] Docker log collector started")
        return True
    
    def stop(self):
        """
        Stop the log collector.
        """
        print("[*] Stopping collector...")
        self.running = False
        
        if hasattr(self, 'collection_thread'):
            self.collection_thread.join(timeout=5)
        
        self.print_stats()
        print("[*] Collector stopped")


# =============================================================================
# REAL-TIME STREAMING MODE
# =============================================================================

class RealTimeCollector:
    """
    Real-time log streaming using Docker events API.
    """
    
    def __init__(self, siem_url=SIEM_URL):
        self.client = None
        self.siem_url = siem_url
        self.running = False
    
    def connect(self):
        """Connect to Docker."""
        try:
            self.client = docker.from_env()
            self.client.ping()
            print("[*] Connected to Docker for real-time streaming")
            return True
        except Exception as e:
            print(f"[!] Docker connection failed: {e}")
            return False
    
    def stream_logs(self, container):
        """
        Stream logs from a container in real-time.
        """
        try:
            # Use container.logs with follow=True
            for line in container.logs(stream=True, timestamps=True):
                if isinstance(line, bytes):
                    line = line.decode('utf-8', errors='ignore')
                
                entry = self.parse_line(line, container.name, container.id)
                if entry:
                    self.send_log(entry)
                    
        except Exception as e:
            print(f"[!] Stream error: {e}")
    
    def parse_line(self, line, container_name, container_id):
        """Parse a log line."""
        return {
            'timestamp': datetime.now().isoformat(),
            'source': container_name[:20],
            'level': 'info',
            'message': line.strip()[:1000],
            'source_ip': 'container',
            'container_id': container_id[:12]
        }
    
    def send_log(self, log_entry):
        """Send single log to SIEM."""
        try:
            requests.post(
                f"{self.siem_url}/api/logs",
                json=log_entry,
                timeout=5
            )
        except:
            pass
    
    def start(self):
        """Start real-time streaming."""
        if not self.connect():
            return
        
        self.running = True
        
        print("[*] Starting real-time log streaming...")
        
        # Get container event generator
        # This streams container events (start, stop, etc.)
        try:
            for event in self.client.events(decode=True):
                if not self.running:
                    break
                
                # Only process container log events
                if event.get('Type') == 'container':
                    container_id = event.get('id')
                    action = event.get('Action', '')
                    
                    # Get the actual container object
                    try:
                        container = self.client.containers.get(container_id)
                        
                        # If container started, start streaming its logs
                        if action == 'start':
                            print(f"[*] Container started: {container.name}")
                            # In practice, you'd start a thread to stream
                            
                    except:
                        pass
                        
        except KeyboardInterrupt:
            pass
        
        self.running = False


# =============================================================================
# COMMAND-LINE INTERFACE
# =============================================================================

def print_banner():
    """Print startup banner."""
    print("="*60)
    print("Docker Log Collector for SIEM")
    print("="*60)
    print(f"SIEM URL: {SIEM_URL}")
    print(f"Collection interval: {COLLECTION_INTERVAL}s")
    print(f"Max batch size: {MAX_LOGS_PER_BATCH}")
    print("="*60)


def main():
    """Main entry point."""
    print_banner()
    
    collector = LogCollector()
    
    # Handle Ctrl+C gracefully
    def signal_handler(sig, frame):
        print("\n[*] Received interrupt signal")
        collector.stop()
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    # Start collector
    if collector.start():
        # Keep main thread alive
        try:
            while collector.running:
                time.sleep(1)
        except KeyboardInterrupt:
            collector.stop()


if __name__ == '__main__':
    main()
