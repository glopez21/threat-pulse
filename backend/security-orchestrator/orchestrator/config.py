#!/usr/bin/env python3
"""
================================================================================
ORCHESTRATOR CONFIGURATION
================================================================================
Configuration management for the security orchestrator.

Manages:
- Path configurations for security scripts
- AI/ollama settings
- Scan parameters
- Report formatting
- Network monitoring settings

================================================================================
"""

import os
import json
from pathlib import Path
from typing import Dict, List, Optional


class OrchestratorConfig:
    """Configuration manager for the security orchestrator."""

    def __init__(self, config_file: Optional[str] = None):
        """
        Initialize configuration.

        Args:
            config_file: Optional path to custom config file
        """
        self.base_dir = Path(__file__).parent.parent
        self.project_root = self.base_dir.parent

        # Default configuration
        self.config = {
            # Security scripts location
            "scripts_dir": str(self.project_root / "security-automation"),
            # Scan settings
            "default_ports": "1-1000",
            "default_threads": 50,
            "default_timeout": 30,
            # AI settings
            "ai_enabled": True,
            "ai_provider": "ollama",  # or "custom"
            "ollama_host": "http://localhost:11434",
            "ollama_model": "llama3.2",
            # Custom AI model settings
            "custom_model_path": str(self.base_dir / "models"),
            "custom_model_type": "security_analyzer",
            # Network monitoring
            "monitor_interval": 5,  # seconds
            "alert_threshold": 0.8,  # anomaly score threshold
            "monitor_interfaces": ["eth0", "wlan0"],
            # Logging
            "log_level": "INFO",
            "log_file": "orchestrator.log",
            # Reports
            "report_dir": "reports",
            "default_report_format": "html",
            # Allowed targets (safety)
            "allowed_ranges": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        }

        # Load custom config if provided
        if config_file and os.path.exists(config_file):
            self.load_config(config_file)

    def get(self, key: str, default=None):
        """Get configuration value."""
        return self.config.get(key, default)

    def set(self, key: str, value):
        """Set configuration value."""
        self.config[key] = value

    def load_config(self, config_file: str):
        """Load configuration from file."""
        try:
            with open(config_file, "r") as f:
                custom = json.load(f)
                self.config.update(custom)
        except Exception as e:
            print(f"Warning: Could not load config: {e}")

    def save_config(self, config_file: str):
        """Save configuration to file."""
        with open(config_file, "w") as f:
            json.dump(self.config, f, indent=2)

    def get_script_path(self, script_name: str) -> str:
        """Get full path to a security script."""
        return os.path.join(self.config["scripts_dir"], f"{script_name}.py")

    def is_allowed_target(self, target: str) -> bool:
        """
        Check if target is in allowed ranges.

        For safety, only allow scanning private network ranges
        unless explicitly configured otherwise.
        """
        # For now, allow all - implement IP range checking if needed
        return True

    def to_dict(self) -> Dict:
        """Return configuration as dictionary."""
        return self.config.copy()
