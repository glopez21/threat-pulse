#!/usr/bin/env python3
"""
================================================================================
ORCHESTRATOR RUNNER
================================================================================
Executes security scripts and coordinates between modules.

This module:
- Runs individual security tools (port scanner, vuln scanner, etc.)
- Coordinates with AI agent for analysis
- Manages network monitoring
- Generates reports

================================================================================
"""

import subprocess
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from orchestrator.config import OrchestratorConfig

# Import AI modules
try:
    from ai_agent.ollama_client import OllamaClient

    AI_AVAILABLE = True
except ImportError:
    AI_AVAILABLE = False

# Import custom model (simple predictor)
CustomModel = None
try:
    from models.predictor import SeverityPredictor

    CustomModel = SeverityPredictor
except ImportError:
    pass

console = Console()


class OrchestratorRunner:
    """Main runner for the security orchestrator."""

    def __init__(self, config: OrchestratorConfig, verbose: bool = False):
        """
        Initialize the runner.

        Args:
            config: OrchestratorConfig instance
            verbose: Enable verbose output
        """
        self.config = config
        self.verbose = verbose
        self.results = {}
        self.ai_client = None
        self.use_ai = False  # Set to True for Ollama, False for custom model

        # Initialize custom model if available
        self.custom_model = None
        if CustomModel:
            try:
                # Load or create predictor
                base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

                try:
                    self.custom_model = SeverityPredictor()
                    console.print(
                        "[green]✓[/green] Custom AI model loaded (keyword-based)"
                    )
                except Exception as e:
                    if verbose:
                        console.print(
                            f"[yellow]! Could not load predictor: {e}[/yellow]"
                        )
                else:
                    # Try original model
                    model_path = os.path.join(
                        os.path.dirname(os.path.dirname(__file__)),
                        "models",
                        "security_model.pkl",
                    )
                    if os.path.exists(model_path):
                        self.custom_model = CustomModel.load(model_path)
                        console.print("[green]✓[/green] Custom AI model loaded")
            except Exception as e:
                if verbose:
                    console.print(
                        f"[yellow]! Could not load custom model: {e}[/yellow]"
                    )
        else:
            console.print("[yellow]! Custom model not available[/yellow]")

        # Initialize Ollama client if available
        if AI_AVAILABLE:
            try:
                self.ai_client = OllamaClient(config.get("ollama_host"))
                if self.ai_client.is_available():
                    console.print("[green]✓[/green] Ollama AI agent connected")
                else:
                    console.print(
                        "[yellow]![/yellow] AI agent not available (Ollama not running)"
                    )
            except Exception as e:
                if self.verbose:
                    console.print(f"[dim]AI client init: {e}[/dim]")
        else:
            console.print("[yellow]![/yellow] AI agent not installed")

    def print_status(self):
        """Print current orchestrator status."""
        status_table = Table(title="Orchestrator Status", show_header=True)
        status_table.add_column("Component", style="cyan")
        status_table.add_column("Status", style="green")

        status_table.add_row(
            "AI Agent", "Connected" if self.ai_client else "Unavailable"
        )
        status_table.add_row("Scripts Dir", self.config.get("scripts_dir"))
        status_table.add_row("Results", str(len(self.results)))

        console.print(status_table)

    def _run_script(self, script_name: str, args: List[str] = None) -> Dict:
        """
        Run a security script and capture output.

        Args:
            script_name: Name of the script (without .py)
            args: Additional arguments to pass to the script

        Returns:
            Dictionary with script output
        """
        script_path = self.config.get_script_path(script_name)

        if not os.path.exists(script_path):
            return {"error": f"Script not found: {script_path}"}

        cmd = [sys.executable, script_path]
        if args:
            cmd.extend(args)

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

            return {
                "success": result.returncode == 0,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "returncode": result.returncode,
            }
        except subprocess.TimeoutExpired:
            return {"error": "Script timed out", "success": False}
        except Exception as e:
            return {"error": str(e), "success": False}

    def run_port_scan(self, target: str, ports: str = None, threads: int = None):
        """
        Run port scanner on target.

        Args:
            target: Target IP or hostname
            ports: Port range (e.g., "1-1000")
            threads: Number of threads
        """
        console.print(f"\n[cyan]Running port scan on {target}...[/cyan]")

        args = [target]
        if ports:
            args.extend(["--ports", ports])
        if threads:
            args.extend(["--threads", str(threads)])

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            progress.add_task("Scanning...", total=None)
            result = self._run_script("port_scanner", args)

        if result.get("success"):
            console.print("[green]✓[/green] Port scan complete")
            if self.verbose:
                console.print(result.get("stdout", ""))
            self.results["port_scan"] = result
        else:
            console.print(f"[red]✗[/red] Scan failed: {result.get('error')}")

        return result

    def run_vuln_scan(self, target: str, checks: str = None):
        """
        Run vulnerability scanner on target.

        Args:
            target: Target IP or hostname
            checks: Comma-separated list of checks
        """
        console.print(f"\n[cyan]Running vulnerability scan on {target}...[/cyan]")

        args = [target]
        if checks:
            args.extend(["--check", checks])

        with Progress(console=console) as progress:
            progress.add_task("Scanning vulnerabilities...", total=None)
            result = self._run_script("vuln_scanner", args)

        if result.get("success"):
            console.print("[green]✓[/green] Vulnerability scan complete")
            self.results["vuln_scan"] = result
        else:
            console.print(f"[red]✗[/red] Scan failed: {result.get('error')}")

        return result

    def run_log_analysis(self, log_file: str, output: str = None):
        """
        Analyze log file for threats.

        Args:
            log_file: Path to log file
            output: Optional output file
        """
        console.print(f"\n[cyan]Analyzing log file: {log_file}...[/cyan]")

        args = ["--file", log_file]
        if output:
            args.extend(["--output", output])

        with Progress(console=console) as progress:
            progress.add_task("Analyzing logs...", total=None)
            result = self._run_script("log_analyzer", args)

        if result.get("success"):
            console.print("[green]✓[/green] Log analysis complete")
            self.results["log_analysis"] = result
        else:
            console.print(f"[red]✗[/red] Analysis failed: {result.get('error')}")

        return result

    def run_threat_detection(self, watch: bool = False):
        """
        Run real-time threat detection.

        Args:
            watch: Enable continuous monitoring
        """
        console.print(f"\n[cyan]Starting threat detection...[/cyan]")

        args = ["--log", "/var/log/auth.log"]  # Default
        if watch:
            args.append("--watch")

        result = self._run_script("threat_detector", args)

        if result.get("success"):
            console.print("[green]✓[/green] Threat detection complete")
            self.results["threat_detection"] = result
        else:
            console.print(f"[red]✗[/red] Detection failed: {result.get('error')}")

        return result

    def run_network_monitor(self, interface: str = "eth0"):
        """
        Start live network monitoring.

        Args:
            interface: Network interface to monitor
        """
        console.print(f"\n[cyan]Starting network monitoring on {interface}...[/cyan]")
        console.print("[yellow]Press Ctrl+C to stop[/yellow]\n")

        try:
            # Import and run network monitor
            from ..monitors.network_monitor import NetworkMonitor

            monitor = NetworkMonitor(self.config)
            monitor.start(interface)
        except KeyboardInterrupt:
            console.print("\n[yellow]Monitoring stopped[/yellow]")
        except Exception as e:
            console.print(f"[red]Monitor error: {e}[/red]")

    def run_ai_query(self, question: str):
        """
        Ask the AI agent a security question.

        Args:
            question: Question to ask the AI
        """
        console.print(f"\n[cyan]AI Agent: {question}[/cyan]")

        if not self.ai_client or not self.ai_client.is_available():
            console.print("[red]AI agent not available[/red]")
            return {"error": "AI not available"}

        # Check if we have results to analyze
        context = ""
        if self.results:
            context = f"Current scan results: {json.dumps(self.results, indent=2)}\n\n"

        response = self.ai_client.query(question, context=context)

        console.print(f"\n[green]AI Response:[/green]")
        console.print(response)

        return {"response": response}

    def generate_report(self, format: str = "html"):
        """
        Generate security report.

        Args:
            format: Report format (html, json, markdown)
        """
        console.print(f"\n[cyan]Generating {format} report...[/cyan]")

        args = ["--format", format]

        # Include recent results if available
        if self.results:
            # Save results to temp file for report generator
            temp_file = "/tmp/orchestrator_results.json"
            with open(temp_file, "w") as f:
                json.dump(self.results, f, indent=2)
            args.extend(["--input", temp_file])

        result = self._run_script("report_generator", args)

        if result.get("success"):
            console.print("[green]✓[/green] Report generated")
        else:
            console.print(f"[red]✗[/red] Report failed: {result.get('error')}")

        return result

    def run_full_assessment(self, target: str = "127.0.0.1"):
        """
        Run complete security assessment.

        This runs:
        1. Port scan
        2. Vulnerability scan
        3. Log analysis
        4. Then uses AI to correlate findings
        """
        console.print(
            "\n[bold cyan]╔═══════════════════════════════════════════════════╗[/bold cyan]"
        )
        console.print(
            "[bold cyan]║         FULL SECURITY ASSESSMENT                   ║[/bold cyan]"
        )
        console.print(
            "[bold cyan]╚═══════════════════════════════════════════════════╝[/bold cyan]\n"
        )

        # Use provided target or default
        target = target or "127.0.0.1"
        console.print(f"[cyan]Target: {target}[/cyan]\n")

        # Step 1: Port scan
        console.print("[bold]Step 1/3: Port Scan[/bold]")
        self.run_port_scan(target)

        # Step 2: Vulnerability scan
        console.print("\n[bold]Step 2/3: Vulnerability Scan[/bold]")
        self.run_vuln_scan(target)

        # Step 3: AI Analysis
        console.print("\n[bold]Step 3/3: AI Analysis[/bold]")

        # Use custom model if available (default)
        if self.use_ai and self.ai_client and self.ai_client.is_available():
            # Use Ollama
            self.run_ai_query(
                "Based on the scan results, what security vulnerabilities "
                "and recommendations do you have? Be specific about priority actions."
            )
        elif self.custom_model:
            # Use custom model
            console.print("[cyan]Analyzing with custom neural network...[/cyan]")
            self.run_custom_analysis()
        else:
            console.print("[yellow]AI not available - skipping analysis[/yellow]")

        # Summary
        console.print("\n[bold green]Assessment complete![/bold green]")
        console.print(f"Found {len(self.results)} result areas")

        return self.results

    def run_custom_analysis(self):
        """Run analysis using custom neural network model."""
        if not self.custom_model:
            console.print("[yellow]Custom model not loaded[/yellow]")
            return

        try:
            console.print("[cyan]Analyzing open ports and vulnerabilities...[/cyan]")

            port_scan = self.results.get("port_scan", {})

            if isinstance(port_scan, dict):
                output = port_scan.get("stdout", "")

                result = self.custom_model.predict(
                    description=output, cvss=5.0, cwe=None
                )

                if result["risk"]:
                    console.print(f"  [{result['risk']}] Port scan analyzed")
                    console.print(f"        Confidence: {result['confidence']:.0%}")
                    console.print(f"  Open ports found: {output.count('OPEN')}")
                else:
                    console.print("  No significant vulnerabilities found")
        except Exception as e:
            if self.verbose:
                console.print(f"[yellow]! Analysis error: {e}[/yellow]")


def main():
    """CLI entry point."""
    import argparse

    parser = argparse.ArgumentParser(description="Security Orchestrator")
    parser.add_argument("--target", "-t", help="Target host/network to scan")
    parser.add_argument("--scan", help="Alias for --target")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument(
        "--interactive", "-i", action="store_true", help="Interactive mode"
    )
    parser.add_argument("--ai", action="store_true", help="Enable AI analysis")
    args, unknown = parser.parse_known_args()

    target = args.target or args.scan

    config = OrchestratorConfig()
    runner = OrchestratorRunner(config, verbose=args.verbose)

    if args.interactive:
        console.print("[bold]Security Orchestrator - Interactive Mode[/bold]")
        console.print("Commands: scan, status, quit")
        while True:
            try:
                cmd = console.input("\n[cyan]>[/cyan] ").strip().lower()
                if cmd in ("quit", "exit", "q"):
                    break
                elif cmd == "scan":
                    target = console.input("Target: ").strip()
                    runner.run_full_assessment(target)
                elif cmd == "status":
                    console.print("[green]System operational[/green]")
            except KeyboardInterrupt:
                break
    elif target:
        results = runner.run_full_assessment(target)
        if args.ai and runner.ai_client:
            runner.run_ai_query("Analyze these results and provide recommendations.")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
