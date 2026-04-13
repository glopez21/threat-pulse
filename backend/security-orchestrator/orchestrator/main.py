#!/usr/bin/env python3
"""
================================================================================
SECURITY ORCHESTRATOR - MAIN ENTRY POINT
================================================================================
AI-powered security orchestration with live network monitoring.

Usage:
    uv run orchestrator.main --help
    uv run orchestrator.main -t 192.168.1.1
    uv run orchestrator.main -t 192.168.1.1 --ai llama
    uv run orchestrator.main -t 192.168.1.1 --ai custom
    uv run orchestrator.main -i

Options:
    -t, --target     Target host/network to scan
    -i, --interactive   Interactive mode
    -v, --verbose   Verbose output
    -a, --ai        AI backend: llama|custom (default: custom)

================================================================================
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from orchestrator.runner import OrchestratorRunner
from orchestrator.config import OrchestratorConfig


def main():
    """Main entry point for the orchestrator."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Security Orchestrator - AI-powered security automation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  uv run orchestrator.main -t 192.168.1.1
  uv run orchestrator.main -t 192.168.1.1 --ai llama
  uv run orchestrator.main -t 127.0.0.1 --ai custom
  uv run orchestrator.main -i

AI Backends:
  llama     - Use Ollama with Llama model (requires Ollama installed)
  custom   - Use custom neural network (security_model_v2.pkl)
        """,
    )

    parser.add_argument("--target", "-t", help="Target host/network to scan")
    parser.add_argument("--scan", help="Alias for --target")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument(
        "--interactive", "-i", action="store_true", help="Interactive mode"
    )
    parser.add_argument(
        "--ai",
        "-a",
        choices=["llama", "custom"],
        default="custom",
        help="AI backend to use (default: custom)",
    )

    args, unknown = parser.parse_known_args()

    target = args.target or args.scan

    # Load config
    config = OrchestratorConfig()

    # Initialize runner
    runner = OrchestratorRunner(config, verbose=args.verbose)

    # Set AI backend
    if args.ai == "llama":
        # Try to use Ollama if available
        if runner.ai_client and runner.ai_client.is_available():
            print("[*] Using Ollama AI backend")
            runner.use_ai = True
        else:
            print("[!] Ollama not available, falling back to custom model")
            print("[*] Using custom neural network backend")
            runner.use_ai = False
    else:
        # Use custom model
        print("[*] Using custom neural network backend")
        runner.use_ai = False

    if args.interactive:
        from rich.console import Console

        console = Console()

        console.print("[bold cyan]Security Orchestrator - Interactive Mode[/bold cyan]")
        console.print(f"AI Backend: {args.ai}")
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
            except EOFError:
                break

    elif target:
        results = runner.run_full_assessment(target)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
