"""threatpulse-agent CLI entry point."""

import sys
from pathlib import Path

import typer
from rich.console import Console

from threatpulse_agent.core.config import load_config
from threatpulse_agent.core.agent import ThreatPulseAgent

app = typer.Typer(
    name="threatpulse-agent",
    help="ThreatPulse log and telemetry connector agent",
    add_completion=False,
)
console = Console()


@app.callback()
def callback():
    """ThreatPulse Agent — forward logs and telemetry to ThreatPulse."""


@app.command()
def run(
    api_url: str = typer.Option("http://localhost/api/siem", "--api-url", "-u", help="ThreatPulse SIEM API URL"),
    token: str = typer.Option("", "--token", "-t", help="Authentication token"),
    source: str = typer.Option("", "--source", "-s", help="Source hostname / identifier"),
    config_file: str = typer.Option("", "--config", "-c", help="Path to config file"),
    daemon: bool = typer.Option(False, "--daemon", "-d", help="Run as daemon"),
    log_dir: str = typer.Option("/var/log", "--log-dir", "-l", help="Log directory to watch"),
    interval: int = typer.Option(30, "--interval", "-i", help="Collection interval in seconds"),
    tls_verify: bool = typer.Option(True, "--tls-verify/--no-tls-verify", help="Verify TLS certificates"),
):
    """Run the threatpulse-agent to collect and forward logs."""
    config = load_config(config_file) if config_file else {}
    agent = ThreatPulseAgent(
        api_url=api_url or config.get("api_url", ""),
        token=token or config.get("token", ""),
        source=source or config.get("source", ""),
        log_dir=log_dir or config.get("log_dir", "/var/log"),
        interval=interval or config.get("interval", 30),
        tls_verify=tls_verify if config.get("tls_verify", True) else tls_verify,
    )
    try:
        agent.run(daemon=daemon)
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Shutting down...[/]")
        agent.stop()
        sys.exit(0)


@app.command()
def install(
    api_url: str = typer.Option("http://localhost/api/siem", "--api-url", "-u", help="ThreatPulse SIEM API URL"),
    token: str = typer.Option("", "--token", "-t", help="Authentication token"),
    source: str = typer.Option("", "--source", "-s", help="Source hostname"),
):
    """Install threatpulse-agent as a systemd service."""
    import shutil
    import stat

    config = load_config()
    config["api_url"] = api_url
    config["token"] = token
    config["source"] = source or config.get("source", "")

    config_path = Path("/etc/threatpulse-agent")
    config_path.mkdir(parents=True, exist_ok=True)
    (config_path / "config.yaml").write_text(
        f"api_url: {api_url}\ntoken: {token}\nsource: {source}\ninterval: 30\nlog_dir: /var/log\n"
    )

    service = f"""[Unit]
Description=ThreatPulse Agent
After=network.target

[Service]
Type=simple
ExecStart={shutil.which("threatpulse-agent") or "/usr/local/bin/threatpulse-agent"} run --config /etc/threatpulse-agent/config.yaml
Restart=always
RestartSec=10
User=root

[Install]
WantedBy=multi-user.target
"""
    service_path = Path("/etc/systemd/system/threatpulse-agent.service")
    service_path.write_text(service)
    service_path.chmod(service_path.stat().st_mode | stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)

    console.print("[bold green]threatpulse-agent installed as systemd service[/]")
    console.print("  Start: sudo systemctl start threatpulse-agent")
    console.print("  Enable: sudo systemctl enable threatpulse-agent")
    console.print("  Status: sudo systemctl status threatpulse-agent")


@app.command()
def version():
    """Show version information."""
    from threatpulse_agent import __version__
    console.print(f"threatpulse-agent version [bold green]{__version__}[/]")


def main():
    app()


if __name__ == "__main__":
    main()
