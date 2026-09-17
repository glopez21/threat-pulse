"""threatpulse-agent CLI entry point."""

import logging
import sys
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from threatpulse_agent import __version__
from threatpulse_agent.agent import ThreatPulseAgent
from threatpulse_agent.config import AgentConfig

app = typer.Typer(
    name="threatpulse-agent",
    help="ThreatPulse log and telemetry connector agent",
    add_completion=False,
)
console = Console()


def _setup_logging(level: str = "INFO"):
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )


@app.callback()
def callback():
    """ThreatPulse Agent — forward logs and telemetry to ThreatPulse."""


@app.command()
def run(
    api_url: str = typer.Option(None, "--api-url", "-u", help="ThreatPulse SIEM API URL"),
    token: str = typer.Option(None, "--token", "-t", help="Authentication token"),
    source: str = typer.Option(None, "--source", "-s", help="Source hostname / identifier"),
    config_file: str = typer.Option("", "--config", "-c", help="Path to .env config file"),
    daemon: bool = typer.Option(False, "--daemon", "-d", help="Run as daemon"),
    log_level: str = typer.Option(
        "INFO", "--log-level", "-l", help="Log level (DEBUG, INFO, WARNING, ERROR)"
    ),
):
    """Run the threatpulse-agent to collect and forward logs."""
    _setup_logging(log_level)

    overrides: dict[str, Any] = {}
    if api_url:
        overrides["api_url"] = api_url
    if token:
        overrides["token"] = token
    if source:
        overrides["source"] = source
    if config_file:
        overrides["_env_file"] = config_file

    config = AgentConfig(**overrides)
    if config_file:
        config.model_config["env_file"] = config_file

    agent = ThreatPulseAgent(config)
    try:
        agent.run(daemon=daemon)
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Shutting down...[/]")
        agent.stop()
        sys.exit(0)


@app.command()
def status(
    queue_path: str = typer.Option(
        "/var/lib/threatpulse-agent/queue.db", "--queue", "-q", help="Queue database path"
    ),
):
    """Show agent queue and collector status."""
    from threatpulse_agent.queue.disk_queue import DiskQueue

    queue = DiskQueue(queue_path)
    table = Table(title="threatpulse-agent status")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("Queue depth", str(queue.depth()))
    table.add_row("Dead letters", str(queue.dead_letters()))
    queue.close()
    console.print(table)


@app.command()
def flush(
    queue_path: str = typer.Option(
        "/var/lib/threatpulse-agent/queue.db", "--queue", "-q", help="Queue database path"
    ),
    api_url: str = typer.Option(
        "http://localhost/api/siem", "--api-url", "-u", help="SIEM API URL"
    ),
    token: str = typer.Option("", "--token", "-t", help="Auth token"),
):
    """Flush any queued entries to the API."""
    import asyncio

    _setup_logging("INFO")

    from threatpulse_agent.api_client import ThreatPulseAPIClient
    from threatpulse_agent.queue.disk_queue import DiskQueue

    async def _flush():
        client = ThreatPulseAPIClient(api_url, token)
        queue = DiskQueue(queue_path)
        total = 0
        while True:
            batch = queue.claim(batch_size=100)
            if not batch:
                break
            entries = [b["payload"] for b in batch]
            ingested = await client.send_batch(entries)
            if ingested > 0:
                queue.ack_batch([b["id"] for b in batch[:ingested]])
                total += ingested
            if ingested < len(batch):
                queue.fail_batch([(b["id"], "Flush failed") for b in batch[ingested:]])
                break
        queue.close()
        await client.close()
        console.print(f"[green]Flushed {total} entries[/]")

    asyncio.run(_flush())


@app.command()
def install(
    api_url: str = typer.Option(
        "http://localhost/api/siem", "--api-url", "-u", help="ThreatPulse SIEM API URL"
    ),
    token: str = typer.Option("", "--token", "-t", help="Authentication token"),
    source: str = typer.Option("", "--source", "-s", help="Source hostname"),
):
    """Install threatpulse-agent as a systemd service."""
    import shutil
    import stat

    config = AgentConfig(
        api_url=api_url or "http://localhost/api/siem",
        token=token or "",
        source=source or "",
    )

    config_path = Path("/etc/threatpulse-agent")
    config_path.mkdir(parents=True, exist_ok=True)
    env_file = config_path / ".env"
    env_file.write_text(
        f"THREATPULSE_API_URL={config.api_url}\n"
        f"THREATPULSE_TOKEN={config.token}\n"
        f"THREATPULSE_SOURCE={config.source}\n"
        f"THREATPULSE_INTERVAL={config.interval}\n"
        f"THREATPULSE_LOG_DIR={config.log_dir}\n"
    )

    agent_bin = shutil.which("threatpulse-agent") or "/usr/local/bin/threatpulse-agent"
    service = f"""[Unit]
Description=ThreatPulse Agent — Remote log collection
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={agent_bin} run --config /etc/threatpulse-agent/.env
Restart=always
RestartSec=10
User=root
EnvironmentFile=/etc/threatpulse-agent/.env

[Install]
WantedBy=multi-user.target
"""
    service_path = Path("/etc/systemd/system/threatpulse-agent.service")
    service_path.write_text(service)
    service_path.chmod(
        service_path.stat().st_mode | stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH
    )

    console.print("[bold green]threatpulse-agent installed as systemd service[/]")
    console.print("  Start: sudo systemctl start threatpulse-agent")
    console.print("  Enable: sudo systemctl enable threatpulse-agent")
    console.print("  Status: sudo systemctl status threatpulse-agent")


@app.command()
def version():
    """Show version information."""
    console.print(f"threatpulse-agent version [bold green]{__version__}[/]")


def main():
    app()


if __name__ == "__main__":
    main()
