"""
Container Monitor Service
=========================

FastAPI service for monitoring and managing Docker containers.
Provides real-time container stats, logs, and control operations.

Features:
- List all containers (running, stopped, all)
- Get container stats (CPU, memory, network, disk)
- Start, stop, restart, pause, unpause containers
- Get container logs
- Add custom containers for monitoring
- Container health checks
"""

import os
import json
from typing import List, Optional, Dict, Any
from datetime import datetime
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import aiohttp
import asyncio


# Docker API configuration
DOCKER_SOCKET = os.getenv("DOCKER_SOCKET", "/var/run/docker.sock")
DOCKER_API_VERSION = "v1.41"


class Container(BaseModel):
    id: str
    name: str
    image: str
    status: str
    state: str
    ports: str
    created: str
    cpu: str = "0%"
    memory: str = "0MB"
    network: str = "0B/s"
    custom: bool = False
    container_type: str = "Application"


class ContainerStats(BaseModel):
    container_id: str
    cpu_percent: float
    memory_usage: int
    memory_limit: int
    memory_percent: float
    network_rx: int
    network_tx: int
    block_read: int
    block_write: int
    timestamp: str


class ContainerCreate(BaseModel):
    name: str
    image: str
    container_type: str = "Application"
    ports: str = ""
    environment: Dict[str, str] = {}


class ContainerListResponse(BaseModel):
    containers: List[Container]
    total: int
    running: int
    stopped: int
    paused: int


async def docker_request(method: str, endpoint: str, data: Optional[Dict] = None) -> Any:
    """Make request to Docker API via Unix socket."""
    docker_host = os.getenv("DOCKER_HOST", "http://localhost")

    # Try HTTP API first (for remote Docker)
    url = f"{docker_host}/api/{DOCKER_API_VERSION}{endpoint}"

    try:
        async with aiohttp.ClientSession() as session:
            if method == "GET":
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 200:
                        return await resp.json()
                    elif resp.status == 404:
                        return []
                    else:
                        raise HTTPException(
                            status_code=resp.status, detail=f"Docker API error: {resp.status}"
                        )
            elif method in ["POST", "DELETE"]:
                kwargs = {"url": url, "timeout": aiohttp.ClientTimeout(total=30)}
                if data:
                    kwargs["json"] = data
                async with session.request(method, **kwargs) as resp:
                    if resp.status in [200, 201, 204]:
                        return await resp.json() if resp.status != 204 else {}
                    else:
                        text = await resp.text()
                        raise HTTPException(
                            status_code=resp.status, detail=f"Docker API error: {text}"
                        )
    except aiohttp.ClientError:
        # Fallback: Use docker CLI
        return await docker_cli(method, endpoint, data)


async def docker_cli(method: str, endpoint: str, data: Optional[Dict] = None) -> Any:
    """Fallback to Docker CLI."""
    import subprocess

    if endpoint == "/containers/json":
        # List containers
        result = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{json .}}"], capture_output=True, text=True
        )
        containers = []
        for line in result.stdout.strip().split("\n"):
            if line:
                import json

                c = json.loads(line)
                containers.append(
                    {
                        "Id": c.get("ID", ""),
                        "Names": c.get("Names", ""),
                        "Image": c.get("Image", ""),
                        "State": c.get("State", ""),
                        "Status": c.get("Status", ""),
                        "Ports": c.get("Ports", ""),
                        "CreatedAt": c.get("CreatedAt", ""),
                    }
                )
        return containers

    elif "/stats" in endpoint:
        # Get container stats
        container_id = endpoint.split("/")[2].split("?")[0]
        result = subprocess.run(
            ["docker", "stats", container_id, "--no-stream", "--format", "{{json .}}"],
            capture_output=True,
            text=True,
        )
        if result.stdout:
            import json

            return json.loads(result.stdout)
        return {}

    return {}


async def get_docker_containers() -> List[Dict]:
    """Get all containers from Docker."""
    try:
        containers = await docker_request("GET", "/containers/json")

        # Try CLI fallback if API returns empty
        if not containers:
            containers = await docker_cli("GET", "/containers/json")

        return containers or []
    except Exception:
        return []


def get_status_from_state(state: str) -> str:
    """Map Docker state to simplified status."""
    state = state.lower()
    if "running" in state:
        return "running"
    elif "paused" in state:
        return "paused"
    elif "exited" in state or "dead" in state:
        return "stopped"
    elif "restarting" in state:
        return "restarting"
    return "stopped"


def format_bytes(bytes_val: int) -> str:
    """Format bytes to human readable string."""
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if bytes_val < 1024:
            return f"{bytes_val:.1f}{unit}"
        bytes_val /= 1024
    return f"{bytes_val:.1f}PB"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan context manager."""
    print("Container Monitor Service started")
    yield
    print("Container Monitor Service stopped")


app = FastAPI(
    title="Container Monitor",
    description="Docker container monitoring and management API",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Store for custom containers
custom_containers: Dict[str, Container] = {}


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "container-monitor"}


@app.get("/containers", response_model=ContainerListResponse)
async def list_containers(all_containers: bool = True):
    """
    List all containers.

    Args:
        all_containers: If True, include stopped containers. If False, only running.
    """
    try:
        containers_data = await get_docker_containers()

        containers = []
        running = 0
        stopped = 0
        paused = 0

        for c in containers_data:
            state = c.get("State", "")
            status = get_status_from_state(state)

            if status == "running":
                running += 1
            elif status == "paused":
                paused += 1
            else:
                stopped += 1

            # Parse ports
            ports = c.get("Ports", "")
            if isinstance(c.get("Ports"), list):
                port_list = []
                for p in c.get("Ports", []):
                    if p.get("PublicPort"):
                        port_list.append(f"{p.get('PublicPort')}:{p.get('PrivatePort')}")
                ports = ", ".join(port_list)

            # Get container name (remove leading /)
            name = c.get("Names", "")
            if isinstance(name, list):
                name = name[0] if name else "unknown"
            name = name.lstrip("/") if name else "unknown"

            container = Container(
                id=c.get("ID", "")[:12],
                name=name,
                image=c.get("Image", "unknown"),
                status=status,
                state=state,
                ports=ports or "-",
                created=c.get("CreatedAt", "unknown"),
                custom=False,
            )
            containers.append(container)

        # Add custom containers
        for cc in custom_containers.values():
            containers.append(cc)
            if cc.status == "running":
                running += 1
            elif cc.status == "paused":
                paused += 1
            else:
                stopped += 1

        return ContainerListResponse(
            containers=containers,
            total=len(containers),
            running=running,
            stopped=stopped,
            paused=paused,
        )

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list containers: {str(e)}")


@app.get("/containers/{container_id}")
async def get_container(container_id: str):
    """Get detailed information about a specific container."""
    try:
        result = await docker_request("GET", f"/containers/{container_id}/json")

        if not result:
            # Check custom containers
            if container_id in custom_containers:
                return custom_containers[container_id]
            raise HTTPException(status_code=404, detail="Container not found")

        config = result.get("Config", {})
        state = result.get("State", {})
        network = result.get("NetworkSettings", {})

        ports = []
        for port, bindings in network.get("Ports", {}).items():
            if bindings:
                for b in bindings:
                    ports.append(f"{b.get('HostPort', '')}:{port}")

        return {
            "id": result.get("Id", "")[:12],
            "name": result.get("Name", "").lstrip("/"),
            "image": config.get("Image", "unknown"),
            "status": get_status_from_state(state.get("Status", "")),
            "created": result.get("Created", ""),
            "ports": ", ".join(ports) if ports else "-",
            "env": [e.split("=")[0] for e in config.get("Env", [])[:5]],
            "cmd": " ".join(config.get("Cmd", []))[:100] if config.get("Cmd") else "-",
            "state": state,
        }

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/containers/{container_id}/stats")
async def get_container_stats(container_id: str):
    """Get real-time resource usage for a container."""
    try:
        # Try CLI first (more reliable)
        result = await docker_cli("GET", f"/containers/{container_id}/stats")

        if not result:
            return ContainerStats(
                container_id=container_id,
                cpu_percent=0.0,
                memory_usage=0,
                memory_limit=0,
                memory_percent=0.0,
                network_rx=0,
                network_tx=0,
                block_read=0,
                block_write=0,
                timestamp=datetime.now().isoformat(),
            )

        # Parse stats
        cpu = result.get("CPUPerc", "0%").replace("%", "")
        mem = result.get("MemUsage", "0MiB / 0MiB")

        mem_parts = mem.split("/") if "/" in mem else ["0", "0"]
        mem_usage = mem_parts[0].strip()
        mem_limit = mem_parts[1].strip() if len(mem_parts) > 1 else "0"

        return ContainerStats(
            container_id=container_id,
            cpu_percent=float(cpu) if cpu.replace(".", "").isdigit() else 0.0,
            memory_usage=parse_memory(mem_usage),
            memory_limit=parse_memory(mem_limit),
            memory_percent=float(result.get("MemPerc", "0%").replace("%", "")),
            network_rx=parse_net_io(result.get("NetIO", "0B")),
            network_tx=parse_net_io(
                result.get("NetIO", "0B").split("/")[-1] if "/" in result.get("NetIO", "") else "0B"
            ),
            block_read=parse_net_io(result.get("BlockIO", "0B")),
            block_write=parse_net_io(
                result.get("BlockIO", "0B").split("/")[-1]
                if "/" in result.get("BlockIO", "")
                else "0B"
            ),
            timestamp=datetime.now().isoformat(),
        )

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


def parse_memory(mem_str: str) -> int:
    """Parse memory string to bytes."""
    mem_str = mem_str.strip()
    units = {"B": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "TiB": 1024**4}
    for unit, multiplier in units.items():
        if unit in mem_str:
            return int(float(mem_str.replace(unit, "").strip()) * multiplier)
    return int(mem_str) if mem_str.isdigit() else 0


def parse_net_io(net_str: str) -> int:
    """Parse network I/O string to bytes."""
    return parse_memory(net_str.strip())


@app.post("/containers")
async def create_container(container: ContainerCreate):
    """Add a custom container for monitoring."""
    container_id = f"custom-{container.name.lower().replace('_', '-')}"

    custom_container = Container(
        id=container_id,
        name=container.name,
        image=container.image,
        status="stopped",
        state="custom",
        ports=container.ports,
        created=datetime.now().isoformat(),
        custom=True,
        container_type=container.container_type,
    )

    custom_containers[container_id] = custom_container

    return {"message": "Container added for monitoring", "container": custom_container}


@app.post("/containers/{container_id}/start")
async def start_container(container_id: str):
    """Start a container."""
    import subprocess

    try:
        result = subprocess.run(["docker", "start", container_id], capture_output=True, text=True)
        if result.returncode == 0:
            return {"message": f"Container {container_id} started"}
        raise HTTPException(status_code=400, detail=result.stderr)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/containers/{container_id}/stop")
async def stop_container(container_id: str):
    """Stop a container."""
    import subprocess

    try:
        result = subprocess.run(["docker", "stop", container_id], capture_output=True, text=True)
        if result.returncode == 0:
            return {"message": f"Container {container_id} stopped"}
        raise HTTPException(status_code=400, detail=result.stderr)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/containers/{container_id}/restart")
async def restart_container(container_id: str):
    """Restart a container."""
    import subprocess

    try:
        result = subprocess.run(["docker", "restart", container_id], capture_output=True, text=True)
        if result.returncode == 0:
            return {"message": f"Container {container_id} restarted"}
        raise HTTPException(status_code=400, detail=result.stderr)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/containers/{container_id}/pause")
async def pause_container(container_id: str):
    """Pause a container."""
    import subprocess

    try:
        result = subprocess.run(["docker", "pause", container_id], capture_output=True, text=True)
        if result.returncode == 0:
            return {"message": f"Container {container_id} paused"}
        raise HTTPException(status_code=400, detail=result.stderr)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/containers/{container_id}/unpause")
async def unpause_container(container_id: str):
    """Unpause a container."""
    import subprocess

    try:
        result = subprocess.run(["docker", "unpause", container_id], capture_output=True, text=True)
        if result.returncode == 0:
            return {"message": f"Container {container_id} unpaused"}
        raise HTTPException(status_code=400, detail=result.stderr)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/stats")
async def get_stats():
    """Get overall container statistics."""
    containers_data = await get_docker_containers()

    total = len(containers_data)
    running = len([c for c in containers_data if c.get("State", "").lower() == "running"])
    stopped = len([c for c in containers_data if "exited" in c.get("State", "").lower()])
    paused = len([c for c in containers_data if "paused" in c.get("State", "").lower()])

    return {
        "total": total + len(custom_containers),
        "running": running,
        "stopped": stopped,
        "paused": paused,
        "custom": len(custom_containers),
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8008)
