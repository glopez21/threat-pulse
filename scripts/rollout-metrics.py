#!/usr/bin/env python3
"""Roll out Prometheus HTTP instrumentation to all ThreatPulse FastAPI services.

For each service: writes <dir>/metrics.py, wires setup_metrics(app) into
main.py (import before `app = FastAPI(`, call after its closing paren),
and ensures prometheus-client==0.19.0 in requirements.txt.
Idempotent: skips services already wired.
"""
import re
import py_compile
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

METRICS_MODULE = '''"""Prometheus HTTP instrumentation (shared across ThreatPulse services)."""

import time

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from starlette.responses import Response

REQUEST_COUNT = Counter(
    "http_requests_total", "Total HTTP requests", ["method", "handler", "status"]
)
REQUEST_LATENCY = Histogram(
    "http_request_duration_seconds", "HTTP request latency in seconds", ["method", "handler"]
)


def setup_metrics(app):
    """Attach request-count/duration middleware and a /metrics endpoint."""

    @app.middleware("http")
    async def _prometheus_middleware(request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        route = request.scope.get("route")
        handler = route.path if route else "unmatched"
        REQUEST_COUNT.labels(request.method, handler, str(response.status_code)).inc()
        REQUEST_LATENCY.labels(request.method, handler).observe(time.perf_counter() - start)
        return response

    @app.get("/metrics")
    async def _metrics():
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
'''

SERVICES = [
    # (main.py path relative to repo, import path for metrics module)
    ("backend/alerting-service/app/main.py", "app.metrics"),
    ("backend/correlation-service/app/main.py", "app.metrics"),
    ("backend/forensics-service/app/main.py", "app.metrics"),
    ("backend/graph-service/app/main.py", "app.metrics"),
    ("backend/news-intel-service/app/main.py", "app.metrics"),
    ("backend/playbook-builder/app/main.py", "app.metrics"),
    ("backend/security-orchestrator/app/main.py", "app.metrics"),
    ("backend/siem-app/app/main.py", "app.metrics"),
    ("backend/vuln-scanner/app/main.py", "app.metrics"),
    ("backend/auth-service/app/main.py", "app.metrics"),
    ("backend/network-monitor/app/main.py", "app.metrics"),
    ("threat-intel/app/main.py", "app.metrics"),
    ("backend/rag-service/main.py", "metrics"),
    ("backend/ueba-service/main.py", "metrics"),
]

APP_START = re.compile(r"^app\s*=\s*FastAPI\(")
CLOSER = re.compile(r"^\)")


def service_root(main_rel: str) -> Path:
    p = REPO / main_rel
    return p.parent


def req_file(root: Path) -> Path | None:
    for cand in (root / "requirements.txt", REPO / str(root.relative_to(REPO)).replace("app/", "") + "/requirements.txt"):
        if cand.exists():
            return cand
    return root.parent / "requirements.txt"


def patch_main(main: Path, import_path: str) -> bool:
    text = main.read_text()
    if "setup_metrics" in text:
        print(f"  SKIP (already wired): {main}")
        return False
    lines = text.split("\n")
    start = next(i for i, l in enumerate(lines) if APP_START.match(l))
    close = next(i for i in range(start + 1, len(lines)) if CLOSER.match(lines[i]))
    lines.insert(start, f"from {import_path} import setup_metrics\n")
    lines.insert(close + 2, "\nsetup_metrics(app)")
    main.write_text("\n".join(lines))
    return True


def ensure_req(root: Path):
    # requirements.txt lives beside the package root for both layouts
    for cand in (root.parent / "requirements.txt", root / "requirements.txt"):
        if cand.exists():
            txt = cand.read_text()
            if "prometheus-client" in txt:
                print(f"  req ✓ present: {cand.name}")
            else:
                cand.write_text(txt.rstrip("\n") + "\nprometheus-client==0.19.0\n")
                print(f"  req + added prometheus-client: {cand}")
            return
    print("  WARNING: no requirements.txt found")


for main_rel, import_path in SERVICES:
    main = REPO / main_rel
    if not main.exists():
        print(f"MISSING: {main_rel}")
        sys.exit(1)
    print(f"== {main_rel}")
    root = service_root(main_rel)
    mod = root / "metrics.py"
    mod.write_text(METRICS_MODULE)
    print(f"  wrote {mod.relative_to(REPO)}")
    if patch_main(main, import_path):
        print("  wired setup_metrics(app)")
    ensure_req(root)
    py_compile.compile(str(main), doraise=True)
    py_compile.compile(str(mod), doraise=True)
    print("  compile OK")

print("\nALL SERVICES INSTRUMENTED")
