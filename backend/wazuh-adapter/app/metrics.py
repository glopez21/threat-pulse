"""Prometheus HTTP instrumentation."""

import time

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Histogram,
    generate_latest,
)
from starlette.responses import Response

REQUEST_COUNT = Counter(
    "http_requests_total", "Total HTTP requests", ["method", "handler", "status"]
)
REQUEST_LATENCY = Histogram(
    "http_request_duration_seconds", "HTTP request latency in seconds", ["method", "handler"]
)
WAZUH_POLLS_TOTAL = Counter("wazuh_polls_total", "Wazuh indexer poll iterations")
WAZUH_INDEXER_ERRORS = Counter("wazuh_indexer_errors_total", "Failed indexer queries")
WAZUH_ALERTS_PUBLISHED = Counter(
    "wazuh_alerts_published_total", "Wazuh alerts published to ThreatPulse", ["severity"]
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
