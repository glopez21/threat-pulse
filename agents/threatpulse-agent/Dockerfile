FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONFAULTHANDLER=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    docker.io \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir uv

COPY requirements.txt .
RUN uv pip install --system --no-cache -r requirements.txt

COPY . .
RUN uv pip install --system --no-cache -e ".[docker]"

RUN useradd --create-home --shell /bin/bash appuser && \
    chown -R appuser:appuser /app && \
    mkdir -p /var/lib/threatpulse-agent /var/log/threatpulse-agent && \
    chown -R appuser:appuser /var/lib/threatpulse-agent /var/log/threatpulse-agent
USER appuser

VOLUME ["/var/log", "/var/lib/threatpulse-agent", "/var/run/docker.sock"]

# Non-blocking liveness probe. `threatpulse-agent status` opens the WAL SQLite
# queue with a 30s busy-timeout and blocks on this agent's own write lock when
# forwarding is active, exceeding the healthcheck timeout and falsely reporting
# unhealthy. A kill -0 on PID 1 plus queue-file existence never contends on the DB.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD-SHELL kill -0 1 2>/dev/null && test -f /var/lib/threatpulse-agent/queue.db

ENTRYPOINT ["threatpulse-agent"]
CMD ["run"]
