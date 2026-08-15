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

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD threatpulse-agent status --queue /var/lib/threatpulse-agent/queue.db > /dev/null || exit 1

ENTRYPOINT ["threatpulse-agent"]
CMD ["run"]
