#!/bin/bash
# Quick start script for ThreatPulse

set -e

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "╔════════════════════════════════════════════════════════╗"
echo "║                  ThreatPulse - Quick Start              ║"
echo "╚════════════════════════════════════════════════════════╝"

# Check if .env exists
if [ ! -f "$PROJECT_DIR/.env" ]; then
    echo "Creating .env file from template..."
    cp "$PROJECT_DIR/.env.example" "$PROJECT_DIR/.env"
    echo "Created .env file. You may want to edit it for custom settings."
fi

# Parse arguments
WITH_SIMULATOR=false
case "$1" in
    --with-simulator|-s)
        WITH_SIMULATOR=true
        shift
        ;;
esac

echo ""
echo "Starting services..."
if [ "$WITH_SIMULATOR" = true ]; then
    echo "Including data simulator..."
    docker-compose --profile simulator up -d
else
    docker-compose up -d
fi

echo ""
echo "Waiting for services to be ready..."
sleep 10

echo ""
echo "╔════════════════════════════════════════════════════════╗"
echo "║                  Services Started                       ║"
echo "╠════════════════════════════════════════════════════════╣"
echo "║                                                        ║"
echo "║  Frontend Dashboard:  http://localhost                   ║"
echo "║  Traefik Dashboard:   http://localhost:8080             ║"
echo "║  Grafana:             http://localhost:3000              ║"
echo "║  Prometheus:          http://localhost:9090              ║"
echo "║  n8n Workflows:       http://localhost:5678              ║"
echo "║                                                        ║"
echo "║  Default Login: admin / admin                          ║"
echo "║                                                        ║"
echo "╠════════════════════════════════════════════════════════╣"

if [ "$WITH_SIMULATOR" = true ]; then
    echo "║  Simulator:           Running in background            ║"
    echo "║  View logs:           docker-compose logs simulator    ║"
fi

echo "╚════════════════════════════════════════════════════════╝"

echo ""
echo "To run the data simulator manually:"
echo "  cd simulator && python main.py"
echo ""
echo "To stop all services:"
echo "  docker-compose down"
echo ""