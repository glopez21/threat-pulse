#!/usr/bin/env bash
#
# ThreatPulse Agent Installer v2
# Usage: curl -s http://YOUR_SERVER:8080/scripts/install.sh | bash -s -- \
#            --token <jwt> --source <hostname>
#
set -euo pipefail

THREATPULSE_HOST="${THREATPULSE_HOST:-http://192.168.1.30:8080}"
API_URL="${THREATPULSE_HOST}/api/siem"

# ── Parse arguments ──────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --token) TOKEN="$2"; shift 2 ;;
        --source) SOURCE="$2"; shift 2 ;;
        --api-url) API_URL="$2"; shift 2 ;;
        *) echo "Unknown: $1"; exit 1 ;;
    esac
done

if [[ -z "${TOKEN:-}" ]]; then
    echo "ERROR: --token is required"
    exit 1
fi
SOURCE="${SOURCE:-$(hostname)}"

echo "==> ThreatPulse Agent Installer v2"
echo "    Source:  $SOURCE"
echo "    API URL: $API_URL"
echo ""

# ── Detect package manager ──────────────────────────────────────
install_pipx() {
    if command -v pipx &>/dev/null; then
        echo "  pipx already installed"
        return 0
    fi
    if command -v apt-get &>/dev/null; then
        sudo apt-get update -qq && sudo apt-get install -y -qq python3-pip python3-venv
    elif command -v pacman &>/dev/null; then
        sudo pacman -Sy --noconfirm python-pipx
    elif command -v dnf &>/dev/null; then
        sudo dnf install -y pipx
    elif command -v brew &>/dev/null; then
        brew install pipx
    else
        python3 -m pip install --user pipx
    fi
    python3 -m pipx ensurepath
    export PATH="$HOME/.local/bin:$PATH"
    echo "  pipx installed"
}

install_agent() {
    if command -v threatpulse-agent &>/dev/null; then
        echo "  Agent already installed, upgrading..."
        pipx upgrade threatpulse-agent 2>/dev/null || true
        return 0
    fi

    TMPDIR=$(mktemp -d)
    trap "rm -rf $TMPDIR" EXIT

    echo "  Downloading agent..."
    WHEEL_URL="${THREATPULSE_HOST}/scripts/threatpulse_agent-2.0.0-py3-none-any.whl"
    if curl -sf "$WHEEL_URL" -o "$TMPDIR/agent.whl"; then
        pipx install "$TMPDIR/agent.whl"
        pipx inject threatpulse-agent docker 2>/dev/null || true
    else
        echo "  Wheel not found, installing from source..."
        TAR_URL="${THREATPULSE_HOST}/scripts/threatpulse-agent.tar.gz"
        if curl -sf "$TAR_URL" -o "$TMPDIR/agent.tar.gz"; then
            cd "$TMPDIR" && tar xzf agent.tar.gz
            pipx install ./threatpulse-agent
            pipx inject threatpulse-agent docker 2>/dev/null || true
        else
            echo "  Tarball not found, trying pipx from git..."
            pipx install "threatpulse-agent @ git+https://github.com/threatpulse/threatpulse-agent.git"
        fi
    fi
    echo "  Agent installed"
}

write_config() {
    local config_dir="/etc/threatpulse-agent"
    sudo mkdir -p "$config_dir" /var/lib/threatpulse-agent
    cat <<EOF | sudo tee "$config_dir/.env" >/dev/null
THREATPULSE_API_URL=${API_URL}
THREATPULSE_TOKEN=${TOKEN}
THREATPULSE_SOURCE=${SOURCE}
THREATPULSE_INTERVAL=30
THREATPULSE_LOG_DIR=/var/log
THREATPULSE_QUEUE_PATH=/var/lib/threatpulse-agent/queue.db
EOF
    echo "  Config written to $config_dir/.env"
}

setup_service() {
    if command -v systemctl &>/dev/null; then
        AGENT_BIN=$(command -v threatpulse-agent || echo "/usr/local/bin/threatpulse-agent")
        cat <<EOF | sudo tee /etc/systemd/system/threatpulse-agent.service >/dev/null
[Unit]
Description=ThreatPulse Agent — Remote log collection
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${AGENT_BIN} run
Restart=always
RestartSec=10
User=root
EnvironmentFile=/etc/threatpulse-agent/.env

[Install]
WantedBy=multi-user.target
EOF
        sudo systemctl daemon-reload
        sudo systemctl enable --now threatpulse-agent
        echo "  systemd service started"
    elif command -v rc-update &>/dev/null; then
        echo "  OpenRC detected — manual setup required"
    else
        echo "  No systemd found — run: threatpulse-agent run"
    fi
}

echo "==> Step 1: Installing pipx"
install_pipx

echo "==> Step 2: Installing threatpulse-agent"
install_agent

echo "==> Step 3: Writing config"
write_config

echo "==> Step 4: Setting up service"
setup_service

echo ""
echo "==> Done! Agent '${SOURCE}' is now sending logs to ThreatPulse."
echo "    Check the SIEM at ${THREATPULSE_HOST}/siem"
