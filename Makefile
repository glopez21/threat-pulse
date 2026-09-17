.PHONY: install lint lint-py lint-ts fmt typecheck test test-py test-frontend build build-py build-frontend clean docker-up docker-down docker-build

SERVICES := $(notdir $(wildcard backend/*/))
PY_SERVICES := $(filter-out siem-dashboard security-automation gateway,$(SERVICES))
PY_DIRS := $(addprefix backend/,$(PY_SERVICES)) threat-intel agents/threatpulse-agent simulator

# ------------------------------------------------------------------
# Install
# ------------------------------------------------------------------
install: install-py install-frontend

install-py:
	uv sync --dev

install-frontend:
	cd frontend && npm ci

# ------------------------------------------------------------------
# Lint
# ------------------------------------------------------------------
lint: lint-py lint-ts

lint-py:
	ruff check $(PY_DIRS) tests/ main.py

lint-ts:
	cd frontend && npm run lint

# ------------------------------------------------------------------
# Format check
# ------------------------------------------------------------------
fmt:
	black --check $(PY_DIRS) tests/ main.py

# ------------------------------------------------------------------
# Type check
# ------------------------------------------------------------------
typecheck: typecheck-py typecheck-ts

typecheck-py:
	@status=0; \
	for dir in $(PY_DIRS) tests/; do \
	  echo ">>> mypy $$dir"; \
	  mypy $$dir --ignore-missing-imports || status=1; \
	done; \
	exit $$status

typecheck-ts:
	cd frontend && npx tsc --noEmit

# ------------------------------------------------------------------
# Test
# ------------------------------------------------------------------
test: test-py test-frontend

test-py:
	pytest tests/ backend/alerting-service/tests/ -v --tb=short --cov=.

test-frontend:
	@echo "No frontend test framework configured yet. Add vitest, jest, or cypress."
	cd frontend && npm run build  # verify it compiles

# ------------------------------------------------------------------
# Security audit
# ------------------------------------------------------------------
audit: audit-py audit-frontend

audit-py:
	@echo "Checking for known vulnerabilities in Python deps..."
	-pip-audit -r backend/auth-service/requirements.txt
	@echo "Add more -r flags as services are audited."

audit-frontend:
	cd frontend && npm audit --audit-level=high || true

# ------------------------------------------------------------------
# Build Docker images
# ------------------------------------------------------------------
build: build-py build-frontend

build-py:
	@for dir in backend/auth-service backend/incident-response backend/siem-app \
	            backend/vuln-scanner backend/security-orchestrator \
	            backend/correlation-service backend/enrichment-service \
	            backend/alerting-service backend/container-monitor \
	            backend/hunting-service backend/forensics-service \
	            backend/playbook-builder backend/news-intel-service \
	            backend/network-monitor threat-intel; do \
	  name=$$(basename $$dir); \
	  echo ">>> Building $$name..."; \
	  docker build -t threatpulse/$$name:latest $$dir; \
	done

build-frontend:
	docker build -t threatpulse/frontend:latest frontend

build-simulator:
	docker build -t threatpulse/simulator:latest simulator

# ------------------------------------------------------------------
# Docker Compose shortcuts
# ------------------------------------------------------------------
up:
	docker compose up -d

down:
	docker compose down

logs:
	docker compose logs -f

ps:
	docker compose ps

restart:
	docker compose restart

# ------------------------------------------------------------------
# Clean
# ------------------------------------------------------------------
clean:
	rm -rf frontend/dist
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .pytest_cache -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .ruff_cache -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .mypy_cache -exec rm -rf {} + 2>/dev/null || true
