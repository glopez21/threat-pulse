#!/usr/bin/env bash
# ThreatPulse data-layer backup.
#
# Scope: postgres (threatpulse DB), neo4j (graph), grafana (dashboards),
# deploy .env (secrets). siem_logs/timescaledb is intentionally excluded
# (ephemeral telemetry, per backup policy 2026-09-11).
#
# Method:
#   - postgres: online pg_dump (plain SQL) piped to zstd
#   - neo4j:    consistent offline dump — service stopped, dump via
#               `compose run --rm --no-deps`, service restarted (guaranteed)
#   - grafana:  volume tarball while briefly stopped
#   - every artifact verified with `zstd -t`, sha256 recorded in MANIFEST
#
# Rotation: KEEP_DAYS local run-directories under BACKUP_DIR.
# Offsite:  w01f pulls the newest run weekly (systemd user timer there)
#           and verifies against MANIFEST. Replace with NAS when mapped.
#
# Restore (tested procedure):
#   postgres: zstd -d pg.sql.zst -c | \
#             docker exec -i threat-pulse-postgres-1 psql -U threatpulse threatpulse
#   neo4j:    docker compose stop neo4j && \
#             zstd -d neo4j.dump.zst -c | docker compose run --rm --no-deps neo4j \
#               neo4j-admin database load neo4j --from-stdin && \
#             docker compose start neo4j
#   grafana:  docker compose stop grafana && \
#             zstd -d grafana.tar.zst -c | \
#               tar -x -C /var/lib/docker/volumes/threat-pulse_grafana-data --strip-components=1 && \
#             docker compose start grafana
#   .env:     zstd -d env.tar.zst -c | tar -x -C ~/threat-pulse
#
set -euo pipefail

DEPLOY_DIR="${DEPLOY_DIR:-/home/x5pyd3rx/threat-pulse}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/threatpulse}"
KEEP_DAYS="${KEEP_DAYS:-7}"
ZSTD_LEVEL="${ZSTD_LEVEL:-3}"
RUN_USER="${RUN_USER:-x5pyd3rx}"

COMPOSE=(docker compose -p threat-pulse -f "${DEPLOY_DIR}/docker-compose.yml" -f "${DEPLOY_DIR}/docker-compose.clu5t3r.yml")
STAMP="$(date -u +%Y%m%d-%H%M%S)"
RUN_DIR="${BACKUP_DIR}/threatpulse-data-${STAMP}"

log() { echo "[threatpulse-backup] $*"; }

# Always restart what we stopped, even on failure
neostopped=0
grastopped=0
cleanup() {
  if [ "$neostopped" = 1 ]; then
    log "ensuring neo4j restarted"
    "${COMPOSE[@]}" start neo4j >/dev/null 2>&1 || log "WARNING: neo4j restart failed"
  fi
  if [ "$grastopped" = 1 ]; then
    log "ensuring grafana restarted"
    "${COMPOSE[@]}" start grafana >/dev/null 2>&1 || log "WARNING: grafana restart failed"
  fi
}
trap cleanup EXIT

mkdir -p "${RUN_DIR}"

log "== postgres: online pg_dump =="
"${COMPOSE[@]}" exec -T postgres pg_dump -U threatpulse -Fp threatpulse \
  | zstd -q -${ZSTD_LEVEL} -T0 > "${RUN_DIR}/pg.sql.zst"
log "pg.sql.zst: $(stat -c%s "${RUN_DIR}/pg.sql.zst") bytes"

log "== neo4j: offline dump (brief stop) =="
"${COMPOSE[@]}" stop neo4j >/dev/null
neostopped=1
"${COMPOSE[@]}" run --rm --no-deps -T neo4j \
  neo4j-admin database dump neo4j --to-stdout \
  | zstd -q -${ZSTD_LEVEL} -T0 > "${RUN_DIR}/neo4j.dump.zst"
"${COMPOSE[@]}" start neo4j >/dev/null
neostopped=0
log "neo4j.dump.zst: $(stat -c%s "${RUN_DIR}/neo4j.dump.zst") bytes"

log "== grafana: volume tarball (brief stop) =="
"${COMPOSE[@]}" stop grafana >/dev/null
grastopped=1
tar -C /var/lib/docker/volumes/threat-pulse_grafana-data -cf - _data \
  | zstd -q -${ZSTD_LEVEL} -T0 > "${RUN_DIR}/grafana.tar.zst"
"${COMPOSE[@]}" start grafana >/dev/null
grastopped=0
log "grafana.tar.zst: $(stat -c%s "${RUN_DIR}/grafana.tar.zst") bytes"

log "== deploy .env =="
tar -C "${DEPLOY_DIR}" -cf - .env \
  | zstd -q -${ZSTD_LEVEL} -T0 > "${RUN_DIR}/env.tar.zst"
log "env.tar.zst: $(stat -c%s "${RUN_DIR}/env.tar.zst") bytes"

log "== verify =="
: > "${RUN_DIR}/MANIFEST"
echo "host: $(hostname)"            >> "${RUN_DIR}/MANIFEST"
echo "created_utc: ${STAMP}"        >> "${RUN_DIR}/MANIFEST"
echo "pg_version: $("${COMPOSE[@]}" exec -T postgres psql -U threatpulse -tAc 'show server_version' | tr -d '[:space:]')" >> "${RUN_DIR}/MANIFEST"
echo "neo4j_version: 5.26.30"       >> "${RUN_DIR}/MANIFEST"
for f in pg.sql.zst neo4j.dump.zst grafana.tar.zst env.tar.zst; do
  zstd -q -t "${RUN_DIR}/${f}"
  echo "sha256 ${f} $(sha256sum "${RUN_DIR}/${f}" | cut -d' ' -f1)" >> "${RUN_DIR}/MANIFEST"
  echo "bytes ${f} $(stat -c%s "${RUN_DIR}/${f}")"                  >> "${RUN_DIR}/MANIFEST"
done
chown -R "${RUN_USER}:${RUN_USER}" "${RUN_DIR}"
chmod -R go-rwx "${RUN_DIR}"
log "MANIFEST:"
cat "${RUN_DIR}/MANIFEST"

log "== rotate (keep ${KEEP_DAYS} days) =="
find "${BACKUP_DIR}" -maxdepth 1 -type d -name 'threatpulse-data-*' -mtime "+${KEEP_DAYS}" -exec rm -rf {} +

log "== done: ${RUN_DIR} =="
