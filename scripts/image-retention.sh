#!/usr/bin/env bash
# ThreatPulse image retention — safe garbage collection for clu5t3r.
#
# Removes ONLY:
#   - localhost:5122/threatpulse-* images with 12-hex SHA tags older than KEEP_DAYS
#   - dangling (untagged) images
# Protects:
#   - any image referenced by a container (running or stopped)
#   - :latest tags
#   - the current release tag (~/.tp-cd/current-release)
#   - images belonging to other projects (scope is threatpulse-* only)
#
# Usage: KEEP_DAYS=21 scripts/image-retention.sh   (default 14)

set -euo pipefail

KEEP_DAYS="${KEEP_DAYS:-14}"
REGISTRY_PREFIX="localhost:5122/threatpulse-"
CURRENT_SHA="$(cat /root/.tp-cd/current-release 2>/dev/null || cat "$HOME/.tp-cd/current-release" 2>/dev/null || true)"

cutoff=$(date -d "-${KEEP_DAYS} days" +%s)
in_use_ids="$(docker ps -aq | xargs -r docker inspect -f '{{.Image}}' | sort -u || true)"

removed=0
kept_in_use=0

while read -r repo tag id created; do
    [ "$tag" = "<none>" ] && continue
    [ "$tag" = "latest" ] && continue
    [ "$tag" = "$CURRENT_SHA" ] && continue
    case "$repo" in "$REGISTRY_PREFIX"*) ;; *) continue ;; esac
    [[ "$tag" =~ ^[0-9a-f]{12}$ ]] || continue

    created_epoch=$(date -d "$created" +%s 2>/dev/null || echo 9999999999)
    [ "$created_epoch" -ge "$cutoff" ] && continue

    if grep -q "sha256:$id" <<<"$in_use_ids"; then
        kept_in_use=$((kept_in_use+1))
        continue
    fi
    if docker rmi "$repo:$tag" >/dev/null 2>&1; then
        echo "removed $repo:$tag (created $created)"
        removed=$((removed+1))
    else
        kept_in_use=$((kept_in_use+1))
    fi
done < <(docker images --format '{{.Repository}} {{.Tag}} {{.ID}} {{.CreatedAt}}')

docker image prune -f >/dev/null
echo "threatpulse image retention: removed=$removed kept_in_use=$kept_in_use keep_days=$KEEP_DAYS"
