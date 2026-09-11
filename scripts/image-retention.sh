#!/usr/bin/env bash
# ThreatPulse image retention — safe garbage collection for clu5t3r.
#
# Removes ONLY (scoped to localhost:5122/threatpulse-* repos):
#   - SHA-tagged images whose underlying COMMIT is older than KEEP_DAYS
#     (image CreatedAt is unreliable: fully-cached rebuilds inherit old layer
#      timestamps, so age is resolved via git from the canonical deploy dir)
#   - one-off phase1* experiment tags
#   - dangling (untagged) images
#   - build cache entries untouched for 7 days
# Protects:
#   - :latest tags
#   - the current release tag (/root/.tp-cd/current-release)
#   - any image referenced by a container (running or stopped)
#   - SHA tags whose commit cannot be resolved in the deploy repo (safe default)
#   - images belonging to other projects
#
# Usage: KEEP_DAYS=21 threatpulse-image-retention.sh   (default 14)

set -euo pipefail

KEEP_DAYS="${KEEP_DAYS:-14}"
REGISTRY_PREFIX="localhost:5122/threatpulse-"
DEPLOY_DIR="${DEPLOY_DIR:-/home/x5pyd3rx/threat-pulse}"
CURRENT_SHA="$(cat /root/.tp-cd/current-release 2>/dev/null || cat "$HOME/.tp-cd/current-release" 2>/dev/null || true)"

cutoff=$(date -d "-${KEEP_DAYS} days" +%s)
in_use_ids="$(docker ps -aq | xargs -r docker inspect -f '{{.Image}}' | sort -u || true)"

removed=0
kept=0

while read -r repo tag id; do
    [ "$tag" = "<none>" ] && continue
    [ "$tag" = "latest" ] && continue
    [ "$tag" = "$CURRENT_SHA" ] && continue
    case "$repo" in "$REGISTRY_PREFIX"*) ;; *) continue ;; esac

    if [[ "$tag" =~ ^[0-9a-f]{12}$ ]]; then
        commit_ct="$(git -C "$DEPLOY_DIR" log -1 --format=%ct "${tag}^{commit}" 2>/dev/null || true)"
        if [ -z "$commit_ct" ]; then
            kept=$((kept+1))
            continue
        fi
        [ "$commit_ct" -ge "$cutoff" ] && continue
    elif [[ "$tag" == phase1* ]]; then
        : # one-off experiment tags — always eligible
    else
        continue
    fi

    if grep -q "sha256:$id" <<<"$in_use_ids"; then
        kept=$((kept+1))
        continue
    fi
    if docker rmi "$repo:$tag" >/dev/null 2>&1; then
        echo "removed $repo:$tag"
        removed=$((removed+1))
    else
        kept=$((kept+1))
    fi
done < <(docker images --format '{{.Repository}} {{.Tag}} {{.ID}}')

docker image prune -f >/dev/null
docker builder prune -f --filter until=168h >/dev/null 2>&1 || true
echo "threatpulse image retention: removed=$removed kept=$kept keep_days=$KEEP_DAYS"
