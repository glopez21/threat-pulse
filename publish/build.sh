#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# ThreatPulse — Public Edition builder
#
# Exports a sanitized "community edition" of the repo to a separate directory,
# ready to be pushed to the public GitHub repository.
#
# Usage:
#   publish/build.sh [target-dir]
#
# Steps:
#   1. Copy whitelisted paths (MANIFEST) with global excludes
#   2. Overlay overrides (publish/overrides/)
#   3. Generate trimmed docker-compose.yml (compose-services.txt + MANIFEST)
#   4. Scrub internal references via sed
#   5. Scan for forbidden terms (scrub-terms.txt) — FAILS the build on any hit
#   6. Initialize git repo and stage everything (no commit — review first)
# ---------------------------------------------------------------------------
set -euo pipefail

PUBLISH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$(cd "$PUBLISH_DIR/.." && pwd)"
TARGET_DIR="${1:-$(dirname "$SOURCE_DIR")/threat-pulse-public}"

if [ "$SOURCE_DIR" = "$TARGET_DIR" ] || [ "$TARGET_DIR" = "/" ]; then
    echo "ERROR: refusing to build into source dir or root" >&2
    exit 1
fi

echo "==> Source: $SOURCE_DIR"
echo "==> Target: $TARGET_DIR"

# ---------------------------------------------------------------------------
# 1. Copy manifest paths (with global excludes)
# ---------------------------------------------------------------------------
rm -rf "$TARGET_DIR"
mkdir -p "$TARGET_DIR"

EXCLUDES=(
    --exclude '.venv/' --exclude 'node_modules/' --exclude '__pycache__/'
    --exclude '*.pyc' --exclude '*.pyo' --exclude '.pytest_cache/'
    --exclude '.mypy_cache/' --exclude '.ruff_cache/' --exclude '.coverage'
    --exclude 'htmlcov/' --exclude 'dist/' --exclude '*.egg-info/'
    --exclude '*.tar.gz' --exclude '.env' --exclude '.DS_Store'
    --exclude 'nginx.clu5t3r.conf' --exclude 'letsencrypt/'
    --exclude '.git/' --exclude '.github/' --exclude '.forgejo/'
    --exclude '.gitlab-ci.yml' --exclude 'uv.lock.tmp'
)

while IFS= read -r line; do
    case "$line" in ''|\#*) continue ;; esac
    [ -e "$SOURCE_DIR/$line" ] || { echo "WARNING: manifest path missing: $line" >&2; continue; }
    # -R with the /./ anchor preserves the relative path (docs/API.md -> docs/API.md)
    rsync -aR "${EXCLUDES[@]}" "$SOURCE_DIR/./$line" "$TARGET_DIR/"
done < "$PUBLISH_DIR/MANIFEST"

# ---------------------------------------------------------------------------
# 2. Apply overrides
# ---------------------------------------------------------------------------
while IFS= read -r f; do
    case "$f" in ''|\#*) continue ;; esac
    rel="${f#$PUBLISH_DIR/overrides/}"
    mkdir -p "$TARGET_DIR/$(dirname "$rel")"
    cp "$f" "$TARGET_DIR/$rel"
done < <(find "$PUBLISH_DIR/overrides" -type f)

# ---------------------------------------------------------------------------
# 3. Trim docker-compose.yml
# ---------------------------------------------------------------------------
python3 "$PUBLISH_DIR/trim_compose.py" "$SOURCE_DIR" "$TARGET_DIR" "$PUBLISH_DIR"

# ---------------------------------------------------------------------------
# 4. Scrub internal references
# ---------------------------------------------------------------------------
SCRUBS=(
    -e 's#http://192\.168\.1\.33:28000#http://localhost:28000#g'
    -e 's#augur\.4rch3\.io#augur.example.com#g'
    -e 's#git\.4rch3\.io#github.com#g'
    -e 's#192\.168\.1\.33#192.0.2.10#g'
    -e 's#192\.168\.1\.160#192.0.2.20#g'
    -e 's#10\.20\.30\.#10.0.30.#g'
    -e 's#4rch3\.io#example.com#g'
    -e 's#localhost:5122#registry.local:5122#g'
    -e 's#clu5t3r#homelab#g'
    -e 's#x5pyd3rx#admin#g'
    -e 's#n4n0#node02#g'
    -e 's#61-72-6b-68-e9/threat-pulse#YOUR_USER/threat-pulse#g'
)
grep -rlI -e . --exclude-dir=.git "$TARGET_DIR" 2>/dev/null \
    | xargs -r sed -i "${SCRUBS[@]}"

# ---------------------------------------------------------------------------
# 5. Leak scan — abort on any forbidden term
# ---------------------------------------------------------------------------
echo "==> Scanning for forbidden terms..."
mapfile -t TERMS < <(grep -vE '^\s*(#|$)' "$PUBLISH_DIR/scrub-terms.txt" || true)
[ ${#TERMS[@]} -gt 0 ] || { echo "ERROR: scrub-terms.txt is empty"; exit 1; }

PATTERN=$(IFS='|'; echo "${TERMS[*]}")
# PLACEHOLDER_MARKS: doc-example markers that make a hit a false positive
PLACEHOLDER_MARKS='xxxx|changeme|your_|placeholder|tp_sk_|example\.'
if rg -i -n --no-messages -g '!.git' "$PATTERN" "$TARGET_DIR" | grep -viE "$PLACEHOLDER_MARKS"; then
    echo ""
    echo "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
    echo " LEAK SCAN FAILED — forbidden terms found above."
    echo " Fix the source/overrides and re-run. NOTHING WAS PUSHED."
    echo "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
    exit 1
fi
echo "    clean."

# ---------------------------------------------------------------------------
# 6. git init + stage
# ---------------------------------------------------------------------------
if [ ! -d "$TARGET_DIR/.git" ]; then
    git -C "$TARGET_DIR" init -b main -q
fi
git -C "$TARGET_DIR" add -A
echo ""
echo "==> Public edition staged in: $TARGET_DIR"
echo "    Review with: git -C $TARGET_DIR diff --cached"
echo "    Then commit and push to the public remote."
