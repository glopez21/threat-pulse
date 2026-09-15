# Publishing the Public (Community) Edition

This directory contains everything needed to export a sanitized public build
of ThreatPulse to the public GitHub repository.

**The private repo (forgejo on the homelab) remains the single source of
truth. The public repo is generated output — never edit it directly.**

## What it does

`build.sh`:

1. Copies only the paths listed in `MANIFEST` (whitelist approach — new
   private files are never published by accident).
2. Overlays the files in `overrides/` (sanitized README, LICENSE, `.env.example`,
   `.gitignore`, and the "lite" detection engines).
3. Regenerates a trimmed `docker-compose.yml` (`trim_compose.py` +
   `compose-services.txt`).
4. Scrubs internal references (IPs, hostnames, usernames) via sed.
5. Scans the result for every term in `scrub-terms.txt` — the build FAILS if
   anything is found.
6. Initializes the public repo and stages everything for review.

## What stays private

- Full detection research: C2 framework signatures, DGA entropy scoring,
  beacon jitter analysis, cross-axis UEBA fusion (overridden with lite versions)
- All homelab/infra docs (WAZUH_N4N0_RUNBOOK, SHADOWSIM_COMMANDS, OPERATIONS_STRATEGY, ...)
- Internal working notes (NEXT_SESSION.md, notes.md, ...)
- `docker-compose.clu5t3r.yml`, registry workflows (`.forgejo/`), n8n workflows,
  ops scripts, agents, simulator, experimental backend services
- `.env` (never tracked anywhere) — public repo gets the sanitized `.env.example`

## Usage

```bash
# from the repo root
publish/build.sh                        # builds to ../threat-pulse-public
publish/build.sh /path/to/target        # or a custom location

# review the staged result
git -C ../threat-pulse-public diff --cached --stat

# when satisfied — commit and push
git -C ../threat-pulse-public commit -m "Community edition release"
git -C ../threat-pulse-public push public main
```

## Publishing updates later

Re-run `build.sh` after private changes, review the staged diff, commit, push.
The public repo has orphan-style linear history (one commit per release), so
private history never leaks.
