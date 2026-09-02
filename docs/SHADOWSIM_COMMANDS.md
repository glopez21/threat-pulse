# ShadowSim Commands — Trigger Attacks Against All LXC VMs for ThreatPulse Detection

Run everything from the w01f/4er0 box (where the shadowsim venv + `~/.ssh/lxc_tunnel` live), NOT on clu5t3r.

```bash
SS=/home/w01f/projects/shadowsim/.venv/bin/python3 /home/w01f/projects/shadowsim/main.py
TP=https://threatpulse.4rch3.io      # live ThreatPulse
```

## LXC VM inventory

The clu5t3r LXC VMs are reachable from w01f ONLY over the socbr0 management bridge via
clu5t3r (their `eth0` is ipvlan-on-WiFi and has no LAN path). Each VM's **SSH (22)** is at its
socbr0 `eth1` IP below. `topology.yaml` maps every VM to a local tunnel port (`ssh_ip: 127.0.0.1`).

- **clu5t3r** (`192.168.1.33`), socbr0 `eth1` 10.20.30.10-20:
  admin `.10`, attacker `.11`, attacker2 `.12`, client1 `.13`, client2 `.14`, monitor `.15`,
  testbox `.16`, victim1 `.17`, victim2 `.18`, victim3 `.19`, worker `.20`
  (tunnel ports 2222-2232 in that order). All 11 auth with `~/.ssh/lxc_tunnel` (verified).
  Shadowsim now runs **each scenario against every one of these victims**, so live attacks span
  the whole fleet (attacker `.11` is the source role; the other 10 are targets).
- **n4n0** (`192.168.1.160`): not yet wired — see `WAZUH_N4N0_RUNBOOK.md`; requires its socbr0
  renumber + VM agent enrollment (sudo-gated, manual). Its VMs are not on the clu5t3r socbr0.

---

## 0. Auto-tunnel (run from w01f) — do this FIRST for live mode

One command brings up SSH local-forward tunnels from w01f to every clu5t3r LXC VM's SSH via
clu5t3r (no NAT/forwarding/VM-routing changes needed). Path:
`shadowsim → 127.0.0.1:<port> → clu5t3r → 10.20.30.<x>:22`.

```bash
cd /home/w01f/projects/shadowsim
./scripts/setup_tunnels.sh          # open all 11 tunnels (idempotent)
./scripts/setup_tunnels.sh status   # which ports are listening
./scripts/setup_tunnels.sh stop     # tear down
```

First run only, seed the tunnel host keys once so `validate`/`run` don't complain:
```bash
for p in 2222 2223 2224 2225 2226 2227 2228 2229 2230 2231 2232; do
  ssh-keygen -R "[127.0.0.1]:$p" 2>/dev/null; ssh-keyscan -p $p -T 3 127.0.0.1 2>/dev/null >> ~/.ssh/known_hosts
done
```

Verify connectivity to every VM (port-scans the tunnel SSH endpoints):
```bash
$SS validate --topology /home/w01f/projects/shadowsim/topology.yaml
```

---

## 1. Local mode — SYNTHETIC events, POSTed straight to TP SIEM + EventFlow + Augur

`--local` runs the generator **locally on w01f** (no SSH, no VM touches) and POSTs events. It does
**NOT** read `topology.yaml` — `run_scenario_local` builds a hardcoded
`local_topology` (victim `10.0.1.15`, attacker `45.33.32.156`). So **local events carry those
placeholder IPs** unless you override them via `--topology`/topology edits — they are NOT the real
VM IPs. Use this to drive the **tier-2 SOC stack** (Augur aggregation + EventFlow correlation +
TP SIEM) with a full burst in seconds.

`--post` is a comma-separated `format=url` list. Each format fires for **every** generated event:
- `augur=<url>`    → POST Augur-schema events to the Augur hub (`AUGUR_HUB_URL=https://augur.4rch3.io`)
- `eventflow=<url>`→ POST to EventFlow correlation (API key auto-read from `.shadowsim.env`)
- `threatpulse=<url>` → POST TP-schema events to `{url}/api/siem/api/v1/logs` (pass the `/api/siem` base)

Single scenario, all three destinations (tier-2 SOC / Augur):
```bash
$SS run ssh-brute-force data-exfil --local --mode concurrent --rate-limit 500 \
     --format all \
     --post augur=https://augur.4rch3.io,eventflow=http://127.0.0.1:8700,threatpulse=$TP/api/siem \
     --tenant-id 091d6898-68f4-4d6e-9741-707bfe92d01a
```

Full malicious kill-chain in one burst (multi-tenant):
```bash
$SS run port-scan ssh-brute-force ddos-attack data-exfil c2-beacon web-attack ransomware-sim persistence-sim dns-tunnel \
     --local --mode concurrent --rate-limit 500 --format all \
     --post augur=https://augur.4rch3.io,eventflow=http://127.0.0.1:8700,threatpulse=$TP/api/siem \
     --tenant-id 091d6898-68f4-4d6e-9741-707bfe92d01a
```

> To make local events carry the REAL LXC VM IPs, edit `topology.yaml` and provide it explicitly;
> `local_engine` only uses `local_topology` when none is supplied. For genuine end-to-end asset-IP
> attribution, prefer live mode (§2).

---

## 2. Live mode — REAL tool-based attacks through the LXC VMs (verified)

Requires §0 tunnels up. Runs real Hydra/nmap/apache-bench inside the `attacker` VM against the
victim VMs (confirmed working for attacker → victim1/2/3). The resulting detections flow through
the VMs' **Wazuh agents → Wazuh manager (1514) → ThreatPulse integration** — real monitored-asset
IP attribution (10.20.30.x).

```bash
# Single scenario, live tools:
$SS run ssh-brute-force --mode sequential --rate-limit 100 --verify
$SS run port-scan       --mode sequential --rate-limit 300 --verify
$SS run c2-beacon       --mode sequential --rate-limit 60  --verify
$SS run ddos-attack     --mode sequential --rate-limit 300 --verify
$SS run data-exfil      --mode sequential --rate-limit 60  --verify

# Full chaos — shuffle all scenarios with random delays through the VMs:
$SS run --mode chaos --rate-limit 400 --verify

# Chains (recon -> escalate -> pivot -> exfil):
$SS chain run ssh-intrusion --mode concurrent --verify
$SS chain run soc2_priv_esc_lateral --mode concurrent --verify

# APT / full-chain presets
$SS presets apt-simulation --mode concurrent
$SS presets lateral-movement --mode concurrent
$SS presets ransomware-chain --mode concurrent
```

> Shadowsim iterates **every** `victim` in the topology, so each scenario is launched against all
> 10 targets (not just the first). `--post` is only honored in `--local` mode; in live mode events
> ship via the agents (Wazuh → TP), not via `--post`.

---

## 3. Topology: cover ALL LXC VMs (edit `topology.yaml`)

`/home/w01f/projects/shadowsim/topology.yaml` already maps every clu5t3r VM by role+tunnel port (§0). Keep
`role: attacker` on attacker boxes, `role: victim` on each victim, plus the `siem-collector`.
The runners now fan every scenario out across **all** victims automatically, so no per-victim
swap is needed to encompass the whole fleet. (To target a single VM, point a run at a trimmed
topology file.)

Example skeleton:
```yaml
servers:
  - role: attacker
    name: attacker
    ip: 10.20.30.11
    ssh_ip: 127.0.0.1
    ssh_port: 2223
    ssh_user: root
    ssh_key: ~/.ssh/lxc_tunnel
  - role: victim
    name: victim2
    ip: 10.20.30.18
    ssh_ip: 127.0.0.1
    ssh_port: 2230
    ssh_user: root
    ssh_key: ~/.ssh/lxc_tunnel
  - role: siem-collector
    name: threatpulse-siem
    ip: 192.168.1.30
    ssh_user: w01f
    ssh_key: ~/.ssh/id_ed25519
    project_endpoints:
      threatpulse_siem: https://threatpulse.4rch3.io/api/siem
```

---

## 4. CVE exploit examples (`attack run`)
```bash
$SS attack run CVE-2021-41773 --target 10.20.30.19 --port 8080 --cmd '/etc/passwd'
$SS attack run CVE-2021-44228 --target 10.20.30.11 --port 8443
$SS attack run CVE-2021-4034 --target 10.20.30.17 --ssh-user root
$SS attack run CVE-2022-0847 --target 10.20.30.18 --ssh-user root
```

---

## Verification
After running, ThreatPulse detects them (alerting/correlation/UEBA):
- Dashboard top attackers / attack types: `https://threatpulse.4rch3.io/`
- Augur tier-2 hub: `https://augur.4rch3.io/`
- Confirm alert titles ("Port Scan", "SSH Brute Force", "Lateral Movement", ...):
```bash
curl -s "$TP/api/siem/api/v1/logs?limit=1" | head -c 300
```

## Pitfalls
- Use **literal** `$TP`; avoid zsh `$VAR:latest`-style modifiers mangling values in double quotes.
- `--local` events carry placeholder IPs (10.0.1.15 / 45.33.32.156) by default — use §2 live mode
  for real asset-IP attribution.
- Local mode deps live in the shadowsim venv: `~/.venv/bin/python3` (fastapi/httpx/faker).
- `~/.ssh/lxc_tunnel` is authorized on **all 11** clu5t3r VMs (root), so live attacks can reach the
  whole fleet.
- Slow scenarios (e.g. c2-beacon, ~5 min per victim) multiply across the 10 targets — budget time
  when running the full chaos suite.
- Live mode: `--post` is ignored; events reach TP via the Wazuh agents, so keep those attached.
