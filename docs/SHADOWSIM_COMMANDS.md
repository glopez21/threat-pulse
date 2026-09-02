# ShadowSim Commands — Trigger Attacks Against All LXC VMs for ThreatPulse Detection

Run everything from the w01f box (where the shadowsim venv + `~/.ssh/lxc_tunnel` live), NOT on clu5t3r.

```bash
SS=/home/w01f/projects/shadowsim/.venv/bin/python3 /home/w01f/projects/shadowsim/main.py
TP=https://threatpulse.4rch3.io      # live ThreatPulse
```

## LXC VM inventory (targets)
- **clu5t3r** (`192.168.1.33`): admin `.50`, attacker `.53`, attacker2 `.59`, client1 `.56`, client2 `.57`, monitor `.54`, testbox `.50`, victim1 `.51`, victim2 `.52`, victim3 `.58`, worker `.55`
- **n4n0** (`192.168.1.160`): admin `.90`, attacker `.91`, attacker2 `.92`, client1 `.93`, client2 `.94`, monitor `.95`, testbox `.96`, victim1 `.97`, victim2 `.98`, worker — (192.168.1.90-98)

Use these as `--target` / in the topology's `victim`/`attacker` roles so events carry the real monitored asset IPs.

---

## 1. Reliable local mode — POST events straight to live ThreatPulse (no SSH required)

This generates realistic malicious events locally and POSTs them to ThreatPulse's SIEM endpoint, which its alerting/correlation then detects. Does NOT need the reverse SSH tunnels.

```bash
# Single scenario, all malicious vectors
$SS run port-scan        --local --rate-limit 300 --format threatpulse --post threatpulse=$TP/api/siem
$SS run ssh-brute-force  --local --rate-limit 300 --format threatpulse --post threatpulse=$TP/api/siem
$SS run ddos-attack      --local --rate-limit 300 --format threatpulse --post threatpulse=$TP/api/siem
$SS run data-exfil       --local --rate-limit 300 --format threatpulse --post threatpulse=$TP/api/siem
$SS run c2-beacon        --local --rate-limit 300 --format threatpulse --post threatpulse=$TP/api/siem
$SS run web-attack       --local --rate-limit 300 --format threatpulse --post threatpulse=$TP/api/siem
$SS run ransomware-sim   --local --rate-limit 300 --format threatpulse --post threatpulse=$TP/api/siem
$SS run persistence-sim  --local --rate-limit 300 --format threatpulse --post threatpulse=$TP/api/siem
$SS run dns-tunnel       --local --rate-limit 300 --format threatpulse --post threatpulse=$TP/api/siem
```

Batch them (concurrent) to fire a full kill-chain burst at once:
```bash
$SS run port-scan ssh-brute-force ddos-attack data-exfil c2-beacon web-attack ransomware-sim persistence-sim \
     --local --mode concurrent --rate-limit 500 --format threatpulse --post threatpulse=$TP/api/siem
```

For multi-tenant TP/EventFlow forwarding, add the tenant:
```bash
$SS run ssh-brute-force --local --format threatpulse --post threatpulse=$TP/api/siem \
     --tenant-id 091d6898-68f4-4d6e-9741-707bfe92d01a
```

Set each event's source/destination to the real LXC VM IPs by extending the topology (see §3) so `get_server_by_role` picks attacker=`192.168.1.53` / a victim=`192.168.1.51` and the local event carries those IPs.

---

## 2. Live mode — real tool-based attacks over the reverse SSH tunnels

Requires the LXC reverse tunnels (127.0.0.1:2222-2225) to be up and `STRICT_DEPENDENCIES=true` in `.shadowsim.env`. These run real Hydra/nmap/apache-bench inside the attacker VM against the victim VM, then forward events to ThreatPulse.

```bash
# Ensure tunnels (from LXC VMs back to w01f):
#   attacker -> 127.0.0.1:2222   victim1 -> 127.0.0.1:2223
#   victim2  -> 127.0.0.1:2224   victim3 -> 127.0.0.1:2225

# Single scenario, live tools:
$SS run ssh-brute-force --mode sequential --rate-limit 100 --verify
$SS run port-scan       --mode sequential --rate-limit 300 --verify
$SS run c2-beacon       --mode sequential --rate-limit 60  --verify
$SS run ddos-attack     --mode sequential --rate-limit 300 --verify
$SS run data-exfil      --mode sequential --rate-limit 60  --verify

# Chain (Linux attack chain: recon -> escalate -> pivot -> exfil):
$SS chain run ssh-intrusion --mode concurrent --verify
$SS chain run soc2_priv_esc_lateral --mode concurrent --verify

# APT / full-chain presets
$SS presets apt-simulation --mode concurrent
$SS presets lateral-movement --mode concurrent
$SS presets ransomware-chain --mode concurrent
```

---

## 3. Topology: cover ALL LXC VMs (edit `topology.yaml`)

To have every LXC VM be an attack target/source (not just the 4 currently listed), replace `topology.yaml` `servers:` with entries for each VM. Keep `role: attacker` on `attacker` boxes and `role: victim` on each victim; shadowsim picks the first of each role, so run per-node by swapping the file or adding every box with distinct `name`.

Example skeleton (repeat for clu5t3r `.50-.60` and n4n0 `.90-.98`):
```yaml
servers:
  - role: attacker
    name: clu5t3r-attacker
    ip: 192.168.1.53
    ssh_ip: 127.0.0.1
    ssh_port: 2222
    ssh_user: root
    ssh_key: ~/.ssh/lxc_tunnel
  - role: victim
    name: victim1
    ip: 192.168.1.51
    ssh_ip: 127.0.0.1
    ssh_port: 2223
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
$SS attack run CVE-2021-41773 --target 192.168.1.58 --port 8080 --cmd '/etc/passwd'
$SS attack run CVE-2021-44228 --target 192.168.1.53 --port 8443
$SS attack run CVE-2021-4034 --target 192.168.1.51 --ssh-user root
$SS attack run CVE-2022-0847 --target 192.168.1.52 --ssh-user root
```

---

## Verification
After running, ThreatPulse detects them (alerting/correlation/UEBA):
- Dashboard top attackers / attack types: `https://threatpulse.4rch3.io/`
- Count flows/logs ingested, confirm alert titles ("Port Scan", "SSH Brute Force", "Lateral Movement", etc.):
```bash
curl -s "$TP/api/siem/api/v1/logs?limit=1" | head -c 300
```

## Pitfalls
- Use **literal** `$TP`, avoid `zsh` expansion pitfalls with `$VAR:latest`-style modifiers in double quotes.
- Local mode needs deps: `pip install -r requirements.txt` in the venv (`httpx faker dateutil`).
- For live mode, the reverse SSH tunnels (127.0.0.1:2222-2225) must be up; otherwise use §1 local mode.
