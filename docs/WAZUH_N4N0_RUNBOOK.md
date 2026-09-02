# Wazuh Agent Enrollment Runbook — n4n0 (x5pyd3rx-NN)

## Status
- **clu5t3r is DONE.** Wazuh stack restarted; 11 LXC VM agents (10.20.30.10-20) + host agent (id 012, tracking Docker container logs) all **active**.
- **n4n0 is PENDING.** Requires sudo on n4n0 (passphrase-protected). The steps below must be run on n4n0.

## Goal
1. Install a Wazuh agent on the **n4n0 host** so it reports to clu5t3r's manager over the LAN.
2. Renumber n4n0's management bridge to a non-colliding subnet and route it to clu5t3r so all **n4n0 LXC VMs** reach the manager and enroll.

## Why
- clu5t3r's manager is reachable from the **n4n0 host** directly over the LAN: `192.168.1.33:1514`.
- n4n0's LXC VMs **cannot** reach it: their `eth0` (192.168.1.90-98) is `ipvlan` on WiFi (no L2 connectivity — can't even ping the gateway), and their `eth1` (10.20.30.50-60) is on n4n0's **own** socbr0 (10.20.30.0/24), which is a separate NAT'd subnet and collides with clu5t3r's socbr0 (also 10.20.30.0/24).
- Fix: renumber n4n0's socbr0 to `10.20.31.0/24`, renumber the VMs' eth1 to match, and route n4n0 → clu5t3r over the LAN.

## Reference data
- clu5t3r host: `192.168.1.33`, manager/gateway `10.20.30.1`, manager API port `55000`, agent ports `1514`/`1515`.
- n4n0 host: `192.168.1.160`.
- n4n0 VMs (all Ubuntu, eth1 currently `10.20.30.x`, no agent installed):

| VM        | eth1 (now) | eth1 (new) | 
|-----------|-----------|-----------|
| admin     | 10.20.30.50 | 10.20.31.50 |
| attacker  | 10.20.30.51 | 10.20.31.51 |
| attacker2 | 10.20.30.52 | 10.20.31.52 |
| client1   | 10.20.30.53 | 10.20.31.53 |
| client2   | 10.20.30.54 | 10.20.31.54 |
| monitor   | 10.20.30.55 | 10.20.31.55 |
| testbox   | 10.20.30.56 | 10.20.31.56 |
| victim1   | 10.20.30.57 | 10.20.31.57 |
| victim2   | 10.20.30.58 | 10.20.31.58 |
| victim3   | 10.20.30.59 | 10.20.31.59 |
| worker    | 10.20.30.60 | 10.20.31.60 |

---

## Part A — n4n0 HOST agent (do this first; it works over the LAN immediately)

### A1. Install the agent
```bash
# On n4n0, as x5pyd3rx (sudo prompt will appear)
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH -o /tmp/wazuh.gpg
sudo install -o root -g root -m 644 /tmp/wazuh.gpg /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update
sudo apt-get install -y wazuh-agent
```

### A2. Point the agent at the clu5t3r manager (over the LAN) and disable telemetry if asked
```bash
sudo sed -i 's|<address>MANAGER_IP</address>|<address>192.168.1.33</address>|' /var/ossec/etc/ossec.conf
grep -A2 '<client>' /var/ossec/etc/ossec.conf
```

### A3. Enroll + start
```bash
sudo /var/ossec/bin/agent-auth -m 192.168.1.33 -p 1515 -A n4n0-host
sudo systemctl enable --now wazuh-agent
sleep 10 && sudo systemctl is-active wazuh-agent
```
Verify it is active in the manager (run on clu5t3r):
```bash
TOKEN=$(curl -s -u wazuh-wui:'0#1k5RXuDJ_CODm6uitD' -k https://localhost:55000/security/user/authenticate | python3 -c 'import sys,json;print(json.load(sys.stdin)["data"]["token"])')
curl -s -k -H "Authorization: Bearer $TOKEN" 'https://localhost:55000/agents?select=name,status' | python3 -m json.tool | grep -E 'name|status'
```
The `n4n0-host` agent should be **active**.

---

## Part B — Renumber n4n0 management network + route to clu5t3r

### B1. On n4n0 host: bring down socbr0, change its IP, remove NAT, come back up
```bash
sudo ip link set socbr0 down
sudo ip addr del 10.20.30.1/24 dev socbr0 2>/dev/null
sudo ip addr add 10.20.31.1/24 dev socbr0
sudo ip link set socbr0 up
```
Clear any n4n0-side NAT that was translating 10.20.30.0/24 (check and delete):
```bash
sudo iptables -t nat -S | grep -i socbr0
# delete lines like: -A POSTROUTING -s 10.20.30.0/24 ... -j MASQUERADE
sudo iptables -t nat -D POSTROUTING -s 10.20.30.0/24 ! -o socbr0 -j MASQUERADE
```

### B2. On n4n0 host: enable forwarding + route to clu5t3r's management net
```bash
sudo sysctl -w net.ipv4.ip_forward=1
echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/99-n4n0-forward.conf
sudo ip route add 10.20.30.0/24 via 192.168.1.33
```

### B3. On clu5t3r host (NOPASSWD sudo is available — run from clu5t3r): return route to n4n0
```bash
ssh clu5t3r 'sudo ip route add 10.20.31.0/24 via 192.168.1.160'
ssh clu5t3r 'sudo ufw allow from 192.168.1.160'
```

---

## Part C — Renumber the n4n0 VMs' eth1 and enroll their agents

For **each** VM in the table above, run on n4n0:

### C1. Update the VM's netplan (eth1: 10.20.30.x -> 10.20.31.x, add route to clu5t3r mgmt net)
```bash
lxc exec <VM> -- sh -c "cat > /etc/netplan/50-cloud-init.yaml <<'EOF'
network:
  version: 2
  ethernets:
    eth0:
      addresses: [192.168.1.<P>.0/32]
      routes:
        - to: default
          via: 192.168.1.1
    eth1:
      addresses: [10.20.31.<X>/24]
      routes:
        - to: 10.20.30.0/24
          via: 10.20.31.1
EOF
netplan generate && netplan apply"
```
- `<P>` per VM = 90..98 (eth0 current), `<X>` = 50..60 (new eth1 IP from the table).

### C2. Verify the VM can now reach the clu5t3r manager
```bash
lxc exec <VM> -- sh -c "timeout 3 bash -c 'echo > /dev/tcp/10.20.30.1/1514' && echo OPEN || echo UNREACHABLE"
```

### C3. Install + enroll the agent (point at clu5t3r manager 10.20.30.1)
```bash
lxc exec <VM> -- sh -c "curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH -o /tmp/w.gpg && \
  install -o root -g root -m 644 /tmp/w.gpg /usr/share/keyrings/wazuh.gpg && \
  echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list && \
  apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-agent && \
  sed -i 's|<address>MANAGER_IP</address>|<address>10.20.30.1</address>|' /var/ossec/etc/ossec.conf && \
  /var/ossec/bin/agent-auth -m 10.20.30.1 -p 1515 -A <VM> && \
  systemctl enable --now wazuh-agent"
```

---

## Part D — Verify all agents active
On clu5t3r, list status of all agents (should show `n4n0-host` + the 11 n4n0 VMs as **active**):
```bash
TOKEN=$(curl -s -u wazuh-wui:'0#1k5RXuDJ_CODm6uitD' -k https://localhost:55000/security/user/authenticate | python3 -c 'import sys,json;print(json.load(sys.stdin)["data"]["token"])')
curl -s -k -H "Authorization: Bearer $TOKEN" 'https://localhost:55000/agents?select=name,ip,status' | python3 -c 'import sys,json;[print(f"{a[chr(105)+chr(100)]:>3} {a[\"name\"]:<12} {a[\"ip\"]:<16} {a[\"status\"]}") for a in json.load(sys.stdin)["data"]["affected_items"]]'
```

## Notes / pitfalls
- n4n0 VMs use **ipvlan on WiFi for eth0** — do NOT rely on eth0 for Wazuh; the agent must reach the manager via eth1 (`10.20.30.0/24` route). The renumber + route in Part B/C is what enables this.
- If a VM's install complains about `Sources and targets have identical format`, ignore; it is cosmetic.
- Re-applies: eth1 netplan is persistent; routes added in B2/B3 are not persistent — re-add after reboot or add to `/etc/network/if-up.d`.
