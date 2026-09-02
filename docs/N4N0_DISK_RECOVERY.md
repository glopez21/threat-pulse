# n4n0 Disk Space Recovery Runbook

## Situation
- `/` (nvme0n1p2, 366G) is **100% full** (350G used, 0 avail).
- Physical disk `nvme0n1` is **1.8T** with **6 partitions**, but only 2 are mounted:
  - `p1` (1G) → `/boot/efi`
  - `p2` (372.5G) → `/`  **FULL**
  - `p3` (419.1G) → **not mounted**
  - `p4` (764.2G) → **not mounted**
  - `p5` (219.2G) → **not mounted**
  - `p6` (86.9G) → **not mounted**
- So ~1.4TB is sitting unused across `p3`–`p6`.
- Root cause of the 100%: **LXD `default` dir pool holds 349.4GiB** (all LXC container data lives on `/` in `/var/snap/lxd/common/lxd/storage-pools/default`), plus **~128G of Timeshift snapshots**.
- LXD storage pool driver is `dir` (plain files on `/`), no separate block device.

> Note: these steps require **sudo on n4n0** (passphrase-protected). Run them on the n4n0 host.

---

## Part 1 — Diagnose (sudo)
```bash
sudo fdisk -l /dev/nvme0n1
sudo blkid /dev/nvme0n1p3 /dev/nvme0n1p4 /dev/nvme0n1p5 /dev/nvme0n1p6
df -h
```
This shows the filesystem types (ext4 etc.) of the unmounted partitions. Confirm which are empty/unused before mounting.

---

## Part 2 — Free space immediately (prune Timeshift snapshots)
The snapshots contain hardlinks, so the reclaimed space is a subset, but this is safe and quick.
```bash
# List snapshots
timeshift --list
# Delete the OLDEST snapshot (may free up to the ~102G one)
sudo timeshift --delete --snapshot '2026-08-18_12-00-01'
# Repeat for 2025-04-29_10-02-47 if you still need room
sudo timeshift --delete --snapshot '2025-04-29_10-02-47'
df -h
```
Weigh whether you need the Aug-18 baseline; keep at least one recent snapshot.

### Also clean transients
```bash
sudo apt-get clean
sudo rm -rf /var/lib/docker/tmp /var/tmp/* 2>/dev/null
sudo journalctl --vacuum-size=500M
df -h
```

---

## Part 3 — Move LXD container storage off `/` (the real long-term fix)
The permanent fix is to give LXD a dedicated storage pool on a free partition so `/` doesn't keep filling.

### 3a. Pick a partition to use
Recommended: **p5 (219G)** or **p4 (764G)** — whichever is empty and ext4 (confirm from Part 1). Example below uses `p6` → change to your chosen partition.

> ⚠️ Verify the partition is empty/unused before formatting. If `blkid` shows it has an existing filesystem with data, do NOT format it — use it as-is or choose a different one.

### 3b. Format (only if the partition is genuinely empty and you don't need existing data)
```bash
# !! DANGER: this erases the partition. Only run if you confirmed it is unused.
sudo mkfs.ext4 -L lxd-pool /dev/nvme0n1p6
```

### 3c. Mount it persistently
```bash
UUID=$(sudo blkid -s UUID -o value /dev/nvme0n1p6)
echo "UUID=$UUID  /srv/lxd  ext4  defaults,nofail  0  2" | sudo tee -a /etc/fstab
sudo mkdir -p /srv/lxd
sudo mount -a
df -h /srv/lxd
```

### 3d. Point LXD at the new pool
Create a new LXD storage pool on the mounted partition, then move the VMs to it (keeps container names/IPs; requires containers to be stopped for `move` which uses rsync).
```bash
# Stop all VMs so nothing is writing while we migrate
for vm in admin attacker attacker2 client1 client2 monitor testbox victim1 victim2 victim3 worker; do
  lxc stop "$vm"; done

# Create a new storage pool backed by the mounted dir
lxc storage create nodepool dir source=/srv/lxd

# Move each container to the new pool (rsync copy + remove from old)
lxc storage volume move default/<vm> nodepool/<vm> --vm 2>/dev/null || \
  lxc move <vm> --storage nodepool
```
Simpler, lower-risk alternative that avoids moving data: re-create the pool as the default later — see note below.

---

## Part 4 — Verify
```bash
df -h /            # should now have free space
lxc list            # all 11 VMs still present
lxc storage list
lxc storage info nodepool
```
Restart any VMs that were stopped:
```bash
for vm in admin attacker attacker2 client1 client2 monitor testbox victim1 victim2 victim3 worker; do
  lxc start "$vm"; done
```

---

## Notes & safety
- The single biggest lever is **moving the LXD pool off `/`** (349G). Timeshift pruning is secondary (~128G, much reclaimed via hardlinks).
- If no empty partition suits you, the fastest safe win is just **Part 2** plus auditing `/home` (71G) and `/var` (26G) for large deletable files.
- `fdisk`/`blkid`/`mkfs`/`mount` are all root-gated; run with `sudo`.
- Do not format a partition that already holds data you need (check `blkid` and `lsblk -f` output first). If `p3`–`p6` turn out to already contain real filesystems with data, prefer one that `timeshift` or an existing layout expects, and confirm before reformatting.
- After freeing space, the earlier plan (Part 2 of `WAZUH_N4N0_RUNBOOK.md`) — renumber + routes + agent enrollment for n4n0 — can proceed without the disk filling.
