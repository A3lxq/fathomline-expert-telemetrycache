#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: a real redis-server
# instance ("Telemetry Cache") reachable on the network with no
# requirepass, protected-mode disabled, and enable-protected-configs
# explicitly re-enabled -- the exact, genuine prerequisites for the
# classic unauthenticated-Redis CONFIG SET dir/dbfilename + SAVE RCE
# technique (SSH authorized_keys injection) on a modern (7.0+) Redis
# build, which otherwise blocks it by default. Idempotent.
#
# Flags are STATIC (same convention as every other box's VM on this
# platform): derived once from a fixed release secret at provisioning
# time, baked into this image -- not per-deployment-secret like the
# Docker build. Reuses the box's own real flags/generate_flags.py and
# docker/telemetry_watch.py verbatim (scp'd in by provision.sh), so
# there's exactly one place each piece of logic lives.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"

flag() { python3 /tmp/generate_flags.py "$1"; }

echo "[*] Initializing Fathomline Telemetry Cache server..."

echo "== tcache account (the redis-server process's own unix user, and the =="
echo "== account whose .ssh directory the RCE chain targets) =="
sudo id -u tcache >/dev/null 2>&1 || sudo useradd -m -s /bin/bash tcache
sudo usermod -L tcache  # no password at all -- the only way in is the injected key
sudo mkdir -p /home/tcache/.ssh
sudo chmod 700 /home/tcache/.ssh
sudo rm -f /home/tcache/.ssh/authorized_keys  # must NOT pre-exist -- players create it via the RCE
sudo chown -R tcache:tcache /home/tcache

echo "== Disabling the distro's own default redis-server instance (port conflict) =="
sudo systemctl stop redis-server 2>/dev/null || true
sudo systemctl disable redis-server 2>/dev/null || true

echo "== Installing the Telemetry Cache's own redis config =="
sudo mkdir -p /var/lib/redis-telemetry /var/log/telemetrycache /run/telemetrycache
sudo cp /tmp/redis-telemetry.conf /etc/redis-telemetry.conf
sudo chown -R tcache:tcache /var/lib/redis-telemetry /var/log/telemetrycache /run/telemetrycache
sudo chmod 644 /etc/redis-telemetry.conf

echo "== Installing the telemetrycache systemd unit (deliberately unsandboxed --"
echo "== a hardened unit's ProtectHome would block the exact write this box teaches) =="
sudo tee /etc/systemd/system/telemetrycache.service >/dev/null <<'EOF'
[Unit]
Description=Fathomline Telemetry Cache (redis-server)
After=network.target

[Service]
Type=simple
User=tcache
Group=tcache
ExecStart=/usr/bin/redis-server /etc/redis-telemetry.conf
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable telemetrycache
sudo systemctl restart telemetrycache

echo "== Waiting for the cache to come up =="
for i in $(seq 1 30); do
    redis-cli -h 127.0.0.1 -p 6379 PING 2>/dev/null | grep -q PONG && break
    sleep 1
done

echo "== Seeding cached telemetry + recon flags (1-3) into the exposed cache =="
redis-cli -h 127.0.0.1 -p 6379 SET cache:banner \
  "Fathomline Telemetry Cache v3.1 -- shared shoreside/shipboard cache (tcache@telemetrycache). Internal use only -- do not expose beyond the OT VLAN. flag1=$(flag 1)" >/dev/null

redis-cli -h 127.0.0.1 -p 6379 SET ops:writepaths \
  "Persistence: dir=/var/lib/redis-telemetry dbfilename=dump.rdb (06:00 UTC snapshot job). Legacy write target from the 2024 disk-migration runbook that was never cleaned up: this process's own home directory is still fully writable by it. flag2=$(flag 2)" >/dev/null

redis-cli -h 127.0.0.1 -p 6379 SET ops:debug \
  "CONFIG is reachable (enable-protected-configs=yes, left on since the migration runbook). No requirepass, no ACL, no rename-command. This cache runs as unix user 'tcache'. flag3=$(flag 3)" >/dev/null

redis-cli -h 127.0.0.1 -p 6379 SET telemetry:vessel:4471:engine \
  '{"vessel":"MV Calder Strait","engine_temp_c":78.4,"rpm":612,"fuel_rate_lph":145.2}' >/dev/null
redis-cli -h 127.0.0.1 -p 6379 SET telemetry:vessel:4471:gps \
  '{"vessel":"MV Calder Strait","lat":54.912,"lon":-1.383,"heading":214}' >/dev/null
redis-cli -h 127.0.0.1 -p 6379 SET telemetry:vessel:2209:engine \
  '{"vessel":"MV Norrbay","engine_temp_c":81.1,"rpm":598,"fuel_rate_lph":151.7}' >/dev/null
redis-cli -h 127.0.0.1 -p 6379 RPUSH fleet:roster "MV Calder Strait" "MV Norrbay" "MV Kesteven" >/dev/null

echo "== tcache's home: SSH foothold (flag 7) + GTFOBins hint (flag 8) =="
flag 7 | sudo tee /home/tcache/user.txt >/dev/null
sudo tee /home/tcache/notes.txt >/dev/null <<EOF
To-do:
- Telemetry Cache still has no requirepass. File a ticket (again).
- IT gave this account passwordless sudo on 'gawk' a few years back
  for parsing telemetry CSV exports on the fly and never narrowed it.

Flag 8: $(flag 8)
EOF
sudo chown tcache:tcache /home/tcache/user.txt /home/tcache/notes.txt
sudo chmod 600 /home/tcache/user.txt
sudo chmod 644 /home/tcache/notes.txt

echo "== sudoers: tcache may run gawk as root, no password =="
sudo tee /etc/sudoers.d/tcache >/dev/null <<'EOF'
tcache ALL=(ALL) NOPASSWD: /usr/bin/gawk
EOF
sudo chmod 440 /etc/sudoers.d/tcache

echo "== Root-only content, reachable ONLY via the real gawk GTFOBins escalation (flags 9-10) =="
sudo tee /var/log/telemetrycache_ops.log >/dev/null <<EOF
[ops] Telemetry Cache (redis) bound to 0.0.0.0, no requirepass, since the OT-network rollout
[ops] enable-protected-configs left on since the 2024 disk-migration runbook, never reverted
[ops] tcache passwordless sudo on gawk never narrowed after the CSV-export job

Flag 9: $(flag 9)
EOF
sudo chown root:root /var/log/telemetrycache_ops.log
sudo chmod 600 /var/log/telemetrycache_ops.log

flag 10 | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== Installing the Telemetry Cache ops watcher (flags 4-6) as a systemd service =="
sudo cp /tmp/telemetry_watch.py /opt/telemetry_watch.py
sudo chmod +x /opt/telemetry_watch.py
sudo tee /etc/systemd/system/telemetry-watch.service >/dev/null <<EOF
[Unit]
Description=Fathomline Telemetry Cache ops watcher
After=network.target telemetrycache.service

[Service]
Type=simple
Environment=FLAG4=$(flag 4)
Environment=FLAG5=$(flag 5)
Environment=FLAG6=$(flag 6)
ExecStart=/usr/bin/python3 /opt/telemetry_watch.py
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable telemetry-watch
sudo systemctl restart telemetry-watch

echo "== Key-only SSH everywhere -- tcache is locked, the only way in is the =="
echo "== authorized_keys file a player's own Redis RCE writes =="
sudo cp /tmp/sshd-telemetrycache.conf /etc/ssh/sshd_config.d/90-telemetrycache.conf
sudo chmod 644 /etc/ssh/sshd_config.d/90-telemetrycache.conf
sudo sshd -t

echo "== Restarting services =="
sudo systemctl restart telemetrycache
sudo systemctl enable telemetrycache

# Same sshd socket-activation gotcha seen on other boxes' VM builds:
# kill any stray listener before restarting, or roughly half of new
# connections can be served by a stale process running an old sshd_config.
sudo pkill -9 -f 'sshd: /usr/sbin/sshd -D \[listener\]' 2>/dev/null || true
sleep 1
sudo systemctl restart ssh
sudo systemctl enable ssh

echo "Done."
