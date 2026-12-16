#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

echo "[*] Initializing Fathomline Telemetry Cache server..."

# --- tcache account (the Redis process's own unix user, and the --------
# --- account whose .ssh directory the RCE chain targets) ---------------
if ! id tcache &>/dev/null; then
    useradd -m -s /bin/bash tcache
fi
usermod -L tcache  # no password at all -- the only way in is the injected key
mkdir -p /home/tcache/.ssh
chmod 700 /home/tcache/.ssh
chown -R tcache:tcache /home/tcache
rm -f /home/tcache/.ssh/authorized_keys  # must NOT pre-exist -- players create it via the RCE

mkdir -p /run/sshd /var/log/telemetrycache /run/telemetrycache
chown -R tcache:tcache /var/lib/redis-telemetry /var/log/telemetrycache /run/telemetrycache

# --- svc_filecheck's home: SSH foothold (flag 7) + GTFOBins hint (flag 8) -
echo "$(flag 7)" > /home/tcache/user.txt
cat << EOF > /home/tcache/notes.txt
To-do:
- Telemetry Cache still has no requirepass. File a ticket (again).
- IT gave this account passwordless sudo on 'gawk' a few years back
  for parsing telemetry CSV exports on the fly and never narrowed it.

Flag 8: $(flag 8)
EOF
chown tcache:tcache /home/tcache/user.txt /home/tcache/notes.txt
chmod 600 /home/tcache/user.txt
chmod 644 /home/tcache/notes.txt

# --- sudoers: tcache may run gawk as root, no password ------------------
cat << 'EOF' > /etc/sudoers.d/tcache
tcache ALL=(ALL) NOPASSWD: /usr/bin/gawk
EOF
chmod 440 /etc/sudoers.d/tcache

# --- Root-only log, reachable via the gawk GTFOBins escape (flag 9) -----
cat << EOF > /var/log/telemetrycache_ops.log
[ops] Telemetry Cache (redis) bound to 0.0.0.0, no requirepass, since the OT-network rollout
[ops] enable-protected-configs left on since the 2024 disk-migration runbook, never reverted
[ops] tcache passwordless sudo on gawk never narrowed after the CSV-export job

Flag 9: $(flag 9)
EOF
chown root:root /var/log/telemetrycache_ops.log
chmod 600 /var/log/telemetrycache_ops.log

echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

ssh-keygen -A

echo "[*] Starting the Telemetry Cache (redis-server) as tcache..."
su -s /bin/bash tcache -c "redis-server /etc/redis-telemetry.conf" &

echo "[*] Waiting for the cache to come up..."
for i in $(seq 1 30); do
    redis-cli -h 127.0.0.1 -p 6379 PING 2>/dev/null | grep -q PONG && break
    sleep 1
done

echo "[*] Seeding cached telemetry + recon flags (1-3) into the exposed cache..."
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

echo "[*] Starting the Telemetry Cache ops watcher (flags 4-6)..."
FLAG4="$(flag 4)" FLAG5="$(flag 5)" FLAG6="$(flag 6)" python3 /opt/telemetry_watch.py &

echo "[*] Starting SSH..."
exec /usr/sbin/sshd -D -e
