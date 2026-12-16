#!/usr/bin/env python3
"""
Telemetry Cache ops watcher -- the box's only "ops monitoring" logic.

It polls the exposed, unauthenticated Redis instance's own CONFIG
state and the tcache account's filesystem/process state, looking for
the exact fingerprints of the classic unauthenticated-Redis RCE chain
(CONFIG SET dir/dbfilename retargeted at tcache's own .ssh directory,
followed by a SAVE that drops a parseable authorized_keys file,
followed by a real SSH login using it). Each stage it recognizes gets
written straight back into a Redis key -- the same exposed,
unauthenticated cache the player is already reading from, closing the
loop instead of requiring a second channel.

This script never grants anything and never performs the exploit
itself -- it only observes and narrates. The RCE is entirely real:
Redis has no password and `enable-protected-configs yes` is what
leaves CONFIG SET dir/dbfilename reachable at all on a modern Redis
build.
"""
import os
import re
import subprocess
import time

REDIS_HOST = "127.0.0.1"
REDIS_PORT = "6379"
SSH_DIR = "/home/tcache/.ssh"
AUTHKEYS = os.path.join(SSH_DIR, "authorized_keys")

FLAG4 = os.environ.get("FLAG4", "")
FLAG5 = os.environ.get("FLAG5", "")
FLAG6 = os.environ.get("FLAG6", "")

KEY_PUBKEY_RE = re.compile(rb"ssh-(?:ed25519|rsa|ecdsa)[ -]")


def redis_cli(*args):
    try:
        out = subprocess.run(
            ["redis-cli", "-h", REDIS_HOST, "-p", REDIS_PORT, *args],
            capture_output=True, text=True, timeout=5,
        )
        return out.stdout
    except Exception:
        return ""


def redis_config_get(param):
    out = redis_cli("config", "get", param)
    lines = [l for l in out.splitlines() if l.strip() != ""]
    return lines[1] if len(lines) > 1 else ""


def hijack_detected():
    dir_val = redis_config_get("dir").rstrip("/")
    dbfile_val = redis_config_get("dbfilename")
    return dir_val == SSH_DIR and dbfile_val == "authorized_keys"


def authorized_keys_written():
    if not os.path.exists(AUTHKEYS):
        return False
    try:
        with open(AUTHKEYS, "rb") as f:
            content = f.read()
    except OSError:
        return False
    return bool(KEY_PUBKEY_RE.search(content))


def tcache_shell_active():
    try:
        sshd_pids = set(
            subprocess.run(["pgrep", "-x", "sshd"], capture_output=True, text=True).stdout.split()
        )
        if not sshd_pids:
            return False
        ps_out = subprocess.run(
            ["ps", "-eo", "ppid=,user=,comm="], capture_output=True, text=True
        ).stdout
    except Exception:
        return False
    for line in ps_out.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3:
            ppid, user, _comm = parts
            if user == "tcache" and ppid in sshd_pids:
                return True
    return False


def main():
    hijack_seen = False
    keywrite_seen = False
    login_seen = False

    while True:
        try:
            if not hijack_seen and hijack_detected():
                redis_cli(
                    "set", "telemetry:alerts:hijack",
                    "ALERT persistence dir/dbfilename redirected to "
                    f"{SSH_DIR}/authorized_keys -- investigate immediately. flag4={FLAG4}",
                )
                hijack_seen = True

            if not keywrite_seen and authorized_keys_written():
                redis_cli(
                    "set", "telemetry:alerts:keywrite",
                    "ALERT tcache authorized_keys overwritten via an RDB SAVE -- "
                    f"a foothold is now possible. flag5={FLAG5}",
                )
                keywrite_seen = True

            if not login_seen and tcache_shell_active():
                redis_cli(
                    "set", "telemetry:alerts:firstlogin",
                    "ALERT an interactive SSH session as tcache was observed -- "
                    f"foothold confirmed. flag6={FLAG6}",
                )
                login_seen = True
        except Exception:
            pass
        time.sleep(2)


if __name__ == "__main__":
    main()
