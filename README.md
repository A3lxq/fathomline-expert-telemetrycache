# Fathomline -- Telemetry Cache

![banner](banner.jpeg)

**Difficulty: Expert tier.** The fifth of eight tiers in
**Fathomline**, a network-protocol-exploitation game -- a separate
ladder from [The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating security engagement against a regional
ferry/cargo shipping operator whose shoreside IT network and ships'
own operational-technology network were never properly segmented.
Each Fathomline tier is self-contained -- there's nothing to carry
forward from the earlier boxes in this ladder.

This box: a shared vessel telemetry caching layer -- a real
`redis-server` instance reachable from both the shoreside and
shipboard networks, with no `requirepass`, `protected-mode` turned
off, and (the detail that actually matters) `enable-protected-configs`
explicitly switched back on. That last setting is what modern Redis
(7.0+, what both Debian 12 and Ubuntu 24.04 ship) uses specifically to
*block* the classic `CONFIG SET dir` / `CONFIG SET dbfilename` + `SAVE`
remote-code-execution technique -- left on here because an old
disk-migration runbook needed it once and nobody ever turned it back
off. With it enabled, an entirely unauthenticated client can plant a
value shaped like an SSH public key, retarget the cache's own RDB
snapshot at the service account's `.ssh` directory, rename the
snapshot to `authorized_keys`, and call `SAVE` -- producing a real,
`sshd`-parseable public key on disk with no password ever involved.
From there: a genuine SSH foothold as the cache's own low-privilege
service account, and a `sudo`/GTFOBins (`gawk`) path to root, granted
years ago for a narrow log-parsing job and never revisited. 10 real
flags, no decoys.

> "It isn't hiding anything. It just has no idea which requests to
> refuse." -- see [`STORY.md`](STORY.md) for the full case file.

## The flag chain

1. **Flags 1-3 -- recon.** The cache itself is reachable with no
   authentication at all. A handful of `redis-cli` reads (`KEYS *`,
   `GET`) turn up cached vessel telemetry (realistic decoy data, no
   flags in it) alongside a service banner, a note describing the
   cache's own on-disk write paths, and a debug note confirming
   `CONFIG` is reachable and `enable-protected-configs` is on.
2. **Flags 4-6 -- the real RCE.** Using the exact, genuine technique
   the hint in flag 2 describes: `SET` a padded SSH-public-key value,
   `CONFIG SET dir` to the service account's `.ssh` directory,
   `CONFIG SET dbfilename` to `authorized_keys`, `SAVE`. The box's own
   ops-monitoring watcher -- which only ever observes, never grants
   anything -- recognizes each stage of the real attack (the
   dir/dbfilename hijack, the authorized_keys write, the first live
   SSH login that results) and writes a flag back into the *same*
   exposed, unauthenticated cache for each one, closing the loop
   through the one channel the player already has.
3. **Flags 7-8 -- the foothold.** A real SSH login as `tcache` using
   the key just planted, with a to-do note describing the forgotten
   sudo grant that comes next.
4. **Flags 9-10 -- root.** `tcache` has passwordless `sudo` on `gawk`
   (GTFOBins: `sudo gawk 'BEGIN {system("/bin/sh")}'`), granted for a
   telemetry CSV-export job years ago and never narrowed.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/entrypoint.sh`, the per-team
`CTF_SECRET`/HMAC flag scheme) which the orchestrator pulls in as a git
submodule under its own `boxes-src/fathomline-expert-telemetrycache/`.

To build and run it standalone for testing:
```bash
cd docker
docker build -t ctf-boxes/fathomline-expert-telemetrycache:latest -f Dockerfile ..
docker run -d -e CTF_SECRET=<any-string> \
    -p 6379:6379 -p 22:22 \
    ctf-boxes/fathomline-expert-telemetrycache:latest
```

Then, against the real, unauthenticated Redis instance:
```bash
redis-cli -h <host> KEYS '*'
redis-cli -h <host> GET cache:banner
```

## Flag format

`HLC{xxxxxxxxxx}` -- submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots -- red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) -- the in-universe case file
- [`vm/README.md`](vm/README.md) -- native VM/OVA build details
