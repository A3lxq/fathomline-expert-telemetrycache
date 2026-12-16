# VM / OVA -- Telemetry Cache

Guest OS: **Ubuntu Server 24.04 LTS** (official cloud image), via
QEMU/KVM + cloud-init (NoCloud). Native build -- a real `redis-server`
instance, no Docker anywhere. The unauthenticated-Redis RCE chain
(`CONFIG SET dir`/`dbfilename` + `SAVE` to plant an SSH key) is
identical to the Docker build on this box -- there's no Docker/VM
split on the vulnerability itself.

Flags are **static**, baked in once at provisioning time from a fixed
release secret (not a per-deployment secret like the Docker build
uses) -- every copy of the exported OVA has the same flags. The
release secret itself is never committed; `organizer/release-secret.txt`
(gitignored) holds it, and `organizer/verify.py` uses it to check
submissions.

## Layout

```
vm/
    images/            base cloud image (downloaded, gitignored, large)
    cloud-init/        user-data.yaml, meta-data.yaml, network-config.yaml
                       (committed -- this IS the reproducible setup)
    seed/              generated cloud-init seed.img (gitignored)
    disks/             the VM's writable qcow2 disk (gitignored, large)
    keys/              build-only SSH keypair (gitignored -- never shared
                       with players; regenerate your own if rebuilding)
    scripts/
        box.sh                  full build in one command (create -> boot
                                 -> provision -> verify -> export -> OVA)
        create-disk.sh           build the disk + seed from the base image
        boot-vm.sh               start the VM (host-only networking)
        stop-vm.sh               clean shutdown
        provision.sh             (host) deploy the challenge via SSH
        remote-provision.sh      (runs inside the VM) actual setup logic --
                                 real redis-server, same enable-protected-
                                 configs misconfig and RCE chain as Docker
        verify.sh                proves all 10 flags work, over SSH,
                                 including a REAL unauthenticated-Redis
                                 RCE (RDB-write SSH key injection) and a
                                 real sudo/GTFOBins root escalation
        export-vm.sh             snapshot + flatten to a standalone qcow2
        export-ova.sh            package that into a standard OVA
```

## Build from source

```
cd vm
# put ubuntu-24.04-server-cloudimg-amd64.img in images/ first
# put your own ed25519 keypair in keys/ctfbuilder_ed25519[.pub],
# and reference the .pub in cloud-init/user-data.yaml
# generate a release secret: openssl rand -hex 32 > ../organizer/release-secret.txt
./scripts/box.sh
```

Or run the individual steps by hand (same sequence `box.sh` runs):
`create-disk.sh` -> `boot-vm.sh` -> `provision.sh` -> `verify.sh` ->
`export-vm.sh` -> `export-ova.sh`.

Before committing or uploading, run `../scripts/check-flag-leak.sh`
from the repo root to confirm no real flag value ever landed in the
tracked source tree.

## Using the pre-built OVA

Download the `.ova` from this repo's Releases page, then File > Import
Appliance in VirtualBox (or Open in VMware Workstation/Fusion). Power
it on and wait for boot (a minute or so) -- everything is already set
up, nothing to configure. Find its IP (depends on your chosen
networking mode), and start with `redis-cli -h <ip> KEYS '*'`.

**This is an intentionally vulnerable machine. Import it only on an
isolated network.**
