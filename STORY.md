# Case File 5: Telemetry Cache

Case File 4 closed on a sudo grant nobody ever revisited. Case File 5
opens on something nobody ever *configured* at all.

Teodor Ibarra's scope note for this leg of the engagement is one line
long: "the ships talk to shore constantly, and shore talks back." Every
vessel in Fathomline's fleet streams engine telemetry, GPS fixes, and
fuel-rate data back to a caching layer that both the shoreside
dispatch tools and the ships' own onboard systems read from -- a
single shared Redis instance, reachable from both networks because
nobody ever decided which side of the segmentation boundary it
actually belonged on. It answers on its default port, to anyone who
asks, with no password at all.

That alone would be bad enough. What makes it worse is what the cache
itself is willing to admit about its own operator: a stray key left
over from an old disk-migration runbook describes exactly which
on-disk paths the process can still write to, and -- more
damningly -- that a hardening setting modern Redis ships with to
specifically close off that write path was switched back on years ago
and never switched off again. Teodor doesn't need to guess at the
cache's internals. It already told him.

From there the technique is one of the oldest tricks against this
database, and it still works precisely because someone, at some point,
decided it had to keep working: store a value shaped like an SSH
public key, point the cache's own snapshot directory at the service
account's `.ssh` folder, rename the snapshot file to `authorized_keys`,
and ask it to save. The cache does exactly what it's told -- it has no
concept of "this write looks wrong" -- and a few hundred bytes of
binary RDB framing later, there's a real, parseable public key sitting
in a file `sshd` will happily trust.

What happens next is the same shape the whole engagement keeps taking:
a service account with no business having shell access at all now
has it, and a sudo line granted for one narrow, forgotten reason --
parsing CSV exports off the telemetry feed, years ago -- turns out to
be wide enough to become root. Five boxes in, and the pattern hasn't
changed once. It's just that this time, the system told him how to
break it before he even asked.
