# Incident: the application container cryptojacking

**Date discovered:** 2026-05-09
**Investigator:** ObsidianCorps
**Status:** Contained. Compromised container destroyed, mining stopped, forensics preserved.

## TL;DR

A Next.js 15.3.3 web app deployed via Dokploy (Docker Swarm) on `<victim-host>`
was compromised on 2026-03-24 (10 days after deployment). The attacker installed
**XMRig (Monero/NiceHash)** as `cpu-logind` and `systemd-logind` inside the
container, set up cron-based persistence, and executed reverse-shell capability
probes from within the running Next.js process. The mining caused recurring
host-level OOM kills which is how the user noticed.

The container was running as root with no resource limits and no host volume
mounts — so the malware was confined to the container's writable layer.
Removing the Swarm service + image fully cleaned the host.

A second host (`<victim-host>`) had also been showing OOM kills, but turned
out to be **legitimate memory pressure** from unbounded Dokploy/Next.js apps
on a 7.8 GB box, not malware.

## Timeline

| Date / Time | Event |
|---|---|
| 2026-03-14 18:38 UTC | the application container deployed, image built fresh |
| 2026-03-24 ~19:51 | First dropper artifact (`/tmp/UIzlZEy8`) — initial compromise |
| 2026-03-24 → 2026-04-01 | Dropper rotates 7 binaries in `/tmp` (all same SHA, renamed each run) |
| 2026-03-28 14:07 | `/var/tmp/cpu-logind` (XMRig 8.3 MB) installed |
| 2026-05-08 14:39 | `/var/tmp/config.json` last updated (mining pool config) |
| 2026-05-08 21:59 | `/root/.bashrc` last modified (in-container persistence) |
| 2026-05-09 ~18:30 | Investigation begins; container `<container-id>` identified |
| 2026-05-09 ~18:52 | Forensic dump collected (72 MB) |
| 2026-05-09 ~18:55 | Swarm service `<swarm-service>` removed |
| 2026-05-09 ~19:00 | Image + 10 layers deleted; zombies cleared; outbound to pool gone |

## Impact

- **Confined to one container.** No host volume mounts, no spread to other
  containers on either host.
- **No data exfiltration evidence.** Only outbound seen was stratum-over-TLS
  to the mining pool. The Next.js app had no DB credentials or sensitive
  user data per `inspect.json`.
- **No persistence on the host.** `/var/lib/docker/overlay2` searched, no
  artifacts. Cron, systemd timers, `/etc`, `/root` on host all clean.
- **CPU/electricity consumed** for ~46 days at intermittent rates (the
  miner kept dying via OOM and respawning).

## Compromised system

- Container: `<swarm-service>`
- Image: `<swarm-service>:latest` (sha `<image-id>`)
- Host: `<victim-host>` (VPS, `<hosting-provider>`)
- App: Next.js 15.3.3, built with Nixpacks, **runs as root** (USER=root)
- Network: behind Dokploy Traefik, no published ports

## Entry vector (suspected)

The `container.stderr` shows the Next.js process repeatedly calling
`spawnSync('/bin/sh', ['-c', '<probe>'])` — i.e. *the running app code itself*
was invoking shell commands on every cycle. After the malware deleted
`/bin/sh` (anti-forensics, see below), the spawn failed 4170 times and
filled stderr with the same error.

That this was happening inside the Next.js process means the attacker had
**persistent code execution via the application** — either:

- a vulnerable npm dependency executing at runtime, **or**
- a tampered file under `node_modules`/`.next` written by an earlier RCE, **or**
- a vulnerable HTTP route handler (e.g. server action accepting unsafe input)

We cannot determine which without the application source. The image was
fresh on 2026-03-14 and remained clean for 10 days, so this is a **runtime
exploit**, not a poisoned base image / supply-chain at build.

## Actions taken on `<victim-host>`

1. Forensic dump collected (72 MB) — miner binaries, dropper binaries, config,
   container metadata, full stderr
2. `docker service rm <swarm-service>`
3. `docker rm <container-id>`
4. `docker rmi <swarm-service>:latest` (10 layers deleted,
   1.6 GB reclaimed)
5. Verified: 0 zombies, 0 outbound to mining pool, 0 IOCs in remaining
   17 containers.

## Files we have / lost

**Preserved** (in the offline forensic dump):

- `var-tmp/cpu-logind` (XMRig miner)
- `var-tmp/systemd-logind` (older XMRig)
- `var-tmp/config.json` (mining pool config — has the wallet + pool IP)
- `tmp/{7 dropper binaries + npm_update}` (UPX-packed)
- `root/bashrc`, `root/profile` (tampered shell init)
- `meta/inspect.json` (container config at takedown)
- `meta/diff.txt` (full list of writable-layer changes)
- `meta/container.stderr` (26 MB — contains the spawn-probe pattern)

**Lost** (visible in `diff.txt` but not extracted before container deletion):

- `/etc/cron.d/auto-upgrade` — the cron persistence file
- `/usr/bin/defunct` — system-binary-imposter, persistent dropper
- `/usr/bin/defunct.dat` — payload data blob

**Lesson:** when capturing forensics from a Docker container, do
`docker export $CID > export.tar` *first* and as its own command — not
chained inside a long `set -e` script that can be SSH-truncated.

## Anti-forensics observed

From `meta/diff.txt` the attacker also did:

- `D /usr/bin/sh` — deleted /bin/sh from container (broke our `docker exec sh`)
- `D /var/log/btmp /wtmp /lastlog /faillog` — login record wipe
- `D /var/log/dpkg.log /apt/term.log /apt/eipp.log.xz /apt/history.log` — package log wipe
- `D /var/log/bootstrap.log /alternatives.log` — additional log wipe
- Dropper binaries rotated through random 8-char names so pgrep-by-name fails

This is **not script-kiddie quality**. It's a deliberate, scripted,
campaign-grade payload.

## See also

- `IOCS.md` — structured indicators
- `README.md` — full narrative write-up
