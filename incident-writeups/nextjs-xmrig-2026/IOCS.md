# IOCs — Next.js XMRig cryptojacking (2026-05)

Structured indicators for blocklists, SIEM rules, threat-intel sharing.

## Network

| Indicator | Type | Confidence | Notes |
|---|---|---|---|
| `185.132.53.73` | IP / mining pool | High | XMRig stratum-over-TLS endpoint (port 443) |
| `185.132.53.0/24` | Subnet | High | Whole /24 controlled by `LAIN` operator on AS211507 — ≥20 active proxies confirmed |
| `185.132.53.{4,5,6,7,8,10,12,13,18,19,21,23,25,35,38,39,40,43,52,55,73}` | Active proxy IPs | High | Confirmed via port 443 census 2026-05-09 |
| `AS211507` | ASN | High | Recently registered, single /24, abuse-tolerant hosting |
| `*.al.uy` | Domain pattern | Medium | Wildcard PTR scheme used by the operator |
| `aluy.net` | Domain | Medium | Operator-controlled abuse-mailbox domain |
| stratum ports `3333,4444,5555,7777,14444,8080` | Port set | Low | No legitimate egress should hit these from app containers |

## File hashes (SHA-256)

| File | Hash | Identity |
|---|---|---|
| `cpu-logind` | `b20f39fc00d242e706b6c30367ad811c676e0575050a4ec2f30104b696944b49` | XMRig (stripped, statically linked) |
| `systemd-logind` | `fd11982f252c060a1372e81d5be57589647052b56281a5c54975ca22164f7726` | XMRig variant (older) |
| `npm_update` | `96fc528ca5e7d1c2b3add5e31b8797cb126f704976c8fbeaecdbf0aa4309ad46` | XMRig variant (disguised name) |
| 7× `/tmp/*` droppers | `bdb1991d4c6577c48379d9761a47728211eb6d156e8561fe02091ef9eb01510e` | UPX 5.10-packed dropper (3,265,176 B exact) |

XMRig binary BuildID: `c746d5445679e29ea09a8ae5bdc7fbbbf3720c44`

Dropper file size is exact and distinctive: **3,265,176 bytes**.

## Filesystem indicators (in-container)

```
/var/tmp/cpu-logind            ← XMRig miner
/var/tmp/systemd-logind        ← XMRig variant
/var/tmp/config.json           ← XMRig config (contains pool + wallet)
/tmp/<8-random-alnum-chars>    ← rotating dropper, owned by ubuntu UID
/tmp/npm_update                ← XMRig disguised as npm
/etc/cron.d/auto-upgrade       ← persistence cron (LOST — not extracted)
/usr/bin/defunct               ← system-binary-imposter (LOST)
/usr/bin/defunct.dat           ← payload data blob (LOST)
/root/.bashrc                  ← tampered (added "DO NOT REMOVE THIS LINE. SEED PRNG. #defunct-kernel" header)
/root/.profile                 ← tampered
```

## Filesystem indicators (deletions for anti-forensics)

```
/usr/bin/sh                    ← /bin/sh deleted to break interactive analysis
/var/log/btmp                  ← login records wiped
/var/log/wtmp
/var/log/lastlog
/var/log/faillog
/var/log/dpkg.log              ← package install records wiped
/var/log/apt/term.log
/var/log/apt/eipp.log.xz
/var/log/apt/history.log
/var/log/bootstrap.log
/var/log/alternatives.log
```

## Process indicators

- Process named **`cpu-logind`** running as root, RSS ~1.6 GB → XMRig miner
- Processes named **8-char random alphanumeric** as root → droppers (e.g.
  `GmEmNPIC`, `qhfFL7kU`, `fjeByCdw`, `ctSEBKkD`, `rDFmF47K`, `3wfOKaEV`,
  `85qGe9Hq`)
- Repeated zombies of any of the above with parent PID being a Node/web app
- OOM-killer events naming `cpu-logind` or 8-char random in `dmesg`

## Behavioral indicators

The reverse-shell-capability probe — distinctive enough to be a primary
detection signature:

```sh
which bash sh telnet python3 python perl php ruby nc ncat socat 2>/dev/null | head -c 500 | tail -c 500 | base64 -w0
```

Any process logging that exact command pattern (or even the substring
`which bash sh telnet python3 python perl php ruby nc`) is post-exploitation.
Trivially matchable in stderr / journald / Falco rules.

## XMRig pool config (`var-tmp/config.json`)

```json
{
  "cpu": { "max-threads-hint": 90, "huge-pages": true, "msr": true },
  "randomx": { "mode": "auto" },
  "pools": [{
    "algo": "rx/0",
    "url": "185.132.53.73:443",
    "user": "NEuFOFA22222k",
    "pass": "x",
    "tls": true,
    "nicehash": true
  }]
}
```

- Algorithm: RandomX (Monero, but `nicehash: true` means BTC-paid via NiceHash)
- Wallet/worker name: `NEuFOFA22222k` (NiceHash-style truncated, not a full Monero address)

## Attack pattern fingerprint

1. **Initial access**: HTTP request to a Next.js route that triggered server-side
   command execution (vector unconfirmed; likely vulnerable dependency or unsafe
   handler).
2. **Recon**: shell-capability probe via `spawnSync` from inside the Node process.
3. **Stage 1 dropper**: 3.1 MB UPX-packed binary written to `/tmp/<random>`,
   chmod +x, executed.
4. **Stage 2 (XMRig)**: 8.3 MB binary written to `/var/tmp/{cpu-logind,systemd-logind}`,
   `config.json` placed alongside.
5. **Persistence**: cron file at `/etc/cron.d/auto-upgrade` + `/usr/bin/defunct{,.dat}`
   to relaunch on container restart.
6. **Anti-forensics**: delete `/usr/bin/sh`, wipe login + apt logs.
7. **Operation**: miner connects stratum-over-TLS to `185.132.53.73:443`,
   90% threads, huge pages. OOM-killed periodically; dropper relaunches.

## Submission targets

- VirusTotal (paste each SHA-256 into search): https://www.virustotal.com/
- abuse.ch URLhaus / ThreatFox
- Your hosting provider's abuse desk (request null-route at edge)
- Your national/regional CERT (incident reporting where jurisdiction matters)
