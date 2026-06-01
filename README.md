# security-notes

![License: MIT](https://img.shields.io/badge/code-MIT-yellow.svg)
![Prose: CC BY 4.0](https://img.shields.io/badge/prose-CC%20BY%204.0-lightgrey.svg)
![Data: CC0](https://img.shields.io/badge/data-CC0-lightgrey.svg)

Practical security hardening snippets and incident write-ups, published for reuse.

## Contents

| Area | What | License |
|---|---|---|
| [`wordpress-hardening/`](wordpress-hardening/) | A drop-in WordPress plugin that locks down CORS, disables xmlrpc, blocks user enumeration, removes version disclosure, and adds security headers — all filterable. | MIT (code) |
| [`incident-writeups/nextjs-xmrig-2026/`](incident-writeups/nextjs-xmrig-2026/) | A DFIR case study: a Next.js Server Action RCE that led to XMRig cryptomining, with a narrative write-up, sanitized incident report, and machine-readable IOCs. | CC BY 4.0 (prose) / CC0 (data) |

## Licensing at a glance

- **Code** (e.g. the WordPress plugin) — **MIT** (`LICENSE`).
- **Prose** (incident narrative and reports) — **CC BY 4.0** (`LICENSE-CC-BY-4.0`).
- **Indicator data** (`iocs.csv`, `iocs.json`) — **CC0 1.0**, public domain (`LICENSE-CC0`).

Each subdirectory's README states which license applies to its files.

## A note on the incident write-up

The incident material is **anonymized on the victim side** (no victim IPs, hostnames, container
IDs, or organization names) and **names the attacker infrastructure** (subnet, ASN, file hashes,
loaders) so the indicators are useful for blocklists and threat-intel sharing. The live malware
binaries are **not** included — only their SHA-256 hashes.
