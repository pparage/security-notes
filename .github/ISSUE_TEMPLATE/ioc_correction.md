---
name: IOC correction / false positive
about: Report an indicator that is wrong, outdated, or now points at a benign owner
title: '[IOC] '
labels: ioc-correction
assignees: ''
---

**Which indicator?**
The exact value (IP, subnet, hash, ASN, domain) from `iocs.csv` / `iocs.json` / `IOCS.md`.

**What is wrong?**
e.g. recycled to a benign owner, never malicious, typo, superseded.

**Evidence**
Passive DNS, RIR/WHOIS, hosting change, vendor reports, etc. (links preferred).

**Suggested action**
- [ ] Withdraw the indicator
- [ ] Lower its confidence
- [ ] Annotate with context
