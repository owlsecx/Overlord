# 🦉 Overlord

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-OScan-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0-cyan?style=flat-square"/>
</p>

> **Overlord** — Authorized SMB enumeration with MITRE ATT&CK risk scoring (null-session audit, lab defaults)

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

Overlord is an SMB enumeration and analysis framework for authorised assessments of Windows and Samba hosts. A quick scan checks connectivity, the operating system and SMB versions; a full scan also enumerates users, groups, shares and the password policy. It tests for null sessions, guest access, SMBv1, missing SMB signing, writable shares and anonymous named-pipe enumeration, scores the overall risk, maps every finding to MITRE ATT&CK with remediation advice, and saves HTML, JSON and CSV reports that can be compared between scans.

---

## ✨ Features

- Quick scan (connectivity, OS, SMB versions) and full scan (users, groups, shares, password policy)
- Detection of null sessions, guest access, SMBv1, missing SMB signing, writable shares and anonymous pipe enumeration
- Risk score with MITRE ATT&CK mapping, CVE references and remediation for every finding
- Scan profiles from cautious (2 threads, 2 s delay, no write test) to thorough (8 threads, full tests)
- Optional `nmblookup`, `nbtscan`, `nmap` and `enum4linux` integration
- HTML, JSON and CSV reports; browse saved reports and diff two scans side by side
- Offline `--self-test`

---

## ⚙️ Requirements

- **Linux**
- **No Python installation needed** — runs as a standalone executable
- Samba client tools: `smbclient` and `rpcclient` (`sudo apt install smbclient samba-common-bin`)
- Optional: `nmblookup`, `nbtscan`, `nmap`, `enum4linux`

---

## 🚀 Usage


```bash
./Overlord
./Overlord --self-test
./Overlord --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./Overlord --help   # watch every network call
firejail --net=none ./Overlord --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
