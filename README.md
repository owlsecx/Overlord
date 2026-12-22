<h1 align="center">🦉 Overlord</h1>

<p align="center"><b>Advanced SMB Enumeration Framework</b><br/>
SMB · enumeration · risk scoring · MITRE ATT&CK · SIEM-ready · HTML/JSON/CSV</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY.** You must own the target or hold explicit written
> permission before scanning. Overlord ships with lab-safe defaults and is for
> legitimate security assessment only. You are solely responsible for your use.

## 📌 Overview

Overlord is a modular **SMB enumeration framework** that collects host, domain,
user, group, share and policy information from a target, scores the result
against a weighted **risk model**, tags each finding with its **MITRE ATT&CK**
technique, and exports a SIEM-ready report.

Enumeration is split into independent modules — connectivity, NetBIOS, null
session, OS info, domain info, user and group enumeration (with RID cycling),
password policy, share enumeration, SMB version detection and an optional nmap
pass. Each runs under one of three operating profiles — **stealth**,
**balanced** or **aggressive** — that tune thread count, delay, jitter and
write-testing.

The **risk engine** turns findings into a 0-100 score and a severity band,
flagging null sessions, guest access, SMBv1, missing signing, weak password
policy, writable shares, high-privilege users and more — each mapped to its
ATT&CK technique and shipped with a concrete remediation. Results export to
**HTML**, **JSON**, **CSV** and **TXT**, and two JSON reports can be diffed
side-by-side to track drift between scans.

## 💭 Why I built this

SMB is still where a lot of internal compromises begin, and the existing tools
each do one slice — one enumerates, another scores, another formats. I wanted a
single framework that runs the full enumeration, explains *why* each finding
matters in ATT&CK terms with a fix attached, and hands back a report I can drop
straight into a ticket or a SIEM — with a stealth profile for when I need to
tread lightly and a diff mode to prove a host actually got remediated.

## ✨ Features

- **Modular scanners** — connectivity, NetBIOS, null session, OS/domain info, users, groups, policy, shares, SMB version, optional nmap
- **Risk engine** — weighted 0-100 scoring with LOW→CRITICAL severity bands
- **MITRE ATT&CK** — every finding tagged with its technique + remediation
- **Profiles** — stealth / balanced / aggressive (threads, delay, jitter, write-test)
- **Multi-target** — CIDR ranges or IP list files, threaded
- **Reports** — HTML, JSON, CSV, TXT export
- **Diff** — compare two JSON reports side-by-side
- **Offline self-test** — `--self-test` sanity check with no network
- Interactive menu, credential manager, logging

## 📥 Install

```bash
git clone https://github.com/owlsecx/Overlord.git
cd Overlord
pip install .           # installs the `Overlord` command
# or: python3 -m overlord
```

Pure standard library — no third-party Python dependencies. External CLI tools
(`smbclient`, `rpcclient`, `nmblookup`, `nmap`, …) are used when present and
reported as missing when not.

## 🚀 Usage

```bash
Overlord              # interactive menu (Quick/Full/Multi-target/Compare/View/Settings)
Overlord --self-test   # offline sanity check
```

## 🗂️ Project layout

A Python package (`overlord/`): `colours`, `constants`, `banner`, `help_text`,
`screen`, `ui`, `clock`, `prompts`, `validate`, `spinner`, `logger`, `enums`,
`models`, `config`, `credentials`, `executor`, `risk_engine`, `smb_module`,
`enum_modules`, `scanner`, `report`, `export`, `interactive`, `menu`,
`selftest` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/Overlord/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
