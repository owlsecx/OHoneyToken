<h1 align="center">🦉 OHoneyToken</h1>

<p align="center"><b>Honeytoken / Canary Forge</b><br/>
decoy credentials · deployable files + manifest · trigger correlation</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OHoneyToken/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Deploy honeytokens only in environments you own or administer. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OHoneyToken is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OHoneyToken is an offline honeytoken / canary forge written in Go. Canaries only work if you can mint them fast, drop them cleanly, and notice when they fire. I wanted one tool that forges decoy credentials and files, writes a manifest, and later correlates triggers out of logs — offline, no SaaS. Reports export as txt, Markdown, JSON, CSV or SARIF where applicable, and everything runs as one static binary with no third-party modules.

---

## 💭 Why I built this

Canaries only work if you can mint them fast, drop them cleanly, and notice when they fire. I wanted one tool that forges decoy credentials and files, writes a manifest, and later correlates triggers out of logs — offline, no SaaS. That is OHoneyToken.

— Khaled.s.Haddad

---

## ✨ Features

- **Forge** decoy credentials and canary files with a deployable manifest
- **Trigger correlation** — scan logs for fired canaries
- Multiple token kinds and placement planning hints
- MITRE ATT&CK tags and graded reports (txt / md / json / csv / SARIF / HTML)
- Interactive menu, end-to-end demo and self-test
- Standard library only — one static binary, fully offline
- Each hit names the **line of the log**; ordinary text of a decoy file is no hit
- A second run into the same folder **adds** to the manifest, earlier decoys stay known

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OHoneyToken` from the
[v2.0.0 release](https://github.com/owlsecx/OHoneyToken/releases/tag/v2.0.0):

```bash
chmod +x OHoneyToken
./OHoneyToken
```

**From source:**

```bash
git clone https://github.com/owlsecx/OHoneyToken.git
cd OHoneyToken
go build -o OHoneyToken .
./OHoneyToken
# or install it into your Go bin directory:
go install github.com/owlsecx/OHoneyToken@latest
```

---

## 🚀 Usage

```bash
# forge every kind and write deployable files + a manifest
OHoneyToken --forge all --out-dir ./canaries

# a few kinds, printed
OHoneyToken --forge aws-akid,slack,github-pat

# did any canaries show up in this log?
OHoneyToken --analyze access.log --manifest ./canaries/manifest.json

# SARIF for the dashboard
OHoneyToken --analyze audit.log --format sarif --output triggers.sarif

# tokens as data, nothing is planted
OHoneyToken --forge github-pat,stripe --format json --output tokens.json

# one self-contained page
OHoneyToken --analyze access.log --manifest ./canaries/manifest.json --output hits.html
```

Run `OHoneyToken` with no flags for the interactive menu. `--help` lists every flag.
---

## 🗂️ Project layout

```
main.go      flags, CLI / TUI dispatch and the demo
ui.go        colours, banner, prompts and tables
report.go    finding model, grading and TXT/MD/JSON/CSV/SARIF export
forge.go     token forging, canary files and the manifest
analyze.go   log scanning, trigger heuristics and placement planning
mitre.go     ATT&CK technique reference
util.go      hashing, entropy, random generation and encoders
help.go      in-app help pages
selftest.go  self-tests
html.go      parts of the HTML page
report_html.go  HTML report, output format and input
```

---

## 🔍 Transparency

OHoneyToken is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OHoneyToken/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
