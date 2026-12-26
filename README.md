# File Integrity Monitor

**Takes a "fingerprint" of every file in a folder, then tells you the moment any file is added, changed or deleted. It also catches attackers who try to hide their changes by editing the fingerprint list itself.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white) ![No dependencies](https://img.shields.io/badge/dependencies-none-2e7d32) [![tests](https://github.com/KrishamA1/file-integrity-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/KrishamA1/file-integrity-monitor/actions/workflows/tests.yml) ![SHA-256](https://img.shields.io/badge/hash-SHA--256-0e5e54) ![HMAC](https://img.shields.io/badge/tamper--proof-HMAC--SHA256-7b1fa2)

---

## Contents
1. [What is this?](#what-is-this)
2. [Why does it matter?](#why-does-it-matter)
3. [See it in action](#see-it-in-action)
4. [Getting started (step by step)](#getting-started-step-by-step)
5. [How to use it](#how-to-use-it)
6. [How it works (technical)](#how-it-works-technical)
7. [Project structure](#project-structure)
8. [Running the tests](#running-the-tests)
9. [Limitations and ideas](#limitations-and-ideas)
10. [Glossary](#glossary)

---

## What is this?

Imagine you could take a photo of every file on a website, and later compare the photos to spot anything that had changed, even by a single letter. That's what this tool does, using **SHA-256 hashes** instead of photos.

A **hash** is a short code (64 characters) calculated from a file's contents. It has two useful properties:
- If **even one bit** of the file changes, the hash changes completely.
- Nobody can make a different file that has the same hash.

So if a file's hash today matches its hash from last week, the file **hasn't been touched**.

The tool works in three steps:
1. **`init`:** record the hash of every file while you know the folder is clean. This is the **baseline**.
2. **`check`:** compare the folder with the baseline and list every file that was **added**, **deleted**, **modified** or had its **permissions changed**.
3. **`watch`:** keep checking every few seconds and raise an alert as soon as something changes.

## Why does it matter?

When attackers break into a server, they almost always **change files**:
- they plant a **web shell**: a small script that lets them run commands on the server
- they edit a login page to **steal passwords**
- they deface the home page
- they swap a program for a booby-trapped copy

File integrity monitoring (FIM) catches all of these. It's so important that the payment card industry standard (**PCI DSS**) requires it, and it's built into security tools such as Tripwire, OSSEC and Wazuh. This project builds the same idea from scratch.

## See it in action

Run `python tools/demo.py` to watch a complete attack being caught. It uses a temporary folder, so nothing on your computer is changed:

```
=== 1. Record the known-good state of the website (signed with a secret key)
$ fim init website
Baseline created: 3 files recorded in .fim-baseline-website.json
Signed with HMAC-SHA256.

=== 3. An attacker breaks in: steals logins, plants a web shell, deletes the CSS

=== 4. The integrity check catches every change
$ fim check website
! 3 change(s) detected:
  [ADDED]     shell.php
  [DELETED]   css/style.css
  [MODIFIED]  login.php  (59 → 113 bytes)

=== 5. The attacker tries to cover their tracks by editing the baseline

=== 6. The signature no longer matches, so the edit is exposed
$ fim check website
ALERT: Baseline signature does NOT match. The baseline file has been modified,
or the wrong key was given. Do not trust it.
```

## Getting started (step by step)

You need **Python 3.10 or newer** ([python.org](https://www.python.org/downloads/); on Windows tick **"Add Python to PATH"**). **No extra packages are needed.**

```bash
git clone https://github.com/KrishamA1/file-integrity-monitor.git
cd file-integrity-monitor
python tools/demo.py        # see it work
```
(Or click **Code → Download ZIP** on GitHub and unzip it.)

## How to use it

### 1. Record the baseline
```bash
python -m fim init C:\path\to\website
```
The baseline is saved **next to** the folder (`.fim-baseline-website.json`), not inside it, so it doesn't report itself as a change. Use `--baseline FILE` to store it somewhere else, ideally somewhere an attacker on that machine can't reach.

### 2. Check for changes
```bash
python -m fim check C:\path\to\website
python -m fim check C:\path\to\website --json     # for other programs
```

### 3. Watch continuously
```bash
python -m fim watch C:\path\to\website --interval 30 --alert-log alerts.jsonl
```
Every change is printed with the time and appended to `alerts.jsonl`, one JSON record per alert, which is ready for a SIEM. Each change is reported **once**, not on every cycle. Press `Ctrl + C` to stop.

### 4. Accept legitimate changes
After you update the website yourself, accept the new state:
```bash
python -m fim accept C:\path\to\website
```

### Make the baseline tamper-proof (recommended)
```bash
python -m fim keygen                              # prints a new random 256-bit key
# Windows PowerShell:  $env:FIM_KEY = "paste-the-key-here"
# macOS / Linux:       export FIM_KEY="paste-the-key-here"
python -m fim init C:\path\to\website             # now signed
```
From now on, every `check` verifies the signature first. Keep the key somewhere safe, away from the monitored machine (a password manager, for example). You can also store it in a file and use `--key-file`.

### Ignore files that change all the time
```bash
python -m fim init C:\path\to\website --exclude "*.log" --exclude "cache"
```
Temporary files are ignored by default: `*.tmp`, `*.swp`, `~$*`, `.DS_Store`, `Thumbs.db`, `__pycache__` and `.git`.

### Exit codes (for scripts and scheduled tasks)
| Code | Meaning |
|---|---|
| `0` | No changes |
| `1` | Changes detected |
| `2` | Error (missing folder or baseline, or no key for a signed baseline) |
| `3` | **The baseline has been tampered with or is corrupted** |

So you can schedule it, for example with Windows Task Scheduler or cron, and act on the result:
```bash
python -m fim check /var/www/html || echo "Website files changed!" | mail -s "FIM alert" admin@example.com
```

## How it works (technical)

**Scanning (`fim/core.py`)**
- It walks the folder and hashes each file with **SHA-256**, reading **1 MB at a time** so huge files never fill memory.
- It records the size, modification time and permission bits, but **compares content by hash**. A file whose timestamp changes but whose content doesn't is *not* reported, which avoids false alarms. A one-character change that keeps the same size **is** caught.
- **Symbolic links are recorded with their target, but never followed.** Otherwise a link could trick the scanner into reading files outside the folder.
- An unreadable file (locked or no permission) is recorded as an error instead of crashing the scan.

**Tamper-proof baseline (`fim/baseline.py`)**
- The weak spot of any integrity monitor is the baseline itself: an attacker who can change your files may also be able to change the baseline.
- So the baseline can be signed with **HMAC-SHA256**: a keyed hash that can only be created with the secret key. The JSON is put into a fixed (canonical) form before signing, so the same data always gives the same signature.
- The signature is checked with `hmac.compare_digest`, which runs in **constant time**, so its timing gives nothing away.
- If a key is configured but the baseline arrives **without** a signature, that's treated as tampering too. Otherwise an attacker could simply delete the signature (a downgrade attack).

**Watch mode** compares each scan with the previous one to raise each alert once, and with the baseline for the final summary.

## Project structure
```
file-integrity-monitor/
├── fim/
│   ├── core.py        Scanning, hashing and comparing
│   ├── baseline.py    Saving and loading the baseline; HMAC signing
│   └── cli.py         Commands: init, check, watch, accept, keygen
├── tools/demo.py      Attack-and-detect demonstration
└── tests/             23 automated tests
```

## Running the tests
```bash
pip install pytest
python -m pytest -v
```
The tests cover:
- hashing of files larger than one read chunk
- detection of added, removed, modified and same-size changes
- timestamp-only changes **not** being reported
- symlinks not being followed
- excludes
- watch mode alerting once
- every tamper case: edited baseline, removed signature, wrong key, missing key and corrupt file

One test needs permission to create symbolic links. Windows only gives that permission in Developer Mode or to administrators, so the test is skipped elsewhere on Windows. It runs everywhere else.

## Limitations and ideas
- It **polls**, checking every N seconds. It doesn't react instantly at the moment a file changes. An improvement would be to use the operating system's file-change notifications (for example the `watchdog` library).
- An attacker with full control of the machine could stop the monitor itself. Real deployments send alerts to a separate machine (a SIEM).
- It can't tell *who* changed a file. Pairing it with the operating system's audit logs would show that.
- **Ideas:** email or webhook alerts, Windows event log output, and checking well-known system files against vendor hashes.

## Glossary
| Term | Meaning |
|---|---|
| **Hash (SHA-256)** | A 64-character fingerprint of a file's contents. Any change to the file gives a completely different hash. |
| **Baseline** | The recorded "known good" state you compare against |
| **HMAC** | A hash that needs a secret key to create. It proves data hasn't been changed by anyone without the key. |
| **Web shell** | A malicious script planted on a web server that lets an attacker run commands |
| **FIM** | File Integrity Monitoring |
| **PCI DSS** | The security standard for organisations that handle payment cards. It requires FIM. |
| **Symbolic link** | A shortcut that points to another file or folder |

---
Built by [Krisham Rai](https://github.com/KrishamA1), MSc Advanced Cybersecurity, Cardiff Metropolitan University.
