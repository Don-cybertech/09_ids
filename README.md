# 🚨 Intrusion Detection System (IDS) — Python-Based Network & Log Threat Detection

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python)
![stdlib](https://img.shields.io/badge/Dependencies-stdlib%20only-brightgreen?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Category](https://img.shields.io/badge/Category-Cybersecurity-red?style=flat-square)

> A Python-based Intrusion Detection System that monitors live network traffic, PCAP files, and log files — detecting port scans, brute force attacks, SQL injection, XSS, ICMP floods, DoS attacks, and suspicious payloads. Outputs colour-coded terminal alerts, writes to a log file, and generates a dark-themed HTML report.

---

## Screenshot

![IDS Alert Report](report_screenshot.png)

---

## 📌 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [How It Works](#how-it-works)
- [Detection Rules](#detection-rules)
- [Installation](#installation)
- [Usage](#usage)
- [Sample Output](#sample-output)
- [HTML Report](#html-report)
- [Project Structure](#project-structure)
- [Legal Disclaimer](#legal-disclaimer)
- [Skills Demonstrated](#skills-demonstrated)
- [Future Improvements](#future-improvements)
- [Author](#author)

---

## Overview

This Intrusion Detection System (IDS) is a Python-based security monitoring tool inspired by Snort and Suricata. It operates in three modes:

- **`--pcap`** — analyzes a saved PCAP network capture file
- **`--log`** — analyzes auth logs, access logs, and syslog files
- **`--live`** — captures and analyzes live network traffic in real time

All detected threats are printed to the terminal with colour-coded severity, written to `ids.log`, and saved to a dark-themed HTML report.

---

## Features

| Feature | Detail |
|---|---|
| 🔍 Port Scan Detection | Detects SYN scans, NULL scans, and XMAS scans |
| 💥 Brute Force Detection | SSH, HTTP, FTP, RDP, VNC, and PAM auth failures |
| 💉 SQL Injection Detection | 10 regex patterns across packets and log files |
| 🔴 XSS Detection | 7 patterns including event handlers and javascript: URIs |
| 🌊 ICMP Flood Detection | Flags 50+ ICMP packets/min from the same IP |
| 🚨 DoS Detection | Flags 200+ packets/min from the same IP |
| 🎯 Suspicious Payload Detection | Detects reverse shells, /etc/passwd, cmd.exe, and more |
| 📊 HTML Report | Dark-themed report with severity badges and alert table |
| 📝 Log File Output | All alerts written to `ids.log` |
| 🔁 Alert Deduplication | Suppresses repeated alerts for the same rule/IP within 60s |
| 📦 Zero Dependencies | Built entirely on the Python standard library |

---

## How It Works

```
┌─────────────────────────────────────────┐
│              Input Sources               │
│  ┌──────────┐ ┌──────────┐ ┌─────────┐  │
│  │   PCAP   │ │  Log     │ │  Live   │  │
│  │   File   │ │  File    │ │ Capture │  │
│  └────┬─────┘ └────┬─────┘ └────┬────┘  │
└───────┼────────────┼────────────┼────────┘
        │            │            │
        ▼            ▼            ▼
┌───────────────────────────────────────┐
│             RuleEngine                │
│  ├── Port Scan / NULL / XMAS scan     │
│  ├── Brute Force (SSH/HTTP/RDP/VNC)   │
│  ├── SQL Injection (10 patterns)      │
│  ├── XSS (7 patterns)                 │
│  ├── ICMP Flood                       │
│  ├── DoS Attack                       │
│  └── Suspicious Payload               │
└──────────────────┬────────────────────┘
                   │ IDSAlert objects
                   ▼
        ┌─────────────────┐
        │  AlertEngine     │  Dedup → terminal + ids.log
        └────────┬────────┘
                 │
                 ▼
        ┌─────────────────┐
        │ ReportGenerator  │  Dark-themed HTML report
        └─────────────────┘
```

### Components

| Class | Responsibility |
|---|---|
| `RuleEngine` | Applies all detection rules to packets and log lines |
| `TrafficStats` | Rolling 60-second window counters for threshold detection |
| `AlertEngine` | Deduplicates alerts and dispatches to terminal and log file |
| `IDSAlert` | Single alert with severity, source IP, rule, and detail |
| `PacketParser` | Parses raw PCAP files into structured packet dicts |
| `PcapAnalyzer` | Feeds parsed packets into the rule engine |
| `LogAnalyzer` | Reads log files line by line and feeds into the rule engine |
| `LiveCapture` | Captures live traffic via raw sockets |
| `ReportGenerator` | Generates the HTML alert report |

---

## Detection Rules

### 🔍 Port Scanning

| Rule | Severity | Trigger |
|---|---|---|
| `PORT_SCAN` | HIGH | 10+ distinct ports hit by same IP within 60 seconds |
| `NULL_SCAN` | MEDIUM | TCP packet with no flags set |
| `XMAS_SCAN` | MEDIUM | TCP packet with FIN+PSH+URG flags set |

### 💥 Brute Force

| Rule | Severity | Trigger |
|---|---|---|
| `SSH_BRUTE_FORCE` | HIGH | 5+ failed SSH logins from same IP within 60 seconds |
| `HTTP_BRUTE_FORCE` | HIGH | 5+ HTTP 401/403 responses from same IP |
| `AUTH_BRUTE_FORCE` | HIGH | 5+ PAM authentication failures from same IP |
| `BRUTE_FORCE` | HIGH | 5+ RST packets to SSH/Telnet/FTP/RDP/VNC ports |

### 💉 Web Attacks

| Rule | Severity | Trigger |
|---|---|---|
| `SQL_INJECTION` | HIGH | SQLi patterns in HTTP payload or log lines |
| `XSS_ATTEMPT` | MEDIUM | XSS patterns in HTTP payload or log lines |

### 🌊 Network Floods

| Rule | Severity | Trigger |
|---|---|---|
| `ICMP_FLOOD` | HIGH | 50+ ICMP packets/min from same IP |
| `DOS_ATTACK` | CRITICAL | 200+ packets/min from same IP |

### 🎯 Suspicious Payloads

| Rule | Severity | Trigger |
|---|---|---|
| `SUSPICIOUS_PAYLOAD` | HIGH | Patterns like `/etc/passwd`, `cmd.exe`, `powershell`, reverse shells |

---

## Installation

No third-party packages required. Runs on the **Python standard library only**.

```bash
# 1. Clone the repository
git clone https://github.com/Don-cybertech/09_ids.git
cd 09_ids

# 2. Confirm Python version (3.8+ required)
python3 --version

# 3. Run directly — no pip install needed
python3 ids.py --help
```

---

## Usage

### Analyze a log file
```bash
python3 ids.py --log /var/log/auth.log --report report.html
```

### Analyze a PCAP file
```bash
python3 ids.py --pcap traffic.pcap --report report.html
```

### Analyze both log and PCAP together
```bash
python3 ids.py --pcap traffic.pcap --log /var/log/auth.log --report report.html
```

### Live capture mode (requires Administrator/root)
```bash
# Windows — run Command Prompt as Administrator
python3 ids.py --live --report report.html

# Linux
sudo python3 ids.py --live --interface eth0 --report report.html
```

### CLI Reference

| Argument | Description |
|---|---|
| `--pcap FILE` | PCAP file to analyze |
| `--log FILE` | Log file to analyze (auth.log, access.log, etc.) |
| `--live` | Enable live packet capture mode |
| `--interface NAME` | Network interface for live capture |
| `--report HTML` | Save HTML report to this file |

---

## Sample Output

```
╔══════════════════════════════════════════════╗
║     Intrusion Detection System (IDS) v1.0    ║
║          Author: Egwu Donatus Achema         ║
╚══════════════════════════════════════════════╝

[INFO] Analyzing log file: sample_auth.log

[HIGH] SSH_BRUTE_FORCE
   Source  : 192.168.1.105
   Detail  : 5 failed SSH logins
   Time    : 2026-04-02T10:38:26

[HIGH] SQL_INJECTION
   Source  : unknown
   Detail  : SQLi pattern in log: sudo deploy COMMAND=/bin/bash
   Time    : 2026-04-02T10:38:26

[HIGH] SUSPICIOUS_PAYLOAD
   Source  : unknown
   Detail  : Suspicious pattern: COMMAND=/bin/bash
   Time    : 2026-04-02T10:38:26

[INFO] Processed 14 log lines
[✔] Analysis complete — 3 alert(s) | 0.1s
[INFO] Report saved -> report.html
```

---

## HTML Report

The HTML report includes:
- Severity badge summary (CRITICAL / HIGH / MEDIUM / LOW / INFO)
- Colour-coded alert table with timestamp, severity, rule, source IP, and detail
- Scan metadata: generation time, duration, and total alerts

---

## Project Structure

```
09_ids/
├── ids.py                 # Entire IDS engine (single file)
├── ids.log                # Runtime alert log (auto-created)
├── report.html            # HTML report (generated on demand)
├── report_screenshot.png  # Screenshot of the HTML report
└── README.md
```

---

## Legal Disclaimer

> WARNING: This tool is for authorised security monitoring and
> educational purposes only. Only monitor networks and systems
> you own or have explicit written permission to analyze.
> Unauthorized network monitoring may be illegal in your jurisdiction.

---

## Skills Demonstrated

- **Network Security** — Packet-level threat detection across TCP, UDP, and ICMP
- **Log Analysis** — Regex-based pattern matching across auth, syslog, and web logs
- **PCAP Parsing** — Manual binary parsing of PCAP file format using `struct`
- **Raw Sockets** — Live packet capture using Python raw socket API
- **Threshold Detection** — Rolling 60-second window counters for rate-based rules
- **Regex Engineering** — 24 compiled patterns covering SQLi, XSS, and suspicious payloads
- **Alert Pipeline** — Deduplication, severity triage, and multi-channel output
- **OOP Design** — Nine clean classes with clear separation of responsibilities
- **Standard Library Mastery** — `socket`, `struct`, `re`, `logging`, `argparse`, `pathlib`

---

## Future Improvements

- [ ] YARA rule integration for malware signature matching
- [ ] GeoIP lookup for source IP geolocation
- [ ] Email and Slack alerting for CRITICAL events
- [ ] SQLite storage for persistent alert history
- [ ] Real-time web dashboard (Flask)
- [ ] Whitelist/blacklist IP management
- [ ] JSON output format for SIEM integration

---

## Author

**Egwu Donatus Achema**

— Cybersecurity Analyst | Python Developer

- GitHub: [@Don-cybertech]
(https://github.com/Don-cybertech)

-LinkedIn: (https://www.linkedin.com/in/egwu-donatus-achema-8a9251378/)

-Gmail:(donatusachema@gmail.com)

Part of: Cybersecurity Portfolio

> *"The best defense is knowing your attacker's next move."*

---

## License

This project is licensed under the **MIT License** — free to use, modify, and share with attribution.
