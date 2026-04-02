#!/usr/bin/env python3
"""
Intrusion Detection System (IDS)
==================================
A Python-based IDS that monitors live network traffic and log files,
detecting port scans, brute force attacks, SQL injection, XSS, ICMP
floods, DoS attacks, and suspicious payloads. Outputs colour-coded
terminal alerts, writes to a log file, and generates an HTML report.

Author: Egwu Donatus Achema
Usage:
    python ids.py --pcap traffic.pcap --report report.html
    python ids.py --log /var/log/auth.log --report report.html
    python ids.py --live --interface eth0 --report report.html
    python ids.py --pcap traffic.pcap --log auth.log --report report.html
"""

import argparse
import json
import logging
import os
import re
import socket
import struct
import sys
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Optional

# ── Logging ────────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("ids.log", encoding="utf-8"),
    ],
)
log = logging.getLogger(__name__)

# ── ANSI Colours ───────────────────────────────────────────────────────────────
class C:
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    BLUE   = "\033[94m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

# ── Detection Thresholds ───────────────────────────────────────────────────────
PORT_SCAN_THRESHOLD    = 10    # distinct ports from same IP within 60s
BRUTE_FORCE_THRESHOLD  = 5     # failed logins from same IP within 60s
ICMP_FLOOD_THRESHOLD   = 50    # ICMP packets from same IP within 60s
DOS_THRESHOLD          = 200   # total packets from same IP within 60s
WINDOW                 = 60    # sliding window in seconds

# ── Suspicious Patterns ────────────────────────────────────────────────────────
SQLI_PATTERNS = [
    r"(\%27)|(\')|(\-\-)|(\%23)|(#)",
    r"((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))",
    r"\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))",
    r"((\%27)|(\'))union",
    r"select.+from",
    r"insert.+into",
    r"drop.+table",
    r"exec(\s|\+)+(s|x)p\w+",
    r"union.+select",
    r"or\s+1\s*=\s*1",
]

XSS_PATTERNS = [
    r"<script[^>]*>",
    r"javascript\s*:",
    r"on(load|error|click|mouseover|focus)\s*=",
    r"<\s*img[^>]+src\s*=\s*['\"]?\s*javascript",
    r"<\s*iframe",
    r"document\.(cookie|write|location)",
    r"eval\s*\(",
]

SUSPICIOUS_PAYLOADS = [
    r"/etc/passwd",
    r"cmd\.exe",
    r"powershell",
    r"wget\s+http",
    r"curl\s+http",
    r"base64_decode",
    r"nc\s+-[lnvp]",
    r"\/bin\/(sh|bash)",
    r"chmod\s+[0-9]+",
    r"\.\.\/\.\.\/",
]

# Compile all patterns
SQLI_RE    = [re.compile(p, re.IGNORECASE) for p in SQLI_PATTERNS]
XSS_RE     = [re.compile(p, re.IGNORECASE) for p in XSS_PATTERNS]
PAYLOAD_RE = [re.compile(p, re.IGNORECASE) for p in SUSPICIOUS_PAYLOADS]

# Log patterns for brute force detection
SSH_FAIL_RE  = re.compile(r"Failed password for .+ from (\S+) port \d+")
HTTP_FAIL_RE = re.compile(r'(\S+) .+ (401|403) \d+')
AUTH_FAIL_RE = re.compile(r"authentication failure.*rhost=(\S+)")


# ══════════════════════════════════════════════════════════════════════════════
class IDSAlert:
    """Represents a single IDS alert."""
    SEVERITY_ICONS = {
        "CRITICAL": "[CRITICAL]",
        "HIGH":     "[HIGH]",
        "MEDIUM":   "[MEDIUM]",
        "LOW":      "[LOW]",
        "INFO":     "[INFO]",
    }
    SEVERITY_COLOURS = {
        "CRITICAL": C.RED,
        "HIGH":     C.RED,
        "MEDIUM":   C.YELLOW,
        "LOW":      C.CYAN,
        "INFO":     C.GREEN,
    }

    def __init__(self, rule: str, severity: str, src_ip: str,
                 detail: str, raw: str = ""):
        self.ts       = datetime.now().isoformat(timespec="seconds")
        self.rule     = rule
        self.severity = severity
        self.src_ip   = src_ip
        self.detail   = detail
        self.raw      = raw[:200]

    def __str__(self):
        icon   = self.SEVERITY_ICONS.get(self.severity, "[?]")
        colour = self.SEVERITY_COLOURS.get(self.severity, C.RESET)
        return (f"{colour}{C.BOLD}{icon} {self.rule}{C.RESET}\n"
                f"   Source  : {self.src_ip}\n"
                f"   Detail  : {self.detail}\n"
                f"   Time    : {self.ts}")

    def to_dict(self):
        return {
            "ts": self.ts, "rule": self.rule, "severity": self.severity,
            "src_ip": self.src_ip, "detail": self.detail, "raw": self.raw,
        }


# ══════════════════════════════════════════════════════════════════════════════
class AlertEngine:
    """Manages alert deduplication and output."""

    def __init__(self):
        self.alerts:  list  = []
        self._dedup:  dict  = {}

    def fire(self, alert: IDSAlert, dedup_secs: int = 60):
        key = f"{alert.rule}:{alert.src_ip}"
        now = time.time()
        if now - self._dedup.get(key, 0) < dedup_secs:
            return
        self._dedup[key] = now
        self.alerts.append(alert.to_dict())
        print(f"\n{alert}\n")
        log.warning(f"{alert.rule} | {alert.src_ip} | {alert.detail}")

    @property
    def count(self):
        return len(self.alerts)


# ══════════════════════════════════════════════════════════════════════════════
class TrafficStats:
    """Rolling window statistics for threshold-based detection."""

    def __init__(self):
        self.port_hits:   dict = defaultdict(list)   # ip → [(ts, port)]
        self.icmp_hits:   dict = defaultdict(list)   # ip → [ts]
        self.pkt_hits:    dict = defaultdict(list)   # ip → [ts]
        self.login_fails: dict = defaultdict(list)   # ip → [ts]

    def _trim(self, lst: list, window: int = WINDOW) -> list:
        cutoff = time.time() - window
        return [x for x in lst if (x[0] if isinstance(x, tuple) else x) > cutoff]

    def add_port(self, ip: str, port: int):
        self.port_hits[ip].append((time.time(), port))
        self.port_hits[ip] = self._trim(self.port_hits[ip])

    def add_icmp(self, ip: str):
        self.icmp_hits[ip].append(time.time())
        self.icmp_hits[ip] = self._trim(self.icmp_hits[ip])

    def add_packet(self, ip: str):
        self.pkt_hits[ip].append(time.time())
        self.pkt_hits[ip] = self._trim(self.pkt_hits[ip])

    def add_login_fail(self, ip: str):
        self.login_fails[ip].append(time.time())
        self.login_fails[ip] = self._trim(self.login_fails[ip])

    def port_count(self, ip: str) -> int:
        return len(set(p for _, p in self.port_hits.get(ip, [])))

    def icmp_count(self, ip: str) -> int:
        return len(self.icmp_hits.get(ip, []))

    def pkt_count(self, ip: str) -> int:
        return len(self.pkt_hits.get(ip, []))

    def fail_count(self, ip: str) -> int:
        return len(self.login_fails.get(ip, []))


# ══════════════════════════════════════════════════════════════════════════════
class PacketParser:
    """Parses raw network packets from a PCAP file."""

    PCAP_GLOBAL_HEADER = struct.Struct("<IHHiIII")
    PCAP_PKT_HEADER    = struct.Struct("<IIII")
    ETHERNET_HEADER    = struct.Struct("!6s6sH")
    IP_HEADER          = struct.Struct("!BBHHHBBH4s4s")

    def parse_pcap(self, path: str):
        """Generator that yields parsed packet dicts from a PCAP file."""
        try:
            data = Path(path).read_bytes()
        except Exception as e:
            log.error(f"Cannot read PCAP: {e}")
            return

        offset = self.PCAP_GLOBAL_HEADER.size
        if len(data) < offset:
            return

        while offset + self.PCAP_PKT_HEADER.size <= len(data):
            try:
                ts_sec, ts_usec, incl_len, orig_len = self.PCAP_PKT_HEADER.unpack_from(
                    data, offset
                )
                offset += self.PCAP_PKT_HEADER.size
                pkt_data = data[offset: offset + incl_len]
                offset += incl_len

                parsed = self._parse_packet(pkt_data, ts_sec)
                if parsed:
                    yield parsed
            except struct.error:
                break

    def _parse_packet(self, data: bytes, ts: int) -> Optional[dict]:
        if len(data) < 14:
            return None

        try:
            eth = self.ETHERNET_HEADER.unpack(data[:14])
            eth_type = eth[2]

            # IPv4 only
            if eth_type != 0x0800:
                return None

            if len(data) < 34:
                return None

            ip_raw = data[14:34]
            ip = self.IP_HEADER.unpack(ip_raw)
            ver_ihl = ip[0]
            ihl     = (ver_ihl & 0x0F) * 4
            proto   = ip[6]
            src_ip  = socket.inet_ntoa(ip[8])
            dst_ip  = socket.inet_ntoa(ip[9])

            payload_start = 14 + ihl
            payload = data[payload_start:]

            result = {
                "ts": ts, "src_ip": src_ip, "dst_ip": dst_ip,
                "proto": proto, "payload": payload,
                "src_port": 0, "dst_port": 0, "flags": 0,
            }

            # TCP
            if proto == 6 and len(payload) >= 20:
                result["src_port"] = struct.unpack("!H", payload[0:2])[0]
                result["dst_port"] = struct.unpack("!H", payload[2:4])[0]
                result["flags"]    = payload[13]
                result["tcp_data"] = payload[((payload[12] >> 4) * 4):]

            # UDP
            elif proto == 17 and len(payload) >= 8:
                result["src_port"] = struct.unpack("!H", payload[0:2])[0]
                result["dst_port"] = struct.unpack("!H", payload[2:4])[0]
                result["udp_data"] = payload[8:]

            return result
        except Exception:
            return None


# ══════════════════════════════════════════════════════════════════════════════
class RuleEngine:
    """Applies IDS detection rules to parsed packets and log lines."""

    def __init__(self, alert_engine: AlertEngine, stats: TrafficStats):
        self.alerts = alert_engine
        self.stats  = stats

    # ── Packet-based rules ────────────────────────────────────────────────────
    def analyze_packet(self, pkt: dict):
        src = pkt["src_ip"]
        proto = pkt["proto"]

        self.stats.add_packet(src)

        # DoS detection
        if self.stats.pkt_count(src) >= DOS_THRESHOLD:
            self.alerts.fire(IDSAlert(
                "DOS_ATTACK", "CRITICAL", src,
                f"{self.stats.pkt_count(src)} packets/min from {src}"
            ))

        # ICMP flood
        if proto == 1:
            self.stats.add_icmp(src)
            if self.stats.icmp_count(src) >= ICMP_FLOOD_THRESHOLD:
                self.alerts.fire(IDSAlert(
                    "ICMP_FLOOD", "HIGH", src,
                    f"{self.stats.icmp_count(src)} ICMP packets/min from {src}"
                ))

        # TCP rules
        if proto == 6:
            self._analyze_tcp(pkt)

        # UDP rules
        elif proto == 17:
            self._analyze_udp(pkt)

    def _analyze_tcp(self, pkt: dict):
        src      = pkt["src_ip"]
        dst_port = pkt["dst_port"]
        flags    = pkt["flags"]
        payload  = pkt.get("tcp_data", b"")

        # Port scan — SYN only (flags == 0x02)
        if flags == 0x02:
            self.stats.add_port(src, dst_port)
            if self.stats.port_count(src) >= PORT_SCAN_THRESHOLD:
                self.alerts.fire(IDSAlert(
                    "PORT_SCAN", "HIGH", src,
                    f"Scanning {self.stats.port_count(src)} distinct ports"
                ))

        # NULL scan (no flags)
        if flags == 0x00:
            self.alerts.fire(IDSAlert(
                "NULL_SCAN", "MEDIUM", src,
                f"TCP NULL scan detected to port {dst_port}"
            ))

        # XMAS scan (FIN+PSH+URG)
        if flags == 0x29:
            self.alerts.fire(IDSAlert(
                "XMAS_SCAN", "MEDIUM", src,
                f"TCP XMAS scan detected to port {dst_port}"
            ))

        # Brute force on common auth ports
        if dst_port in (22, 23, 21, 3389, 5900) and flags & 0x04:  # RST
            self.stats.add_login_fail(src)
            if self.stats.fail_count(src) >= BRUTE_FORCE_THRESHOLD:
                service = {22: "SSH", 23: "Telnet", 21: "FTP",
                           3389: "RDP", 5900: "VNC"}.get(dst_port, str(dst_port))
                self.alerts.fire(IDSAlert(
                    "BRUTE_FORCE", "HIGH", src,
                    f"{self.stats.fail_count(src)} failed {service} attempts"
                ))

        # HTTP payload inspection
        if dst_port in (80, 8080, 8888, 443) and payload:
            self._inspect_http(src, payload)

        # Suspicious payload
        self._inspect_payload(src, payload)

    def _analyze_udp(self, pkt: dict):
        src     = pkt["src_ip"]
        payload = pkt.get("udp_data", b"")
        self._inspect_payload(src, payload)

    def _inspect_http(self, src: str, payload: bytes):
        try:
            text = payload.decode("utf-8", errors="replace")
        except Exception:
            return

        for pattern in SQLI_RE:
            if pattern.search(text):
                self.alerts.fire(IDSAlert(
                    "SQL_INJECTION", "HIGH", src,
                    f"SQLi pattern in HTTP traffic: {text[:80]}"
                ))
                break

        for pattern in XSS_RE:
            if pattern.search(text):
                self.alerts.fire(IDSAlert(
                    "XSS_ATTEMPT", "MEDIUM", src,
                    f"XSS pattern in HTTP traffic: {text[:80]}"
                ))
                break

    def _inspect_payload(self, src: str, payload: bytes):
        if not payload:
            return
        try:
            text = payload.decode("utf-8", errors="replace")
        except Exception:
            return
        for pattern in PAYLOAD_RE:
            if pattern.search(text):
                self.alerts.fire(IDSAlert(
                    "SUSPICIOUS_PAYLOAD", "HIGH", src,
                    f"Suspicious payload: {text[:100]}"
                ))
                break

    # ── Log-based rules ───────────────────────────────────────────────────────
    def analyze_log_line(self, line: str):
        # SSH brute force
        m = SSH_FAIL_RE.search(line)
        if m:
            ip = m.group(1)
            self.stats.add_login_fail(ip)
            if self.stats.fail_count(ip) >= BRUTE_FORCE_THRESHOLD:
                self.alerts.fire(IDSAlert(
                    "SSH_BRUTE_FORCE", "HIGH", ip,
                    f"{self.stats.fail_count(ip)} failed SSH logins"
                ))
            return

        # HTTP auth failures
        m = HTTP_FAIL_RE.search(line)
        if m:
            ip = m.group(1)
            self.stats.add_login_fail(ip)
            if self.stats.fail_count(ip) >= BRUTE_FORCE_THRESHOLD:
                self.alerts.fire(IDSAlert(
                    "HTTP_BRUTE_FORCE", "HIGH", ip,
                    f"{self.stats.fail_count(ip)} HTTP auth failures"
                ))
            return

        # PAM auth failure
        m = AUTH_FAIL_RE.search(line)
        if m:
            ip = m.group(1)
            self.stats.add_login_fail(ip)
            if self.stats.fail_count(ip) >= BRUTE_FORCE_THRESHOLD:
                self.alerts.fire(IDSAlert(
                    "AUTH_BRUTE_FORCE", "HIGH", ip,
                    f"{self.stats.fail_count(ip)} authentication failures"
                ))

        # SQLi in logs
        for pattern in SQLI_RE:
            if pattern.search(line):
                ip = self._extract_ip(line)
                self.alerts.fire(IDSAlert(
                    "SQL_INJECTION", "HIGH", ip,
                    f"SQLi pattern in log: {line[:100]}"
                ))
                break

        # XSS in logs
        for pattern in XSS_RE:
            if pattern.search(line):
                ip = self._extract_ip(line)
                self.alerts.fire(IDSAlert(
                    "XSS_ATTEMPT", "MEDIUM", ip,
                    f"XSS pattern in log: {line[:100]}"
                ))
                break

        # Suspicious payload in logs
        for pattern in PAYLOAD_RE:
            if pattern.search(line):
                ip = self._extract_ip(line)
                self.alerts.fire(IDSAlert(
                    "SUSPICIOUS_PAYLOAD", "HIGH", ip,
                    f"Suspicious pattern: {line[:100]}"
                ))
                break

    def _extract_ip(self, line: str) -> str:
        m = re.search(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", line)
        return m.group(1) if m else "unknown"


# ══════════════════════════════════════════════════════════════════════════════
class LogAnalyzer:
    """Reads and analyzes log files line by line."""

    def __init__(self, rule_engine: RuleEngine):
        self.engine = rule_engine

    def analyze(self, log_path: str):
        log.info(f"Analyzing log file: {log_path}")
        count = 0
        try:
            with open(log_path, "r", errors="replace") as f:
                for line in f:
                    self.engine.analyze_log_line(line)
                    count += 1
        except Exception as e:
            log.error(f"Cannot read log file: {e}")
        log.info(f"Processed {count} log lines from {log_path}")


# ══════════════════════════════════════════════════════════════════════════════
class PcapAnalyzer:
    """Reads and analyzes PCAP files."""

    def __init__(self, rule_engine: RuleEngine):
        self.engine = rule_engine
        self.parser = PacketParser()

    def analyze(self, pcap_path: str):
        log.info(f"Analyzing PCAP: {pcap_path}")
        count = 0
        for pkt in self.parser.parse_pcap(pcap_path):
            self.engine.analyze_packet(pkt)
            count += 1
        log.info(f"Processed {count} packets from {pcap_path}")


# ══════════════════════════════════════════════════════════════════════════════
class LiveCapture:
    """Captures live network traffic using raw sockets."""

    def __init__(self, rule_engine: RuleEngine, interface: str = ""):
        self.engine    = rule_engine
        self.interface = interface
        self.parser    = PacketParser()
        self.running   = False

    def start(self):
        if os.name != "nt" and os.geteuid() != 0:
            print(f"{C.RED}[!] Live capture requires root/administrator privileges.{C.RESET}")
            print(f"{C.YELLOW}[!] Run with: sudo python3 ids.py --live{C.RESET}")
            return

        try:
            if os.name == "nt":
                s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                s.bind((socket.gethostbyname(socket.gethostname()), 0))
                s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            else:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                  socket.htons(0x0003))

            log.info(f"Live capture started — Ctrl+C to stop")
            self.running = True
            count = 0

            while self.running:
                try:
                    raw, _ = s.recvfrom(65535)
                    pkt = self.parser._parse_packet(raw, int(time.time()))
                    if pkt:
                        self.engine.analyze_packet(pkt)
                        count += 1
                except KeyboardInterrupt:
                    break

            if os.name == "nt":
                s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            s.close()
            log.info(f"Live capture stopped — {count} packets processed")

        except PermissionError:
            print(f"{C.RED}[!] Permission denied. Run as Administrator/root.{C.RESET}")
        except Exception as e:
            log.error(f"Live capture error: {e}")


# ══════════════════════════════════════════════════════════════════════════════
class ReportGenerator:
    """Generates a dark-themed HTML IDS alert report."""

    RISK_COLOURS = {
        "CRITICAL": "#8e44ad",
        "HIGH":     "#e74c3c",
        "MEDIUM":   "#e67e22",
        "LOW":      "#2ecc71",
        "INFO":     "#3498db",
    }

    def generate(self, alerts: list, path: str, duration: float):
        counts = {}
        for a in alerts:
            counts[a["severity"]] = counts.get(a["severity"], 0) + 1

        badges = ""
        for sev, col in self.RISK_COLOURS.items():
            badges += (
                f"<div class='badge' style='border-color:{col}'>"
                f"<span style='color:{col}'>{sev}</span>"
                f"<strong>{counts.get(sev, 0)}</strong></div>"
            )

        rows = ""
        for a in alerts:
            col = self.RISK_COLOURS.get(a["severity"], "#fff")
            rows += (
                f"<tr><td>{a['ts']}</td>"
                f"<td style='color:{col};font-weight:bold'>{a['severity']}</td>"
                f"<td>{a['rule']}</td>"
                f"<td>{a['src_ip']}</td>"
                f"<td style='word-break:break-all'>{a['detail'][:120]}</td></tr>\n"
            )

        html = f"""<!DOCTYPE html>
<html lang='en'>
<head>
  <meta charset='utf-8'>
  <title>IDS Alert Report</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:monospace;background:#0d1117;color:#c9d1d9;padding:2rem}}
    h1{{color:#58a6ff;margin-bottom:.5rem}}
    .meta{{color:#8b949e;font-size:.85em;margin-bottom:1.5rem}}
    .summary{{display:flex;gap:1rem;flex-wrap:wrap;margin-bottom:2rem}}
    .badge{{border:1px solid;border-radius:8px;padding:.5rem 1.2rem;
            display:flex;flex-direction:column;align-items:center;min-width:100px}}
    .badge span{{font-size:.75em}}
    .badge strong{{font-size:1.6em}}
    table{{width:100%;border-collapse:collapse;font-size:.82em}}
    th{{background:#161b22;color:#58a6ff;padding:.6rem .5rem;text-align:left}}
    td{{padding:.4rem .5rem;border-bottom:1px solid #21262d;vertical-align:top}}
    tr:hover{{background:#161b22}}
    .none{{color:#2ecc71;font-size:1.1em;margin-top:1rem}}
  </style>
</head>
<body>
  <h1>Intrusion Detection System — Alert Report</h1>
  <div class='meta'>
    Generated: {datetime.now().strftime("%Y-%m-%d %H:%M")} |
    Duration: {duration:.1f}s |
    Total Alerts: {len(alerts)}
  </div>
  <div class='summary'>{badges}</div>
  {"<p class='none'>No alerts detected.</p>" if not alerts else f"""
  <table>
    <thead><tr>
      <th>Time</th><th>Severity</th><th>Rule</th>
      <th>Source IP</th><th>Detail</th>
    </tr></thead>
    <tbody>{rows}</tbody>
  </table>"""}
</body>
</html>"""

        Path(path).write_text(html, encoding="utf-8")
        log.info(f"Report saved -> {path}")


# ══════════════════════════════════════════════════════════════════════════════
def banner():
    print(f"""{C.CYAN}{C.BOLD}
╔══════════════════════════════════════════════╗
║     Intrusion Detection System (IDS) v1.0    ║
║          Author: Egwu Donatus Achema         ║
╚══════════════════════════════════════════════╝
{C.RESET}""")


def parse_args():
    p = argparse.ArgumentParser(
        description="IDS — Detects port scans, brute force, SQLi, XSS, ICMP floods"
    )
    p.add_argument("--pcap",      help="PCAP file to analyze")
    p.add_argument("--log",       help="Log file to analyze (auth.log, access.log, etc.)")
    p.add_argument("--live",      action="store_true", help="Live packet capture mode")
    p.add_argument("--interface", default="", help="Network interface for live capture")
    p.add_argument("--report",    help="Save HTML report to this file")
    return p.parse_args()


# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    args = parse_args()
    banner()

    if not any([args.pcap, args.log, args.live]):
        print(f"{C.RED}[!] Specify --pcap, --log, or --live. Use --help for usage.{C.RESET}")
        sys.exit(1)

    start         = time.time()
    alert_engine  = AlertEngine()
    stats         = TrafficStats()
    rule_engine   = RuleEngine(alert_engine, stats)

    if args.pcap:
        PcapAnalyzer(rule_engine).analyze(args.pcap)

    if args.log:
        LogAnalyzer(rule_engine).analyze(args.log)

    if args.live:
        LiveCapture(rule_engine, args.interface).start()

    duration = time.time() - start

    print(f"\n{C.BOLD}{C.GREEN}[✔] Analysis complete — "
          f"{alert_engine.count} alert(s) | "
          f"{duration:.1f}s{C.RESET}\n")

    if args.report:
        ReportGenerator().generate(alert_engine.alerts, args.report, duration)
    else:
        print(f"{C.YELLOW}[!] Tip: Add --report report.html to save an HTML report.{C.RESET}")
