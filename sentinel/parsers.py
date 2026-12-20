"""Parsers that turn raw log lines into pandas DataFrames.

Supported formats:
- Linux sshd entries from /var/log/auth.log (or /var/log/secure)
- Nginx / Apache "combined" access logs
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Iterable

import pandas as pd

# --- auth.log (sshd) -------------------------------------------------------

# Example: "Dec 14 03:12:45 server sshd[1234]: Failed password for root from 1.2.3.4 port 5555 ssh2"
# OpenSSH 9.8+ logs the same messages as "sshd-session[1234]".
_SYSLOG_PREFIX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+(?P<msg>.*)$"
)

_AUTH_EVENTS = [
    (
        "failed_password",
        re.compile(
            r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)"
        ),
    ),
    (
        "accepted",
        re.compile(
            r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)"
        ),
    ),
    (
        "invalid_user",
        re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)(?: port (?P<port>\d+))?"),
    ),
]

AUTH_COLUMNS = ["timestamp", "host", "event", "user", "ip", "port", "raw"]


def parse_auth_log(lines: Iterable[str], year: int | None = None) -> pd.DataFrame:
    """Parse sshd lines from auth.log. Lines that are not sshd auth events are skipped.

    Syslog timestamps have no year, so ``year`` (default: current year) is applied.
    """
    year = year or datetime.now().year
    rows = []
    for line in lines:
        line = line.rstrip("\n")
        prefix = _SYSLOG_PREFIX.match(line)
        if not prefix:
            continue
        for event, pattern in _AUTH_EVENTS:
            m = pattern.search(prefix["msg"])
            if m:
                ts = datetime.strptime(
                    f"{year} {prefix['month']} {prefix['day']} {prefix['time']}", "%Y %b %d %H:%M:%S"
                )
                port = m.groupdict().get("port")
                rows.append(
                    {
                        "timestamp": ts,
                        "host": prefix["host"],
                        "event": event,
                        "user": m["user"] or "(empty)",
                        "ip": m["ip"],
                        "port": int(port) if port else None,
                        "raw": line,
                    }
                )
                break
    df = pd.DataFrame(rows, columns=AUTH_COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df


# --- access.log (combined) -------------------------------------------------

# Example: 1.2.3.4 - - [14/Dec/2026:03:12:45 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"
_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<remote_user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+|-) ?(?P<path>[^ "]*)?(?: (?P<protocol>[^"]*))?" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)")?'
)

ACCESS_COLUMNS = ["timestamp", "ip", "method", "path", "status", "size", "referrer", "user_agent", "raw"]


def parse_access_log(lines: Iterable[str]) -> pd.DataFrame:
    """Parse Nginx/Apache combined-format access log lines. Malformed lines are skipped."""
    rows = []
    for line in lines:
        line = line.rstrip("\n")
        m = _COMBINED.match(line)
        if not m:
            continue
        try:
            ts = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            continue
        rows.append(
            {
                "timestamp": ts,
                "ip": m["ip"],
                "method": m["method"],
                "path": m["path"] or "",
                "status": int(m["status"]),
                "size": 0 if m["size"] == "-" else int(m["size"]),
                "referrer": m["referrer"] or "-",
                "user_agent": m["user_agent"] or "-",
                "raw": line,
            }
        )
    df = pd.DataFrame(rows, columns=ACCESS_COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    return df


# --- threat-hunter alerts.json -----------------------------------------------
# https://github.com/muhammedaliuzunn/threat-hunter writes one JSON object per line:
# {"timestamp": "2026-12-14 03:12:45", "src_ip": "1.2.3.4", "type": "Port Tarama", "details": "16 farkli port"}
# "type" is the label in the language threat-hunter ran with (TR or EN), so map both to one key.

THREAT_HUNTER_TYPES = {
    "SYN Flood (DoS)": "syn_flood",
    "Port Tarama": "port_scan",
    "Port Scan": "port_scan",
    "Zararli Payload": "malicious_payload",
    "Malicious Payload": "malicious_payload",
    "ARP Sahteciligi (MITM)": "arp_spoofing",
    "ARP Spoofing (MITM)": "arp_spoofing",
    "ICMP Flood (Ping Seli)": "icmp_flood",
    "ICMP Flood": "icmp_flood",
    "HTTP Brute Force": "http_bruteforce",
    "DNS Tuneli": "dns_tunneling",
    "DNS Tunneling": "dns_tunneling",
    "IPS_BAN": "ips_ban",
}

NETWORK_COLUMNS = ["timestamp", "ip", "type", "label", "details", "rate", "signature"]

_RATE = re.compile(r"^(\d+)\s")
_SIGNATURE = re.compile(r"(?:Imza|Signature):\s*(.+)$")


def parse_threat_hunter(lines: Iterable[str]) -> pd.DataFrame:
    """Parse threat-hunter ``alerts.json`` (JSON lines). Bad lines are skipped.

    Adds ``type`` (language-independent key), ``rate`` (leading number in details, e.g.
    SYN/10s or distinct ports) and ``signature`` (DPI signature that matched).
    """
    import json

    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
            ts = datetime.strptime(rec["timestamp"], "%Y-%m-%d %H:%M:%S")
        except (ValueError, KeyError, TypeError):
            continue
        label = str(rec.get("type", ""))
        details = str(rec.get("details", ""))
        rate = _RATE.match(details)
        sig = _SIGNATURE.search(details)
        rows.append(
            {
                "timestamp": ts,
                "ip": rec.get("src_ip", "-"),
                "type": THREAT_HUNTER_TYPES.get(label, "other"),
                "label": label,
                "details": details,
                "rate": int(rate[1]) if rate else None,
                "signature": sig[1].strip() if sig else None,
            }
        )
    df = pd.DataFrame(rows, columns=NETWORK_COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df
