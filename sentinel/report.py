"""Build one JSON report for the web console.

The console follows high-performance HMI practice: every routine value is shown next to its
reference range, and only values outside that range (or confirmed incidents) become exceptions.

Reference range = min..max of the same metric over the previous ``baseline_days`` days.
Current value   = the last 24 hours of data (ending at the newest event).

CLI:
    python -m sentinel.report --auth auth.log --access access.log --alerts alerts.json -o report.json
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd

from .detect import (
    correlate_sources,
    detect_ssh_bruteforce,
    detect_web_scanners,
    summarize_network,
    tag_web_attacks,
    threat_score,
)
from .geo import GeoLookup
from .parsers import parse_access_log, parse_auth_log, parse_threat_hunter

NET_LABELS = {
    "syn_flood": "SYN flood", "port_scan": "Port scan", "malicious_payload": "Malicious payload",
    "arp_spoofing": "ARP spoofing", "icmp_flood": "ICMP flood", "http_bruteforce": "HTTP flood",
    "dns_tunneling": "DNS tunneling", "other": "Other",
}


def load_sources(auth_path: Path | None, access_path: Path | None, alerts_path: Path | None, year: int | None = None):
    def read(p: Path | None):
        if p and p.exists():
            return p.read_text(encoding="utf-8", errors="replace").splitlines()
        return []

    auth = parse_auth_log(read(auth_path), year=year)
    access = parse_access_log(read(access_path))
    access["timestamp"] = access["timestamp"].dt.tz_convert("UTC").dt.tz_localize(None)
    network = parse_threat_hunter(read(alerts_path))
    return auth, access, network


def _daily(ts: pd.Series, end: pd.Timestamp, days: int) -> list[int]:
    """Counts per 24 h bucket, oldest first; the last bucket is the current window."""
    out = []
    for i in range(days, -1, -1):
        hi = end - pd.Timedelta(days=i)
        lo = hi - pd.Timedelta(days=1)
        out.append(int(((ts > lo) & (ts <= hi)).sum()))
    return out


def _daily_unique(df: pd.DataFrame, end: pd.Timestamp, days: int) -> list[int]:
    out = []
    for i in range(days, -1, -1):
        hi = end - pd.Timedelta(days=i)
        lo = hi - pd.Timedelta(days=1)
        out.append(int(df.loc[(df["timestamp"] > lo) & (df["timestamp"] <= hi), "ip"].nunique()))
    return out


def _metric(key: str, label: str, unit: str, series: list[int], source: str) -> dict:
    current, history = series[-1], series[:-1]
    lo, hi = (min(history), max(history)) if history else (current, current)
    status = "high" if current > hi else "low" if current < lo else "normal"
    return {"key": key, "label": label, "unit": unit, "source": source, "value": current,
            "range": [lo, hi], "status": status, "history": series}


def build_report(auth: pd.DataFrame, access: pd.DataFrame, network: pd.DataFrame,
                 baseline_days: int = 6, bf_threshold: int = 10, bf_window: str = "10min") -> dict:
    stamps = pd.concat([auth["timestamp"], access["timestamp"], network["timestamp"]]).dropna()
    if stamps.empty:
        return {"generated_at": datetime.now().isoformat(timespec="seconds"), "empty": True}
    end = stamps.max()
    start = end - pd.Timedelta(days=baseline_days + 1)

    failed = auth[auth["event"].isin(["failed_password", "invalid_user"])]
    tagged = tag_web_attacks(access) if not access.empty else access.assign(attack=None, scanner_ua=False)
    attacks = tagged[tagged["attack"].notna()]
    net_alerts = network[(network["type"] != "ips_ban") & (network["ip"] != "-")]
    bans = network[network["type"] == "ips_ban"]

    bruteforce = detect_ssh_bruteforce(auth, threshold=bf_threshold, window=bf_window)
    scanners = detect_web_scanners(access)
    scores = threat_score(bruteforce, scanners, network)
    correlated = correlate_sources(auth, access, network)
    net_summary = summarize_network(network)
    geo = GeoLookup()

    days = baseline_days
    metrics = [
        _metric("ssh_failed", "SSH failed logins", "events / 24 h", _daily(failed["timestamp"], end, days), "SSH"),
        _metric("ssh_ips", "SSH attacking IPs", "IPs / 24 h", _daily_unique(failed, end, days), "SSH"),
        _metric("web_attacks", "Web attack requests", "requests / 24 h", _daily(attacks["timestamp"], end, days), "Web"),
        _metric("web_ips", "Web attacking IPs", "IPs / 24 h", _daily_unique(attacks, end, days), "Web"),
        _metric("ids_alerts", "IDS alerts", "alerts / 24 h", _daily(net_alerts["timestamp"], end, days), "IDS"),
        _metric("ids_bans", "IPS blocks", "blocks / 24 h", _daily(bans["timestamp"], end, days), "IDS"),
    ]

    # --- exceptions: confirmed incidents first (P1), then values above their range (P2)
    exceptions = []
    for row in bruteforce[bruteforce["succeeded_after"]].itertuples():
        exceptions.append({
            "priority": 1, "kind": "incident", "ref": f"ip:{row.ip}",
            "title": "Login succeeded after brute force",
            "subject": row.ip,
            "detail": f"{row.failures} failed SSH logins, then an accepted login. Treat the account as compromised.",
        })
    lan_arp = net_alerts[net_alerts["type"] == "arp_spoofing"]
    for ip, grp in lan_arp.groupby("ip"):
        exceptions.append({
            "priority": 1, "kind": "incident", "ref": f"ip:{ip}",
            "title": "ARP spoofing on local network", "subject": ip,
            "detail": f"MAC address changed for this IP ({len(grp)} alerts). Possible man-in-the-middle inside the LAN.",
        })
    for m in metrics:
        if m["status"] == "high":
            exceptions.append({
                "priority": 2, "kind": "metric", "ref": f"metric:{m['key']}",
                "title": f"{m['label']} above range", "subject": f"{m['value']:,} {m['unit']}",
                "detail": f"Expected {m['range'][0]:,}–{m['range'][1]:,} based on the previous {days} days.",
            })

    # --- hourly trend per source over the whole window
    idx = pd.date_range(start.floor("h"), end.floor("h"), freq="1h")

    def hourly(ts: pd.Series) -> list[int]:
        return ts.dt.floor("h").value_counts().reindex(idx, fill_value=0).astype(int).tolist()

    trend = {
        "start": idx[0].isoformat() if len(idx) else None,
        "step_minutes": 60,
        "series": [
            {"key": "ssh", "label": "SSH failed logins", "values": hourly(failed["timestamp"])},
            {"key": "web", "label": "Web attack requests", "values": hourly(attacks["timestamp"])},
            {"key": "ids", "label": "IDS alerts", "values": hourly(net_alerts["timestamp"])},
        ],
    }

    # --- per-IP threat list with everything the detail panel needs
    corr = correlated.set_index("ip") if not correlated.empty else pd.DataFrame()
    bf = bruteforce.set_index("ip") if not bruteforce.empty else pd.DataFrame()
    ns = net_summary.set_index("ip") if not net_summary.empty else pd.DataFrame()
    threats = []
    for row in scores.head(40).itertuples():
        ip = row.ip
        iso3, country = geo.lookup(ip)
        ip_failed = failed[failed["ip"] == ip]
        ip_attacks = attacks[attacks["ip"] == ip]
        ip_net = net_alerts[net_alerts["ip"] == ip]
        events = pd.concat([
            ip_failed["timestamp"], ip_attacks["timestamp"], ip_net["timestamp"],
        ])
        threats.append({
            "ip": ip,
            "country": country,
            "score": int(row.score),
            "priority": 1 if (ip in bf.index and bool(bf.loc[ip, "succeeded_after"])) else 2 if row.score >= 70 else 3,
            "reasons": row.reasons,
            "sources": [s for s, n in (("SSH", len(ip_failed)), ("Web", len(ip_attacks)), ("IDS", len(ip_net))) if n],
            "counts": {"ssh_failed": len(ip_failed), "web_attacks": len(ip_attacks), "ids_alerts": len(ip_net)},
            "ssh_users": ip_failed["user"].value_counts().head(5).to_dict(),
            "web_categories": ip_attacks["attack"].value_counts().to_dict(),
            "ids_types": {NET_LABELS.get(k, k): int(v) for k, v in ip_net["type"].value_counts().items()},
            "blocked": bool(ip in ns.index and ns.loc[ip, "banned"]),
            "multi_source": bool(ip in corr.index),
            "first_seen": events.min().isoformat() if not events.empty else None,
            "last_seen": events.max().isoformat() if not events.empty else None,
            "hourly": hourly(events) if not events.empty else [],
        })

    def top(series: pd.Series, n: int = 8, labels: dict | None = None) -> list[dict]:
        vc = series.value_counts().head(n)
        return [{"label": (labels or {}).get(k, k), "value": int(v)} for k, v in vc.items()]

    countries = pd.Series([geo.lookup(ip)[1] for ip in pd.concat([failed["ip"], attacks["ip"], net_alerts["ip"]])])
    return {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "data_end": end.isoformat(),
        "baseline_days": days,
        "totals": {"auth_events": len(auth), "http_requests": len(access), "ids_alerts": len(network)},
        "metrics": metrics,
        "exceptions": sorted(exceptions, key=lambda e: e["priority"]),
        "trend": trend,
        "threats": threats,
        "breakdowns": {
            "ids_types": top(net_alerts["type"], labels=NET_LABELS),
            "ssh_users": top(failed["user"]),
            "web_categories": top(attacks["attack"].str.replace("_", " ")),
            "countries": top(countries[~countries.isin(["Unknown", "Private"])]),
        },
        "geo_source": geo.source,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Build the log-sentinel JSON report")
    ap.add_argument("--auth", type=Path)
    ap.add_argument("--access", type=Path)
    ap.add_argument("--alerts", type=Path, help="threat-hunter alerts.json")
    ap.add_argument("--year", type=int, default=None)
    ap.add_argument("-o", "--out", type=Path, default=Path("report.json"))
    args = ap.parse_args()
    report = build_report(*load_sources(args.auth, args.access, args.alerts, args.year))
    args.out.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    print(f"wrote {args.out} ({len(report.get('threats', []))} threats, {len(report.get('exceptions', []))} exceptions)")


if __name__ == "__main__":
    main()
