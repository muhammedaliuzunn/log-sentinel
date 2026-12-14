"""Detection rules that run on parsed log DataFrames."""

from __future__ import annotations

import re

import pandas as pd

# Paths commonly probed by vulnerability scanners and bots.
SUSPICIOUS_PATH_PATTERNS = {
    "path_traversal": r"\.\./|%2e%2e",
    "sql_injection": r"(?i)union(\s|%20|\+)+select|'(\s|%20)*or(\s|%20)*'?1'?=|sleep\(\d+\)",
    "xss": r"(?i)<script|%3cscript|javascript:",
    "sensitive_file": r"(?i)/\.env|/\.git|wp-config|/etc/passwd|\.bak$|\.sql$",
    "admin_probe": r"(?i)/wp-admin|/wp-login|/phpmyadmin|/admin\b|/manager/html",
    "shell_probe": r"(?i)/shell|cmd=|/cgi-bin/|\.php\?.*=(wget|curl)",
}

SCANNER_USER_AGENTS = r"(?i)sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei|python-requests|curl/"


def detect_ssh_bruteforce(auth: pd.DataFrame, threshold: int = 10, window: str = "10min") -> pd.DataFrame:
    """Flag IPs with at least ``threshold`` failed logins inside any ``window``.

    Returns one row per offending IP with total failures, peak failures in a window,
    first/last seen, targeted usernames and whether any login from that IP succeeded.
    """
    cols = ["ip", "failures", "peak_in_window", "first_seen", "last_seen", "users_tried", "succeeded_after"]
    failed = auth[auth["event"].isin(["failed_password", "invalid_user"])]
    if failed.empty:
        return pd.DataFrame(columns=cols)

    results = []
    for ip, grp in failed.groupby("ip"):
        series = grp.set_index("timestamp").sort_index()["event"]
        peak = int(series.rolling(window).count().max())
        if peak < threshold:
            continue
        accepted = auth[(auth["ip"] == ip) & (auth["event"] == "accepted")]
        results.append(
            {
                "ip": ip,
                "failures": len(grp),
                "peak_in_window": peak,
                "first_seen": grp["timestamp"].min(),
                "last_seen": grp["timestamp"].max(),
                "users_tried": grp["user"].nunique(),
                "succeeded_after": bool((accepted["timestamp"] > grp["timestamp"].min()).any()),
            }
        )
    return pd.DataFrame(results, columns=cols).sort_values("failures", ascending=False, ignore_index=True)


def classify_request(path: str) -> str | None:
    """Return the first matching attack category for a request path, or None."""
    for category, pattern in SUSPICIOUS_PATH_PATTERNS.items():
        if re.search(pattern, path):
            return category
    return None


def tag_web_attacks(access: pd.DataFrame) -> pd.DataFrame:
    """Return a copy of ``access`` with ``attack`` and ``scanner_ua`` columns."""
    out = access.copy()
    out["attack"] = out["path"].map(classify_request)
    out["scanner_ua"] = out["user_agent"].str.contains(SCANNER_USER_AGENTS, regex=True, na=False)
    return out


def detect_web_scanners(access: pd.DataFrame, min_404: int = 20, min_attacks: int = 3) -> pd.DataFrame:
    """Flag IPs that look like scanners: many 404s, several attack-like paths, or a scanner user agent."""
    cols = ["ip", "requests", "not_found", "attack_requests", "scanner_ua", "top_attack"]
    if access.empty:
        return pd.DataFrame(columns=cols)

    tagged = tag_web_attacks(access)
    rows = []
    for ip, grp in tagged.groupby("ip"):
        not_found = int((grp["status"] == 404).sum())
        attacks = grp["attack"].dropna()
        scanner_ua = bool(grp["scanner_ua"].any())
        if not_found >= min_404 or len(attacks) >= min_attacks or scanner_ua:
            rows.append(
                {
                    "ip": ip,
                    "requests": len(grp),
                    "not_found": not_found,
                    "attack_requests": len(attacks),
                    "scanner_ua": scanner_ua,
                    "top_attack": attacks.mode().iat[0] if not attacks.empty else None,
                }
            )
    return pd.DataFrame(rows, columns=cols).sort_values("requests", ascending=False, ignore_index=True)


NETWORK_WEIGHTS = {
    "malicious_payload": 25,
    "arp_spoofing": 25,
    "syn_flood": 15,
    "port_scan": 12,
    "dns_tunneling": 20,
    "http_bruteforce": 12,
    "icmp_flood": 8,
    "other": 5,
}


def summarize_network(network: pd.DataFrame) -> pd.DataFrame:
    """One row per IP from threat-hunter alerts: alert counts, types and whether it was banned."""
    cols = ["ip", "alerts", "types", "banned", "first_seen", "last_seen"]
    alerts = network[(network["type"] != "ips_ban") & (network["ip"] != "-")]
    if alerts.empty:
        return pd.DataFrame(columns=cols)
    banned = set(network.loc[network["type"] == "ips_ban", "ip"])
    out = alerts.groupby("ip").agg(
        alerts=("type", "size"),
        types=("type", lambda s: ", ".join(sorted(set(s)))),
        first_seen=("timestamp", "min"),
        last_seen=("timestamp", "max"),
    ).reset_index()
    out["banned"] = out["ip"].isin(banned)
    return out[cols].sort_values("alerts", ascending=False, ignore_index=True)


def correlate_sources(auth: pd.DataFrame, access: pd.DataFrame, network: pd.DataFrame) -> pd.DataFrame:
    """IPs that show up as hostile in more than one source (network IDS, SSH, web)."""
    failed = auth[auth["event"].isin(["failed_password", "invalid_user"])] if not auth.empty else auth
    attacks = tag_web_attacks(access) if not access.empty else access.assign(attack=None, scanner_ua=False)
    attacks = attacks[attacks["attack"].notna() | attacks["scanner_ua"]]
    net = network[(network["type"] != "ips_ban") & (network["ip"] != "-")] if not network.empty else network

    counts = pd.DataFrame({
        "network_alerts": net["ip"].value_counts() if not net.empty else pd.Series(dtype=int),
        "ssh_failures": failed["ip"].value_counts() if not failed.empty else pd.Series(dtype=int),
        "web_attacks": attacks["ip"].value_counts() if not attacks.empty else pd.Series(dtype=int),
    }).fillna(0).astype(int)
    counts["sources"] = (counts > 0).sum(axis=1)
    counts = counts[counts["sources"] >= 2].rename_axis("ip").reset_index()
    return counts.sort_values(["sources", "network_alerts"], ascending=False, ignore_index=True)


def threat_score(bruteforce: pd.DataFrame, scanners: pd.DataFrame,
                 network: pd.DataFrame | None = None) -> pd.DataFrame:
    """Combine detections into one 0-100 score per IP for ranking."""
    scores: dict[str, float] = {}
    reasons: dict[str, list[str]] = {}

    if network is not None and not network.empty:
        net = network[(network["type"] != "ips_ban") & (network["ip"] != "-")]
        for ip, grp in net.groupby("ip"):
            s = sum(NETWORK_WEIGHTS.get(t, 5) for t in set(grp["type"])) + min(15, len(grp))
            scores[ip] = scores.get(ip, 0) + min(35, s)
            types = ", ".join(sorted(set(grp["type"])))
            reasons.setdefault(ip, []).append(f"IDS: {types}")

    for row in bruteforce.itertuples():
        s = min(45, 15 + row.failures / 10)
        if row.succeeded_after:
            s += 40
            reasons.setdefault(row.ip, []).append("login succeeded after brute force")
        scores[row.ip] = scores.get(row.ip, 0) + s
        reasons.setdefault(row.ip, []).append(f"{row.failures} failed SSH logins")

    for row in scanners.itertuples():
        s = min(40, 10 + row.attack_requests / 2 + row.not_found / 20 + (10 if row.scanner_ua else 0))
        scores[row.ip] = scores.get(row.ip, 0) + s
        reasons.setdefault(row.ip, []).append(
            f"{row.attack_requests} attack requests" + (f" ({row.top_attack})" if row.top_attack else "")
        )

    df = pd.DataFrame(
        [{"ip": ip, "score": round(min(100, s)), "reasons": "; ".join(reasons[ip])} for ip, s in scores.items()],
        columns=["ip", "score", "reasons"],
    )
    return df.sort_values("score", ascending=False, ignore_index=True)
