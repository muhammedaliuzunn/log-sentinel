import pandas as pd

from sentinel.detect import correlate_sources, summarize_network, threat_score
from sentinel.parsers import parse_auth_log, parse_threat_hunter

# Lines exactly as threat-hunter's hunter.py writes them (TR and EN runs mixed).
ALERTS = [
    '{"timestamp": "2026-12-14 03:10:00", "src_ip": "192.0.2.7", "type": "Port Tarama", "details": "16 farkli port"}',
    '{"timestamp": "2026-12-14 03:10:15", "src_ip": "192.0.2.7", "type": "SYN Flood (DoS)", "details": "320 SYN/10sn"}',
    '{"timestamp": "2026-12-14 03:10:16", "src_ip": "192.0.2.7", "type": "IPS_BAN", "details": "Firewall rule added"}',
    '{"timestamp": "2026-12-14 04:00:00", "src_ip": "203.0.113.5", "type": "Malicious Payload", "details": "Signature: /bin/bash"}',
    '{"timestamp": "2026-12-14 05:00:00", "src_ip": "192.168.1.23", "type": "DNS Tuneli", "details": "Kucuk: abc.example..."}',
    "{broken json",
    "",
]


def test_parse_threat_hunter_normalises_tr_and_en():
    df = parse_threat_hunter(ALERTS)
    assert len(df) == 5
    assert df["type"].tolist() == ["port_scan", "syn_flood", "ips_ban", "malicious_payload", "dns_tunneling"]
    assert df.loc[0, "rate"] == 16
    assert df.loc[1, "rate"] == 320
    assert df.loc[3, "signature"] == "/bin/bash"


def test_summarize_network_marks_banned():
    s = summarize_network(parse_threat_hunter(ALERTS)).set_index("ip")
    assert s.loc["192.0.2.7", "alerts"] == 2
    assert bool(s.loc["192.0.2.7", "banned"]) is True
    assert bool(s.loc["203.0.113.5", "banned"]) is False


def test_correlation_and_score_use_network():
    net = parse_threat_hunter(ALERTS)
    auth = parse_auth_log(
        ["Dec 14 03:12:45 web01 sshd[1]: Failed password for root from 192.0.2.7 port 1 ssh2"], year=2026
    )
    access = pd.DataFrame(columns=["timestamp", "ip", "method", "path", "status", "size", "referrer",
                                   "user_agent", "raw"])
    corr = correlate_sources(auth, access, net)
    assert corr["ip"].tolist() == ["192.0.2.7"]
    assert corr.loc[0, "sources"] == 2

    empty = pd.DataFrame(columns=["ip", "failures", "succeeded_after"])
    scores = threat_score(empty, pd.DataFrame(columns=["ip", "requests", "not_found", "attack_requests",
                                                       "scanner_ua", "top_attack"]), net)
    assert set(scores["ip"]) == {"192.0.2.7", "203.0.113.5", "192.168.1.23"}
    assert scores["score"].between(0, 100).all()
