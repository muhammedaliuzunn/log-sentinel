from datetime import datetime, timedelta

import pandas as pd

from sentinel.detect import classify_request, detect_ssh_bruteforce, detect_web_scanners, threat_score


def _auth(rows):
    return pd.DataFrame(rows, columns=["timestamp", "host", "event", "user", "ip", "port", "raw"])


def test_bruteforce_threshold_and_success_flag():
    t0 = datetime(2026, 12, 14, 3, 0, 0)
    rows = [(t0 + timedelta(seconds=i), "h", "failed_password", "root", "192.0.2.1", 1, "") for i in range(15)]
    rows += [(t0 + timedelta(seconds=20), "h", "accepted", "root", "192.0.2.1", 1, "")]
    # Slow attacker: 15 failures spread over 15 hours never hits 10 in 10 minutes
    rows += [(t0 + timedelta(hours=i), "h", "failed_password", "root", "192.0.2.2", 1, "") for i in range(15)]
    df = detect_ssh_bruteforce(_auth(rows), threshold=10, window="10min")
    assert df["ip"].tolist() == ["192.0.2.1"]
    assert df.loc[0, "failures"] == 15
    assert bool(df.loc[0, "succeeded_after"]) is True


def test_bruteforce_empty():
    assert detect_ssh_bruteforce(_auth([])).empty


def test_classify_request():
    assert classify_request("/../../etc/passwd") == "path_traversal"
    assert classify_request("/products?id=1%20UNION%20SELECT%20a") == "sql_injection"
    assert classify_request("/search?q=<script>alert(1)</script>") == "xss"
    assert classify_request("/.env") == "sensitive_file"
    assert classify_request("/wp-login.php") == "admin_probe"
    assert classify_request("/blog/post-1") is None


def test_scanner_detection_and_score():
    t = pd.Timestamp("2026-12-14 03:00:00")
    access = pd.DataFrame(
        [{"timestamp": t, "ip": "203.0.113.9", "method": "GET", "path": "/.env", "status": 404, "size": 0,
          "referrer": "-", "user_agent": "sqlmap/1.8", "raw": ""}] * 5
        + [{"timestamp": t, "ip": "203.0.113.1", "method": "GET", "path": "/", "status": 200, "size": 10,
            "referrer": "-", "user_agent": "Mozilla/5.0", "raw": ""}] * 50
    )
    scanners = detect_web_scanners(access, min_404=20, min_attacks=3)
    assert scanners["ip"].tolist() == ["203.0.113.9"]
    assert scanners.loc[0, "top_attack"] == "sensitive_file"

    scores = threat_score(pd.DataFrame(columns=["ip", "failures", "succeeded_after"]), scanners)
    assert scores.loc[0, "ip"] == "203.0.113.9"
    assert 0 < scores.loc[0, "score"] <= 100
