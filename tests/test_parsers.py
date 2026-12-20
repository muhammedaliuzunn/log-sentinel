from sentinel.parsers import parse_access_log, parse_auth_log

AUTH = [
    "Dec 14 03:12:45 web01 sshd[1234]: Failed password for root from 192.0.2.7 port 50122 ssh2",
    "Dec 14 03:12:47 web01 sshd[1235]: Failed password for invalid user admin from 192.0.2.7 port 50123 ssh2",
    "Dec 14 03:12:47 web01 sshd[1235]: Invalid user admin from 192.0.2.7 port 50123",
    "Dec  4 09:00:01 web01 sshd[99]: Accepted publickey for deploy from 198.51.100.10 port 40000 ssh2",
    "Dec 14 03:13:00 web01 CRON[555]: pam_unix(cron:session): session opened for user root",
    "garbage line",
]

ACCESS = [
    '203.0.113.5 - - [14/Dec/2026:03:12:45 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    '203.0.113.6 - - [14/Dec/2026:03:12:46 +0300] "GET /.env HTTP/1.1" 404 120 "-" "sqlmap/1.8"',
    '203.0.113.7 - - [14/Dec/2026:03:12:47 +0000] "-" 400 0 "-" "-"',
    "not a log line",
]


def test_auth_parses_only_sshd_events():
    df = parse_auth_log(AUTH, year=2026)
    assert list(df["event"]) == ["failed_password", "failed_password", "invalid_user", "accepted"]
    assert df.loc[1, "user"] == "admin"
    assert df.loc[3, "ip"] == "198.51.100.10"
    assert df.loc[3, "timestamp"].day == 4
    assert df["timestamp"].dt.year.unique().tolist() == [2026]


def test_auth_parses_sshd_session_lines():
    line = "Dec 14 03:12:45 web01 sshd-session[1234]: Failed password for root from 192.0.2.7 port 50122 ssh2"
    df = parse_auth_log([line], year=2026)
    assert list(df["event"]) == ["failed_password"]
    assert df.loc[0, "ip"] == "192.0.2.7"


def test_auth_empty_input_has_columns():
    df = parse_auth_log([], year=2026)
    assert df.empty and "ip" in df.columns


def test_access_parses_and_normalises_timezone():
    df = parse_access_log(ACCESS)
    assert len(df) == 3
    assert df.loc[0, "path"] == "/index.html"
    assert df.loc[1, "status"] == 404
    assert df.loc[1, "timestamp"].hour == 0  # 03:12 +03:00 -> 00:12 UTC
    assert df.loc[2, "method"] == "-"
