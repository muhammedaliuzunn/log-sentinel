import json
from pathlib import Path

from sentinel.report import build_report, load_sources

SAMPLE = Path(__file__).resolve().parent.parent / "data" / "sample"


def test_report_on_sample_data_is_complete_and_serialisable():
    report = build_report(*load_sources(SAMPLE / "auth.log", SAMPLE / "access.log", SAMPLE / "alerts.json", 2026))
    json.dumps(report, default=str)

    assert {m["key"] for m in report["metrics"]} >= {"ssh_failed", "web_attacks", "ids_alerts"}
    for m in report["metrics"]:
        assert m["range"][0] <= m["range"][1]
        assert m["status"] in {"high", "low", "normal"}
        assert m["value"] == m["history"][-1]

    # P1 incidents come first and the compromised account is reported
    prios = [e["priority"] for e in report["exceptions"]]
    assert prios == sorted(prios)
    assert any(e["title"] == "Login succeeded after brute force" for e in report["exceptions"])

    lengths = {len(s["values"]) for s in report["trend"]["series"]}
    assert len(lengths) == 1
    assert report["threats"] and report["threats"][0]["score"] >= report["threats"][-1]["score"]


def test_report_with_no_data():
    report = build_report(*load_sources(None, None, None, 2026))
    assert report["empty"] is True
