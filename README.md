<div align="center">

# 🛡️ log-sentinel

**SSH & web server log threat analysis dashboard**

Parse `auth.log` and Nginx/Apache access logs, detect brute-force attacks, web scanners and
injection attempts, and explore everything in an interactive dark-mode dashboard.

![Python](https://img.shields.io/badge/Python-3.10%2B-0d1117?style=flat-square&logo=python&logoColor=39FF14)
![Pandas](https://img.shields.io/badge/Pandas-0d1117?style=flat-square&logo=pandas&logoColor=39FF14)
![Plotly](https://img.shields.io/badge/Plotly-0d1117?style=flat-square&logo=plotly&logoColor=39FF14)
![Streamlit](https://img.shields.io/badge/Streamlit-0d1117?style=flat-square&logo=streamlit&logoColor=39FF14)
![License](https://img.shields.io/badge/license-MIT-0d1117?style=flat-square)

<img src="docs/overview.jpg" alt="Overview" width="100%"/>

</div>

## Features

- **SSH brute-force detection**: flags IPs with N failed logins inside a sliding time window and
  raises an alert when a login **succeeds after** a brute-force burst (possible compromise).
- **Web attack classification**: tags requests as SQL injection, XSS, path traversal, sensitive file
  access (`.env`, `.git`), admin panel probing or shell/RCE probing.
- **Scanner detection**: finds IPs with many 404s, attack-like paths or tool user agents
  (sqlmap, Nikto, Nuclei, gobuster, zgrab …).
- **Threat score**: combines all detections into a 0–100 score per IP with human-readable reasons.
- **Visual analysis**: hourly activity timeline, top attackers and usernames, weekday × hour heatmap,
  status codes, attack categories, user agents and a world map of source countries.
- **Raw data explorer** with search and CSV export.
- **Private by design**: uploaded logs are processed in memory; GeoIP lookups are offline.

| SSH | Web | Map |
|---|---|---|
| <img src="docs/ssh.jpg"/> | <img src="docs/web.jpg"/> | <img src="docs/map.jpg"/> |

## Quick start

```bash
git clone https://github.com/muhammedaliuzunn/log-sentinel.git
cd log-sentinel
python -m venv .venv
# Linux/macOS: source .venv/bin/activate    Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

Open http://localhost:8501. The app starts with bundled sample data. Switch to **Upload my logs**
in the sidebar to analyse your own files.

### Getting your logs

```bash
# SSH (Debian/Ubuntu: auth.log, RHEL/CentOS: secure)
sudo cp /var/log/auth.log ~/auth.log
# Web server
sudo cp /var/log/nginx/access.log ~/access.log
```

### Country map for real logs (optional)

Real IPs need a GeoIP database. Create a free MaxMind account, download
**GeoLite2-Country.mmdb** and put it at `data/GeoLite2-Country.mmdb`. Without it, every
other feature still works.

## How detection works

| Rule | Logic | Tunable in sidebar |
|---|---|---|
| SSH brute force | ≥ *N* failed / invalid-user logins from one IP in a rolling window | *N*, window |
| Compromise alert | an `Accepted` login from a brute-forcing IP after its first failure | – |
| Web attack | regex match on request path (SQLi, XSS, traversal, sensitive files, admin, shell) | – |
| Scanner | ≥ *X* 404s **or** ≥ *Y* attack requests **or** a known tool user agent | *X*, *Y* |

Rules live in [`sentinel/detect.py`](sentinel/detect.py) and are easy to extend.

## Project layout

```
app.py                       Streamlit dashboard
sentinel/parsers.py          auth.log + combined access log parsers -> pandas
sentinel/detect.py           detection rules and threat scoring
sentinel/geo.py              offline IP -> country lookup
scripts/generate_sample_logs.py   synthetic demo data generator
tests/                       pytest suite
```

## Sample data

`data/sample/` is **fully synthetic**, produced by `scripts/generate_sample_logs.py`. All IPs are
from the RFC 5737 documentation ranges, so no real host is labelled as an attacker. Regenerate with:

```bash
python scripts/generate_sample_logs.py --days 14 --seed 7
```

## Tests

```bash
pip install pytest
pytest
```

## License

MIT
