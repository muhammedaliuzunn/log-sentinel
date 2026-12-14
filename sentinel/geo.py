"""Offline IP-to-country lookup.

Uses a MaxMind GeoLite2-Country database if one is present (free account needed:
https://dev.maxmind.com/geoip/geolite2-free-geolocation-data). Without it, falls back
to a small CSV mapping (used by the bundled sample data). No data leaves the machine.
"""

from __future__ import annotations

import csv
import ipaddress
from functools import lru_cache
from pathlib import Path

DEFAULT_MMDB = Path(__file__).resolve().parent.parent / "data" / "GeoLite2-Country.mmdb"
DEFAULT_CSV = Path(__file__).resolve().parent.parent / "data" / "sample" / "ip_country.csv"


class GeoLookup:
    def __init__(self, mmdb_path: Path = DEFAULT_MMDB, csv_path: Path = DEFAULT_CSV):
        self._reader = None
        self._table: dict[str, tuple[str, str]] = {}
        if mmdb_path.exists():
            try:
                import geoip2.database

                self._reader = geoip2.database.Reader(str(mmdb_path))
            except Exception:
                self._reader = None
        if csv_path.exists():
            with csv_path.open(newline="", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    self._table[row["ip"]] = (row["iso3"], row["country"])

    @property
    def source(self) -> str:
        if self._reader:
            return "GeoLite2"
        return "sample CSV" if self._table else "none"

    @lru_cache(maxsize=65536)
    def lookup(self, ip: str) -> tuple[str | None, str]:
        """Return (ISO-3166 alpha-3 code or None, country name)."""
        if ip in self._table:
            return self._table[ip]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None, "Invalid"
        if addr.is_private or addr.is_loopback:
            return None, "Private"
        if self._reader:
            try:
                rec = self._reader.country(ip)
                return _alpha2_to_alpha3(rec.country.iso_code), rec.country.name or "Unknown"
            except Exception:
                pass
        return None, "Unknown"


_A2_A3 = {
    "US": "USA", "CN": "CHN", "RU": "RUS", "DE": "DEU", "NL": "NLD", "BR": "BRA", "IN": "IND",
    "VN": "VNM", "KR": "KOR", "FR": "FRA", "GB": "GBR", "TR": "TUR", "IR": "IRN", "UA": "UKR",
    "ID": "IDN", "SG": "SGP", "JP": "JPN", "CA": "CAN", "HK": "HKG", "TW": "TWN", "PL": "POL",
    "RO": "ROU", "IT": "ITA", "ES": "ESP", "AR": "ARG", "MX": "MEX", "TH": "THA", "PK": "PAK",
    "BD": "BGD", "EG": "EGY", "ZA": "ZAF", "AU": "AUS", "SE": "SWE", "FI": "FIN", "BG": "BGR",
}


def _alpha2_to_alpha3(code: str | None) -> str | None:
    if not code:
        return None
    try:
        import pycountry

        c = pycountry.countries.get(alpha_2=code)
        return c.alpha_3 if c else None
    except ImportError:
        return _A2_A3.get(code)
