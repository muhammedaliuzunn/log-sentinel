"""log-sentinel Streamlit dashboard.

Run: streamlit run app.py
"""

from __future__ import annotations

import io
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from sentinel.detect import detect_ssh_bruteforce, detect_web_scanners, tag_web_attacks, threat_score
from sentinel.geo import GeoLookup
from sentinel.parsers import parse_access_log, parse_auth_log

SAMPLE_DIR = Path(__file__).resolve().parent / "data" / "sample"
ACCENT = "#39FF14"
SEQ = ["#052e16", "#14532d", "#15803d", "#22c55e", "#39FF14"]
CATEGORY_COLORS = ["#39FF14", "#22d3ee", "#f59e0b", "#ef4444", "#a78bfa", "#f472b6"]

st.set_page_config(page_title="log-sentinel", page_icon="🛡️", layout="wide")

st.markdown(
    """
    <style>
    .block-container {padding-top: 1.6rem;}
    h1, h2, h3, code {font-family: 'JetBrains Mono', 'Fira Code', monospace !important;}
    div[data-testid="stMetric"] {background: #0f1a12; border: 1px solid #1f3d24; border-radius: 8px; padding: 12px 16px;}
    div[data-testid="stMetricValue"] {color: #39FF14;}
    </style>
    """,
    unsafe_allow_html=True,
)


def style_fig(fig: go.Figure, height: int = 340) -> go.Figure:
    fig.update_layout(
        height=height,
        margin=dict(l=10, r=10, t=40, b=10),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="JetBrains Mono, monospace", color="#c9d1d9"),
        legend=dict(orientation="h", y=-0.2),
    )
    fig.update_xaxes(gridcolor="#1f2a22")
    fig.update_yaxes(gridcolor="#1f2a22")
    return fig


@st.cache_data(show_spinner=False)
def load(auth_bytes: bytes | None, access_bytes: bytes | None, year: int):
    auth_lines = io.StringIO(auth_bytes.decode("utf-8", errors="replace")) if auth_bytes else []
    access_lines = io.StringIO(access_bytes.decode("utf-8", errors="replace")) if access_bytes else []
    auth = parse_auth_log(auth_lines, year=year)
    access = parse_access_log(access_lines)
    # Use naive UTC timestamps everywhere so the two sources line up on one timeline.
    access["timestamp"] = access["timestamp"].dt.tz_convert("UTC").dt.tz_localize(None)
    return auth, access


# --- Sidebar ---------------------------------------------------------------
st.sidebar.title("🛡️ log-sentinel")
st.sidebar.caption("SSH & web log threat analysis")

source = st.sidebar.radio("Data source", ["Sample data", "Upload my logs"])
if source == "Sample data":
    if not (SAMPLE_DIR / "auth.log").exists():
        st.error("Sample data missing. Run: `python scripts/generate_sample_logs.py`")
        st.stop()
    auth_bytes = (SAMPLE_DIR / "auth.log").read_bytes()
    access_bytes = (SAMPLE_DIR / "access.log").read_bytes()
    st.sidebar.info("Synthetic data. IPs are from RFC 5737 documentation ranges.")
else:
    up_auth = st.sidebar.file_uploader("auth.log / secure (sshd)", type=None)
    up_access = st.sidebar.file_uploader("access.log (nginx/apache combined)", type=None)
    auth_bytes = up_auth.getvalue() if up_auth else None
    access_bytes = up_access.getvalue() if up_access else None
    st.sidebar.caption("Files are processed in memory and never stored.")

year = st.sidebar.number_input("auth.log year", 2000, 2100, 2026, help="Syslog lines have no year.")

st.sidebar.subheader("Detection")
bf_threshold = st.sidebar.slider("Brute force: failures in window", 3, 100, 10)
bf_window = st.sidebar.selectbox("Brute force window", ["1min", "5min", "10min", "30min", "60min"], index=2)
min_404 = st.sidebar.slider("Scanner: min 404 responses", 5, 200, 20)
min_attacks = st.sidebar.slider("Scanner: min attack-like requests", 1, 50, 3)

auth, access = load(auth_bytes, access_bytes, int(year))

if auth.empty and access.empty:
    st.title("🛡️ log-sentinel")
    st.info("Upload an `auth.log` and/or `access.log` from the sidebar, or switch to **Sample data**.")
    st.stop()

# Time filter
all_ts = pd.concat([auth["timestamp"], access["timestamp"]])
t_min, t_max = all_ts.min().date(), all_ts.max().date()
date_range = st.sidebar.date_input("Date range", (t_min, t_max), min_value=t_min, max_value=t_max)
if isinstance(date_range, tuple) and len(date_range) == 2:
    lo, hi = pd.Timestamp(date_range[0]), pd.Timestamp(date_range[1]) + pd.Timedelta(days=1)
    auth = auth[(auth["timestamp"] >= lo) & (auth["timestamp"] < hi)]
    access = access[(access["timestamp"] >= lo) & (access["timestamp"] < hi)]

# --- Analysis --------------------------------------------------------------
geo = GeoLookup()
bruteforce = detect_ssh_bruteforce(auth, threshold=bf_threshold, window=bf_window)
scanners = detect_web_scanners(access, min_404=min_404, min_attacks=min_attacks)
scores = threat_score(bruteforce, scanners)
tagged = tag_web_attacks(access) if not access.empty else access.assign(attack=None, scanner_ua=False)
failed = auth[auth["event"].isin(["failed_password", "invalid_user"])]
attacks = tagged[tagged["attack"].notna()]
compromised = bruteforce[bruteforce["succeeded_after"]] if not bruteforce.empty else bruteforce

# --- Header & KPIs ---------------------------------------------------------
st.title("🛡️ log-sentinel")
st.caption(f"`{len(auth):,}` auth events · `{len(access):,}` HTTP requests · geo source: {geo.source}")

if not compromised.empty:
    ips = ", ".join(compromised["ip"])
    st.error(f"**Possible compromise:** a login succeeded after brute force from {ips}. Check these sessions now.")

k = st.columns(5)
k[0].metric("Failed SSH logins", f"{len(failed):,}")
k[1].metric("Brute-force IPs", f"{len(bruteforce):,}")
k[2].metric("Web attack requests", f"{len(attacks):,}")
k[3].metric("Scanner IPs", f"{len(scanners):,}")
k[4].metric("Unique hostile IPs", f"{scores['ip'].nunique():,}")

tab_overview, tab_ssh, tab_web, tab_map, tab_raw = st.tabs(["Overview", "SSH", "Web", "Map", "Raw data"])

# --- Overview --------------------------------------------------------------
with tab_overview:
    c1, c2 = st.columns([3, 2])
    with c1:
        timeline = pd.concat(
            [
                failed.assign(kind="Failed SSH login")[["timestamp", "kind"]],
                attacks.assign(kind="Web attack request")[["timestamp", "kind"]],
            ]
        )
        if not timeline.empty:
            tl = (
                timeline.groupby([pd.Grouper(key="timestamp", freq="1h"), "kind"]).size()
                .unstack(fill_value=0)
                .asfreq("1h", fill_value=0)  # hours with no events must plot as 0, not be interpolated
                .stack().reset_index(name="events")
            )
            fig = px.area(tl, x="timestamp", y="events", color="kind", title="Hostile activity per hour",
                          color_discrete_sequence=[ACCENT, "#22d3ee"])
            st.plotly_chart(style_fig(fig, 380), use_container_width=True)
    with c2:
        st.markdown("#### Top threats")
        if scores.empty:
            st.success("No hostile IPs with the current thresholds.")
        else:
            top = scores.head(12).copy()
            top["country"] = top["ip"].map(lambda ip: geo.lookup(ip)[1])
            st.dataframe(
                top[["ip", "country", "score", "reasons"]],
                hide_index=True,
                use_container_width=True,
                height=380,
                column_config={"score": st.column_config.ProgressColumn("score", min_value=0, max_value=100,
                                                                        format="%d")},
            )

# --- SSH -------------------------------------------------------------------
with tab_ssh:
    if auth.empty:
        st.info("No auth.log data loaded.")
    else:
        c1, c2 = st.columns(2)
        with c1:
            top_ips = failed["ip"].value_counts().head(15).rename_axis("ip").reset_index(name="failures")
            fig = px.bar(top_ips, x="failures", y="ip", orientation="h", title="Top attacking IPs",
                         color="failures", color_continuous_scale=SEQ)
            fig.update_yaxes(autorange="reversed")
            fig.update_coloraxes(showscale=False)
            st.plotly_chart(style_fig(fig, 420), use_container_width=True)
        with c2:
            top_users = failed["user"].value_counts().head(15).rename_axis("user").reset_index(name="attempts")
            fig = px.bar(top_users, x="attempts", y="user", orientation="h", title="Most targeted usernames",
                         color="attempts", color_continuous_scale=SEQ)
            fig.update_yaxes(autorange="reversed")
            fig.update_coloraxes(showscale=False)
            st.plotly_chart(style_fig(fig, 420), use_container_width=True)

        days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
        heat = (
            failed.assign(day=failed["timestamp"].dt.dayofweek.map(dict(enumerate(days))),
                          hour=failed["timestamp"].dt.hour)
            .pivot_table(index="day", columns="hour", values="ip", aggfunc="count", fill_value=0)
            .reindex(index=days, columns=range(24), fill_value=0)
        )
        fig = px.imshow(heat, aspect="auto", color_continuous_scale=SEQ, title="Failed logins by weekday & hour (UTC)",
                        labels=dict(x="hour", y="", color="failures"))
        st.plotly_chart(style_fig(fig, 300), use_container_width=True)

        st.markdown("#### Brute-force detections")
        st.dataframe(bruteforce, hide_index=True, use_container_width=True)

# --- Web -------------------------------------------------------------------
with tab_web:
    if access.empty:
        st.info("No access.log data loaded.")
    else:
        c1, c2, c3 = st.columns(3)
        with c1:
            sc = access["status"].astype(str).str[0].add("xx").value_counts().rename_axis("class").reset_index(name="n")
            fig = px.pie(sc, names="class", values="n", hole=0.55, title="Status code classes",
                         color_discrete_sequence=CATEGORY_COLORS)
            st.plotly_chart(style_fig(fig), use_container_width=True)
        with c2:
            if attacks.empty:
                st.success("No attack-like requests found.")
            else:
                cat = attacks["attack"].value_counts().rename_axis("category").reset_index(name="requests")
                fig = px.bar(cat, x="requests", y="category", orientation="h", title="Attack categories",
                             color="category", color_discrete_sequence=CATEGORY_COLORS)
                fig.update_layout(showlegend=False)
                fig.update_yaxes(autorange="reversed")
                st.plotly_chart(style_fig(fig), use_container_width=True)
        with c3:
            ua = tagged.assign(kind=tagged["scanner_ua"].map({True: "Scanner / tool", False: "Browser / other"}))
            ua = ua["kind"].value_counts().rename_axis("kind").reset_index(name="n")
            fig = px.pie(ua, names="kind", values="n", hole=0.55, title="User agents",
                         color_discrete_sequence=["#22d3ee", ACCENT])
            st.plotly_chart(style_fig(fig), use_container_width=True)

        c1, c2 = st.columns(2)
        with c1:
            st.markdown("#### Most probed attack paths")
            st.dataframe(attacks.groupby(["path", "attack"]).size().reset_index(name="hits")
                         .sort_values("hits", ascending=False).head(20),
                         hide_index=True, use_container_width=True)
        with c2:
            st.markdown("#### Scanner detections")
            st.dataframe(scanners, hide_index=True, use_container_width=True)

# --- Map -------------------------------------------------------------------
with tab_map:
    hostile = pd.concat([failed[["ip"]], attacks[["ip"]]])
    if hostile.empty:
        st.info("No hostile events to map.")
    else:
        counts = hostile["ip"].value_counts().rename_axis("ip").reset_index(name="events")
        counts[["iso3", "country"]] = counts["ip"].apply(lambda ip: pd.Series(geo.lookup(ip)))
        by_country = counts.dropna(subset=["iso3"]).groupby(["iso3", "country"], as_index=False).agg(
            events=("events", "sum"), ips=("ip", "nunique"))
        if by_country.empty:
            st.warning("No country data. Add `data/GeoLite2-Country.mmdb` to enable the map for real logs.")
        else:
            fig = px.choropleth(by_country, locations="iso3", color="events", hover_name="country",
                                hover_data={"ips": True, "iso3": False}, color_continuous_scale=SEQ,
                                title="Hostile events by source country")
            fig.update_geos(projection_type="natural earth", lataxis_range=[-58, 85], center=dict(lon=10),
                            bgcolor="rgba(0,0,0,0)", showcoastlines=False, showframe=False,
                            landcolor="#111b14", showcountries=True, countrycolor="#1f3d24")
            st.plotly_chart(style_fig(fig, 520), use_container_width=True)
            st.dataframe(by_country.sort_values("events", ascending=False), hide_index=True, use_container_width=True)

# --- Raw -------------------------------------------------------------------
with tab_raw:
    which = st.radio("Dataset", ["auth", "access"], horizontal=True)
    df = auth if which == "auth" else tagged
    query = st.text_input("Filter (IP, user or path contains)")
    if query:
        cols = [c for c in ("ip", "user", "path") if c in df.columns]
        mask = pd.concat([df[c].astype(str).str.contains(query, case=False, regex=False) for c in cols], axis=1).any(axis=1)
        df = df[mask]
    st.dataframe(df.drop(columns=["raw"]), hide_index=True, use_container_width=True, height=480)
    st.download_button("Download CSV", df.to_csv(index=False).encode("utf-8"), f"{which}_filtered.csv", "text/csv")
