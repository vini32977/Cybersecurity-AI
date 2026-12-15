import html


def style_plotly_chart(fig):
    """Apply consistent enterprise dark styling to all Plotly charts."""

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#101B2B",
        plot_bgcolor="#101B2B",
        font=dict(
            family="Arial",
            size=14,
            color="#F1F5F9"
        ),
        title_font=dict(
            family="Arial",
            size=18,
            color="#FFFFFF"
        ),
        legend=dict(
            font=dict(color="#E2E8F0", size=12),
            bgcolor="rgba(16,27,43,0.85)",
            borderwidth=0
        ),
        margin=dict(l=45, r=25, t=45, b=45),
        hoverlabel=dict(
            bgcolor="#1E3550",
            font_color="#FFFFFF",
            font_size=13
        )
    )

    fig.update_xaxes(
        title_font=dict(color="#F1F5F9", size=13),
        tickfont=dict(color="#E2E8F0", size=12),
        gridcolor="#30445D",
        linecolor="#526780",
        zerolinecolor="#526780",
        showgrid=True,
        automargin=True
    )

    fig.update_yaxes(
        title_font=dict(color="#F1F5F9", size=13),
        tickfont=dict(color="#E2E8F0", size=12),
        gridcolor="#30445D",
        linecolor="#526780",
        zerolinecolor="#526780",
        showgrid=True,
        automargin=True
    )

    return fig


def render_agent_result(agent_name, result):
    if not isinstance(result, dict):
        result = {"message": str(result)}

    if agent_name == "Detection Agent":
        st.markdown("**What did the system detect?**")
        st.write(result.get("reason", "Detection completed."))
        if result.get("suspicious"):
            st.error("Suspicious activity detected")
        else:
            st.success("No suspicious activity detected")

    elif agent_name == "Investigation Agent":
        st.markdown("**Investigation findings**")
        findings = result.get("findings", [])
        if findings:
            for finding in findings:
                st.markdown(f"- {finding}")
        else:
            st.info("No additional evidence identified.")

    elif agent_name == "Risk Assessment Agent":
        st.metric("Risk score", f"{result.get('risk_score', 0)}/100")
        st.write(f"**Severity:** {result.get('severity', 'UNKNOWN')}")

    elif agent_name == "Threat Intelligence Agent":
        matches = result.get("matches", [])
        if matches:
            for match in matches:
                st.warning(str(match))
        else:
            st.success("No matching threat indicators found.")
        st.caption(result.get("source", "Threat intelligence check completed."))

    elif agent_name == "Explanation Agent":
        st.markdown("**Incident explanation**")
        st.write(result.get("incident_summary", "Analysis completed."))
        st.markdown("**Recommended actions**")
        for recommendation in result.get("recommendations", []):
            st.markdown(f"- {recommendation}")

    elif agent_name == "Response Agent":
        st.markdown("**Security response**")
        st.write(result.get("reason", result.get("message", "Response evaluated.")))
        if result.get("action_type"):
            st.info(result["action_type"].replace("_", " ").title())

    else:
        st.write(result.get("message", "Agent processing completed."))

    with st.expander("Technical details"):
        st.json(result)



import os
import json
import sqlite3
from datetime import datetime, timezone

import streamlit as st
import pandas as pd
import plotly.express as px

from core.live_incident_engine import LiveIncidentEngine
from core.orchestrator import SentinelOrchestrator
from core.approval_manager import ApprovalManager
from core.action_executor import ActionExecutor
from core.event_generator import EventGenerator
from core.database import DB_PATH, initialize_database


# ==========================================
# CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="SentinelAI SOC",
    page_icon="🛡️",
    layout="wide"
)



# SENTINELAI UNIFIED DARK SOC DESIGN SYSTEM
st.markdown("""
<style>
:root {
    color-scheme: dark;
    --bg: #080f1b;
    --surface: #101b2b;
    --surface-2: #142238;
    --surface-3: #1a2b43;
    --border: #263b55;
    --text: #edf4ff;
    --muted: #a8bad0;
    --subtle: #7f95b0;
    --blue: #55a6ff;
    --cyan: #43d5e8;
    --green: #35d49a;
    --amber: #f6bd60;
    --red: #ff6b7a;
    --purple: #a78bfa;
}
html, body, [class*="css"], .stApp, [data-testid="stAppViewContainer"] {
    background: var(--bg) !important;
    color: var(--text) !important;
    font-family: Inter, "Segoe UI", Arial, sans-serif !important;
}
[data-testid="stHeader"] { background: rgba(8,15,27,.92) !important; }
[data-testid="stMain"] { background: var(--bg) !important; }
.block-container {
    max-width: 1600px !important;
    padding: 2rem 2.4rem 4rem !important;
}
.stApp p, .stApp li, .stApp label, .stApp span, .stApp div,
.stApp [data-testid="stMarkdownContainer"] {
    color: var(--text);
}
.stApp p, .stApp li { line-height: 1.6 !important; }
.stApp h1, .stApp h2, .stApp h3, .stApp h4 {
    color: #f4f8ff !important;
    letter-spacing: -.025em !important;
    font-weight: 750 !important;
}
.stApp h1 { font-size: 2.25rem !important; }
.stApp h2 { font-size: 1.65rem !important; }
.stApp h3 { font-size: 1.22rem !important; }
[data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] * {
    color: var(--muted) !important;
    font-size: .9rem !important;
}
.sentinel-hero {
    background: linear-gradient(120deg, #142a45 0%, #102238 55%, #102d3b 100%) !important;
    border: 1px solid #294968 !important;
    border-left: 5px solid var(--cyan) !important;
    border-radius: 20px !important;
    padding: 30px 34px !important;
    margin: 8px 0 26px !important;
    box-shadow: 0 18px 42px rgba(0,0,0,.22) !important;
}
.sentinel-hero div { color: #f4f8ff !important; }
[data-testid="stMetric"] {
    background: linear-gradient(145deg, #142238, #101b2b) !important;
    border: 1px solid var(--border) !important;
    border-radius: 16px !important;
    padding: 18px 20px !important;
    box-shadow: 0 8px 24px rgba(0,0,0,.16) !important;
}
[data-testid="stMetricLabel"], [data-testid="stMetricLabel"] * {
    color: var(--muted) !important;
    font-weight: 650 !important;
}
[data-testid="stMetricValue"], [data-testid="stMetricValue"] * {
    color: #f4f8ff !important;
    font-size: 2rem !important;
    font-weight: 800 !important;
}
[data-testid="stMetricDelta"] { color: var(--green) !important; }
.stTabs [data-baseweb="tab-list"] {
    background: #0e1928 !important;
    border: 1px solid var(--border) !important;
    border-radius: 14px !important;
    padding: 7px !important;
    gap: 6px !important;
}
.stTabs [data-baseweb="tab"] {
    color: var(--muted) !important;
    background: transparent !important;
    border-radius: 10px !important;
    padding: 12px 17px !important;
    font-weight: 700 !important;
}
.stTabs [aria-selected="true"] {
    color: #ffffff !important;
    background: #1b3b5e !important;
    border-bottom: 2px solid var(--cyan) !important;
}
.stButton > button, .stDownloadButton > button, .stFormSubmitButton > button,
[data-testid="stPopover"] > button {
    min-height: 44px !important;
    border-radius: 11px !important;
    padding: 9px 17px !important;
    border: 1px solid #36516f !important;
    background: #172941 !important;
    color: #edf4ff !important;
    font-weight: 700 !important;
    transition: .18s ease !important;
}
.stButton > button:hover, .stDownloadButton > button:hover,
.stFormSubmitButton > button:hover {
    border-color: var(--cyan) !important;
    background: #203b59 !important;
    color: #ffffff !important;
    transform: translateY(-1px);
}
.stButton > button[kind="primary"], .stFormSubmitButton > button[kind="primary"] {
    background: linear-gradient(110deg, #1674d1, #0d9bb4) !important;
    border-color: #36b9d0 !important;
    color: #ffffff !important;
}
.stButton > button:disabled, .stDownloadButton > button:disabled {
    background: #1a2636 !important;
    color: #71849b !important;
    border-color: #2b3a4d !important;
}
.stTextInput input, .stTextArea textarea, .stNumberInput input,
.stDateInput input, .stTimeInput input, [data-baseweb="input"] input,
[data-baseweb="textarea"] textarea {
    background: #0c1726 !important;
    color: #f4f8ff !important;
    border: 1px solid #304761 !important;
    border-radius: 10px !important;
    caret-color: var(--cyan) !important;
}
.stTextInput input:focus, .stTextArea textarea:focus,
.stNumberInput input:focus, [data-baseweb="input"] input:focus {
    border-color: var(--cyan) !important;
    box-shadow: 0 0 0 2px rgba(67,213,232,.16) !important;
}
[data-baseweb="select"] > div, [data-baseweb="select"] input {
    background: #0c1726 !important;
    color: #f4f8ff !important;
    border-color: #304761 !important;
}
[data-baseweb="select"] * { color: #edf4ff !important; }
[data-baseweb="popover"], [data-baseweb="menu"], [role="listbox"],
[role="dialog"], [data-testid="stDialog"], [data-testid="stPopover"],
[data-testid="stTooltipContent"] {
    background: #142238 !important;
    color: #edf4ff !important;
    border: 1px solid #36516f !important;
    border-radius: 12px !important;
    box-shadow: 0 18px 45px rgba(0,0,0,.42) !important;
}
[role="option"], [role="menuitem"], [data-baseweb="menu"] li {
    color: #edf4ff !important;
    background: #142238 !important;
}
[role="option"]:hover, [role="menuitem"]:hover {
    background: #23415f !important;
}
[data-testid="stFileUploader"] {
    background: #101e30 !important;
    border: 1px dashed #4a6c8e !important;
    border-radius: 15px !important;
    padding: 12px !important;
}
[data-testid="stFileUploaderDropzone"] {
    background: #14263c !important;
    border: 1px dashed #5a83a8 !important;
    border-radius: 12px !important;
}
[data-testid="stFileUploaderDropzone"] * { color: #e7f1ff !important; }
[data-testid="stFileUploader"] button {
    background: #1d3b5a !important;
    color: #ffffff !important;
    border: 1px solid #47739b !important;
}
[data-testid="stDataFrame"], [data-testid="stTable"] {
    background: #101b2b !important;
    border: 1px solid var(--border) !important;
    border-radius: 13px !important;
    overflow: hidden !important;
}
[data-testid="stDataFrame"] *, [data-testid="stTable"] * {
    color: #eaf2fc !important;
}
[data-testid="stExpander"] {
    background: #101d2e !important;
    border: 1px solid var(--border) !important;
    border-radius: 13px !important;
    overflow: hidden !important;
}
[data-testid="stExpander"] summary {
    background: #15263b !important;
    color: #edf4ff !important;
    padding: 13px 16px !important;
    font-weight: 700 !important;
}
[data-testid="stExpander"] summary * { color: #edf4ff !important; }
[data-testid="stExpander"] [data-testid="stExpanderDetails"] {
    background: #101b2b !important;
    color: #edf4ff !important;
}
[data-testid="stAlert"] {
    border-radius: 12px !important;
    border: 1px solid #35516e !important;
    background: #15263b !important;
}
[data-testid="stAlert"] * { color: #edf4ff !important; }
[data-testid="stAlert"][kind="success"] { background: #10352f !important; border-color: #217e69 !important; }
[data-testid="stAlert"][kind="warning"] { background: #392d18 !important; border-color: #98702c !important; }
[data-testid="stAlert"][kind="error"] { background: #3b2029 !important; border-color: #a94b60 !important; }
[data-testid="stAlert"][kind="info"] { background: #142d49 !important; border-color: #356b9b !important; }
[data-testid="stProgressBar"] > div > div { background: var(--cyan) !important; }
[data-testid="stSidebar"] {
    background: #0b1523 !important;
    border-right: 1px solid #263b55 !important;
}
[data-testid="stSidebar"] * { color: #eaf2fc !important; }
[data-testid="stVerticalBlockBorderWrapper"] {
    background: #101d2e !important;
    border: 1px solid var(--border) !important;
    border-radius: 15px !important;
}
[data-testid="stPlotlyChart"] {
    background: #101b2b !important;
    border: 1px solid var(--border) !important;
    border-radius: 14px !important;
    padding: 10px !important;
}
hr { border-color: #2a405a !important; }
.stCheckbox label, .stRadio label { color: #eaf2fc !important; }
.stCheckbox [data-testid="stWidgetLabel"], .stRadio [data-testid="stWidgetLabel"],
[data-testid="stWidgetLabel"] { color: #d8e6f6 !important; }
.stApp a { color: #72c7ff !important; }
#MainMenu, footer { visibility: hidden; }
@media (max-width: 900px) {
    .block-container { padding: 1rem .8rem 2rem !important; }
    .stApp h1 { font-size: 1.8rem !important; }
    .stTabs [data-baseweb="tab"] { padding: 9px 10px !important; font-size: .82rem !important; }
    .sentinel-hero { padding: 22px !important; }
}
</style>
""", unsafe_allow_html=True)



st.markdown("""
<style>
/* Component-specific SOC cards */
.module-card {
    background: linear-gradient(145deg, #172a42 0%, #101c2d 100%) !important;
    border: 1px solid #2b4562 !important;
    border-top: 4px solid var(--module-accent) !important;
    border-radius: 17px !important;
    padding: 21px !important;
    min-height: 205px !important;
    margin: 8px 0 16px !important;
    box-shadow: 0 12px 28px rgba(0,0,0,.2) !important;
}
.module-card-top, .module-card-bottom { display:flex; align-items:center; justify-content:space-between; gap:12px; }
.module-icon { font-size:29px; }
.module-status { border-radius:30px; padding:6px 10px; font-size:10px; font-weight:800; letter-spacing:.07em; }
.module-status.live { background:#123b35; color:#6ee7bd !important; border:1px solid #237965; }
.module-status.sim { background:#1b3552; color:#8ccaff !important; border:1px solid #37648d; }
.module-title { color:#f2f7ff !important; font-size:17px; font-weight:800; margin-top:18px; line-height:1.35; }
.module-description { color:#a9bdd4 !important; font-size:13px; margin-top:7px; line-height:1.5; min-height:39px; }
.module-card-bottom { justify-content:flex-start; margin-top:13px; }
.module-card-bottom strong { color:var(--module-accent) !important; font-size:27px; }
.module-card-bottom span { color:#a9bdd4 !important; font-size:12px; font-weight:650; }
.lab-card, .lab-card h3, .lab-card p, .lab-card div { color:#edf4ff !important; }
.lab-card {
    background: linear-gradient(145deg,#172a42,#101c2d) !important;
    border:1px solid #2b4562 !important;
    border-top:4px solid #55a6ff !important;
    border-radius:16px !important;
    box-shadow:0 12px 28px rgba(0,0,0,.18) !important;
}
</style>
""", unsafe_allow_html=True)

st.markdown("""
<style>
/* Convert legacy inline HTML panels to the same dark surface palette. */
[data-testid="stMarkdownContainer"] div[style*="background:#ffffff"],
[data-testid="stMarkdownContainer"] div[style*="background: #ffffff"],
[data-testid="stMarkdownContainer"] div[style*="background:#fff"],
[data-testid="stMarkdownContainer"] div[style*="background: #fff"],
[data-testid="stMarkdownContainer"] div[style*="background:#eff6ff"],
[data-testid="stMarkdownContainer"] div[style*="background: #eff6ff"],
[data-testid="stMarkdownContainer"] div[style*="background:#fffbeb"],
[data-testid="stMarkdownContainer"] div[style*="background:#fff7ed"],
[data-testid="stMarkdownContainer"] div[style*="linear-gradient(135deg,#ffffff"],
[data-testid="stMarkdownContainer"] div[style*="linear-gradient(135deg, #eff6ff"] {
    background: linear-gradient(145deg,#172a42,#101c2d) !important;
    border-color: #304b68 !important;
    color: #edf4ff !important;
    box-shadow: 0 10px 25px rgba(0,0,0,.18) !important;
}
[data-testid="stMarkdownContainer"] div[style*="color:#172b4d"],
[data-testid="stMarkdownContainer"] div[style*="color: #172b4d"],
[data-testid="stMarkdownContainer"] div[style*="color:#1e293b"],
[data-testid="stMarkdownContainer"] div[style*="color: #1e293b"],
[data-testid="stMarkdownContainer"] div[style*="color:#475569"],
[data-testid="stMarkdownContainer"] div[style*="color: #475569"],
[data-testid="stMarkdownContainer"] div[style*="color:#52627a"],
[data-testid="stMarkdownContainer"] div[style*="color: #52627a"],
[data-testid="stMarkdownContainer"] div[style*="color:#334155"],
[data-testid="stMarkdownContainer"] div[style*="color: #334155"],
[data-testid="stMarkdownContainer"] div[style*="color:#64748b"],
[data-testid="stMarkdownContainer"] div[style*="color: #64748b"],
[data-testid="stMarkdownContainer"] div[style*="color:#9a3412"],
[data-testid="stMarkdownContainer"] div[style*="color:#7c2d12"] {
    color: #dce9f8 !important;
}
[data-testid="stMarkdownContainer"] div[style*="border:1px solid #e2e8f0"],
[data-testid="stMarkdownContainer"] div[style*="border:1px solid #dbe3ee"] {
    border-color: #304b68 !important;
}
[data-testid="stMarkdownContainer"] span[style*="color:#172b4d"],
[data-testid="stMarkdownContainer"] span[style*="color: #172b4d"],
[data-testid="stMarkdownContainer"] span[style*="color:#475569"],
[data-testid="stMarkdownContainer"] span[style*="color: #475569"] {
    color: #dce9f8 !important;
}
</style>
""", unsafe_allow_html=True)


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

st.markdown(
    """
    <div class="sentinel-hero">
        <div style="font-size:64px;font-weight:900;color:#172b4d;">
            Welcome to SentinelAI
        </div>
        <div style="font-size:19px;color:#52627a;margin-top:12px;">
            Your security control centre. Monitor activity, review alerts,
            understand threats and approve response actions.
        </div>
    </div>
    """,
    unsafe_allow_html=True
)

if st.button("Refresh dashboard"):
    st.rerun()

# ==========================================
# SECURITY MODULES
# ==========================================

MODULES = [
    ("Identity & Employee Security", "LIVE"),
    ("Financial Access Security", "SIMULATION READY"),
    ("Data Centre Security", "SIMULATION READY"),
    ("Network Intelligence", "SIMULATION READY"),
    ("Endpoint & Device Security", "SIMULATION READY"),
    ("Cloud Security", "SIMULATION READY"),
    ("Application & API Security", "SIMULATION READY"),
    ("Data Loss & Insider Threats", "SIMULATION READY")
]

SIMULATIONS = {
    "Brute Force Login": (
        "Identity & Employee Security",
        "FAILED_LOGIN",
        75,
        "SIMULATED | Repeated failed login attempts from multiple sources"
    ),
    "New Device Account Compromise": (
        "Identity & Employee Security",
        "NEW_DEVICE",
        65,
        "SIMULATED | Account accessed using an unrecognized device"
    ),
    "Suspicious Financial Access": (
        "Financial Access Security",
        "SUSPICIOUS_FINANCIAL_ACCESS",
        85,
        "SIMULATED | Unusual financial system access detected"
    ),
    "Unauthorized Server Access": (
        "Data Centre Security",
        "UNAUTHORIZED_SERVER_ACCESS",
        90,
        "SIMULATED | Unauthorized server administrator access"
    ),
    "Network Port Scanning": (
        "Network Intelligence",
        "PORT_SCAN",
        75,
        "SIMULATED | Multiple unusual network connection attempts"
    ),
    "Suspicious Process Execution": (
        "Endpoint & Device Security",
        "SUSPICIOUS_PROCESS",
        85,
        "SIMULATED | Suspicious process execution detected"
    ),
    "Cloud Account Anomaly": (
        "Cloud Security",
        "CLOUD_ACCOUNT_ANOMALY",
        80,
        "SIMULATED | Unusual cloud account activity"
    ),
    "API Abuse": (
        "Application & API Security",
        "API_ABUSE",
        75,
        "SIMULATED | Abnormal API request activity"
    ),
    "Bulk Data Transfer": (
        "Data Loss & Insider Threats",
        "BULK_DATA_TRANSFER",
        90,
        "SIMULATED | Unusual bulk data transfer detected"
    )
}


# ==========================================
# DATABASE FUNCTIONS
# ==========================================

def get_data(query):

    with sqlite3.connect(DB_PATH) as conn:
        return pd.read_sql_query(query, conn)


def get_incidents():

    query = """
        SELECT
            i.id AS Incident_ID,
            i.source_event_id AS Event_ID,
            i.username AS Account,
            i.activity AS Activity,
            i.risk_score AS Risk,
            i.severity AS Severity,
            i.findings AS Findings,
            i.summary AS Summary,
            i.recommendations AS Recommendations,
            i.status AS Status,
            i.created_at AS Created,
            e.details AS Evidence,
            e.timestamp AS Event_Time,

            CASE
                WHEN e.details LIKE 'SIMULATED |%'
                THEN 'SIMULATED'
                ELSE 'LIVE'
            END AS Source

        FROM incidents i

        LEFT JOIN events e
            ON i.source_event_id = e.id

        WHERE i.activity NOT IN (
            'EMPLOYEE_REGISTERED',
            'LOGOUT'
        )

        ORDER BY i.id DESC
    """

    return get_data(query)


# ==========================================
# HEADER / DATABASE CHECK
# ==========================================

# Create the shared database on first run. This makes startup order-independent.
initialize_database()

engine = LiveIncidentEngine()
generator = EventGenerator()

# Automatically process any new events
engine.process_events()

incidents = get_incidents()

events = get_data("""
    SELECT
        id,
        username,
        activity,
        risk,
        details,
        timestamp,
        status
    FROM events
    ORDER BY id DESC
    LIMIT 100
""")

sessions = get_data("""
    SELECT
        users.username AS Employee,
        sessions.device_id AS Device_ID,
        sessions.user_agent AS Device,
        sessions.login_time AS Login_Time,
        sessions.active AS Active
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    ORDER BY sessions.login_time DESC
""")



# ==========================================
# ENTERPRISE SOC SIDEBAR
# ==========================================
st.markdown("""
<style>
/* Enterprise SOC layout refinements */
.block-container { max-width: 1780px !important; padding-top: 1.35rem !important; }
[data-testid="stSidebar"] {
    background: #0b1523 !important;
    border-right: 1px solid #263b55 !important;
}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p { color:#dce9f8 !important; }
.soc-brand {
    padding: 8px 4px 22px;
    border-bottom: 1px solid #263b55;
    margin-bottom: 18px;
}
.soc-brand-mark {
    display:inline-flex; align-items:center; justify-content:center;
    width:38px; height:38px; border-radius:11px;
    background:linear-gradient(135deg,#1674d1,#0d9bb4);
    color:#fff !important; font-size:20px; font-weight:900;
    margin-right:10px; vertical-align:middle;
}
.soc-brand-name { color:#f4f8ff !important; font-size:22px; font-weight:850; vertical-align:middle; }
.soc-brand-sub { color:#8fa8c3 !important; font-size:10px; letter-spacing:1.3px; margin:9px 0 0 2px; }
.soc-side-label {
    color:#7892ae !important; font-size:10px; font-weight:800;
    letter-spacing:1.3px; margin:18px 0 8px;
}
.soc-side-item {
    color:#d5e4f5 !important; background:#142238;
    border:1px solid #263b55; border-radius:9px;
    padding:10px 12px; margin:6px 0; font-size:13px; font-weight:650;
}
.soc-side-item.active {
    background:#1b3b5e; border-color:#2b78b8;
    color:#ffffff !important;
}
.soc-side-status {
    margin-top:20px; padding:12px; border-radius:10px;
    background:#10352f; border:1px solid #217e69;
    color:#8af0c8 !important; font-size:12px;
}
.soc-page-heading { display:flex; justify-content:space-between; align-items:center; gap:12px; }
.soc-section-caption { color:#91a8c2 !important; font-size:12px; letter-spacing:.08em; font-weight:750; }
[data-testid="stMetric"] { min-height:112px; }
[data-testid="stMetric"]:nth-child(1) { border-top:3px solid #55a6ff !important; }
@media (max-width: 900px) {
    .soc-brand-name { font-size:19px; }
}
</style>
""", unsafe_allow_html=True)

with st.sidebar:
    st.markdown("""
    <div class="soc-brand">
      <span class="soc-brand-mark">S</span><span class="soc-brand-name">SentinelAI</span>
      <div class="soc-brand-sub">SECURITY OPERATIONS CENTRE</div>
    </div>
    <div class="soc-side-label">WORKSPACE</div>
    <div class="soc-side-item active">▦ &nbsp; Security Dashboard</div>
    <div class="soc-side-item">◈ &nbsp; Protection Areas</div>
    <div class="soc-side-item">⚑ &nbsp; Incident Centre</div>
    <div class="soc-side-item">⌁ &nbsp; Practice Lab</div>
    <div class="soc-side-item">▤ &nbsp; Reports & Intelligence</div>
    <div class="soc-side-label">SYSTEM</div>
    <div class="soc-side-item">◎ &nbsp; Employee Monitoring</div>
    <div class="soc-side-item">⌘ &nbsp; AI Agent Activity</div>
    <div class="soc-side-status">● &nbsp; Local monitoring services initialized</div>
    """, unsafe_allow_html=True)
    st.caption("Use the workspace tabs to open each operational area.")

# ==========================================
# NAVIGATION
# ==========================================

overview_tab, modules_tab, incidents_tab, simulation_tab, reports_tab, ai_tab = st.tabs([
    "Home",
    "Protection Areas",
    "Incident Centre",
    "Practice Lab",
    "Reports",
    "AI Lab"
])


# ==========================================
# 1. OVERVIEW
# ==========================================

with overview_tab:

    st.markdown('<div class="soc-section-caption">SECURITY OPERATIONS / OVERVIEW</div>', unsafe_allow_html=True)
    st.header("Security Dashboard")
    st.caption("Live application events and recorded incident activity. Simulated events are labelled separately.")

    total = len(incidents)
    critical = int((incidents["Severity"] == "CRITICAL").sum()) if total else 0
    high = int((incidents["Severity"] == "HIGH").sum()) if total else 0
    pending_approval = int((incidents["Status"] == "AWAITING_APPROVAL").sum()) if total else 0
    active_sessions = int((sessions["Active"] == 1).sum()) if not sessions.empty else 0
    live_count = int((incidents["Source"] == "LIVE").sum()) if total else 0
    simulated_count = int((incidents["Source"] == "SIMULATED").sum()) if total else 0

    metric_cols = st.columns(4, gap="medium")
    metric_cols[0].metric("Total Alerts", f"{total:,}")
    metric_cols[1].metric("Critical Severity", f"{critical:,}")
    metric_cols[2].metric("High Severity", f"{high:,}")
    metric_cols[3].metric("Awaiting Approval", f"{pending_approval:,}")

    st.markdown(
        f'<div class="soc-section-caption" style="margin:10px 0 18px;">'
        f'LIVE EVENTS: {live_count:,} &nbsp; • &nbsp; SIMULATED EVENTS: {simulated_count:,} '
        f'&nbsp; • &nbsp; ACTIVE EMPLOYEE SESSIONS: {active_sessions:,}</div>',
        unsafe_allow_html=True
    )

    chart_left, chart_mid, chart_right = st.columns([1.05, 1.05, 1], gap="medium")

    with chart_left:
        with st.container(border=True):
            st.subheader("Alerts by Severity")
            if total:
                severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
                severity_data = (
                    incidents["Severity"].value_counts()
                    .reindex(severity_order, fill_value=0)
                    .rename_axis("Severity").reset_index(name="Alerts")
                )
                fig = px.bar(
                    severity_data, x="Severity", y="Alerts", color="Severity",
                    category_orders={"Severity": severity_order},
                    color_discrete_map={
                        "CRITICAL": "#ef5350", "HIGH": "#f28c45",
                        "MEDIUM": "#e8b547", "LOW": "#4d91df"
                    }, template="plotly_dark"
                )
                fig.update_layout(showlegend=False, height=285, margin=dict(l=8,r=8,t=12,b=8))
                st.plotly_chart(style_plotly_chart(fig), use_container_width=True)
            else:
                st.info("No incidents recorded yet.")

    with chart_mid:
        with st.container(border=True):
            st.subheader("Incident Activity")
            if total and "Created" in incidents.columns:
                trend = incidents.copy()
                trend["Day"] = pd.to_datetime(trend["Created"], errors="coerce").dt.strftime("%b %d")
                trend = trend.dropna(subset=["Day"])
                if not trend.empty:
                    trend_data = trend.groupby(["Day", "Source"]).size().reset_index(name="Alerts")
                    fig = px.line(
                        trend_data, x="Day", y="Alerts", color="Source",
                        markers=True, template="plotly_dark",
                        color_discrete_map={"LIVE": "#55a6ff", "SIMULATED": "#d77bea"}
                    )
                    fig.update_layout(height=285, margin=dict(l=8,r=8,t=12,b=8), legend_title_text="")
                    st.plotly_chart(style_plotly_chart(fig), use_container_width=True)
                else:
                    st.info("Incident timestamps are not available.")
            else:
                st.info("Incident activity will appear here.")

    with chart_right:
        with st.container(border=True):
            st.subheader("Top Affected Accounts")
            if total and "Account" in incidents.columns:
                top_accounts = (
                    incidents["Account"].fillna("Unknown").value_counts()
                    .head(5).rename_axis("Account").reset_index(name="Alerts")
                )
                fig = px.bar(
                    top_accounts, x="Alerts", y="Account", orientation="h",
                    template="plotly_dark", color="Alerts",
                    color_continuous_scale=["#24547a", "#54c4df"]
                )
                fig.update_layout(height=285, margin=dict(l=8,r=8,t=12,b=8), coloraxis_showscale=False)
                st.plotly_chart(style_plotly_chart(fig), use_container_width=True)
            else:
                st.info("No affected accounts to display.")

    st.divider()
    recent_col, session_col = st.columns([1.35, 1], gap="medium")

    with recent_col:
        with st.container(border=True):
            st.subheader("Recent Security Incidents")
            if total:
                display_cols = [
                    col for col in ["Incident_ID", "Account", "Activity", "Risk", "Severity", "Status", "Source", "Created"]
                    if col in incidents.columns
                ]
                st.dataframe(incidents[display_cols].head(10), use_container_width=True, hide_index=True)
            else:
                st.info("No security incidents recorded yet.")

    with session_col:
        with st.container(border=True):
            st.subheader("Employee Sessions")
            if not sessions.empty:
                st.dataframe(sessions.head(10), use_container_width=True, hide_index=True)
            else:
                st.info("No employee sessions recorded.")

    with st.expander("Recent raw security events"):
        if not events.empty:
            st.dataframe(events.head(15), use_container_width=True, hide_index=True)
        else:
            st.info("No security events recorded yet.")




# 2. SECURITY MODULES
# ==========================================


# ==========================================
# 2. SECURITY MODULES ANALYTICS
# ==========================================

with modules_tab:

    st.header("Security Modules Analytics")
    st.caption("Incident distribution and threat severity across security domains.")

    # Map incident activity to its security module
    activity_to_module = {
        details[1]: details[0]
        for details in SIMULATIONS.values()
    }

    # Real employee security activities
    activity_to_module.update({
        "FAILED_LOGIN": "Identity & Employee Security",
        "NEW_DEVICE": "Identity & Employee Security",
        "MULTIPLE_SESSIONS": "Identity & Employee Security",
        "SESSION_REVOKED": "Identity & Employee Security",
    })

    module_names = [module[0] for module in MODULES]

    module_data = incidents.copy()

    if not module_data.empty:
        module_data["Module"] = module_data.apply(
            lambda row: activity_to_module.get(
                row["Activity"],
                "Identity & Employee Security"
                if row["Source"] == "LIVE"
                else "Other / Unmapped"
            ),
            axis=1
        )

    # Include every module, even when it has zero incidents
    module_summary = pd.DataFrame({"Module": module_names})

    if not module_data.empty:
        counts = (
            module_data[module_data["Module"].isin(module_names)]
            .groupby("Module")
            .size()
            .reset_index(name="Incidents")
        )

        module_summary = module_summary.merge(
            counts, on="Module", how="left"
        )

    else:
        module_summary["Incidents"] = 0

    module_summary["Incidents"] = (
        module_summary["Incidents"].fillna(0).astype(int)
    )

    # Severity breakdown
    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

    severity_summary = (
        module_data[
            module_data["Module"].isin(module_names)
        ].groupby(["Module", "Severity"])
        .size()
        .reset_index(name="Count")
        if not module_data.empty
        else pd.DataFrame(columns=["Module", "Severity", "Count"])
    )

    # Top-level metrics
    total_module_incidents = int(module_summary["Incidents"].sum())
    most_affected = (
        module_summary.sort_values(
            "Incidents", ascending=False
        ).iloc[0]
    )

    col1, col2, col3 = st.columns(3)

    col1.metric("Security Domains", len(module_names))
    col2.metric("Total Incidents", total_module_incidents)
    col3.metric(
        "Most Affected Domain",
        most_affected["Module"].split(" & ")[0]
        if total_module_incidents else "None"
    )

    st.divider()

    # GRAPH 1: Incident volume by security module
    st.subheader("Incident Volume by Security Module")

    fig_modules = px.bar(
        module_summary.sort_values(
            "Incidents", ascending=True
        ),
        x="Incidents",
        y="Module",
        orientation="h",
        text="Incidents",
        template="plotly_dark",
        color="Incidents",
        color_continuous_scale=["#dbeafe", "#2563eb"]
    )

    fig_modules.update_layout(
        height=430,
        showlegend=False,
        coloraxis_showscale=False,
        xaxis_title="Number of Incidents",
        yaxis_title="",
        margin=dict(l=10, r=20, t=20, b=20)
    )

    fig_modules = style_plotly_chart(fig_modules)
    st.plotly_chart(fig_modules, use_container_width=True)
   
    st.divider()

    # GRAPH 2: Severity breakdown across modules
    st.subheader("Threat Severity by Security Module")

    if not severity_summary.empty:

        fig_severity = px.bar(
            severity_summary,
            x="Module",
            y="Count",
            color="Severity",
            barmode="stack",
            category_orders={
                "Severity": severity_order
            },
            color_discrete_map={
                "CRITICAL": "#dc2626",
                "HIGH": "#f97316",
                "MEDIUM": "#eab308",
                "LOW": "#16a34a"
            },
            template="plotly_dark"
        )

        fig_severity.update_layout(
            height=430,
            xaxis_title="Security Module",
            yaxis_title="Incident Count",
            legend_title="Severity",
            margin=dict(l=10, r=20, t=20, b=100)
        )

        fig_severity.update_xaxes(tickangle=-25)

        fig_severity = style_plotly_chart(fig_severity)

        st.plotly_chart(
            fig_severity,
            use_container_width=True
        )
        

    else:
        st.info("No incidents available for severity analysis.")

    st.divider()

    # GRAPH 3: Selected module analysis
    st.subheader("Individual Module Analysis")

    selected_module = st.selectbox(
        "Select security module",
        module_names,
        key="module_analytics_select"
    )

    selected_data = (
        module_data[module_data["Module"] == selected_module]
        if not module_data.empty
        else pd.DataFrame()
    )

    if not selected_data.empty:

        col1, col2 = st.columns(2)

        col1.metric("Module Incidents", len(selected_data))

        critical_count = int(
            (selected_data["Severity"] == "CRITICAL").sum()
        )

        col2.metric("Critical Incidents", critical_count)

        selected_severity = (
            selected_data["Severity"]
            .value_counts()
            .reindex(severity_order, fill_value=0)
            .reset_index()
        )

        selected_severity.columns = ["Severity", "Count"]

        fig_selected = px.pie(
            selected_severity[
                selected_severity["Count"] > 0
            ],
            names="Severity",
            values="Count",
            hole=0.55,
            template="plotly_dark",
            color="Severity",
            color_discrete_map={
                "CRITICAL": "#dc2626",
                "HIGH": "#f97316",
                "MEDIUM": "#eab308",
                "LOW": "#16a34a"
            }
        )

        fig_selected.update_layout(height=350)

        fig_selected = style_plotly_chart(fig_selected)

        st.plotly_chart(
            fig_selected,
            use_container_width=True
        )
       
        fig = style_plotly_chart(fig)

        st.subheader("Recent Module Incidents")

        st.dataframe(
            selected_data[
                [
                    "Incident_ID",
                    "Account",
                    "Activity",
                    "Risk",
                    "Severity",
                    "Source",
                    "Created"
                ]
            ].sort_values(
                "Incident_ID", ascending=False
            ).head(15),
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info(
            f"No incidents recorded for {selected_module} yet."
        )

    st.divider()


    # MODULE COVERAGE - REDESIGNED CARD GRID
    st.subheader("Security Module Coverage")
    st.caption("Explore the eight security areas monitored by SentinelAI.")

    module_design = {
        "Identity & Employee Security": {
            "icon": "👤", "color": "#2563EB", "bg": "#EFF6FF",
            "description": "Employee logins, account protection and session security."
        },
        "Financial Access Security": {
            "icon": "💳", "color": "#059669", "bg": "#ECFDF5",
            "description": "Suspicious financial access and transaction activity."
        },
        "Data Centre Security": {
            "icon": "🗄️", "color": "#EA580C", "bg": "#FFF7ED",
            "description": "Server access, infrastructure and data centre activity."
        },
        "Network Intelligence": {
            "icon": "🌐", "color": "#7C3AED", "bg": "#F5F3FF",
            "description": "Network traffic, connections and suspicious scanning."
        },
        "Endpoint & Device Security": {
            "icon": "💻", "color": "#0891B2", "bg": "#ECFEFF",
            "description": "Device activity and endpoint-related threats."
        },
        "Cloud Security": {
            "icon": "☁️", "color": "#D97706", "bg": "#FFFBEB",
            "description": "Cloud access and suspicious cloud operations."
        },
        "Application & API Security": {
            "icon": "⚙️", "color": "#DB2777", "bg": "#FDF2F8",
            "description": "Application activity and API access monitoring."
        },
        "Data Loss & Insider Threats": {
            "icon": "🛡️", "color": "#DC2626", "bg": "#FEF2F2",
            "description": "Unusual data transfers and insider-risk activity."
        }
    }

    module_columns = st.columns(2, gap="large")

    for index, (module_name, status) in enumerate(MODULES):
        count_rows = module_summary.loc[
            module_summary["Module"] == module_name,
            "Incidents"
        ]

        count = int(count_rows.iloc[0]) if not count_rows.empty else 0

        design = module_design.get(module_name, {
            "icon": "🔐",
            "color": "#2563EB",
            "bg": "#EFF6FF",
            "description": "Security monitoring and threat detection."
        })

        accent = design["color"]
        background = design["bg"]
        icon = design["icon"]
        description = design["description"]

        if status == "LIVE":
            badge_text = "● LIVE SOURCE"
            badge_bg = "#DCFCE7"
            badge_color = "#166534"
        else:
            badge_text = "● SIMULATION"
            badge_bg = "#DBEAFE"
            badge_color = "#1D4ED8"

        card_html = f"""
        <div class="module-card" style="--module-accent:{accent};">
            <div class="module-card-top">
                <div class="module-icon">{icon}</div>
                <span class="module-status {'live' if status == 'LIVE' else 'sim'}">{badge_text}</span>
            </div>
            <div class="module-title">{html.escape(module_name)}</div>
            <div class="module-description">{html.escape(description)}</div>
            <div class="module-card-bottom">
                <strong>{count}</strong>
                <span>incidents detected</span>
            </div>
        </div>
        """
        with module_columns[index % 2]:
            st.markdown(card_html, unsafe_allow_html=True)


# 3. INCIDENT CENTRE
# ==========================================

with incidents_tab:

    st.header("AI Incident Centre")

    if incidents.empty:

        st.info("No security incidents available.")

    else:

        st.dataframe(
            incidents[
                [
                    "Incident_ID",
                    "Event_ID",
                    "Account",
                    "Activity",
                    "Risk",
                    "Severity",
                    "Source",
                    "Status"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        selected_id = st.selectbox(
            "Select incident",
            incidents["Incident_ID"].tolist()
        )

        incident = incidents[
            incidents["Incident_ID"] == selected_id
        ].iloc[0]

        st.subheader(f"Incident #{selected_id}")

        c1, c2, c3 = st.columns(3)

        c1.metric("Risk Score", f"{incident['Risk']}/100")
        c2.metric("Severity", incident["Severity"])
        c3.metric("Source", incident["Source"])

        st.markdown("### Incident Summary")
        st.write(incident["Summary"])

        st.markdown("### Investigation Findings")

        findings = json.loads(incident["Findings"])

        for finding in findings:
            st.write("🔎", finding)

        st.markdown("### Event Evidence")
        st.write(incident["Evidence"])



        st.divider()
        st.subheader("AI Agent Investigation")
        st.caption("Specialist findings for this incident")

        agent_logs = engine.get_agent_logs(int(selected_id))

        expected_agents = [
            "Detection Agent",
            "Investigation Agent",
            "Risk Assessment Agent",
            "Threat Intelligence Agent",
            "Explanation Agent",
            "Response Agent"
        ]

        logs_by_agent = {
            item["agent_name"]: item for item in agent_logs
        } if agent_logs else {}

        agent_styles = {
            "Detection Agent": ("#2563eb", "#eff6ff", "DETECTION"),
            "Investigation Agent": ("#7c3aed", "#f5f3ff", "INVESTIGATION"),
            "Risk Assessment Agent": ("#d97706", "#fffbeb", "RISK"),
            "Threat Intelligence Agent": ("#0891b2", "#ecfeff", "THREAT INTEL"),
            "Explanation Agent": ("#059669", "#ecfdf5", "EXPLANATION"),
            "Response Agent": ("#db2777", "#fdf2f8", "RESPONSE")
        }

        for agent_name in expected_agents:
            log = logs_by_agent.get(agent_name)
            accent, tint, category = agent_styles[agent_name]

            status = str(log.get("status", "UNKNOWN")) if log else "NOT RUN"
            status_color = (
                "#15803d"
                if status.upper() in ("COMPLETED", "SUCCESS", "SUCCEEDED")
                else "#b45309"
            )

            if log:
                try:
                    result = json.loads(log["result"])
                except (ValueError, TypeError):
                    result = {"Result": str(log.get("result", ""))}

                if isinstance(result, dict):
                    body = ""
                    for key, value in result.items():
                        label = html.escape(str(key).replace("_", " ").title())
                        if isinstance(value, (dict, list)):
                            value = json.dumps(value, indent=2, ensure_ascii=False)
                        safe_value = html.escape(str(value))
                        body += f'''
                        <div style="margin:10px 0 14px;">
                            <div style="font-size:12px;font-weight:750;
                                color:#64748b;text-transform:uppercase;
                                margin-bottom:5px;">{label}</div>
                            <div style="font-size:14px;line-height:1.6;
                                color:#1e293b;white-space:pre-wrap;">{safe_value}</div>
                        </div>
                        '''
                else:
                    body = f'<div style="color:#1e293b;">{html.escape(str(result))}</div>'

                executed = html.escape(str(log.get("executed_at", "Not recorded")))
            else:
                body = '''
                <div style="color:#92400e;background:#fffbeb;
                    border-radius:8px;padding:12px;">
                    No execution record available for this incident.
                </div>
                '''
                executed = "Not recorded"

            card = f'''
            <div style="background:#ffffff;border:1px solid #e2e8f0;
                border-left:6px solid {accent};border-radius:12px;
                padding:18px 22px;margin:12px 0;
                box-shadow:0 3px 12px rgba(15,23,42,.06);">
                <div style="display:flex;justify-content:space-between;
                    align-items:center;gap:12px;flex-wrap:wrap;">
                    <div>
                        <div style="font-size:11px;font-weight:800;
                            color:{accent};letter-spacing:1px;">{category}</div>
                        <div style="font-size:19px;font-weight:750;
                            color:#172b4d;margin-top:4px;">{html.escape(agent_name)}</div>
                    </div>
                    <span style="background:{tint};color:{status_color};
                        border-radius:20px;padding:7px 13px;
                        font-size:11px;font-weight:800;">
                        {html.escape(status.upper())}
                    </span>
                </div>
                <div style="height:1px;background:#e8edf3;margin:15px 0;"></div>
                {body}
                <div style="font-size:11px;color:#64748b;
                    border-top:1px solid #edf1f5;padding-top:10px;margin-top:12px;">
                    Execution time: {executed}
                </div>
            </div>
            '''
            clean_card = "\n".join(
                line.strip() for line in card.splitlines()
            )
            st.markdown(clean_card, unsafe_allow_html=True)


        st.markdown("### Recommended Actions")

        recommendations = json.loads(
            incident["Recommendations"]
        )

        for recommendation in recommendations:
            st.write("•", recommendation)
        
        # HUMAN APPROVAL CENTRE

        st.divider()
        st.markdown("### Human Approval Centre")

        approval_manager = ApprovalManager()
        action_executor = ActionExecutor()

        approval_requests = approval_manager.get_for_incident(
            int(selected_id)
        )


        # ==========================================
        # INCIDENT RESPONSE PROGRESS
        # ==========================================

        st.divider()
        left_panel, right_panel = st.columns([1.15, 0.85])


        completed_agents = {
            item["agent_name"]: item for item in agent_logs
        }

        approval = approval_requests[0] if approval_requests else None

        with left_panel:

            st.subheader("Response Progress")

            stages = [
                ("Incident detected", True),
                ("Detection Agent", "Detection Agent" in completed_agents),
                ("Investigation Agent", "Investigation Agent" in completed_agents),
                ("Risk Assessment Agent", "Risk Assessment Agent" in completed_agents),
                ("Threat Intelligence Agent", "Threat Intelligence Agent" in completed_agents),
                ("Explanation Agent", "Explanation Agent" in completed_agents),
                ("Response Agent", "Response Agent" in completed_agents),
                (
                    "Human approval",
                    approval["status"] != "PENDING" if approval else False
                ),
                (
                    "Action executed",
                    approval["status"] == "EXECUTED" if approval else False
                )
            ]

            rows = []
            for label, done in stages:
                if done:
                    symbol = "✓"
                    color = "#15803d"
                    background = "#f0fdf4"
                    state = "COMPLETED"
                else:
                    symbol = "◷"
                    color = "#b45309"
                    background = "#fffbeb"
                    state = "PENDING"

                rows.append(
                    '<div style="display:flex;align-items:center;'
                    'justify-content:space-between;gap:12px;'
                    'padding:11px 13px;margin:7px 0;'
                    'background:' + background + ';'
                    'border:1px solid #e2e8f0;border-radius:10px;">'
                    '<div style="display:flex;align-items:center;gap:10px;">'
                    '<span style="font-size:19px;font-weight:900;color:' + color + ';">'
                    + symbol +
                    '</span><span style="font-size:15px;font-weight:650;color:#172b4d;">'
                    + html.escape(label) +
                    '</span></div><span style="font-size:11px;font-weight:800;'
                    'color:' + color + ';">' + state + '</span></div>'
                )

            approval_status = approval["status"] if approval else "NOT CREATED"
            status_color = "#b45309" if approval_status == "PENDING" else (
                "#15803d" if approval_status == "APPROVED" or approval_status == "EXECUTED"
                else "#b91c1c" if approval_status == "REJECTED"
                else "#475569"
            )

            st.markdown(
                '<div style="background:#ffffff;border:1px solid #dbe3ee;'
                'border-radius:16px;padding:18px;'
                'box-shadow:0 3px 12px rgba(15,23,42,0.06);">'
                '<div style="font-size:13px;font-weight:800;color:#64748b;'
                'margin-bottom:12px;">INCIDENT WORKFLOW</div>'
                + "".join(rows) +
                '<div style="margin-top:15px;padding:13px;'
                'background:#f8fafc;border:1px solid #e2e8f0;'
                'border-radius:10px;">'
                '<span style="font-size:13px;font-weight:700;color:#475569;">'
                'APPROVAL STATUS</span>'
                '<div style="font-size:20px;font-weight:900;color:' + status_color +
                ';margin-top:5px;">' + html.escape(str(approval_status)) +
                '</div></div></div>',
                unsafe_allow_html=True
            )

        with right_panel:

            st.subheader("Human Approval")

            if approval:

                st.write("**Proposed action**")
                st.write(approval["action_type"])

                st.write("**Target**")
                st.write(approval["target_username"] or "Demo environment")

                st.write("**Reason**")
                st.write(approval["reason"])

                if approval["status"] == "PENDING":

                    st.markdown(
                        """
                        <div style="background:#fff7ed;
                        border:2px solid #f59e0b;
                        border-left:7px solid #d97706;
                        border-radius:12px;padding:18px;margin:12px 0;">
                            <div style="font-size:20px;font-weight:900;color:#9a3412;">
                                ⚠ Human approval required
                            </div>
                            <div style="font-size:16px;color:#7c2d12;margin-top:8px;">
                                Review the proposed security action below.
                                It will only execute after your explicit approval.
                            </div>
                            <div style="font-size:13px;font-weight:800;color:#b45309;margin-top:10px;">
                                STATUS: WAITING FOR YOUR DECISION
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True
                    )

                    yes_col, no_col = st.columns(2)

                    with yes_col:
                        if st.button(
                            "YES - APPROVE",
                            key=f"approve_new_{approval['id']}",
                            type="primary",
                            use_container_width=True
                        ):
                            if approval_manager.decide(
                                approval["id"], approved=True
                            ):
                                result = action_executor.execute(
                                    approval["id"]
                                )

                                if result["success"]:
                                    st.success(result["message"])
                                else:
                                    st.error(result["message"])

                                st.rerun()

                    with no_col:
                        if st.button(
                            "NO - REJECT",
                            key=f"reject_new_{approval['id']}",
                            use_container_width=True
                        ):
                            if approval_manager.decide(
                                approval["id"], approved=False
                            ):
                                st.info("Response action rejected.")
                            else:
                                st.warning("Approval was already decided.")

                            st.rerun()

                elif approval["status"] == "EXECUTED":
                    st.success("Action completed")
                    st.write(approval["result"])

                elif approval["status"] == "REJECTED":
                    st.warning("Action rejected by operator.")

                elif approval["status"] == "FAILED":
                    st.error(approval["result"])

            else:
                st.info("No response action was proposed.")

        # ==========================================
        # EXACT AGENT ACTION LOG
        # ==========================================

        st.divider()
        st.subheader("Agent Execution Details")

        for agent_name in [
            "Detection Agent",
            "Investigation Agent",
            "Risk Assessment Agent",
            "Threat Intelligence Agent",
            "Explanation Agent",
            "Response Agent"
        ]:

            log = completed_agents.get(agent_name)

            if not log:
                continue

            try:
                result = json.loads(log["result"])
            except (ValueError, TypeError):
                result = {"result": log["result"]}

            with st.expander(
                f"{agent_name} | {log['status']}",
                expanded=True
            ):

                if agent_name == "Detection Agent":
                    st.write(result.get("reason", "Detection completed."))

                elif agent_name == "Investigation Agent":
                    st.write("Investigation findings:")
                    for finding in result.get("findings", []):
                        st.write(f"• {finding}")

                elif agent_name == "Risk Assessment Agent":
                    st.write(
                        f"Risk score: {result.get('risk_score')}/100"
                    )
                    st.write(
                        f"Severity: {result.get('severity')}"
                    )

                elif agent_name == "Threat Intelligence Agent":
                    matches = result.get("matches", [])
                    st.write("IOC matches:", matches or "No matches found")
                    st.write("Source:", result.get("source", "Not available"))

                elif agent_name == "Explanation Agent":
                    st.write(
                        result.get("incident_summary", "Analysis completed.")
                    )
                    st.write("Recommendations:")
                    for recommendation in result.get("recommendations", []):
                        st.write(f"• {recommendation}")

                elif agent_name == "Response Agent":
                    st.write(
                        result.get("reason", result.get("message", "Response evaluated."))
                    )
                    if result.get("action_type"):
                        st.write("Proposed action:", result["action_type"])

                st.caption(f"Recorded: {log['executed_at']}")

        # ==========================================
        # AUDIT HISTORY
        # ==========================================

        st.divider()
        st.subheader("Incident Action Log")

        audit_history = get_data("""
            SELECT actor, action, details, timestamp
            FROM audit_logs
            WHERE incident_id = ?
            ORDER BY id ASC
        """.replace("?", str(int(selected_id))))

        if not audit_history.empty:
            st.dataframe(
                audit_history,
                use_container_width=True,
                hide_index=True
            )
        elif approval:
            st.info("No approval or execution audit records yet.")
        else:
            st.info("No response action was proposed for this incident.")


        if not approval_requests:

            st.info(
                "No automated response action proposed for this incident."
            )

        for approval in approval_requests:

            st.markdown(
                f"**Action:** {approval['action_type']}"
            )

            st.write(
                "**Target account:**",
                approval["target_username"]
            )

            st.write(
                "**Reason:**",
                approval["reason"]
            )

            st.write(
                "**Approval status:**",
                approval["status"]
            )

            if approval["status"] == "PENDING":

                st.warning(
                    "This action requires your authorization."
                )

                yes_col, no_col = st.columns(2)

                with yes_col:

                    if st.button(
                        "YES - Approve and Execute",
                        key=f"approve_{approval['id']}",
                        type="primary",
                        use_container_width=True
                    ):

                        approved = approval_manager.decide(
                            approval["id"],
                            approved=True
                        )

                        if approved:

                            result = action_executor.execute(
                                approval["id"]
                            )

                            if result["success"]:
                                st.success(result["message"])
                            else:
                                st.error(result["message"])

                        else:
                            st.warning(
                                "This request has already been decided."
                            )

                with no_col:

                    if st.button(
                        "NO - Reject",
                        key=f"reject_{approval['id']}",
                        use_container_width=True
                    ):

                        rejected = approval_manager.decide(
                            approval["id"],
                            approved=False
                        )

                        if rejected:
                            st.info("Response action rejected.")
                        else:
                            st.warning(
                                "This request has already been decided."
                            )

            elif approval["status"] in (
                "EXECUTED",
                "REJECTED",
                "FAILED"
            ):

                st.info(
                    f"Final result: {approval['status']}"
                )

                if approval["result"]:
                    st.write(approval["result"])

            st.divider()
    

        st.info(
            "Status: " + str(incident["Status"])
        )

        st.caption(
            f"Original event ID: {incident['Event_ID']} | "
            f"Event time: {incident['Event_Time']}"
        )


# ==========================================
# 4. SIMULATION LAB
# ==========================================



with simulation_tab:

    st.header("Security Incident Simulator")
    st.caption(
        "Generate one isolated security incident and observe "
        "the complete AI investigation and response workflow."
    )

    if st.button(
        "GENERATE ONE RANDOM INCIDENT",
        type="primary",
        use_container_width=True
    ):

        with st.spinner("Generating and investigating one incident..."):

            generated = generator.generate_one()

            processed = engine.process_events(
                event_ids=[generated["event_id"]]
            )

            st.session_state["last_sim_event_id"] = generated["event_id"]

        if processed == 1:
            st.success("One incident generated and investigated.")
        else:
            st.error("The incident could not be processed.")

        st.rerun()

    st.divider()

    last_event_id = st.session_state.get("last_sim_event_id")

    if last_event_id:

        last_incident = get_data("""
            SELECT i.id, i.username, i.activity,
                   i.risk_score, i.severity, i.status,
                   i.summary, e.details
            FROM incidents i
            JOIN events e ON e.id = i.source_event_id
            WHERE i.source_event_id = ?
        """.replace("?", str(int(last_event_id))))

        if not last_incident.empty:

            item = last_incident.iloc[0]

            st.subheader(f"Latest Incident #{int(item['id'])}")

            a, b, c = st.columns(3)
            a.metric("Risk Score", f"{item['risk_score']}/100")
            b.metric("Severity", item["severity"])
            c.metric("Account", item["username"])

            st.write("**Incident:**", item["activity"])
            st.write("**Summary:**", item["summary"])
            st.write("**Evidence:**", item["details"])

            st.info(
                "Open the Incidents tab to review agent findings, "
                "approve or reject the proposed action, and see "
                "the final execution record."
            )

    st.divider()

    st.subheader("Recent Simulated Incidents")

    simulated_incidents = get_incidents()

    if not simulated_incidents.empty:
        simulated_incidents = simulated_incidents[
            simulated_incidents["Source"] == "SIMULATED"
        ]

    if not simulated_incidents.empty:
        st.dataframe(
            simulated_incidents[
                [
                    "Incident_ID",
                    "Account",
                    "Activity",
                    "Risk",
                    "Severity",
                    "Status",
                    "Created"
                ]
            ].head(20),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No simulated incidents generated yet.")



# ==========================================
# 5. REPORTS
# ==========================================

with reports_tab:

    st.header("Security Reports")

    if not incidents.empty:

        st.metric("Total Incidents", len(incidents))

        st.download_button(
            "⬇️ Download Incident Report",
            incidents.to_csv(index=False),
            file_name="sentinelai_incidents.csv",
            mime="text/csv"
        )

    else:

        st.info("No incident reports available.")

    st.subheader("Security Event History")

    st.download_button(
        "⬇️ Download Event History",
        events.to_csv(index=False),
        file_name="sentinelai_events.csv",
        mime="text/csv"
    )


# ==========================================

# ==========================================
# 6. AI DATASET LAB
# ==========================================

with ai_tab:

    st.header("AI & ML Intelligence Lab")
    st.caption(
        "Explore security data, run machine-learning anomaly detection "
        "and generate downloadable analysis reports."
    )

    st.markdown("""
    <style>
    .lab-card {
        background: linear-gradient(135deg,#ffffff,#eff6ff);
        border: 1px solid #dbe5f1;
        border-top: 5px solid #2563eb;
        border-radius: 15px;
        padding: 20px;
        min-height: 155px;
        margin-bottom: 14px;
        box-shadow: 0 4px 12px rgba(15,23,42,.05);
    }
    .lab-card h3 {
        color: #172b4d;
        font-size: 18px;
        margin: 8px 0;
    }
    .lab-card p {
        color: #52627a;
        font-size: 13px;
        line-height: 1.5;
        margin-bottom: 0;
    }
    .lab-icon {font-size: 27px;}
    </style>
    """, unsafe_allow_html=True)

    feature_cols = st.columns(3)

    feature_cards = [
        (
            "📂", "Dataset Workspace",
            "Upload your own security CSV or use the existing synthetic dataset.",
            "#2563eb", "#eff6ff"
        ),
        (
            "🧠", "Anomaly Detection",
            "Run the SentinelAI machine-learning detection pipeline.",
            "#7c3aed", "#f5f3ff"
        ),
        (
            "📊", "Analysis Reports",
            "Review detected anomalies and export the analysis as CSV.",
            "#059669", "#ecfdf5"
        )
    ]

    for column, item in zip(feature_cols, feature_cards):
        icon, title, description, accent, background = item
        card = (
            f'<div class="lab-card" style="border-top-color:{accent};'
            f'background:linear-gradient(135deg,#ffffff,{background});">'
            f'<div class="lab-icon">{icon}</div>'
            f'<h3>{title}</h3>'
            f'<p>{description}</p></div>'
        )
        with column:
            st.markdown(card, unsafe_allow_html=True)

    st.divider()
    st.subheader("📁 Dataset Workspace")

    upload_col, info_col = st.columns([1.15, 0.85], gap="large")

    with upload_col:
        with st.container(border=True):
            st.markdown("### 📂 Upload Dataset")
            st.caption("Choose a security events CSV file.")
            uploaded_file = st.file_uploader(
                "Select CSV file",
                type=["csv"],
                key="dataset_upload"
            )

    if uploaded_file:
        data = pd.read_csv(uploaded_file)
        dataset_source = "UPLOADED CSV"
        source_color = "#059669"
    else:
        data_path = os.path.join(
            BASE_DIR, "data", "security_events.csv"
        )
        data = (
            pd.read_csv(data_path)
            if os.path.exists(data_path)
            else pd.DataFrame()
        )
        dataset_source = "BUILT-IN DATASET"
        source_color = "#2563eb"

    with info_col:
        with st.container(border=True):
            st.markdown("### 📊 Dataset Status")
            if not data.empty:
                st.markdown(
                    f'<div style="background:#eff6ff;border-radius:12px;'
                    f'padding:16px;border-left:5px solid {source_color};">'
                    f'<div style="font-size:14px;font-weight:800;'
                    f'color:{source_color};">{dataset_source}</div>'
                    f'<div style="font-size:32px;font-weight:850;'
                    f'color:#172b4d;margin-top:8px;">{len(data):,}</div>'
                    f'<div style="font-size:16px;color:#475569;">'
                    f'Dataset records loaded</div></div>',
                    unsafe_allow_html=True
                )
            else:
                st.warning("No dataset is currently available.")

    if not data.empty:

        metric1, metric2, metric3 = st.columns(3)

        metric1.metric("Total Records", f"{len(data):,}")
        metric2.metric("Features", len(data.columns))
        metric3.metric("Missing Values", int(data.isna().sum().sum()))

        with st.expander("Preview dataset", expanded=False):
            st.dataframe(
                data.head(10),
                use_container_width=True,
                hide_index=True
            )

        st.divider()
        st.subheader("🧠 Machine Learning Analysis")

        st.markdown(
            "Run the anomaly detection pipeline on the selected dataset."
        )

        run_col, description_col = st.columns([1, 2])

        with run_col:
            run_analysis = st.button(
                "▶ Run ML Security Analysis",
                type="primary",
                use_container_width=True
            )

        with description_col:
            st.markdown(
                """
                <div style="
                    background: linear-gradient(135deg, #eff6ff, #f5f3ff);
                    border: 1px solid #c7d2fe;
                    border-left: 5px solid #4f46e5;
                    border-radius: 12px;
                    padding: 18px;
                    min-height: 90px;
                ">
                    <div style="font-size: 17px; font-weight: 700; color: #1e3a8a;">
                        Safe Dataset Analysis
                    </div>
                    <div style="font-size: 15px; color: #334155; margin-top: 8px;">
                        The analysis runs through the existing SentinelAI
                        orchestrator. Uploading a dataset does not change
                        your live employee security database.
                    </div>
                </div>
                """,
                unsafe_allow_html=True
            )

        if run_analysis:
            with st.spinner("Running machine-learning anomaly detection..."):
                system = SentinelOrchestrator()
                results = system.run(data)
                st.session_state["dataset_results"] = results

        if "dataset_results" in st.session_state:

            results = st.session_state["dataset_results"]

            st.divider()
            st.subheader("📊 ML Detection Results")

            result_count = len(results)

            result_col1, result_col2 = st.columns(2)
            result_col1.metric("Detected Anomalies", f"{result_count:,}")
            result_col2.metric(
                "Analyzed Records",
                f"{len(data):,}"
            )

            st.markdown("#### Detection output")

            st.dataframe(
                results,
                use_container_width=True,
                hide_index=True
            )

            st.download_button(
                "⬇ Download ML Report",
                results.to_csv(index=False),
                file_name="sentinelai_ml_report.csv",
                mime="text/csv",
                use_container_width=True
            )

    else:
        st.warning("No dataset available. Upload a CSV to begin.")
