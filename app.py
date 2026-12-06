
import streamlit as st
import pandas as pd
import plotly.express as px

from core.orchestrator import SentinelOrchestrator
import os
import sqlite3
import pandas as pd
import streamlit as st

# Shared employee application database
DB_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "mobile_app",
    "sentinel.db"
)

st.header("🛡️ SentinelAI Employee Monitoring")

if st.button("Refresh Monitoring Data"):
    st.rerun()

if os.path.exists(DB_PATH):

    db = sqlite3.connect(DB_PATH)

    st.subheader("Active Employee Sessions")

    sessions = pd.read_sql_query("""
        SELECT
            users.username AS Employee,
            sessions.login_time AS Login_Time,
            sessions.user_agent AS Device,
            sessions.active AS Active
        FROM sessions
        JOIN users ON users.id = sessions.user_id
        ORDER BY sessions.login_time DESC
    """, db)

    st.dataframe(sessions, use_container_width=True)

    st.subheader("Security Events")

    events = pd.read_sql_query("""
        SELECT
            username AS Employee,
            activity AS Activity,
            risk AS Risk,
            details AS Details,
            timestamp AS Time,
            status AS Status
        FROM events
        ORDER BY id DESC
        LIMIT 100
    """, db)

    st.dataframe(events, use_container_width=True)

    st.subheader("Threat Overview")

    if not events.empty:
        col1, col2, col3 = st.columns(3)

        col1.metric("Total Events", len(events))
        col2.metric(
            "High Risk Events",
            int((events["Risk"] >= 70).sum())
        )
        col3.metric(
            "Employees",
            events["Employee"].nunique()
        )

    db.close()

else:
    st.warning("Employee database not found.")

st.set_page_config(
    page_title="SentinelAI",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SentinelAI")
st.caption("Multi-Agent Cybersecurity Threat Detection & Investigation")

st.warning(
    "DEMO MODE: Using synthetic security events. "
    "No live network is being monitored."
)

# -------------------------
# DATA INGESTION
# -------------------------

st.sidebar.header("Security Data")

uploaded_file = st.sidebar.file_uploader(
    "Upload security events CSV",
    type=["csv"]
)

if uploaded_file:
    data = pd.read_csv(uploaded_file)
    source = "Uploaded CSV"
else:
    data = pd.read_csv("data/security_events.csv")
    source = "Synthetic Demo Dataset"

st.sidebar.success(source)
st.sidebar.write(f"Records loaded: {len(data)}")

# -------------------------
# RUN ANALYSIS
# -------------------------

st.header("Threat Detection")

if st.button("Run Security Analysis", type="primary"):

    with st.spinner("Agents are investigating security events..."):

        system = SentinelOrchestrator()
        results = system.run(data)

        st.session_state["results"] = results

    st.success("Investigation completed!")

# -------------------------
# DISPLAY DASHBOARD
# -------------------------

if "results" not in st.session_state:
    st.info("Run security analysis to view detected threats.")
    st.stop()

results = st.session_state["results"]

total = len(results)
critical = len(results[results["severity"] == "CRITICAL"])
high = len(results[results["severity"] == "HIGH"])
medium = len(results[results["severity"] == "MEDIUM"])
low = len(results[results["severity"] == "LOW"])

st.divider()
st.header("Security Overview")

c1, c2, c3, c4 = st.columns(4)

c1.metric("Events Analyzed", len(data))
c2.metric("Threats Detected", total)
c3.metric("Critical Threats", critical)
c4.metric("High Threats", high)

# -------------------------
# SEVERITY CHART
# -------------------------

st.divider()
st.subheader("Threat Distribution")

severity_data = (
    results["severity"]
    .value_counts()
    .rename_axis("Severity")
    .reset_index(name="Count")
)

fig = px.pie(
    severity_data,
    names="Severity",
    values="Count",
    hole=0.45
)

st.plotly_chart(fig, use_container_width=True)

# -------------------------
# INCIDENT TABLE
# -------------------------

st.divider()
st.subheader("Detected Incidents")

display_data = results.copy()
display_data.insert(
    0,
    "Incident ID",
    ["INC-" + str(i + 1).zfill(4) for i in range(total)]
)

display_data = display_data.rename(columns={
    "failed_logins": "Failed Logins",
    "login_hour": "Login Hour",
    "unique_ips": "Unique IPs",
    "bytes_sent": "Bytes Sent",
    "connections": "Connections",
    "risk_score": "Risk Score",
    "severity": "Severity",
    "findings": "Investigation Evidence"
})

st.dataframe(
    display_data[
        [
            "Incident ID",
            "Severity",
            "Risk Score",
            "Failed Logins",
            "Login Hour",
            "Unique IPs"
        ]
    ],
    use_container_width=True,
    hide_index=True
)


# -------------------------
# INCIDENT INVESTIGATION
# -------------------------

st.divider()
st.header("Incident Investigation")

# Generate unique incident IDs
incident_ids = [
    f"INC-{i + 1:04d}"
    for i in range(len(results))
]

# Select an incident
selected_id = st.selectbox(
    "Choose an incident to investigate",
    options=incident_ids,
    index=0,
    key="incident_selector"
)

# Get selected incident
selected_position = int(selected_id.split("-")[1]) - 1

incident = results.iloc[selected_position]

severity = incident["severity"]
risk = incident["risk_score"]

st.subheader(selected_id)

st.write(
    f"**Severity:** {severity} | "
    f"**Risk Score:** {risk}/100"
)
st.write(
    f"**Severity:** {severity} | "
    f"**Risk Score:** {risk}/100"
)

# SentinelAI Investigation Report
st.subheader("🤖 SentinelAI Investigation Report")

st.write("**Incident Summary**")
st.write(incident["incident_summary"])

st.write("**Risk Assessment**")
st.write(incident["risk_assessment"])

st.write("**Recommended Actions**")

recommendations = incident["recommendations"].split(" | ")

for i, recommendation in enumerate(recommendations, 1):
    st.write(f"{i}. {recommendation}")

st.info(f"Status: {incident['status']}")

# Plain-English explanation
st.markdown("### What happened?")

st.write(
    "SentinelAI identified unusual security activity "
    "that requires analyst attention."
)

# Investigation evidence
st.markdown("### Why was this flagged?")

findings = incident["findings"].split("; ")

for finding in findings:
    st.write("🔎", finding)

# Event details
st.markdown("### Event details")

a, b, c = st.columns(3)

a.metric("Failed Logins", int(incident["failed_logins"]))
b.metric("Unique IPs", int(incident["unique_ips"]))
c.metric("Connections", int(incident["connections"]))

st.write(
    f"Login activity occurred around "
    f"{int(incident['login_hour']):02d}:00."
)

st.write(
    f"Approximately {incident['bytes_sent']:,.0f} bytes "
    "of data were sent."
)

# Analyst recommendations
st.markdown("### Recommended analyst actions")

st.write("1. Review the affected account and authentication logs.")
st.write("2. Verify whether the login activity was authorized.")
st.write("3. Examine the involved IP addresses.")
st.write("4. Review outbound network traffic.")
st.write("5. Escalate if suspicious activity is confirmed.")

st.warning(
    "Recommendations only. No automatic blocking is performed."
)

# Plain-English explanation
st.markdown("### What happened?")

st.write(
    "SentinelAI identified unusual security activity "
    "that requires analyst attention."
)

st.markdown("### Why was this flagged?")

findings = incident["findings"].split("; ")

for finding in findings:
    st.write("🔎", finding)

st.markdown("### Event details")

a, b, c = st.columns(3)

a.metric("Failed Logins", int(incident["failed_logins"]))
b.metric("Unique IPs", int(incident["unique_ips"]))
c.metric("Connections", int(incident["connections"]))

st.write(
    f"Login activity occurred around "
    f"{int(incident['login_hour']):02d}:00."
)

st.write(
    f"Approximately {incident['bytes_sent']:,.0f} bytes "
    "of data were sent."
)

# Recommendations
st.markdown("### Recommended analyst actions")

st.write("1. Review the affected account and authentication logs.")
st.write("2. Verify whether the login activity was authorized.")
st.write("3. Examine the involved IP addresses.")
st.write("4. Review outbound network traffic.")
st.write("5. Escalate the incident if suspicious activity is confirmed.")

st.warning(
    "These are recommendations only. SentinelAI does not "
    "automatically block accounts or network traffic."
)

# -------------------------
# EXPORT
# -------------------------

st.divider()

st.download_button(
    "Download Investigation Report",
    results.to_csv(index=False),
    file_name="sentinelai_report.csv",
    mime="text/csv"
)
