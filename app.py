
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


# ==========================================
# CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="SentinelAI SOC",
    page_icon="🛡️",
    layout="wide"
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "mobile_app", "sentinel.db")

st.title("🛡️ SentinelAI")
st.caption("AI-Powered Cybersecurity Operations Centre")

if st.button("🔄 Refresh Dashboard"):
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

if not os.path.exists(DB_PATH):

    st.error("Employee security database not found.")
    st.stop()

engine = LiveIncidentEngine()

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
# NAVIGATION
# ==========================================

overview_tab, modules_tab, incidents_tab, simulation_tab, reports_tab, ai_tab = st.tabs([
    "📊 Overview",
    "🛡️ Security Modules",
    "🚨 Incident Centre",
    "⚡ Simulation Lab",
    "📁 Reports",
    "🧠 AI Dataset Lab"
])


# ==========================================
# 1. OVERVIEW
# ==========================================

with overview_tab:

    st.header("Security Overview")

    total = len(incidents)

    critical = (
        int((incidents["Severity"] == "CRITICAL").sum())
        if total else 0
    )

    high = (
        int((incidents["Severity"] == "HIGH").sum())
        if total else 0
    )

    active_sessions = (
        int((sessions["Active"] == 1).sum())
        if not sessions.empty else 0
    )

    live_count = (
        int((incidents["Source"] == "LIVE").sum())
        if total else 0
    )

    simulated_count = (
        int((incidents["Source"] == "SIMULATED").sum())
        if total else 0
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Incidents", total)
    c2.metric("Critical Incidents", critical)
    c3.metric("High Risk Incidents", high)
    c4.metric("Active Sessions", active_sessions)

    st.divider()

    c1, c2 = st.columns(2)

    c1.metric("Live Incidents", live_count)
    c2.metric("Simulated Incidents", simulated_count)

    st.subheader("Incident Severity Distribution")

    if total:

        chart = incidents["Severity"].value_counts().reset_index()
        chart.columns = ["Severity", "Count"]

        fig = px.pie(
            chart,
            names="Severity",
            values="Count",
            hole=0.45
        )

        st.plotly_chart(fig, use_container_width=True)

    else:
        st.info("No security incidents recorded yet.")

    st.divider()

    st.subheader("Recent Security Events")

    st.dataframe(
        events.head(15),
        use_container_width=True,
        hide_index=True
    )

    st.subheader("Active Employee Sessions")

    st.dataframe(
        sessions,
        use_container_width=True,
        hide_index=True
    )


# ==========================================
# 2. SECURITY MODULES
# ==========================================

with modules_tab:

    st.header("Security Monitoring Modules")

    st.caption("Eight monitoring domains connected to the central SentinelAI platform.")

    for i in range(0, len(MODULES), 2):

        cols = st.columns(2)

        for j in range(2):

            name, status = MODULES[i + j]

            with cols[j]:

                st.markdown(f"### {i + j + 1}. {name}")

                if status == "LIVE":
                    st.success("LIVE MONITORING")
                else:
                    st.info("SIMULATION READY")

                st.caption(
                    "Events are processed through the central "
                    "incident engine."
                )

    st.warning(
        "Only Identity & Employee Security currently has a "
        "real application event source. Other modules require "
        "their respective telemetry integrations."
    )


# ==========================================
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

    st.header("⚡ SentinelAI Simulation Lab")

    st.write(
        "Generate controlled security scenarios and observe "
        "how SentinelAI detects, investigates and scores them."
    )

    st.warning(
        "Simulations generate test events only. They do not "
        "perform real attacks or modify external systems."
    )

    scenario = st.selectbox(
        "Choose a security scenario",
        list(SIMULATIONS.keys())
    )

    module, activity, risk, details = SIMULATIONS[scenario]

    st.markdown("### Scenario Details")

    st.write("**Security Module:**", module)
    st.write("**Scenario:**", scenario)
    st.write("**Event Type:**", activity)
    st.write("**Test Risk Input:**", risk)

    if st.button(
        "🚀 SIMULATE ATTACK",
        type="primary",
        use_container_width=True
    ):

        timestamp = datetime.now(timezone.utc).isoformat()

        with sqlite3.connect(DB_PATH) as conn:

            conn.execute("""
                INSERT INTO events (
                    username,
                    activity,
                    risk,
                    details,
                    timestamp,
                    status
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                "simulation_user",
                activity,
                risk,
                details,
                timestamp,
                "OPEN"
            ))

        processed = engine.process_events()

        st.success(
            f"Simulation completed. "
            f"{processed} event(s) processed."
        )

        st.rerun()

    st.divider()

    st.subheader("Simulation History")

    simulated = incidents[
        incidents["Source"] == "SIMULATED"
    ] if not incidents.empty else pd.DataFrame()

    if not simulated.empty:

        st.dataframe(
            simulated[
                [
                    "Incident_ID",
                    "Activity",
                    "Risk",
                    "Severity",
                    "Created"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No simulations have been executed yet.")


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
# 6. AI DATASET LAB
# ==========================================

with ai_tab:

    st.header("AI Detection Dataset Lab")

    st.caption(
        "Separate machine-learning experiment using the existing "
        "synthetic or uploaded CSV dataset."
    )

    uploaded_file = st.file_uploader(
        "Upload security event CSV",
        type=["csv"],
        key="dataset_upload"
    )

    if uploaded_file:

        data = pd.read_csv(uploaded_file)
        st.success("Uploaded dataset loaded.")

    else:

        data_path = os.path.join(
            BASE_DIR,
            "data",
            "security_events.csv"
        )

        data = (
            pd.read_csv(data_path)
            if os.path.exists(data_path)
            else pd.DataFrame()
        )

        st.info("Using the existing synthetic dataset.")

    if not data.empty:

        st.write("Dataset records:", len(data))
        st.dataframe(data.head(10), use_container_width=True)

        if st.button("Run ML Security Analysis"):

            with st.spinner("Running anomaly detection..."):

                system = SentinelOrchestrator()
                results = system.run(data)

                st.session_state["dataset_results"] = results

        if "dataset_results" in st.session_state:

            results = st.session_state["dataset_results"]

            st.subheader("ML Detection Results")

            st.metric("Detected Anomalies", len(results))

            st.dataframe(
                results,
                use_container_width=True,
                hide_index=True
            )

            st.download_button(
                "Download ML Report",
                results.to_csv(index=False),
                file_name="sentinelai_ml_report.csv",
                mime="text/csv"
            )

    else:

        st.warning("No dataset available.")
