
import os
import time
import sqlite3
from collections import defaultdict
from datetime import datetime, timezone

import psutil

from core.live_incident_engine import LiveIncidentEngine


# ---------------- CONFIGURATION ----------------

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "mobile_app", "sentinel.db")

SCAN_INTERVAL = 10
ALERT_COOLDOWN = 300

last_alert = {}
incident_engine = LiveIncidentEngine()


# ---------------- DATABASE ----------------

def save_event(activity, risk, details):

    conn = sqlite3.connect(DB_PATH)

    conn.execute("""
        INSERT INTO events
        (username, activity, risk, details, timestamp, status)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        "system_monitor",
        activity,
        risk,
        details,
        datetime.now(timezone.utc).isoformat(),
        "OPEN"
    ))

    conn.commit()
    conn.close()

    # Immediately process the event through the AI agents
    incident_engine.process_events()


def create_alert(key, activity, risk, details):

    current_time = time.time()

    previous = last_alert.get(key, 0)

    if current_time - previous < ALERT_COOLDOWN:
        return

    save_event(activity, risk, details)

    last_alert[key] = current_time

    print("\n[SECURITY ALERT]")
    print("Activity:", activity)
    print("Risk:", risk)
    print("Evidence:", details)


# ---------------- PROCESS MONITOR ----------------

def inspect_processes():

    suspicious_indicators = {
        "powershell": [
            "-encodedcommand",
            "-enc ",
            "-windowstyle hidden",
            "-executionpolicy bypass"
        ],
        "certutil": [
            "-urlcache",
            "-decode"
        ],
        "mshta": [
            "http://",
            "https://"
        ],
        "bitsadmin": [
            "/transfer"
        ],
        "rundll32": [
            "javascript:",
            "http://",
            "https://"
        ]
    }

    for process in psutil.process_iter(
        ["pid", "name", "cmdline"]
    ):

        try:
            name = (process.info["name"] or "").lower()

            command = " ".join(
                process.info["cmdline"] or []
            ).lower()

            matched = []

            for program, indicators in suspicious_indicators.items():

                if program not in name:
                    continue

                matched = [
                    indicator
                    for indicator in indicators
                    if indicator in command
                ]

                if matched:
                    break

            if matched:

                pid = process.info["pid"]

                details = (
                    f"LIVE | Suspicious process command pattern. "
                    f"Process: {name}. PID: {pid}. "
                    f"Indicators: {', '.join(matched)}"
                )

                create_alert(
                    f"PROCESS_{pid}",
                    "SUSPICIOUS_PROCESS",
                    80,
                    details
                )

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            continue


# ---------------- NETWORK MONITOR ----------------

def inspect_network():

    connections = psutil.net_connections(kind="inet")

    remote_counts = defaultdict(int)
    process_connections = defaultdict(list)
    scan_connections = defaultdict(set)

    for connection in connections:

        if not connection.raddr:
            continue

        remote_ip = connection.raddr.ip
        remote_port = connection.raddr.port

        if remote_ip in ("127.0.0.1", "::1"):
            continue

        if connection.status == psutil.CONN_ESTABLISHED:

            remote_counts[remote_ip] += 1

            if connection.pid:
                process_connections[connection.pid].append(
                    (remote_ip, remote_port)
                )

        elif connection.status == psutil.CONN_SYN_SENT:

            if connection.pid:
                scan_connections[connection.pid].add(
                    (remote_ip, remote_port)
                )

    print(
        "Established remote connections:",
        sum(remote_counts.values())
    )

    # Detect unusually high connection concentration
    for remote_ip, count in remote_counts.items():

        if count >= 25:

            risk = 80 if count >= 60 else 65

            create_alert(
                f"REMOTE_{remote_ip}",
                "NETWORK_CONNECTION_SPIKE",
                risk,
                (
                    f"LIVE | High connection concentration. "
                    f"Remote IP: {remote_ip}. "
                    f"Connections: {count}"
                )
            )

    # Detect processes connecting to many remote destinations
    for pid, destinations in process_connections.items():

        unique_ips = {ip for ip, port in destinations}

        if len(unique_ips) >= 20:

            try:
                name = psutil.Process(pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                name = "Unknown"

            create_alert(
                f"MANY_DESTINATIONS_{pid}",
                "UNUSUAL_OUTBOUND_CONNECTIONS",
                75,
                (
                    f"LIVE | Process has connections to many destinations. "
                    f"Process: {name}. PID: {pid}. "
                    f"Unique remote IPs: {len(unique_ips)}"
                )
            )

    # Detect unusually broad outbound connection attempts
    for pid, destinations in scan_connections.items():

        if len(destinations) >= 15:

            try:
                name = psutil.Process(pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                name = "Unknown"

            create_alert(
                f"OUTBOUND_SCAN_{pid}",
                "OUTBOUND_CONNECTION_SWEEP",
                85,
                (
                    f"LIVE | Multiple outbound connection attempts. "
                    f"Process: {name}. PID: {pid}. "
                    f"Unique destinations: {len(destinations)}"
                )
            )


# ---------------- MAIN MONITOR ----------------

def main():

    print("\n======================================")
    print(" SENTINELAI LIVE SECURITY MONITOR")
    print("======================================")
    print("Network monitoring: ACTIVE")
    print("Process monitoring: ACTIVE")
    print("Outbound analysis: ACTIVE")
    print("AI incident processing: ACTIVE")
    print("Scan interval:", SCAN_INTERVAL, "seconds")
    print("Press CTRL+C to stop.\n")

    while True:

        try:

            print(
                f"\n[{datetime.now().strftime('%H:%M:%S')}] "
                "Starting security scan..."
            )

            inspect_processes()
            inspect_network()

            print("Scan completed.")

            time.sleep(SCAN_INTERVAL)

        except KeyboardInterrupt:

            print("\nSentinelAI monitoring stopped.")
            break

        except Exception as error:

            print("Monitoring error:", error)
            time.sleep(SCAN_INTERVAL)


if __name__ == "__main__":
    main()
