# SentinelAI

SentinelAI is a developing employee identity and cybersecurity monitoring project. It combines an employee-facing login portal with an administrator monitoring dashboard and an evolving threat-detection/AI investigation layer.

> **Project status:** Early prototype / active development. Employee registration, login, session tracking, event logging, and the shared SQLite database are currently implemented. Live AI-agent investigation and several response workflows are still under development.

## Current architecture

```text
Employee Portal (Flask)
        |
        | login, session and activity events
        v
Shared SQLite Database
        |
        v
SentinelAI Admin Dashboard (Streamlit)
        |
        v
Threat analysis and AI investigation agents (integration in progress)
```

### Main components

- `mobile_app/` - employee-facing Flask web app / installable PWA.
- `core/` - event processing and detection logic.
- `agents/` - risk, investigation and explanation agent modules.
- `data/` - project datasets.
- `reports/` - generated investigation outputs.
- `app.py` - Streamlit administrator dashboard.
- `mobile_app/sentinel.db` - local SQLite database created/used by the employee portal.

The employee portal is intended for employee self-service only. Monitoring, risk analysis and administrative response belong in the Streamlit administrator dashboard.

## Requirements

- Windows 10/11 (the commands below use PowerShell)
- Python 3.10 or newer
- Git
- A modern browser
- Optional: Android phone on the same local network for mobile testing

## Installation

### 1. Clone the repository

```powershell
git clone https://github.com/YOUR-USERNAME/SentinelAI.git
cd SentinelAI
```

### 2. Create and activate a virtual environment

```powershell
py -m venv venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1
```

If PowerShell activation is blocked, use Command Prompt:

```cmd
venv\Scripts\activate.bat
```

### 3. Install dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Run SentinelAI

Run the employee portal and administrator dashboard in two separate terminals.

### Terminal 1: Employee portal

```powershell
cd mobile_app
python app.py
```

The Flask development server is configured for local-network testing. Open `http://127.0.0.1:5000` on the same computer.

To test from a phone on the same network, use the computer's local IPv4 address, for example:

```text
http://192.168.x.x:5000
```

Replace the example address with the IPv4 address shown by `ipconfig`. The address can change when switching Wi-Fi, hotspot or tethering networks.

### Terminal 2: Admin dashboard

From the repository root:

```powershell
python -m streamlit run app.py
```

Open the local URL printed by Streamlit, normally `http://localhost:8501`.

## Mobile installation

The employee portal is being prepared as a Progressive Web App (PWA). For browser installation, it must be served from a secure context (normally HTTPS, or localhost). Plain HTTP over a local network may let you test the site but usually will not enable PWA installation.

For local HTTPS development, use a trusted development certificate. Do not publish private keys or local certificate authority keys.

## Important security notes

- This is a development prototype, not a production-ready identity or security product.
- Do not use real employee passwords or sensitive company data during testing.
- Set a strong, private `SECRET_KEY` through an environment variable before any shared deployment.
- Do not commit `sentinel.db`, virtual environments, `.env` files, passwords, tokens, private keys or certificates.
- The Flask development server is for testing, not production deployment.
- SQLite is currently used for local development. A production deployment would need a hardened deployment setup, backups, access controls and a production database strategy.

## Current limitations / work in progress

- AI agents are not yet fully connected to the live employee login-event pipeline.
- Detection and risk scoring need further validation against realistic test cases.
- Employee verification and administrator response workflows are incomplete.
- HTTPS/PWA installation and end-to-end security testing remain to be completed.
- The README and dependency list will be updated as the project evolves.

## License

No license has been selected yet. Until one is added, assume all rights are reserved.
