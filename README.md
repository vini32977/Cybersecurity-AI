# SentinelAI

SentinelAI is a Windows-friendly cybersecurity operations centre prototype. It combines an employee login portal, a Streamlit SOC dashboard, rule-based multi-agent incident investigation, approval-gated response actions, and a synthetic-data machine-learning lab.

> **Project status:** Final-year project prototype. The Identity & Employee Security workflow is connected to the local employee portal and SQLite event database. The other security areas use isolated simulations. This is not a production security product and does not connect to real enterprise financial, cloud, endpoint, or network controls.

## What is included

- **Employee portal (Flask):** employee registration, login, session tracking, device recognition, and security event logging.
- **SOC dashboard (Streamlit):** security overview, protection areas, incident centre, practice simulations, reports, and AI/ML dataset lab.
- **Agent workflow:** detection, investigation, risk assessment, local threat-indicator lookup, explanation, and response proposal.
- **Approval workflow:** response proposals wait for operator approval. Simulated actions only write simulation/audit results to the local database. They do not change real devices, accounts, APIs, cloud resources, or network settings.
- **Machine-learning lab:** Isolation Forest analysis of the included synthetic CSV dataset.
- **Local storage:** SQLite database created automatically on the laptop.

## System requirements

- Windows 10 or Windows 11, 64-bit
- Python 3.12 recommended (Python 3.13/3.14 may also work when compatible package wheels are available)
- Git for cloning the repository
- Internet connection for the first dependency installation
- A modern browser
- Optional: Android phone on the same private Wi-Fi/hotspot for employee-portal testing

Use a supported 64-bit Python installation. Do not copy the development PC's `venv`, `.venv`, or `sentinel.db` to the laptop.

## Laptop installation (PowerShell)

### 1. Install Python and Git

Install Python 3.12 or newer from [python.org](https://www.python.org/downloads/windows/) and Git from [git-scm.com](https://git-scm.com/download/win).

During Python installation, enable the Python launcher (`py`). Close and reopen PowerShell after installation.

Verify:

```powershell
py --version
git --version
```

### 2. Clone the project

Choose a folder where you want the project, then run:

```powershell
cd $HOME\Documents
git clone https://github.com/vini32977/Cybersecurity-AI.git SentinelAI
cd .\SentinelAI
```

### 3. Run the one-time setup script

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\setup_windows.ps1
```

The script:
1. Selects an installed Python version (preferring 3.12, then 3.13, then 3.14).
2. Creates a project-local `.venv`.
3. Upgrades pip and installs the dependencies from `requirements.txt`.
4. Creates the SQLite schema and applies the supported event-table migration.

You do not need to activate the virtual environment manually. The launch commands below use its Python executable directly.

If the script reports that Python is missing, install Python and reopen PowerShell. If dependency installation fails, keep the complete error output; do not randomly install or downgrade packages.

## Start SentinelAI

Run the two applications in **two separate PowerShell windows**. Keep both windows open while using the project.

### Terminal 1: Employee portal

```powershell
cd $HOME\Documents\SentinelAI
.\.venv\Scripts\python.exe -m mobile_app.app
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000), then register an employee account and log in.

### Terminal 2: SOC dashboard

```powershell
cd $HOME\Documents\SentinelAI
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

Open [http://localhost:8501](http://localhost:8501).

**Launch order does not matter.** Both applications initialize the same local SQLite schema if it does not exist yet.

## Optional: open the employee portal on your phone

1. Connect the phone and laptop to the same private Wi-Fi network or hotspot.
2. On the laptop, run `ipconfig` and find the active adapter's IPv4 address.
3. On the phone, open `http://LAPTOP-IP:5000`, replacing `LAPTOP-IP` with that IPv4 address.
4. If Windows Firewall asks, allow Python on **Private networks only**.

The Flask app listens on the local network so a phone can reach it. Do not expose port 5000 to the public internet or configure router port forwarding. The SOC dashboard is bound to localhost by default.

## Database and project data

- Default database: `mobile_app/sentinel.db`
- The database is created automatically on first launch.
- The database is intentionally excluded from Git. Each computer gets its own local users, sessions, events, incidents, approvals, and audit history.
- The shared database location can be overridden with the `SENTINELAI_DB_PATH` environment variable.
- The included `data/security_events.csv` is a synthetic dataset for the ML lab. It is not live company telemetry.
- Existing databases are not deleted by setup. The initializer creates missing tables and adds the `events.session_id` column when needed.

To back up a local database, stop both applications and copy `mobile_app\sentinel.db` to a safe location. Never commit that file.

## Configuration and security

- Streamlit's light theme is stored in `.streamlit/config.toml`.
- Flask generates a temporary random secret key if `SECRET_KEY` is not configured. Set a private environment variable for a stable key if you need sessions to survive application restarts.
- Flask debug mode is disabled by default. Set `FLASK_DEBUG=1` only when actively debugging locally.
- Do not use real employee credentials, production logs, customer data, or confidential company information.
- This prototype uses SQLite and Flask's development server. It has not been hardened for production deployment.
- Never expose the Flask or Streamlit development servers directly to the public internet.

## Troubleshooting

### Python launcher not found

Install Python from python.org, enable the Python launcher, reopen PowerShell, and run `py --version`.

### Virtual environment or packages are missing

From the repository root:

```powershell
.\setup_windows.ps1
```

### Database or table not found

Stop both apps and run:

```powershell
.\.venv\Scripts\python.exe -m core.database
```

Then start the employee portal and dashboard again. This creates missing tables and does not delete the database.

### Port 5000 or 8501 is already in use

Close the other process using that port, or change the port in the relevant launch command. For Streamlit, replace `8501` with another free port. For Flask, set the `PORT` environment variable before launch.

### Streamlit theme/configuration error

Make sure `.streamlit/config.toml` exists in the repository root and is saved as UTF-8 text. Do not add quotes around the TOML section header `[theme]`.

### Phone cannot open the employee portal

Confirm both devices are on the same private network, use the laptop's current IPv4 address, and allow Python through Windows Firewall on Private networks only.

## Project structure

```text
SentinelAI/
├── .streamlit/
│   └── config.toml
├── agents/
├── core/
│   ├── database.py
│   ├── event_generator.py
│   └── ...
├── data/
│   └── security_events.csv
├── mobile_app/
│   └── app.py
├── reports/
├── app.py
├── requirements.txt
└── setup_windows.ps1
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
