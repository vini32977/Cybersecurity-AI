import streamlit as st


def apply_theme():
    """Apply the shared SentinelAI SOC visual system."""
    st.markdown(
        r"""
        <style>
        :root {
            color-scheme: light;
            --ink: #17243b;
            --muted: #64748b;
            --line: #e2e8f0;
            --surface: #ffffff;
            --canvas: #f4f7fb;
            --brand: #2563eb;
            --brand-dark: #1d4ed8;
        }

        html, body, [class*="css"], .stApp {
            font-family: "Segoe UI", Inter, Arial, sans-serif !important;
            color: var(--ink) !important;
        }
        .stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
            background: var(--canvas) !important;
        }
        [data-testid="stHeader"] { background: rgba(244,247,251,.92) !important; }
        .block-container {
            max-width: 1600px !important;
            padding: 2rem 2.4rem 4rem !important;
        }
        h1 { color:#14213d !important; font-size:2.15rem !important; font-weight:800 !important; letter-spacing:-.7px !important; }
        h2 { color:#172b4d !important; font-size:1.55rem !important; font-weight:760 !important; }
        h3 { color:#24364f !important; font-size:1.15rem !important; font-weight:730 !important; }
        p, li, label { color:#334155; line-height:1.58; }
        [data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] p {
            color:var(--muted) !important; font-size:.88rem !important;
        }

        .sentinel-hero {
            background:linear-gradient(115deg,#101f38 0%,#173c68 58%,#155e75 100%);
            border:1px solid #24496f; border-radius:22px; padding:30px 34px;
            margin:8px 0 26px; box-shadow:0 16px 36px rgba(15,35,65,.16);
        }
        .sentinel-hero h1 { color:#fff !important; font-size:2.35rem !important; margin:0 0 8px !important; }
        .sentinel-hero p { color:#dbeafe !important; font-size:1rem !important; margin:0; }

        [data-testid="stMetric"] {
            background:#fff !important; border:1px solid var(--line) !important;
            border-radius:16px !important; padding:17px 19px !important;
            box-shadow:0 4px 14px rgba(15,23,42,.035) !important;
        }
        [data-testid="stMetricLabel"], [data-testid="stMetricLabel"] p {
            color:#64748b !important; font-size:.85rem !important; font-weight:650 !important;
        }
        [data-testid="stMetricValue"] { color:#14213d !important; font-size:1.9rem !important; font-weight:820 !important; }

        .stButton > button, .stDownloadButton > button, [data-testid="stFormSubmitButton"] button {
            min-height:44px !important; border-radius:10px !important; padding:9px 17px !important;
            border:1px solid #cbd5e1 !important; background:#fff !important; color:#24364b !important;
            font-weight:700 !important; box-shadow:none !important; transition:all .16s ease !important;
        }
        .stButton > button:hover, .stDownloadButton > button:hover {
            border-color:#3b82f6 !important; color:#1d4ed8 !important; background:#eff6ff !important;
        }
        .stButton > button[kind="primary"], [data-testid="stFormSubmitButton"] button[kind="primary"] {
            background:linear-gradient(135deg,#2563eb,#1d4ed8) !important;
            color:#fff !important; border-color:#2563eb !important;
        }
        .stButton > button:disabled { opacity:.48 !important; }

        [data-testid="stTextInput"] input, [data-testid="stTextArea"] textarea,
        [data-testid="stNumberInput"] input, [data-testid="stDateInput"] input,
        [data-testid="stTimeInput"] input {
            background:#fff !important; color:#17243b !important;
            border:1px solid #cbd5e1 !important; border-radius:10px !important;
        }
        [data-baseweb="select"] > div {
            background:#fff !important; border-color:#cbd5e1 !important;
            border-radius:10px !important; color:#17243b !important;
        }
        [data-baseweb="select"] * { color:#17243b !important; }
        [data-baseweb="popover"], [data-baseweb="menu"], [role="listbox"],
        [data-testid="stPopover"], [data-testid="stDialog"], [role="dialog"] {
            background:#fff !important; color:#17243b !important;
            border:1px solid #dbe3ee !important; border-radius:12px !important;
            box-shadow:0 18px 48px rgba(15,23,42,.18) !important;
        }
        [role="option"], [data-baseweb="menu"] li {
            color:#24364b !important; background:#fff !important;
        }
        [role="option"]:hover, [data-baseweb="menu"] li:hover {
            background:#eff6ff !important; color:#1d4ed8 !important;
        }

        [data-testid="stFileUploader"] {
            background:#fff !important; border:1px solid #dbe3ee !important;
            border-radius:15px !important; padding:14px !important;
        }
        [data-testid="stFileUploaderDropzone"] {
            background:#f7faff !important; border:1.5px dashed #93a9c7 !important;
            border-radius:12px !important;
        }
        [data-testid="stFileUploaderDropzone"] * { color:#334155 !important; }
        [data-testid="stFileUploader"] button {
            border-radius:8px !important; border:1px solid #b8c8dc !important;
            color:#1d4ed8 !important; background:#fff !important;
        }

        .stTabs [data-baseweb="tab-list"] {
            background:#fff !important; border:1px solid var(--line) !important;
            border-radius:13px !important; padding:6px !important; gap:5px !important;
        }
        .stTabs [data-baseweb="tab"] {
            color:#64748b !important; border-radius:9px !important;
            padding:11px 16px !important; font-weight:700 !important;
        }
        .stTabs [aria-selected="true"] {
            background:#eaf1ff !important; color:#1d4ed8 !important;
        }
        .stTabs [data-baseweb="tab-highlight"] { background:#2563eb !important; }

        [data-testid="stExpander"] {
            background:#fff !important; border:1px solid var(--line) !important;
            border-radius:13px !important; overflow:hidden !important;
        }
        [data-testid="stExpander"] summary {
            background:#f8fafc !important; color:#24364b !important;
            padding:13px 16px !important; font-weight:700 !important;
        }
        [data-testid="stExpander"] summary:hover { background:#eff6ff !important; }
        [data-testid="stExpander"] [data-testid="stExpanderDetails"] {
            background:#fff !important; color:#334155 !important;
        }

        [data-testid="stAlert"] {
            border-radius:12px !important; border:1px solid #dbe3ee !important;
            padding:13px 16px !important;
        }
        [data-testid="stAlert"] p, [data-testid="stAlert"] span {
            color:#24364b !important; opacity:1 !important;
        }
        [data-testid="stDataFrame"], [data-testid="stTable"] {
            background:#fff !important; border:1px solid var(--line) !important;
            border-radius:13px !important; overflow:hidden !important;
        }
        [data-testid="stPlotlyChart"] {
            background:#fff !important; border:1px solid var(--line) !important;
            border-radius:15px !important; padding:9px !important;
        }
        [data-testid="stVerticalBlockBorderWrapper"] {
            background:#fff !important; border:1px solid var(--line) !important;
            border-radius:15px !important;
        }
        hr { border-color:#e2e8f0 !important; margin:23px 0 !important; }
        #MainMenu, footer { visibility:hidden; }

        .module-grid-card {
            min-height:224px; border-radius:18px; padding:21px;
            margin:0 0 17px; color:#fff; position:relative; overflow:hidden;
            border:1px solid rgba(255,255,255,.17);
            box-shadow:0 12px 25px rgba(15,23,42,.15);
        }
        .module-grid-card:after {
            content:""; position:absolute; width:150px; height:150px; right:-55px; bottom:-65px;
            border-radius:50%; background:rgba(255,255,255,.08);
        }
        .module-grid-card, .module-grid-card * { color:#fff !important; }
        .module-grid-card .module-top {
            display:flex; justify-content:space-between; align-items:center; gap:10px;
        }
        .module-grid-card .module-icon { font-size:29px; line-height:1; }
        .module-grid-card .module-status {
            font-size:10px; font-weight:850; letter-spacing:.7px;
            padding:6px 9px; border-radius:30px; background:rgba(255,255,255,.16);
            border:1px solid rgba(255,255,255,.24);
        }
        .module-grid-card .module-name {
            font-size:17px; font-weight:800; line-height:1.35; margin-top:18px;
        }
        .module-grid-card .module-description {
            color:rgba(255,255,255,.83) !important; font-size:12px;
            line-height:1.55; margin-top:7px; min-height:38px;
        }
        .module-grid-card .module-count {
            font-size:29px; font-weight:850; margin-top:13px;
        }
        .module-grid-card .module-count small {
            font-size:11px; font-weight:650; color:rgba(255,255,255,.8) !important;
        }

        @media (max-width: 900px) {
            .block-container { padding:1rem .85rem 2rem !important; }
            .sentinel-hero { padding:22px 20px; }
            .sentinel-hero h1 { font-size:1.8rem !important; }
            .stTabs [data-baseweb="tab"] { padding:9px 10px !important; font-size:.8rem !important; }
        }
        </style>
        """,
        unsafe_allow_html=True
    )
