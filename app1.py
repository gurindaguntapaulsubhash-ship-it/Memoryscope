import streamlit as st
import pandas as pd
import psutil
from pathlib import Path
from system_monitor import get_system_snapshot

# ---------------------------------------------------------------------
# MEMORYSCOPE | Project dashboard
# ---------------------------------------------------------------------
BASE = Path(__file__).resolve().parent

PROJECT_TITLE = (
    "Fileless Malware Detection in Memory via Explainable AI for Malware "
    "Classification Interpretability, Applied to Windows Enterprise "
    "Endpoint Protection Systems"
)

st.set_page_config(
    page_title="MEMORYSCOPE | Fileless Malware Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="auto",
)


# ---------------------------------------------------------------------
# LOCAL AUTHENTICATION + OPERATING SYSTEM GATE
# ---------------------------------------------------------------------
# Passwords are stored as PBKDF2 hashes in auth_users.json, never plaintext.
# This is a local project-demo access gate, not production-grade identity
# management or a substitute for HTTPS / enterprise SSO.
import hashlib
import hmac
import json
import secrets

AUTH_FILE = BASE / "auth_users.json"
PBKDF2_ROUNDS = 310_000


def _password_hash(password: str, salt_hex: str | None = None):
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS
    )
    return salt.hex(), digest.hex()


def _load_users():
    if not AUTH_FILE.exists():
        return {}
    try:
        data = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_users(users):
    AUTH_FILE.write_text(
        json.dumps(users, indent=2), encoding="utf-8"
    )


def _verify_password(password, record):
    salt_hex = record.get("salt", "")
    expected = record.get("hash", "")
    try:
        _, actual = _password_hash(password, salt_hex)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


if "memoryscope_user" not in st.session_state:
    st.session_state.memoryscope_user = None
if "memoryscope_os" not in st.session_state:
    st.session_state.memoryscope_os = None

users = _load_users()

# First launch: create the local administrator account.
if not users:
    st.markdown(
        """
        <div class="hero">
          <div class="hero-title">MEMORYSCOPE</div>
          <div class="hero-subtitle">Initial administrator setup</div>
          <p class="hero-description">Create the first local administrator account.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    with st.form("memoryscope_initial_admin"):
        st.subheader("Create administrator credentials")
        new_username = st.text_input("Administrator username")
        new_password = st.text_input("Password", type="password")
        confirm_password = st.text_input("Confirm password", type="password")
        create_admin = st.form_submit_button("Create administrator", type="primary")
    if create_admin:
        username = new_username.strip()
        if len(username) < 3:
            st.error("Username must contain at least 3 characters.")
        elif len(new_password) < 10:
            st.error("Use a password with at least 10 characters.")
        elif new_password != confirm_password:
            st.error("The passwords do not match.")
        else:
            salt, digest = _password_hash(new_password)
            _save_users({
                username: {
                    "salt": salt,
                    "hash": digest,
                    "role": "admin"
                }
            })
            st.success("Administrator created. Sign in with the credentials you just created.")
            st.rerun()
    st.stop()

# Login screen.
if st.session_state.memoryscope_user is None:
    st.markdown(
        """
        <div class="hero">
          <div class="hero-title">MEMORYSCOPE</div>
          <div class="hero-subtitle">Secure endpoint monitoring workspace</div>
          <p class="hero-description">Authorised access only</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    with st.form("memoryscope_login"):
        st.subheader("Sign in")
        login_username = st.text_input("Username")
        login_password = st.text_input("Password", type="password")
        login_clicked = st.form_submit_button("Sign in", type="primary", use_container_width=True)
    if login_clicked:
        record = _load_users().get(login_username.strip())
        if record and _verify_password(login_password, record):
            st.session_state.memoryscope_user = login_username.strip()
            st.session_state.memoryscope_role = record.get("role", "analyst")
            st.session_state.memoryscope_os = None
            st.rerun()
        else:
            st.error("Invalid username or password.")
    st.stop()

# Platform selection after successful authentication.
if st.session_state.memoryscope_os is None:
    st.markdown(
        """
        <div class="hero">
          <div class="hero-title">MEMORYSCOPE</div>
          <div class="hero-subtitle">Select your operating system</div>
          <p class="hero-description">Choose a platform to continue to the workspace.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.caption(f"Signed in as **{st.session_state.memoryscope_user}**")
    platform_choice = st.radio(
        "Choose how you want to use MemoryScope",
        ["Windows — live endpoint monitoring + findings", "Android — view findings only"],
        index=0,
    )
    if platform_choice.startswith("Windows"):
        if st.button("Continue to Windows workspace", type="primary"):
            st.session_state.memoryscope_os = "Windows"
            st.rerun()
    else:
        st.info(
            "Android access is read-only: you can view the saved forensic "
            "findings, model evaluation and explainability results. Live "
            "monitoring of the Android device is not available."
        )
        if st.button("Open findings dashboard", type="primary"):
            st.session_state.memoryscope_os = "Android"
            st.session_state.memoryscope_active_page = "Overview"
            st.rerun()
    if st.button("Sign out"):
        st.session_state.memoryscope_user = None
        st.session_state.memoryscope_role = None
        st.rerun()
    st.stop()


# ---------------------------------------------------------------------
# VISUAL DESIGN
# ---------------------------------------------------------------------
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif;
    }

    .stApp {
        background:
            radial-gradient(circle at 85% 4%, rgba(20, 105, 190, 0.16), transparent 28%),
            linear-gradient(135deg, #080f1c 0%, #0b1423 52%, #0d192a 100%);
        color: #edf4ff;
    }

    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0a1423 0%, #101e31 100%);
        border-right: 1px solid rgba(111, 168, 231, 0.18);
    }

    [data-testid="stSidebar"] * {
        color: #e7f0ff;
    }

    .block-container {
        max-width: 1450px;
        padding-top: 2.2rem;
        padding-bottom: 3rem;
    }

    .brand-kicker {
        color: #64b5ff;
        font-size: 0.78rem;
        font-weight: 700;
        letter-spacing: 0.19em;
        text-transform: uppercase;
        margin-bottom: 0.35rem;
    }

    .hero {
        position: relative;
        overflow: hidden;
        padding: 2.25rem 2.4rem;
        border: 1px solid rgba(100, 181, 255, 0.25);
        border-radius: 22px;
        background: linear-gradient(115deg, rgba(20, 43, 70, 0.98), rgba(12, 27, 46, 0.96));
        box-shadow: 0 18px 55px rgba(0, 0, 0, 0.22);
        margin-bottom: 1.6rem;
    }

    .hero:after {
        content: "";
        position: absolute;
        width: 280px;
        height: 280px;
        right: -90px;
        top: -125px;
        border-radius: 50%;
        border: 1px solid rgba(91, 174, 255, 0.22);
        box-shadow: 0 0 0 28px rgba(91, 174, 255, 0.035),
                    0 0 0 58px rgba(91, 174, 255, 0.025);
    }

    .hero-title {
        color: #ffffff;
        font-size: clamp(2.4rem, 5vw, 4.1rem);
        line-height: 1;
        font-weight: 800;
        letter-spacing: 0.045em;
        margin: 0 0 0.85rem 0;
    }

    .hero-subtitle {
        color: #d9eaff;
        font-size: clamp(1.05rem, 2vw, 1.35rem);
        line-height: 1.55;
        font-weight: 600;
        max-width: 1050px;
        margin-bottom: 1.1rem;
    }

    .hero-description {
        color: #9eb8d6;
        font-size: 0.96rem;
        margin: 0;
    }

    .section-eyebrow {
        color: #64b5ff;
        font-size: 0.75rem;
        font-weight: 700;
        letter-spacing: 0.16em;
        text-transform: uppercase;
        margin-bottom: 0.25rem;
    }

    h1, h2, h3 {
        color: #f4f8ff !important;
        letter-spacing: -0.025em;
    }

    [data-testid="stMetric"] {
        background: linear-gradient(145deg, rgba(22, 43, 68, 0.92), rgba(15, 31, 51, 0.92));
        border: 1px solid rgba(106, 166, 225, 0.18);
        border-radius: 15px;
        padding: 1rem 1.1rem;
    }

    [data-testid="stMetricLabel"] {
        color: #a9c2df !important;
    }

    [data-testid="stMetricValue"] {
        color: #f6fbff !important;
    }

    div[data-testid="stAlert"] {
        border-radius: 13px;
    }

    .stDataFrame, [data-testid="stImage"] {
        border: 1px solid rgba(106, 166, 225, 0.18);
        border-radius: 14px;
        overflow: hidden;
    }

    .sidebar-brand {
        padding: 0.6rem 0 1.2rem 0;
        border-bottom: 1px solid rgba(130, 175, 224, 0.18);
        margin-bottom: 1.1rem;
    }

    .sidebar-brand-name {
        color: #ffffff;
        font-size: 1.45rem;
        font-weight: 800;
        letter-spacing: 0.09em;
    }

    .sidebar-brand-tag {
        color: #79baff;
        font-size: 0.68rem;
        font-weight: 700;
        letter-spacing: 0.16em;
        margin-top: 0.25rem;
    }

    .footer-note {
        color: #829ab6;
        font-size: 0.78rem;
        border-top: 1px solid rgba(130, 175, 224, 0.16);
        padding-top: 1rem;
        margin-top: 2.5rem;
    }

    .stRadio > label {
        color: #9db8d7 !important;
        font-weight: 700;
    }


    /* MEMORYSCOPE SOC monitoring page */
    .soc-banner {
        padding: 1.35rem 1.55rem;
        border: 1px solid rgba(100, 181, 255, 0.28);
        border-radius: 18px;
        background: linear-gradient(110deg, rgba(16, 43, 72, .98), rgba(10, 25, 43, .96));
        margin: .4rem 0 1.15rem 0;
        box-shadow: 0 12px 35px rgba(0,0,0,.18);
    }
    .soc-kicker {
        color: #70bdff;
        font-size: .72rem;
        font-weight: 800;
        letter-spacing: .18em;
        text-transform: uppercase;
        margin-bottom: .35rem;
    }
    .soc-heading {
        color: #f4f8ff;
        font-size: 1.8rem;
        font-weight: 800;
        letter-spacing: .015em;
        margin: 0;
    }
    .soc-sub {
        color: #a8c2df;
        font-size: .9rem;
        margin-top: .45rem;
    }
    .soc-status {
        display: inline-block;
        border: 1px solid rgba(74, 222, 128, .38);
        background: rgba(34, 197, 94, .12);
        color: #86efac;
        border-radius: 999px;
        padding: .32rem .72rem;
        font-size: .72rem;
        font-weight: 800;
        letter-spacing: .08em;
    }
    .soc-panel {
        background: linear-gradient(145deg, rgba(20, 40, 64, .92), rgba(12, 27, 45, .94));
        border: 1px solid rgba(106, 166, 225, .20);
        border-radius: 15px;
        padding: 1rem 1.1rem;
        min-height: 105px;
    }
    .soc-panel-label {
        color: #a9c2df;
        font-size: .75rem;
        font-weight: 700;
        letter-spacing: .08em;
        text-transform: uppercase;
    }
    .soc-panel-value {
        color: #f6fbff;
        font-size: 1.8rem;
        font-weight: 800;
        margin-top: .35rem;
    }
    .soc-panel-note {
        color: #829fbd;
        font-size: .75rem;
        margin-top: .15rem;
    }
    .soc-section {
        color: #75bdff;
        font-size: .74rem;
        font-weight: 800;
        letter-spacing: .15em;
        text-transform: uppercase;
        margin: 1.15rem 0 .35rem 0;
    }

    
    /* -----------------------------------------------------------------
       MEMORYSCOPE visual refresh — presentation only; application logic
       and existing page functionality remain unchanged.
       ----------------------------------------------------------------- */
    .block-container {
        max-width: 1500px;
        padding-top: 1.25rem;
        padding-bottom: 2.5rem;
    }

    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #07111f 0%, #0b192b 55%, #0d2035 100%);
        border-right: 1px solid rgba(83, 155, 225, .22);
    }
    [data-testid="stSidebar"] > div:first-child {
        padding-top: 1.15rem;
    }

    .sidebar-brand {
        padding: .55rem .35rem 1.35rem .35rem;
        margin-bottom: 1.25rem;
    }
    .sidebar-brand-name {
        font-size: 1.38rem;
        letter-spacing: .12em;
    }
    .sidebar-brand-tag {
        font-size: .62rem;
        letter-spacing: .13em;
        line-height: 1.5;
    }

    /* Turn the existing radio navigation into clean clickable menu rows. */
    [data-testid="stRadio"] > label {
        color: #7fa6cb !important;
        font-size: .68rem !important;
        letter-spacing: .16em;
        text-transform: uppercase;
        margin: .2rem 0 .65rem 0;
    }
    [data-testid="stRadio"] div[role="radiogroup"] {
        gap: .38rem;
    }
    [data-testid="stRadio"] div[role="radiogroup"] > label {
        display: flex;
        align-items: center;
        padding: .72rem .85rem;
        border: 1px solid transparent;
        border-radius: 10px;
        background: rgba(17, 38, 62, .38);
        transition: background .15s ease, border-color .15s ease;
        cursor: pointer;
        min-height: 42px;
    }
    [data-testid="stRadio"] div[role="radiogroup"] > label:hover {
        background: rgba(39, 91, 143, .25);
        border-color: rgba(91, 169, 239, .25);
    }
    [data-testid="stRadio"] div[role="radiogroup"] > label:has(input:checked) {
        background: linear-gradient(100deg, rgba(28, 105, 174, .34), rgba(18, 54, 88, .55));
        border-color: rgba(91, 174, 255, .42);
        box-shadow: inset 3px 0 0 #48a9ff;
    }
    [data-testid="stRadio"] div[role="radiogroup"] > label p {
        color: #c7d9ec !important;
        font-size: .88rem;
        font-weight: 600;
    }
    [data-testid="stRadio"] div[role="radiogroup"] > label:has(input:checked) p {
        color: #ffffff !important;
    }
    [data-testid="stRadio"] div[role="radiogroup"] > label > div:first-child {
        display: none;
    }

    /* Compact product-style hero instead of a tall title block. */
    .hero {
        padding: 1.45rem 1.8rem;
        border-radius: 17px;
        margin-bottom: 1.35rem;
        background:
            radial-gradient(circle at 92% 15%, rgba(44, 139, 220, .20), transparent 30%),
            linear-gradient(110deg, #112b47 0%, #0c1d31 72%, #102944 100%);
    }
    .hero-title {
        font-size: clamp(2rem, 3.5vw, 2.8rem);
        letter-spacing: .075em;
        margin-bottom: .45rem;
    }
    .hero-subtitle {
        font-size: clamp(.92rem, 1.35vw, 1.12rem);
        line-height: 1.45;
        max-width: 1050px;
        margin-bottom: .55rem;
    }
    .hero-description {
        font-size: .82rem;
        color: #9ab9d9;
    }

    .section-eyebrow {
        margin-top: .25rem;
        font-size: .68rem;
        letter-spacing: .18em;
    }
    h1, h2, h3 {
        letter-spacing: -.02em;
    }
    [data-testid="stMetric"] {
        min-height: 112px;
        padding: 1rem 1.1rem;
        border-radius: 13px;
        background: linear-gradient(145deg, rgba(20, 43, 68, .96), rgba(12, 29, 48, .96));
        border: 1px solid rgba(100, 170, 230, .20);
        box-shadow: 0 8px 24px rgba(0, 0, 0, .12);
    }
    [data-testid="stMetricLabel"] p {
        font-size: .78rem !important;
        letter-spacing: .035em;
    }
    [data-testid="stMetricValue"] {
        font-size: 1.8rem !important;
    }

    div[data-testid="stExpander"] {
        border: 1px solid rgba(100, 166, 225, .20);
        border-radius: 12px;
        background: rgba(14, 31, 50, .55);
    }
    div[data-testid="stDataFrame"],
    div[data-testid="stTable"] {
        border: 1px solid rgba(100, 166, 225, .18);
        border-radius: 12px;
        overflow: hidden;
    }
    div[data-testid="stAlert"] {
        border-radius: 12px;
        border: 1px solid rgba(100, 166, 225, .18);
    }
    .footer-note {
        text-align: center;
        letter-spacing: .18em;
        font-weight: 700;
        font-size: .68rem;
        color: #6685a5;
    }

    @media (max-width: 800px) {
        .block-container {
            padding-left: 1rem;
            padding-right: 1rem;
        }
        .hero {
            padding: 1.2rem;
        }
        .hero-title {
            font-size: 2rem;
        }
    }

    
    /* MEMORYSCOPE command-centre visual treatment */
    .block-container {
        max-width: 1540px;
        padding-top: 1.15rem;
        padding-bottom: 2.8rem;
    }

    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #071321 0%, #0a1a2c 52%, #0c2036 100%);
        border-right: 1px solid rgba(86, 158, 226, .24);
    }
    [data-testid="stSidebar"] section {
        padding-top: 1rem;
    }
    .sidebar-brand {
        padding: .55rem .35rem 1.35rem .35rem;
        margin-bottom: 1rem;
        border-bottom: 1px solid rgba(130, 175, 224, .18);
    }
    .sidebar-brand-name {
        font-size: 1.42rem;
        letter-spacing: .12em;
    }
    .sidebar-brand-tag {
        font-size: .61rem;
        letter-spacing: .13em;
        line-height: 1.55;
    }
    .sidebar-nav-caption {
        color: #6f91b4;
        font-size: .66rem;
        font-weight: 800;
        letter-spacing: .18em;
        text-transform: uppercase;
        padding: .2rem .45rem .7rem .45rem;
    }

    /* Actual Streamlit buttons are used for navigation — no radio dots. */
    [data-testid="stSidebar"] [data-testid="stButton"] {
        margin: 0 0 .38rem 0;
    }
    [data-testid="stSidebar"] [data-testid="stButton"] > button {
        width: 100%;
        min-height: 2.85rem;
        display: flex;
        justify-content: flex-start;
        align-items: center;
        text-align: left;
        padding: .68rem .9rem;
        border-radius: 10px;
        border: 1px solid rgba(105, 151, 197, .10);
        background: rgba(17, 39, 62, .56);
        color: #b9cde2;
        font-size: .88rem;
        font-weight: 600;
        transition: all .16s ease;
    }
    [data-testid="stSidebar"] [data-testid="stButton"] > button:hover {
        color: #ffffff;
        background: rgba(34, 83, 130, .48);
        border-color: rgba(91, 174, 255, .38);
    }
    [data-testid="stSidebar"] [data-testid="stButton"] > button[kind="primary"] {
        color: #ffffff;
        background: linear-gradient(100deg, rgba(27, 105, 174, .62), rgba(20, 57, 91, .78));
        border-color: rgba(91, 174, 255, .48);
        box-shadow: inset 3px 0 0 #53b2ff, 0 7px 18px rgba(0, 0, 0, .13);
    }
    [data-testid="stSidebar"] [data-testid="stButton"] > button p {
        color: inherit !important;
        font-weight: 600;
    }

    .workspace-bar {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 1rem;
        margin: 0 0 .9rem 0;
        padding: .55rem .1rem;
    }
    .workspace-kicker {
        color: #79baff;
        font-size: .68rem;
        font-weight: 800;
        letter-spacing: .17em;
        text-transform: uppercase;
    }
    .workspace-status {
        display: inline-flex;
        align-items: center;
        gap: .48rem;
        color: #9bb4cf;
        font-size: .68rem;
        font-weight: 700;
        letter-spacing: .08em;
        text-transform: uppercase;
        border: 1px solid rgba(91, 174, 255, .22);
        background: rgba(16, 43, 69, .55);
        border-radius: 999px;
        padding: .38rem .7rem;
    }
    .workspace-dot {
        display: inline-block;
        width: .45rem;
        height: .45rem;
        border-radius: 50%;
        background: #55d69e;
        box-shadow: 0 0 10px rgba(85, 214, 158, .55);
    }

    .hero {
        padding: 1.55rem 1.85rem;
        border-radius: 17px;
        margin-bottom: 1.4rem;
        background:
            radial-gradient(circle at 90% 12%, rgba(43, 142, 226, .23), transparent 31%),
            linear-gradient(112deg, #122d49 0%, #0b1c30 68%, #102944 100%);
        border: 1px solid rgba(100, 181, 255, .28);
        box-shadow: 0 16px 42px rgba(0, 0, 0, .20);
    }
    .hero:after {
        width: 230px;
        height: 230px;
        right: -75px;
        top: -105px;
    }
    .hero-title {
        font-size: clamp(2.05rem, 3.6vw, 2.85rem);
        letter-spacing: .075em;
        margin-bottom: .55rem;
    }
    .hero-subtitle {
        font-size: clamp(.9rem, 1.25vw, 1.08rem);
        line-height: 1.48;
        max-width: 1120px;
        margin-bottom: .6rem;
    }
    .hero-description {
        font-size: .82rem;
        color: #9bb9d8;
    }

    [data-testid="stMetric"] {
        min-height: 112px;
        padding: 1rem 1.1rem;
        border-radius: 14px;
        background: linear-gradient(145deg, rgba(20, 44, 70, .98), rgba(11, 28, 47, .98));
        border: 1px solid rgba(103, 169, 228, .24);
        box-shadow: 0 9px 24px rgba(0, 0, 0, .14);
    }
    [data-testid="stMetricLabel"] p {
        color: #9fb9d4 !important;
        font-size: .76rem !important;
        font-weight: 650;
        letter-spacing: .035em;
    }
    [data-testid="stMetricValue"] {
        color: #f5f9ff !important;
        font-size: 1.85rem !important;
        font-weight: 800;
    }
    .overview-panel {
        height: 100%;
        min-height: 220px;
        padding: 1.25rem 1.35rem;
        border: 1px solid rgba(103, 169, 228, .20);
        border-radius: 15px;
        background: linear-gradient(145deg, rgba(17, 39, 63, .92), rgba(10, 26, 44, .96));
        box-shadow: 0 10px 28px rgba(0, 0, 0, .12);
    }
    .overview-panel-label {
        color: #72baff;
        font-size: .68rem;
        font-weight: 800;
        letter-spacing: .16em;
        text-transform: uppercase;
        margin-bottom: .65rem;
    }
    .overview-panel-title {
        color: #f4f8ff;
        font-size: 1.12rem;
        font-weight: 750;
        margin-bottom: .55rem;
    }
    .overview-panel-copy {
        color: #a9bfd7;
        font-size: .88rem;
        line-height: 1.65;
    }
    .workflow-row {
        display: flex;
        align-items: flex-start;
        gap: .75rem;
        padding: .48rem 0;
        border-bottom: 1px solid rgba(118, 159, 200, .12);
        color: #c4d5e7;
        font-size: .83rem;
        line-height: 1.45;
    }
    .workflow-row:last-child {
        border-bottom: 0;
    }
    .workflow-number {
        flex: 0 0 1.65rem;
        height: 1.65rem;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        border: 1px solid rgba(83, 174, 255, .35);
        border-radius: 7px;
        background: rgba(43, 130, 205, .16);
        color: #81c5ff;
        font-size: .68rem;
        font-weight: 800;
    }

    div[data-testid="stExpander"],
    div[data-testid="stDataFrame"],
    div[data-testid="stTable"] {
        border: 1px solid rgba(103, 169, 228, .20);
        border-radius: 12px;
        overflow: hidden;
    }
    div[data-testid="stAlert"] {
        border-radius: 12px;
    }
    .footer-note {
        text-align: center;
        color: #6f8ba9;
        font-size: .68rem;
        font-weight: 750;
        letter-spacing: .2em;
    }
    @media (max-width: 800px) {
        .block-container { padding-left: 1rem; padding-right: 1rem; }
        .hero { padding: 1.2rem; }
        .hero-title { font-size: 2rem; }
        .workspace-bar { align-items: flex-start; flex-direction: column; }
    }


    /* -----------------------------------------------------------------
       RESPONSIVE LAYOUT — desktop, tablet and mobile browsers
       Presentation-only changes. Dashboard logic and data remain intact.
       ----------------------------------------------------------------- */

    /* Keep wide tables and charts inside the viewport. */
    [data-testid="stDataFrame"],
    [data-testid="stTable"],
    [data-testid="stPlotlyChart"],
    [data-testid="stVegaLiteChart"],
    [data-testid="stImage"] {
        max-width: 100%;
    }

    /* Tablet: reduce spacing and let cards breathe. */
    @media (max-width: 1024px) {
        .block-container {
            padding-left: 1.35rem;
            padding-right: 1.35rem;
        }
        .hero {
            padding: 1.3rem 1.4rem;
        }
        [data-testid="stMetric"] {
            min-height: 98px;
            padding: .85rem;
        }
        [data-testid="stMetricValue"] {
            font-size: 1.55rem !important;
        }
    }

    /* Phone: stack multi-column sections, enlarge touch targets and
       prevent fixed-width content from forcing horizontal page scrolling. */
    @media (max-width: 768px) {
        .block-container {
            padding: .85rem .75rem 2rem .75rem !important;
            max-width: 100% !important;
        }

        .hero {
            padding: 1.05rem .95rem !important;
            border-radius: 13px;
            margin-bottom: 1rem;
        }
        .hero:after {
            width: 125px;
            height: 125px;
            right: -55px;
            top: -55px;
            box-shadow: 0 0 0 16px rgba(91, 174, 255, .035),
                        0 0 0 32px rgba(91, 174, 255, .025);
        }
        .hero-title {
            font-size: clamp(1.65rem, 8vw, 2.15rem) !important;
            overflow-wrap: anywhere;
        }
        .hero-subtitle {
            font-size: .92rem !important;
            line-height: 1.4;
        }
        .hero-description {
            font-size: .78rem;
        }

        /* Streamlit's horizontal column groups become vertical on phones. */
        [data-testid="stHorizontalBlock"] {
            flex-direction: column !important;
            align-items: stretch !important;
            gap: .65rem !important;
        }
        [data-testid="stHorizontalBlock"] > [data-testid="column"] {
            width: 100% !important;
            min-width: 100% !important;
            flex: 1 1 100% !important;
        }

        [data-testid="stMetric"] {
            min-height: 0;
            padding: .8rem .9rem;
            border-radius: 11px;
        }
        [data-testid="stMetricLabel"] p {
            font-size: .75rem !important;
        }
        [data-testid="stMetricValue"] {
            font-size: 1.5rem !important;
            overflow-wrap: anywhere;
        }

        .soc-banner {
            padding: 1rem;
        }
        .soc-heading {
            font-size: 1.35rem;
        }
        .soc-panel {
            min-height: 0;
            padding: .85rem;
        }
        .soc-panel-value {
            font-size: 1.55rem;
        }

        /* Make controls comfortable to tap on a touchscreen. */
        .stButton > button,
        .stFormSubmitButton > button {
            min-height: 2.8rem;
            width: 100%;
        }
        .stTextInput input,
        .stSelectbox div[data-baseweb="select"] {
            min-height: 2.8rem;
        }

        /* Tables can scroll within their own frame instead of widening page. */
        [data-testid="stDataFrame"],
        [data-testid="stTable"] {
            max-width: 100%;
            overflow-x: auto !important;
        }
        [data-testid="stDataFrame"] > div {
            max-width: 100%;
        }

        h1 {
            font-size: 1.65rem !important;
        }
        h2 {
            font-size: 1.35rem !important;
        }
        h3 {
            font-size: 1.12rem !important;
        }

        .workspace-bar {
            flex-direction: column;
            align-items: flex-start;
            gap: .5rem;
        }
        .footer-note {
            letter-spacing: .12em;
        }
    }

    /* Very narrow phones. */
    @media (max-width: 420px) {
        .block-container {
            padding-left: .55rem !important;
            padding-right: .55rem !important;
        }
        .hero-title {
            font-size: 1.55rem !important;
        }
        .soc-panel-value {
            font-size: 1.35rem;
        }
        [data-testid="stMetricValue"] {
            font-size: 1.35rem !important;
        }
    }

    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------
# LOAD EXISTING PROJECT FILES
# ---------------------------------------------------------------------
findings_file = BASE / "forensic_findings.txt"
dataset_file = BASE / "feature_dataset.csv"
importance_file = BASE / "feature_importance.csv"
shap_file = BASE / "shap_importance.csv"
shap_image = BASE / "shap_feature_importance.png"

# ---------------------------------------------------------------------
# SIDEBAR NAVIGATION
# ---------------------------------------------------------------------
NAV_ITEMS = [
    ("Overview", "⌂"),
    ("Memory Forensics", "◈"),
    ("Random Forest", "▦"),
    ("Explainability", "✳"),
    ("External Evaluation", "◎"),
    ("System Monitoring", "▤"),
]

# Android users can inspect saved project results, but never see Windows
# endpoint telemetry. No live Android device monitoring is performed.
if st.session_state.memoryscope_os == "Android":
    NAV_ITEMS = [item for item in NAV_ITEMS if item[0] != "System Monitoring"]
    if st.session_state.get("memoryscope_active_page") == "System Monitoring":
        st.session_state.memoryscope_active_page = "Overview"

if "memoryscope_active_page" not in st.session_state:
    st.session_state.memoryscope_active_page = "Overview"

with st.sidebar:
    st.markdown(
        """
        <div class="sidebar-brand">
            <div class="sidebar-brand-name">🛡️ MEMORYSCOPE</div>
            <div class="sidebar-brand-tag">MEMORY FORENSICS & INTELLIGENCE</div>
        </div>
        <div class="sidebar-nav-caption">WORKSPACE NAVIGATION</div>
        """,
        unsafe_allow_html=True,
    )

    st.caption(
        f"Signed in: {st.session_state.memoryscope_user} "
        f"({st.session_state.get('memoryscope_role', 'analyst')})"
    )
    if st.session_state.memoryscope_os == "Android":
        st.info("Android view • Read-only findings")
    else:
        st.caption("Windows view • Live endpoint monitoring available")
    if st.button("Sign out", key="memoryscope_logout", use_container_width=True):
        st.session_state.memoryscope_user = None
        st.session_state.memoryscope_role = None
        st.session_state.memoryscope_os = None
        st.rerun()

    for page_name, page_icon in NAV_ITEMS:
        button_type = (
            "primary"
            if st.session_state.memoryscope_active_page == page_name
            else "secondary"
        )
        if st.button(
            f"{page_icon}   {page_name}",
            key=f"memoryscope_nav_{page_name.lower().replace(' ', '_')}",
            type=button_type,
            use_container_width=True,
        ):
            st.session_state.memoryscope_active_page = page_name
            st.rerun()

page = st.session_state.memoryscope_active_page


if st.session_state.memoryscope_os == "Android":
    st.info(
        "Android read-only mode: displaying saved MemoryScope results only. "
        "This does not monitor the Android device or collect its processes."
    )

st.markdown(
    f"""
    <div class="workspace-bar">
        <div class="workspace-kicker">MEMORYSCOPE / {page.upper()}</div>
        <div class="workspace-status"><span class="workspace-dot"></span> LOCAL ANALYSIS WORKSPACE</div>
    </div>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------
# GLOBAL HERO HEADER
# ---------------------------------------------------------------------
st.markdown(
    f"""
    <div class="hero">
        <div class="hero-title">MEMORYSCOPE</div>
        <div class="hero-subtitle">{PROJECT_TITLE}</div>
        <p class="hero-description">
            Memory forensics&nbsp;&nbsp; • &nbsp;&nbsp;Random Forest classification
            &nbsp;&nbsp; • &nbsp;&nbsp;SHAP explainability
        </p>
    </div>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------
# OVERVIEW
# ---------------------------------------------------------------------
if page == "Overview":
    st.markdown('<div class="section-eyebrow">SYSTEM SUMMARY</div>', unsafe_allow_html=True)
    st.header("Project Overview")

    col1, col2, col3 = st.columns(3)
    col1.metric("Forensic samples investigated", "1")
    col2.metric("Reference processes compared", "1")
    col3.metric("ML benchmark features", "55")

    overview_left, overview_right = st.columns([1.02, 1.18], gap="large")

    with overview_left:
        st.markdown(
            """
            <div class="overview-panel">
                <div class="overview-panel-label">PROJECT OBJECTIVE</div>
                <div class="overview-panel-title">Memory-focused malware analysis</div>
                <div class="overview-panel-copy">
                    To investigate suspicious memory characteristics associated
                    with fileless malware and explore classification
                    interpretability using a machine-learning benchmark.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with overview_right:
        workflow = [
            "Acquire a Windows memory image.",
            "Investigate memory using Volatility 3.",
            "Extract and examine forensic features.",
            "Evaluate a Random Forest classifier using MalMem2022.",
            "Interpret feature contributions using SHAP.",
        ]
        workflow_html = "".join(
            f'<div class="workflow-row"><span class="workflow-number">{index:02d}</span>'
            f'<span>{item}</span></div>'
            for index, item in enumerate(workflow, start=1)
        )
        st.markdown(
            f"""
            <div class="overview-panel">
                <div class="overview-panel-label">ANALYSIS PIPELINE</div>
                <div class="overview-panel-title">Investigation workflow</div>
                {workflow_html}
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.info(
        "This prototype combines memory-forensic investigation with a "
        "separate MalMem2022 machine-learning benchmark."
    )

# ---------------------------------------------------------------------
# MEMORY FORENSICS
# ---------------------------------------------------------------------
elif page == "Memory Forensics":
    st.markdown('<div class="section-eyebrow">VOLATILITY 3 • WINDOWS MEMORY IMAGE</div>', unsafe_allow_html=True)
    st.header("Memory Forensic Investigation")

    if findings_file.exists():
        st.text(findings_file.read_text(encoding="utf-8"))
    else:
        st.warning("Forensic findings file not found.")

    if dataset_file.exists():
        forensic = pd.read_csv(dataset_file)
        st.subheader("Forensic Feature Records")
        st.dataframe(forensic, width="stretch")
    else:
        st.warning("Feature dataset not found.")

    st.warning(
        "The suspicious memory region warrants further investigation. "
        "It does not independently prove malicious activity."
    )

# ---------------------------------------------------------------------
# RANDOM FOREST
# ---------------------------------------------------------------------
elif page == "Random Forest":
    st.markdown('<div class="section-eyebrow">MALMEM2022 • MODEL EVALUATION</div>', unsafe_allow_html=True)
    st.header("Random Forest Benchmark Evaluation")

    st.caption("Dataset: MalMem2022 | 55 features")

    col1, col2, col3 = st.columns(3)
    col1.metric("Original records", "58,596")
    col2.metric("After exact deduplication", "58,027")
    col3.metric("Removed duplicates", "569")

    st.subheader("Duplicate-safe experiment")

    col1, col2 = st.columns(2)
    col1.metric("Recorded accuracy", "100%")
    col2.metric("Test records", "11,606")

    st.markdown(
        """
        ### Classification results

        | Class | Precision | Recall | F1-score |
        |---|---:|---:|---:|
        | Benign | 1.0000 | 1.0000 | 1.0000 |
        | Malware | 1.0000 | 1.0000 | 1.0000 |

        ### Confusion matrix

        | Actual / Predicted | Benign | Malware |
        |---|---:|---:|
        | Benign | 5847 | 0 |
        | Malware | 0 | 5759 |
        """
    )

    st.warning(
        "These are results from a random row-level split after exact "
        "duplicate removal. Related records may still share source-memory "
        "characteristics. This result must not be interpreted as proven "
        "real-world detection accuracy."
    )

# ---------------------------------------------------------------------
# EXPLAINABILITY
# ---------------------------------------------------------------------
elif page == "Explainability":
    st.markdown('<div class="section-eyebrow">MODEL INTERPRETATION • FEATURE CONTRIBUTIONS</div>', unsafe_allow_html=True)
    st.header("Explainable Results")

    if shap_image.exists():
        st.subheader("SHAP Feature Importance")
        st.image(str(shap_image), width="stretch")
    else:
        st.warning("SHAP visualization not found.")

    if shap_file.exists():
        st.subheader("SHAP feature values")
        shap_data = pd.read_csv(shap_file)
        st.dataframe(shap_data.head(15), width="stretch")

    if importance_file.exists():
        st.subheader("Random Forest Feature Importance")
        importance = pd.read_csv(importance_file)
        st.dataframe(importance.head(15), width="stretch")

    st.caption(
        "Feature importance indicates model reliance; it does not establish "
        "that a feature independently causes malicious behaviour."
    )



# ---------------------------------------------------------------------
# SYSTEM MONITORING
# ---------------------------------------------------------------------
elif page == "System Monitoring":
    st.markdown(
        """
        <div class="soc-banner">
            <div class="soc-kicker">MEMORYSCOPE / ENDPOINT TELEMETRY</div>
            <div style="display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap;">
                <div>
                    <div class="soc-heading">SOC Command Center</div>
                    <div class="soc-sub">Local Windows system health and process visibility</div>
                </div>
                <div class="soc-status">● SYSTEM CONNECTED</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    st.caption(
        "Live values below are collected from this Windows computer. "
        "System telemetry is not a malware verdict."
    )

    try:
        # Use a slower refresh interval when memory pressure is high.
        starting_memory = psutil.virtual_memory()
        refresh_seconds = 10 if starting_memory.percent >= 85 else 5

        @st.fragment(run_every=refresh_seconds)
        def render_soc_dashboard():
            snapshot = get_system_snapshot()

            # Keep a small in-session history for lightweight trend charts.
            if "soc_telemetry_history" not in st.session_state:
                st.session_state.soc_telemetry_history = []

            history = st.session_state.soc_telemetry_history
            history.append({
                "Time": snapshot["timestamp"],
                "CPU": snapshot["cpu_usage"],
                "RAM": snapshot["ram_usage"]
            })
            st.session_state.soc_telemetry_history = history[-60:]

            st.markdown(
                f"**HOST:** `{snapshot['hostname']}`  "
                f"&nbsp;&nbsp; **LAST UPDATE:** `{snapshot['timestamp']}`  "
                f"&nbsp;&nbsp; **AUTO-REFRESH:** `{refresh_seconds}s`",
                unsafe_allow_html=True
            )

            # KPI cards
            k1, k2, k3, k4 = st.columns(4)
            with k1:
                st.markdown(
                    f'<div class="soc-panel"><div class="soc-panel-label">CPU utilisation</div>'
                    f'<div class="soc-panel-value">{snapshot["cpu_usage"]:.1f}%</div>'
                    f'<div class="soc-panel-note">Current system reading</div></div>',
                    unsafe_allow_html=True
                )
            with k2:
                st.markdown(
                    f'<div class="soc-panel"><div class="soc-panel-label">RAM utilisation</div>'
                    f'<div class="soc-panel-value">{snapshot["ram_usage"]:.1f}%</div>'
                    f'<div class="soc-panel-note">{snapshot["ram_used_gb"]:.2f} GB used of '
                    f'{snapshot["ram_total_gb"]:.2f} GB</div></div>',
                    unsafe_allow_html=True
                )
            with k3:
                st.markdown(
                    f'<div class="soc-panel"><div class="soc-panel-label">Active processes</div>'
                    f'<div class="soc-panel-value">{snapshot["process_count"]}</div>'
                    f'<div class="soc-panel-note">Processes visible to this user</div></div>',
                    unsafe_allow_html=True
                )
            with k4:
                st.markdown(
                    f'<div class="soc-panel"><div class="soc-panel-label">Monitoring mode</div>'
                    f'<div class="soc-panel-value" style="font-size:1.35rem;">READ-ONLY</div>'
                    f'<div class="soc-panel-note">No process control actions</div></div>',
                    unsafe_allow_html=True
                )

            st.markdown('<div class="soc-section">Resource utilisation</div>', unsafe_allow_html=True)
            left, right = st.columns(2)
            with left:
                st.write("**CPU load**")
                st.progress(min(max(snapshot["cpu_usage"] / 100, 0.0), 1.0))
                st.caption(f'{snapshot["cpu_usage"]:.1f}% currently in use')
            with right:
                st.write("**Physical memory**")
                st.progress(min(max(snapshot["ram_usage"] / 100, 0.0), 1.0))
                st.caption(
                    f'{snapshot["ram_used_gb"]:.2f} GB used · '
                    f'{max(snapshot["ram_total_gb"] - snapshot["ram_used_gb"], 0):.2f} GB available'
                )

            st.markdown('<div class="soc-section">Recent resource trend</div>', unsafe_allow_html=True)
            history_df = pd.DataFrame(st.session_state.soc_telemetry_history)
            if not history_df.empty:
                chart_df = history_df.set_index("Time")[["CPU", "RAM"]]
                st.line_chart(chart_df, height=220, width="stretch")
            else:
                st.caption("Trend data will appear after the first monitoring sample.")

            st.markdown('<div class="soc-section">Endpoint process inventory</div>', unsafe_allow_html=True)
            st.caption("Top 20 processes by resident memory usage. Names and PIDs are observational data, not threat classifications.")
            process_table = pd.DataFrame(snapshot["processes"][:20])
            if not process_table.empty:
                st.dataframe(
                    process_table,
                    width="stretch",
                    hide_index=True,
                    column_config={
                        "PID": st.column_config.NumberColumn("PID", format="%d"),
                        "Memory (MB)": st.column_config.NumberColumn("Memory (MB)", format="%.2f MB")
                    }
                )
            else:
                st.info("No process information was returned.")

        render_soc_dashboard()

        st.info(
            "Privacy and safety: telemetry is collected locally for display. "
            "This page does not terminate processes, change Windows settings, "
            "capture memory dumps, or send process data to an external service. "
            "It does not use the 55-feature malware classifier on ordinary process metadata."
        )

    except Exception as exc:
        st.error(f"System monitoring could not be completed: {exc}")
        st.caption(
            "Confirm that system_monitor.py is in the same folder and that "
            "psutil is installed in the Project 106 virtual environment."
        )

# ---------------------------------------------------------------------
# EXTERNAL DATASET EVALUATION
# ---------------------------------------------------------------------
elif page == "External Evaluation":
    st.markdown('<div class="section-eyebrow">MEMMAL-D2024 • EXTERNAL DATASET EVALUATION</div>', unsafe_allow_html=True)
    st.header("External Dataset Evaluation")

    st.info(
        "The previously saved Random Forest model was evaluated on the "
        "MemMal-D2024 benign dataset and the corresponding external malware "
        "records. The model was not retrained or modified for this experiment."
    )

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("External records", "58,168")
    col2.metric("Accuracy", "99.99%")
    col3.metric("False positives", "3")
    col4.metric("False negatives", "0")

    st.subheader("Dataset composition")
    col1, col2 = st.columns(2)
    col1.metric("Benign records", "29,298")
    col2.metric("Malware records", "28,870")

    st.subheader("Classification results")
    st.markdown(
        """
        | Class | Precision | Recall | F1-score | Support |
        |---|---:|---:|---:|---:|
        | Benign | 1.0000 | 0.9999 | 0.9999 | 29,298 |
        | Malware | 0.9999 | 1.0000 | 0.9999 | 28,870 |
        """
    )

    st.markdown("**Confusion matrix (actual rows; predicted columns)**")
    st.markdown(
        """
        | Actual / Predicted | Benign | Malware |
        |---|---:|---:|
        | Benign | 29,295 | 3 |
        | Malware | 0 | 28,870 |
        """
    )

    st.warning(
        "This is an external dataset evaluation using the saved model. "
        "It is not validation on a newly acquired, independently collected "
        "Windows memory dump. The result should not be presented as proven "
        "real-world detection accuracy."
    )

    st.divider()
    st.subheader("False-positive investigation")
    st.write(
        "Three records labelled Benign were predicted as Malware. "
        "Their individual SHAP waterfall plots were generated to examine "
        "which features influenced these selected predictions."
    )

    false_positive_data = pd.DataFrame(
        [
            {
                "Record": "Record 0",
                "Actual": "Benign",
                "Predicted": "Malware",
                "Malware probability": "67.16%",
                "Strong positive contributor": "handles.avg_handles_per_proc",
            },
            {
                "Record": "Record 804",
                "Actual": "Benign",
                "Predicted": "Malware",
                "Malware probability": "55.29%",
                "Strong positive contributor": "handles.avg_handles_per_proc",
            },
            {
                "Record": "Record 22486",
                "Actual": "Benign",
                "Predicted": "Malware",
                "Malware probability": "50.78%",
                "Strong positive contributor": "svcscan.nservices",
            },
        ]
    )
    st.dataframe(false_positive_data, width="stretch")

    false_positive_plots = {
        "Record 0": BASE / "Record_0_SHAP.png",
        "Record 804": BASE / "Record_804_SHAP.png",
        "Record 22486": BASE / "Record_22486_SHAP.png",
    }

    for record_name, plot_path in false_positive_plots.items():
        if plot_path.exists():
            with st.expander(
                f"{record_name} — individual SHAP explanation",
                expanded=(record_name == "Record 0"),
            ):
                st.image(str(plot_path), width="stretch")
        else:
            st.warning(
                f"{plot_path.name} was not found in C:\\Project106. "
                "Copy the generated SHAP plot into that folder to display it."
            )

    st.caption(
        "SHAP values explain the model's output; they do not prove that "
        "a feature is malicious. These three cases are selected false "
        "positives and should not be generalized to all predictions."
    )

st.markdown(
    """
    <div class="footer-note">
        MEMORYSCOPE
    </div>
    """,
    unsafe_allow_html=True,
)
