import streamlit as st
import pandas as pd
import psutil
from pathlib import Path
from datetime import datetime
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
# DEVICE DETECTION + OS SELECTION — NO LOGIN OR REGISTRATION REQUIRED
# ---------------------------------------------------------------------
# Use the browser-reported User-Agent to identify mobile vs desktop.
if "memoryscope_os" not in st.session_state:
    st.session_state.memoryscope_os = None

try:
    _user_agent = st.context.headers.get("User-Agent", "").lower()
except Exception:
    _user_agent = ""

if "android" in _user_agent or "iphone" in _user_agent or "ipad" in _user_agent:
    DEVICE_CLASS = "mobile"
elif any(token in _user_agent for token in ("windows nt", "macintosh", "x11", "linux")):
    DEVICE_CLASS = "desktop"
else:
    DEVICE_CLASS = "unknown"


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

    /* OS selection cards, mismatch warning, and responsive mobile layout. */
    .os-choice-card {
        height: 100%;
        min-height: 220px;
        padding: 1.2rem;
        border: 1px solid rgba(100, 181, 255, .24);
        border-radius: 16px;
        background: linear-gradient(145deg, rgba(19, 43, 68, .96), rgba(11, 27, 45, .96));
    }
    .device-block-warning {
        margin: 1rem 0;
        padding: 1rem 1.15rem;
        border: 1px solid #ef4444;
        border-left: 6px solid #ef4444;
        border-radius: 12px;
        background: linear-gradient(110deg, #7f1d1d, #450a0a);
        color: #fff1f2;
        box-shadow: 0 8px 26px rgba(127, 29, 29, .22);
    }
    .device-block-warning strong {
        display: block;
        color: #ffffff;
        font-size: 1rem;
        margin-bottom: .3rem;
    }
    .device-block-warning p {
        color: #ffe4e6;
        margin: 0;
        line-height: 1.5;
    }
    .device-hint {
        color: #a9bad0;
        font-size: .86rem;
        text-align: center;
        margin-top: .6rem;
    }
    @media (max-width: 700px) {
        .block-container {
            padding-left: .75rem !important;
            padding-right: .75rem !important;
            padding-top: .8rem !important;
        }
        .os-choice-card {
            min-height: unset;
            padding: 1rem;
            margin-bottom: .65rem;
        }
        .hero { padding: 1rem !important; }
        .hero-title { font-size: 1.7rem !important; }
        .hero-subtitle { font-size: .9rem !important; }
        [data-testid="stMetric"] { min-height: unset; padding: .7rem; }
        [data-testid="stMetricValue"] { font-size: 1.25rem !important; }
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
# OPERATING SYSTEM SELECTION
# ---------------------------------------------------------------------
if st.session_state.memoryscope_os is None:
    st.markdown(
        """
        <div class="workspace-bar">
            <div class="workspace-kicker">MEMORYSCOPE / WORKSPACE SETUP</div>
            <div class="workspace-status"><span class="workspace-dot"></span> DEVICE COMPATIBILITY CHECK</div>
        </div>
        <div style="text-align:center; padding:2.2rem 1rem 1.1rem;">
            <div class="section-eyebrow">MEMORY FORENSICS &amp; ENDPOINT SECURITY</div>
            <h1 style="font-size:clamp(1.8rem, 5vw, 2.7rem); font-weight:800; margin:.6rem 0;">Choose your workspace</h1>
            <p style="color:#a9bad0; font-size:1rem;">Select the workspace that matches the device you are using.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if DEVICE_CLASS == "mobile":
        st.caption("Detected device: Mobile browser")
    elif DEVICE_CLASS == "desktop":
        st.caption("Detected device: Desktop / PC browser")
    else:
        st.caption("Device type could not be confirmed by the browser. Choose the matching workspace.")

    left, right = st.columns(2, gap="large")
    with left:
        st.markdown(
            """
            <div class="os-choice-card">
                <h3>🖥️ Windows / PC</h3>
                <p style="color:#a9bad0;">For Windows computers and desktop PCs. Includes Windows endpoint monitoring and saved memory-forensics results.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.button("Open Windows workspace", key="choose_windows", type="primary", use_container_width=True):
            if DEVICE_CLASS == "mobile":
                st.session_state.os_selection_error = "windows_on_mobile"
            else:
                st.session_state.memoryscope_os = "Windows"
                st.session_state.pop("os_selection_error", None)
                st.rerun()

    with right:
        st.markdown(
            """
            <div class="os-choice-card">
                <h3>📱 Android</h3>
                <p style="color:#a9bad0;">For Android phones and tablets. Provides a read-only view of saved MemoryScope findings; it does not perform live Android monitoring.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.button("Open Android workspace", key="choose_android", type="secondary", use_container_width=True):
            if DEVICE_CLASS == "desktop":
                st.session_state.os_selection_error = "android_on_desktop"
            else:
                st.session_state.memoryscope_os = "Android"
                st.session_state.pop("os_selection_error", None)
                st.rerun()

    selection_error = st.session_state.get("os_selection_error")
    if selection_error == "windows_on_mobile":
        st.markdown(
            """
            <div class="device-block-warning" role="alert">
                <strong>⛔ WINDOWS WORKSPACE NOT AVAILABLE ON THIS DEVICE</strong>
                <p>You opened MemoryScope from a mobile browser. The Windows workspace is designed for Windows PCs and uses Windows-specific endpoint monitoring. It will not run on this Android/mobile device. Please open MemoryScope on a Windows computer, or choose the Android workspace here.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    elif selection_error == "android_on_desktop":
        st.markdown(
            """
            <div class="device-block-warning" role="alert">
                <strong>⛔ ANDROID WORKSPACE NOT AVAILABLE ON THIS DEVICE</strong>
                <p>You opened MemoryScope from a desktop or PC browser. The Android workspace is intended for Android phones and tablets and is not the correct workspace for this device. Please open MemoryScope on an Android device, or choose the Windows / PC workspace here.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    st.markdown(
        '<div class="device-hint">Device compatibility is based on the browser-reported platform.</div>',
        unsafe_allow_html=True,
    )
    st.stop()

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
    ("Scenario Lab", "⚗"),
    ("History", "◷"),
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

    if st.button("↔ Change OS", key="memoryscope_change_os", use_container_width=True):
        st.session_state.memoryscope_os = None
        st.session_state.memoryscope_active_page = "Overview"
        st.session_state.pop("os_selection_error", None)
        st.rerun()
    if st.session_state.memoryscope_os == "Android":
        st.info("Android view • Read-only findings")
    else:
        st.caption("Windows view • Live endpoint monitoring available")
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
    col1.metric("MalMem2022 records", "58,596")
    col2.metric("Benchmark test records", "11,606")
    col3.metric("ML benchmark features", "55")
    st.caption("Dataset benchmark figures are reported separately from live endpoint observations and interactive scenario demonstrations.")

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
# SCENARIO LAB — clearly labelled simulated demonstrations
# ---------------------------------------------------------------------
elif page == "Scenario Lab":
    st.markdown('<div class="section-eyebrow">INTERACTIVE DEMONSTRATION • SIMULATED EVENTS</div>', unsafe_allow_html=True)
    st.header("Suspicious Activity Scenario Lab")
    st.warning(
        "Demonstration mode: these are simulated endpoint scenarios, not detections "
        "from a live malware scan or newly analysed memory dump. Use this page to "
        "explain how an analyst would triage suspicious indicators."
    )

    scenarios = [
        {
            "name": "Unusual PowerShell execution",
            "severity": "High",
            "indicators": "Encoded command-line pattern; script host launched by an unusual parent process",
            "triage": "Review the parent-child process chain, command-line context and script block logs.",
        },
        {
            "name": "Unexpected process memory permissions",
            "severity": "High",
            "indicators": "Executable memory region with write and execute permissions",
            "triage": "Inspect the owning process, memory region provenance and related module mappings.",
        },
        {
            "name": "Unusual service creation",
            "severity": "Medium",
            "indicators": "New or rarely observed service name and executable path",
            "triage": "Validate the service binary, signer, installation time and change history.",
        },
        {
            "name": "Unexpected network-capable process",
            "severity": "Medium",
            "indicators": "A process with an uncommon network connection pattern",
            "triage": "Check destination reputation, process ownership and expected application behaviour.",
        },
        {
            "name": "Benign administrative activity",
            "severity": "Low",
            "indicators": "A known administration utility launched during a maintenance window",
            "triage": "Confirm the user, change ticket and expected maintenance activity before closing.",
        },
    ]

    if "memoryscope_history" not in st.session_state:
        st.session_state.memoryscope_history = []

    st.write("Run a demonstration scenario to populate the activity history.")
    if st.button("Run random demonstration scenario", type="primary", use_container_width=True):
        import random
        chosen = random.choice(scenarios)
        run_number = len(st.session_state.memoryscope_history) + 1
        entry = {
            "Run": run_number,
            "Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "Scenario": chosen["name"],
            "Severity": chosen["severity"],
            "Mode": "SIMULATED",
            "Indicators": chosen["indicators"],
            "Triage": chosen["triage"],
        }
        st.session_state.memoryscope_history.append(entry)
        st.rerun()

    if st.session_state.memoryscope_history:
        latest = st.session_state.memoryscope_history[-1]
        st.subheader("Latest demonstration result")
        c1, c2, c3 = st.columns(3)
        c1.metric("Scenario runs this session", len(st.session_state.memoryscope_history))
        c2.metric("Latest severity", latest["Severity"])
        c3.metric("Run type", "SIMULATED")
        st.markdown(f"**Scenario:** {latest['Scenario']}")
        st.markdown(f"**Indicators:** {latest['Indicators']}")
        st.markdown(f"**Suggested analyst triage:** {latest['Triage']}")
    else:
        st.info("No demonstration scenarios have been run in this session yet.")

    st.caption("Scenario results are illustrative training content. They are not malware verdicts and are not included in the project's recorded model evaluation metrics.")

# ---------------------------------------------------------------------
# HISTORY — actual interactive scenario runs in this browser session
# ---------------------------------------------------------------------
elif page == "History":
    st.markdown('<div class="section-eyebrow">ACTIVITY RECORD • CURRENT SESSION</div>', unsafe_allow_html=True)
    st.header("Analysis History")
    history = st.session_state.get("memoryscope_history", [])
    st.info("This history records interactive Scenario Lab runs in the current Streamlit session. It does not claim to represent past forensic scans, and it resets when the session ends.")
    st.metric("Scenario demonstrations run", len(history))
    if history:
        history_df = pd.DataFrame(history)
        st.dataframe(history_df[["Run", "Time", "Scenario", "Severity", "Mode"]], width="stretch", hide_index=True)
        with st.expander("View investigation notes for each run"):
            st.dataframe(history_df[["Run", "Scenario", "Indicators", "Triage"]], width="stretch", hide_index=True)
        csv_data = history_df.to_csv(index=False).encode("utf-8")
        st.download_button("Download session history (CSV)", data=csv_data, file_name="memoryscope_session_history.csv", mime="text/csv")
    else:
        st.write("Run a scenario in **Scenario Lab** to create the first history entry.")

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

    # Separate interactive demonstrations from the recorded external benchmark.
    st.divider()
    st.markdown('<div class="section-eyebrow">SUPPLEMENTARY ACTIVITY • CURRENT SESSION</div>', unsafe_allow_html=True)
    st.subheader("Scenario investigation activity")
    st.caption(
        "The figures below count Scenario Lab demonstrations performed in this active session. "
        "They are not additional MemMal-D2024 samples and do not change the external benchmark results."
    )
    activity = st.session_state.get("memoryscope_history", [])
    total_runs = len(activity)
    severity_counts = {level: sum(1 for item in activity if item.get("Severity") == level)
                       for level in ("High", "Medium", "Low")}
    a1, a2, a3, a4 = st.columns(4)
    a1.metric("Scenario demonstrations", total_runs)
    a2.metric("High severity", severity_counts["High"])
    a3.metric("Medium severity", severity_counts["Medium"])
    a4.metric("Low severity", severity_counts["Low"])
    if activity:
        activity_df = pd.DataFrame(activity)
        st.dataframe(
            activity_df[["Run", "Time", "Scenario", "Severity", "Mode"]],
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("No Scenario Lab demonstrations have been recorded in this session yet. Open Scenario Lab and run a demonstration to populate this activity panel.")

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
