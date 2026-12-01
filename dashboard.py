import os
import json
import hmac
import hashlib
import base64
import time

from pathlib import Path
from datetime import datetime, timezone

import pandas as pd
import plotly.express as px
import streamlit as st


# ============================================================
# CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Security Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "logs" / "audit.jsonl"

LOGIN_DURATION = 12 * 60 * 60

ADMIN_PASSWORD = os.getenv(
    "LLM_SENTINEL_ADMIN_PASSWORD",
    ""
)

SESSION_SECRET = os.getenv(
    "LLM_SENTINEL_SESSION_SECRET",
    ADMIN_PASSWORD
)


# ============================================================
# CSS
# ============================================================

st.markdown("""
<style>

@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'DM Sans', sans-serif;
}

.stApp {
    background: #0b1220;
    color: #e5edf8;
}

.block-container {
    max-width: 1600px;
    padding-top: 1.5rem;
    padding-bottom: 3rem;
}

header[data-testid="stHeader"] {
    background: transparent;
}

[data-testid="stToolbar"] {
    display: none;
}

/* SIDEBAR */

[data-testid="stSidebar"] {
    background: #111c2e;
    border-right: 1px solid #25344b;
}

[data-testid="stSidebar"] * {
    color: #dbe7f5;
}

.brand {
    font-size: 1.4rem;
    font-weight: 800;
    color: #ffffff;
}

.brand span {
    color: #35c6d2;
}

/* HERO */

.hero {
    background: linear-gradient(120deg, #172941, #102033);
    border: 1px solid #2b415d;
    border-radius: 15px;
    padding: 1.3rem 1.5rem;
    margin-bottom: 1.3rem;
}

.hero h1 {
    color: #ffffff;
    font-size: 1.7rem;
    margin: 0;
}

/* SECTION HEADINGS */

.section-title {
    color: #f1f6fc;
    font-size: 1.15rem;
    font-weight: 800;
    margin-top: 1.5rem;
    margin-bottom: .8rem;
}

/* METRICS */

[data-testid="stMetric"] {
    background: linear-gradient(145deg, #172a43, #132238);
    border: 1px solid #304966;
    border-radius: 13px;
    padding: 1rem;
    min-height: 110px;
}

[data-testid="stMetricLabel"] {
    color: #c3d2e5 !important;
    font-weight: 700;
}

[data-testid="stMetricValue"] {
    color: #ffffff !important;
    font-weight: 800;
}

/* PANELS */

.panel {
    background: #142238;
    border: 1px solid #293d57;
    border-radius: 13px;
    padding: 1rem;
    margin-bottom: 1rem;
}

.panel h4 {
    color: #ffffff;
    margin-top: 0;
}

/* INPUTS */

.stTextInput label,
.stSelectbox label,
.stMultiSelect label,
.stDateInput label {
    color: #eaf2ff !important;
    font-weight: 700 !important;
}

.stTextInput input {
    background-color: #172941 !important;
    color: #ffffff !important;
    border: 1px solid #52708f !important;
    border-radius: 9px !important;
    min-height: 43px !important;
}

.stTextInput input::placeholder {
    color: #c0ccda !important;
}

/* DROPDOWNS */

.stSelectbox div[data-baseweb="select"] > div {
    background-color: #172941 !important;
    border: 1px solid #52708f !important;
    border-radius: 9px !important;
    color: #ffffff !important;
}

.stSelectbox div[data-baseweb="select"] span {
    color: #ffffff !important;
}

[data-baseweb="popover"],
[data-baseweb="menu"] {
    background-color: #172941 !important;
}

[role="option"] {
    color: #ffffff !important;
}

/* BUTTONS */

.stButton button {
    background-color: #1c3554 !important;
    color: #ffffff !important;
    border: 1px solid #52708f !important;
    border-radius: 9px !important;
    font-weight: 700 !important;
}

.stButton button p {
    color: #ffffff !important;
}

.stButton button:hover {
    border-color: #35c6d2 !important;
}

/* DOWNLOAD */

.stDownloadButton button {
    background-color: #087eaa !important;
    color: #ffffff !important;
    border: 1px solid #35c6d2 !important;
    border-radius: 9px !important;
    font-weight: 800 !important;
    padding: .65rem 1.2rem !important;
}

/* TABLE */

[data-testid="stDataFrame"] {
    border: 1px solid #293d57;
    border-radius: 10px;
}

/* EXPANDERS */

[data-testid="stExpander"] {
    background: #142238;
    border: 1px solid #293d57;
    border-radius: 10px;
}

/* GENERAL */

hr {
    border-color: #293d57;
}

</style>
""", unsafe_allow_html=True)


# ============================================================
# OWNER AUTHENTICATION
# ============================================================

def create_login_token():

    payload = {
        "authenticated": True,
        "expires": int(time.time()) + LOGIN_DURATION
    }

    encoded = base64.urlsafe_b64encode(
        json.dumps(payload).encode("utf-8")
    ).decode("utf-8").rstrip("=")

    signature = hmac.new(
        SESSION_SECRET.encode("utf-8"),
        encoded.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()

    return f"{encoded}.{signature}"


def verify_login_token(token):

    if not token or not SESSION_SECRET:
        return False

    try:

        encoded, supplied_signature = token.split(".", 1)

        expected_signature = hmac.new(
            SESSION_SECRET.encode("utf-8"),
            encoded.encode("utf-8"),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(
            supplied_signature,
            expected_signature
        ):
            return False

        padded = encoded + "=" * (-len(encoded) % 4)

        payload = json.loads(
            base64.urlsafe_b64decode(padded.encode("utf-8"))
        )

        return (
            payload.get("authenticated") is True
            and int(payload.get("expires", 0)) > int(time.time())
        )

    except Exception:
        return False


def owner_login():

    st.markdown("""
    <div class="hero">
        <h1>🛡️ Security Dashboard</h1>
    </div>
    """, unsafe_allow_html=True)

    if not ADMIN_PASSWORD or not SESSION_SECRET:

        st.error("Owner authentication is not configured.")

        st.code(
            'set "LLM_SENTINEL_ADMIN_PASSWORD=YourStrongPassword123!"'
        )

        st.info(
            "Set the password in the terminal before starting the dashboard."
        )

        return

    with st.form("owner_login"):

        password = st.text_input(
            "Owner password",
            type="password"
        )

        submitted = st.form_submit_button(
            "Sign in",
            use_container_width=True
        )

    if submitted:

        if hmac.compare_digest(password, ADMIN_PASSWORD):

            st.query_params["owner_token"] = create_login_token()

            st.session_state.owner_authenticated = True

            st.rerun()

        else:

            st.error("Incorrect password.")


# ============================================================
# AUTHENTICATION CHECK
# ============================================================

def is_authenticated():

    token = st.query_params.get("owner_token", "")

    if verify_login_token(token):
        return True

    st.session_state.owner_authenticated = False

    return False


if not is_authenticated():

    owner_login()
    st.stop()


# ============================================================
# LOGOUT
# ============================================================

def logout():

    st.session_state.owner_authenticated = False

    st.query_params.clear()

    st.rerun()


# ============================================================
# TIMEZONE HANDLING
# ============================================================

def convert_to_local_timezone(value):

    if value is None:
        return pd.NaT

    try:

        timestamp = pd.Timestamp(value)

        if pd.isna(timestamp):
            return pd.NaT

        if timestamp.tzinfo is None:
            timestamp = timestamp.tz_localize("UTC")

        return timestamp.tz_convert(
            datetime.now().astimezone().tzinfo
        )

    except Exception:
        return pd.NaT


def format_timestamp(value):

    if pd.isna(value):
        return "Unavailable"

    try:
        return value.strftime("%d %b %Y, %I:%M:%S %p")
    except Exception:
        return "Unavailable"


# ============================================================
# DATA LOADING
# ============================================================

def load_events():

    rows = []

    if LOG_FILE.exists():

        with LOG_FILE.open("r", encoding="utf-8") as handle:

            for line in handle:

                try:

                    if line.strip():
                        rows.append(json.loads(line))

                except json.JSONDecodeError:
                    continue

    df = pd.DataFrame(rows)

    if df.empty:
        return df

    # Support both older and newer audit log formats.

    aliases = {
        "ip_address": ["client_ip", "ip_address"],
        "message_evidence": ["prompt", "message", "message_evidence"],
        "incident_id": ["incident_id", "request_id"],
        "detection_reasons": ["detection_reasons", "reasons"],
        "username": ["username", "user_name"],
        "user_id": ["user_id"],
        "session_id": ["session_id"],
        "chat_id": ["chat_id"],
        "request_id": ["request_id"],
        "detected_categories": ["detected_categories"],
        "ml_prediction": ["ml_prediction"],
        "ml_confidence": ["ml_confidence"],
        "ml_model": ["ml_model"],
        "response_filter_decision": ["response_filter_decision"],
        "gateway_decision": ["gateway_decision"],
        "decision": ["decision"],
        "risk_score": ["risk_score"],
        "event_type": ["event_type"],
        "source": ["source"],
        "timestamp": ["timestamp"],
        "rule_based_result": ["rule_based_result"],
        "machine_learning_result": ["machine_learning_result"],
        "message_length": ["message_length"],
        "identity_verified": ["identity_verified"],
        "identity_source": ["identity_source"],
        "user_agent": ["user_agent"],
        "is_incident": ["is_incident"]
    }

    for target, possible_sources in aliases.items():

        if target not in df.columns:

            for source in possible_sources:

                if source in df.columns:
                    df[target] = df[source]
                    break

        if target not in df.columns:
            df[target] = None

    # Derive missing message length.

    df["message_length"] = df.apply(
        lambda row: (
            len(str(row["message_evidence"]))
            if pd.isna(row["message_length"])
            and pd.notna(row["message_evidence"])
            else row["message_length"]
        ),
        axis=1
    )

    # Normalize timestamps to laptop timezone.

    df["timestamp"] = df["timestamp"].apply(
        convert_to_local_timezone
    )

    df["risk_score"] = pd.to_numeric(
        df["risk_score"],
        errors="coerce"
    ).fillna(0)

    df["ml_confidence"] = pd.to_numeric(
        df["ml_confidence"],
        errors="coerce"
    )

    df["display_decision"] = (
        df["gateway_decision"]
        .fillna(df["decision"])
        .fillna("UNKNOWN")
        .astype(str)
    )

    df["incident_id"] = (
        df["incident_id"]
        .fillna(df["request_id"])
        .fillna("UNKNOWN")
        .astype(str)
    )

    defaults = {
        "ip_address": "Unknown",
        "username": "Anonymous",
        "user_id": "Anonymous",
        "session_id": "Unavailable",
        "chat_id": "Unavailable",
        "source": "Unknown",
        "event_type": "Unknown",
        "ml_prediction": "Unknown"
    }

    for column, default in defaults.items():

        df[column] = df[column].where(
            df[column].notna(),
            default
        ).astype(str)

    return df.sort_values(
        "timestamp",
        ascending=False,
        na_position="last"
    ).reset_index(drop=True)


# ============================================================
# HELPERS
# ============================================================

def display_value(value):

    if value is None:
        return "Unavailable"

    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)

    try:

        if pd.isna(value):
            return "Unavailable"

    except (TypeError, ValueError):
        pass

    if str(value).strip() == "":
        return "Unavailable"

    return str(value)


def get_categories(value):

    if isinstance(value, list):

        return ", ".join(
            str(item) for item in value
        ) if value else "None"

    if isinstance(value, str) and value:
        return value

    return "None"


def get_reasons(value):

    if isinstance(value, list):
        return value

    if isinstance(value, str) and value:
        return [value]

    return []


def get_severity(score):

    if score >= 90:
        return "CRITICAL"

    if score >= 70:
        return "HIGH"

    if score >= 40:
        return "MEDIUM"

    return "LOW"


def is_blocked(value):

    return "BLOCK" in str(value).upper()


def is_review(value):

    return "REVIEW" in str(value).upper()


def is_suspicious(row):

    decision = str(row["display_decision"]).upper()

    return (
        is_blocked(decision)
        or is_review(decision)
        or row["risk_score"] >= 70
        or str(row["ml_prediction"]).upper() == "MALICIOUS"
    )


def chart_layout(fig, height=350):

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(
            family="DM Sans",
            color="#dbe7f5"
        ),
        height=height,
        margin=dict(
            t=25,
            b=35,
            l=25,
            r=25
        ),
        legend_title_text=""
    )

    fig.update_xaxes(gridcolor="#293d57")
    fig.update_yaxes(gridcolor="#293d57")

    return fig


# ============================================================
# SIDEBAR
# ============================================================

with st.sidebar:

    st.markdown(
        '<div class="brand">🛡️ LLM <span>SENTINEL</span></div>',
        unsafe_allow_html=True
    )

    st.markdown("---")

    page = st.radio(
        "Navigation",
        [
            "Overview",
            "Incidents",
            "Users & IPs",
            "Analytics",
            "Audit Logs"
        ],
        label_visibility="collapsed"
    )

    st.markdown("---")

    if st.button("↻ Refresh", use_container_width=True):
        st.rerun()

    if st.button("Sign out", use_container_width=True):
        logout()


# ============================================================
# LOAD DATA
# ============================================================

events = load_events()

total = len(events)

if total:

    decisions = events["display_decision"].str.upper()

    blocked = int(decisions.apply(is_blocked).sum())

    review = int(decisions.apply(is_review).sum())

    allowed = int(
        decisions.isin(["ALLOW", "MASKED"]).sum()
    )

    critical = int(
        (events["risk_score"] >= 90).sum()
    )

    high = int(
        (
            (events["risk_score"] >= 70)
            & (events["risk_score"] < 90)
        ).sum()
    )

    avg_risk = float(events["risk_score"].mean())

    suspicious_count = int(
        events.apply(is_suspicious, axis=1).sum()
    )

    unique_ips = events["ip_address"].nunique()

else:

    blocked = 0
    review = 0
    allowed = 0
    critical = 0
    high = 0
    avg_risk = 0
    suspicious_count = 0
    unique_ips = 0


# ============================================================
# HEADER
# ============================================================

st.markdown("""
<div class="hero">
    <h1>Security Dashboard</h1>
</div>
""", unsafe_allow_html=True)


# ============================================================
# PAGE 1: OVERVIEW
# ============================================================

if page == "Overview":

    cols = st.columns(5)

    metrics = [
        ("Total Events", total),
        ("Blocked", blocked),
        ("Allowed / Masked", allowed),
        ("Critical", critical),
        ("Average Risk", f"{avg_risk:.1f}/100")
    ]

    for col, (label, value) in zip(cols, metrics):

        with col:
            st.metric(label, value)

    st.markdown(
        '<div class="section-title">Activity</div>',
        unsafe_allow_html=True
    )

    left, right = st.columns(2)

    with left:

        st.markdown("#### Gateway Decisions")

        if total:

            counts = (
                events["display_decision"]
                .value_counts()
                .reset_index()
            )

            counts.columns = ["Decision", "Events"]

            fig = px.pie(
                counts,
                names="Decision",
                values="Events",
                hole=0.58
            )

            fig.update_traces(
                textposition="inside",
                textinfo="percent+label"
            )

            st.plotly_chart(
                chart_layout(fig),
                use_container_width=True
            )

        else:
            st.info("No events recorded.")

    with right:

        st.markdown("#### Risk Distribution")

        if total:

            fig = px.histogram(
                events,
                x="risk_score",
                nbins=15
            )

            fig.update_layout(
                xaxis_title="Risk Score",
                yaxis_title="Events"
            )

            st.plotly_chart(
                chart_layout(fig),
                use_container_width=True
            )

        else:
            st.info("No risk data available.")

    st.markdown(
        '<div class="section-title">Recent Activity</div>',
        unsafe_allow_html=True
    )

    if total:

        recent = events.head(15).copy()

        recent_display = pd.DataFrame({
            "Incident ID": recent["incident_id"],
            "Time": recent["timestamp"].apply(format_timestamp),
            "IP Address": recent["ip_address"],
            "User ID": recent["user_id"],
            "Decision": recent["display_decision"],
            "Risk": recent["risk_score"],
            "Severity": recent["risk_score"].apply(get_severity),
            "Category": recent["detected_categories"].apply(get_categories)
        })

        st.dataframe(
            recent_display,
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info("Send a message through the chatbot to generate events.")

    cols = st.columns(3)

    cols[0].metric("Suspicious Events", suspicious_count)
    cols[1].metric("High-Risk Events", high)
    cols[2].metric("Unique IP Addresses", unique_ips)


# ============================================================
# PAGE 2: INCIDENTS
# ============================================================

elif page == "Incidents":

    st.markdown(
        '<div class="section-title">Incident Investigation</div>',
        unsafe_allow_html=True
    )

    if events.empty:

        st.info("No incidents available.")

    else:

        incidents = events[
            events.apply(is_suspicious, axis=1)
        ].copy()

        if incidents.empty:

            st.success("No suspicious incidents found.")

        else:

            search = st.text_input(
                "Search",
                placeholder="Incident ID, IP, user or message...",
                key="incident_search"
            )

            if search:

                mask = incidents.astype(str).apply(
                    lambda col: col.str.contains(
                        search,
                        case=False,
                        na=False
                    )
                ).any(axis=1)

                incidents = incidents[mask]

            if incidents.empty:

                st.warning("No matching incidents.")

            else:

                incidents = incidents.reset_index(drop=True)

                incident_options = {}

                for index, row in incidents.iterrows():

                    label = (
                        f"{row['incident_id']} | "
                        f"{row['display_decision']} | "
                        f"Risk {row['risk_score']} | "
                        f"{row['ip_address']}"
                    )

                    incident_options[label] = index

                selected = st.selectbox(
                    "Select incident",
                    list(incident_options.keys())
                )

                incident = incidents.iloc[
                    incident_options[selected]
                ]

                st.markdown("---")

                st.subheader(
                    f"Incident: {incident['incident_id']}"
                )

                cols = st.columns(4)

                cols[0].metric(
                    "Risk Score",
                    f"{incident['risk_score']}/100"
                )

                cols[1].metric(
                    "Decision",
                    incident["display_decision"]
                )

                cols[2].metric(
                    "Severity",
                    get_severity(incident["risk_score"])
                )

                confidence = incident["ml_confidence"]

                cols[3].metric(
                    "ML Confidence",
                    f"{confidence:.2%}"
                    if pd.notna(confidence)
                    else "Unavailable"
                )

                st.markdown("---")

                st.markdown("### Source")

                left, right = st.columns(2)

                with left:

                    st.write("**Username:**", display_value(incident["username"]))
                    st.write("**User ID:**", display_value(incident["user_id"]))
                    st.write("**IP Address:**", display_value(incident["ip_address"]))
                    st.write("**Identity Status:**", display_value(incident["identity_verified"]))

                with right:

                    st.write("**Session ID:**", display_value(incident["session_id"]))
                    st.write("**Chat ID:**", display_value(incident["chat_id"]))
                    st.write("**Source:**", display_value(incident["source"]))
                    st.write("**Identity Source:**", display_value(incident["identity_source"]))

                st.markdown("---")

                st.markdown("### Message")

                message = incident["message_evidence"]

                if pd.notna(message) and str(message).strip():

                    st.code(str(message), language="text")

                else:

                    st.warning("Message evidence unavailable.")

                st.write(
                    "**Message Length:**",
                    display_value(incident["message_length"])
                )

                st.markdown("---")

                st.markdown("### Detection")

                st.write(
                    "**Categories:**",
                    get_categories(incident["detected_categories"])
                )

                st.write(
                    "**ML Prediction:**",
                    display_value(incident["ml_prediction"])
                )

                st.write(
                    "**ML Model:**",
                    display_value(incident["ml_model"])
                )

                reasons = get_reasons(
                    incident["detection_reasons"]
                )

                st.write("**Detection Reasons:**")

                if reasons:

                    for reason in reasons:
                        st.warning(str(reason))

                else:

                    st.info("No detection reasons recorded.")

                with st.expander("Rule-Based Detector Details"):

                    data = incident["rule_based_result"]

                    if isinstance(data, dict):
                        st.json(data)
                    else:
                        st.info("Unavailable.")

                with st.expander("Machine Learning Details"):

                    data = incident["machine_learning_result"]

                    if isinstance(data, dict):
                        st.json(data)
                    else:
                        st.info("Unavailable.")

                st.markdown("---")

                st.markdown("### Gateway Action")

                st.write(
                    "**Decision:**",
                    incident["display_decision"]
                )

                st.write(
                    "**Output Filter:**",
                    display_value(incident["response_filter_decision"])
                )

                st.write(
                    "**Time:**",
                    format_timestamp(incident["timestamp"])
                )

                st.write(
                    "**Request ID:**",
                    display_value(incident["request_id"])
                )

                st.write(
                    "**Incident ID:**",
                    display_value(incident["incident_id"])
                )

                st.write(
                    "**User Agent:**",
                    display_value(incident["user_agent"])
                )


# ============================================================
# PAGE 3: USERS & IPS
# ============================================================

elif page == "Users & IPs":

    st.markdown(
        '<div class="section-title">Source Intelligence</div>',
        unsafe_allow_html=True
    )

    if events.empty:

        st.info("No source information available.")

    else:

        suspicious = events[
            events.apply(is_suspicious, axis=1)
        ].copy()

        st.markdown("### Suspicious IP Addresses")

        if not suspicious.empty:

            ip_summary = (
                suspicious.groupby("ip_address")
                .agg(
                    incidents=("incident_id", "count"),
                    average_risk=("risk_score", "mean"),
                    last_seen=("timestamp", "max"),
                    affected_users=("user_id", "nunique")
                )
                .reset_index()
                .sort_values("incidents", ascending=False)
            )

            ip_summary["average_risk"] = (
                ip_summary["average_risk"].round(1)
            )

            ip_summary = ip_summary.rename(
                columns={
                    "ip_address": "IP Address",
                    "incidents": "Suspicious Events",
                    "average_risk": "Average Risk",
                    "last_seen": "Last Seen",
                    "affected_users": "Distinct Users"
                }
            )

            ip_summary["Last Seen"] = (
                ip_summary["Last Seen"].apply(format_timestamp)
            )

            st.dataframe(
                ip_summary,
                use_container_width=True,
                hide_index=True
            )

        else:

            st.success("No suspicious source activity.")

        st.markdown("### User Activity")

        user_summary = (
            events.groupby(
                ["user_id", "username", "ip_address"]
            )
            .agg(
                total_events=("incident_id", "count"),
                blocked_events=(
                    "display_decision",
                    lambda values: sum(
                        is_blocked(value)
                        for value in values
                    )
                ),
                average_risk=("risk_score", "mean"),
                last_activity=("timestamp", "max")
            )
            .reset_index()
            .sort_values("total_events", ascending=False)
        )

        user_summary["average_risk"] = (
            user_summary["average_risk"].round(1)
        )

        user_summary = user_summary.rename(
            columns={
                "user_id": "User ID",
                "username": "Username",
                "ip_address": "IP Address",
                "total_events": "Total Events",
                "blocked_events": "Blocked Events",
                "average_risk": "Average Risk",
                "last_activity": "Last Activity"
            }
        )

        user_summary["Last Activity"] = (
            user_summary["Last Activity"].apply(format_timestamp)
        )

        st.dataframe(
            user_summary,
            use_container_width=True,
            hide_index=True
        )

        st.info(
            "An IP address is a source indicator, not proof of individual identity."
        )


# ============================================================
# PAGE 4: ANALYTICS
# ============================================================

elif page == "Analytics":

    st.markdown(
        '<div class="section-title">Threat Analytics</div>',
        unsafe_allow_html=True
    )

    if events.empty:

        st.info("No analytics available.")

    else:

        left, right = st.columns(2)

        with left:

            st.markdown("### Attack Categories")

            category_values = []

            for value in events["detected_categories"]:

                if isinstance(value, list):
                    category_values.extend(value)

                elif isinstance(value, str) and value:
                    category_values.append(value)

            if category_values:

                category_df = (
                    pd.Series(category_values)
                    .value_counts()
                    .reset_index()
                )

                category_df.columns = [
                    "Category",
                    "Events"
                ]

                fig = px.bar(
                    category_df,
                    x="Category",
                    y="Events",
                    text="Events"
                )

                st.plotly_chart(
                    chart_layout(fig),
                    use_container_width=True
                )

            else:

                st.info("No categories recorded.")

        with right:

            st.markdown("### ML Predictions")

            ml_counts = (
                events["ml_prediction"]
                .fillna("UNKNOWN")
                .value_counts()
                .reset_index()
            )

            ml_counts.columns = [
                "Prediction",
                "Events"
            ]

            fig = px.bar(
                ml_counts,
                x="Prediction",
                y="Events",
                text="Events"
            )

            st.plotly_chart(
                chart_layout(fig),
                use_container_width=True
            )

        st.markdown("### Risk Severity")

        severity_df = events.copy()

        severity_df["severity"] = (
            severity_df["risk_score"].apply(get_severity)
        )

        severity_counts = (
            severity_df["severity"]
            .value_counts()
            .reindex(
                ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                fill_value=0
            )
            .reset_index()
        )

        severity_counts.columns = [
            "Severity",
            "Events"
        ]

        fig = px.bar(
            severity_counts,
            x="Severity",
            y="Events",
            text="Events"
        )

        st.plotly_chart(
            chart_layout(fig),
            use_container_width=True
        )

        st.markdown("### Event Timeline")

        timeline = events.dropna(
            subset=["timestamp"]
        ).copy()

        if not timeline.empty:

            timeline = (
                timeline.set_index("timestamp")
                .resample("1h")
                .size()
                .reset_index(name="Events")
            )

            fig = px.line(
                timeline,
                x="timestamp",
                y="Events",
                markers=True
            )

            st.plotly_chart(
                chart_layout(fig),
                use_container_width=True
            )


# ============================================================
# PAGE 5: AUDIT LOGS
# ============================================================

elif page == "Audit Logs":

    st.markdown(
        '<div class="section-title">Audit Logs</div>',
        unsafe_allow_html=True
    )

    if events.empty:

        st.info("No audit records available.")

    else:

        search = st.text_input(
            "Search",
            placeholder="Incident ID, IP, user, decision or message...",
            key="audit_search"
        )

        filtered = events.copy()

        if search:

            mask = filtered.astype(str).apply(
                lambda col: col.str.contains(
                    search,
                    case=False,
                    na=False
                )
            ).any(axis=1)

            filtered = filtered[mask]

        col1, col2 = st.columns(2)

        with col1:

            decision_options = (
                ["All"]
                + sorted(
                    filtered["display_decision"]
                    .dropna()
                    .astype(str)
                    .unique()
                    .tolist()
                )
            )

            selected_decision = st.selectbox(
                "Decision",
                decision_options
            )

        with col2:

            event_options = (
                ["All"]
                + sorted(
                    filtered["event_type"]
                    .dropna()
                    .astype(str)
                    .unique()
                    .tolist()
                )
            )

            selected_event = st.selectbox(
                "Event Type",
                event_options
            )

        if selected_decision != "All":

            filtered = filtered[
                filtered["display_decision"] == selected_decision
            ]

        if selected_event != "All":

            filtered = filtered[
                filtered["event_type"] == selected_event
            ]

        st.markdown("---")

        st.caption(
            f"{len(filtered)} matching events / {total} total"
        )

        audit = pd.DataFrame({
            "Incident ID": filtered["incident_id"],
            "Request ID": filtered["request_id"],
            "Time": filtered["timestamp"].apply(format_timestamp),
            "Event": filtered["event_type"],
            "IP Address": filtered["ip_address"],
            "User ID": filtered["user_id"],
            "Decision": filtered["display_decision"],
            "Risk": filtered["risk_score"],
            "Categories": filtered["detected_categories"].apply(get_categories),
            "ML Prediction": filtered["ml_prediction"]
        })

        st.dataframe(
            audit,
            use_container_width=True,
            hide_index=True,
            height=450
        )

        st.markdown("### Export")

        st.download_button(
            label="Download CSV",
            data=filtered.to_csv(index=False).encode("utf-8"),
            file_name="security_audit.csv",
            mime="text/csv",
            type="primary"
        )