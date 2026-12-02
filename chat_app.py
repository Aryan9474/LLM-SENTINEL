import json
import sqlite3
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

import streamlit as st
import os


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "chat_history.db"
API_URL = os.getenv(
    "API_URL",
    "http://llm-sentinel.onrender.com"
).rstrip("/")

# ============================================================
# DATABASE
# ============================================================

def db_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS chats (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id TEXT NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            result_json TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(chat_id) REFERENCES chats(id) ON DELETE CASCADE
        )
        """
    )

    connection.commit()
    return connection


def list_chats():
    with db_connection() as db:
        return db.execute(
            """
            SELECT id, title, updated_at
            FROM chats
            ORDER BY updated_at DESC
            """
        ).fetchall()


def create_chat():
    chat_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()

    with db_connection() as db:
        db.execute(
            """
            INSERT INTO chats (id, title, created_at, updated_at)
            VALUES (?, ?, ?, ?)
            """,
            (chat_id, "New chat", now, now),
        )

    return chat_id


def delete_chat(chat_id):
    with db_connection() as db:
        db.execute(
            "DELETE FROM messages WHERE chat_id = ?",
            (chat_id,),
        )

        db.execute(
            "DELETE FROM chats WHERE id = ?",
            (chat_id,),
        )


def get_messages(chat_id):
    with db_connection() as db:
        return db.execute(
            """
            SELECT role, content
            FROM messages
            WHERE chat_id = ?
            ORDER BY id
            """,
            (chat_id,),
        ).fetchall()


def save_message(chat_id, role, content, result=None):
    now = datetime.now(timezone.utc).isoformat()

    with db_connection() as db:
        db.execute(
            """
            INSERT INTO messages
                (chat_id, role, content, result_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                chat_id,
                role,
                content,
                json.dumps(result) if result is not None else None,
                now,
            ),
        )

        db.execute(
            "UPDATE chats SET updated_at = ? WHERE id = ?",
            (now, chat_id),
        )


def set_chat_title(chat_id, title):
    title = " ".join(str(title).split())[:48]

    if title:
        with db_connection() as db:
            db.execute(
                """
                UPDATE chats
                SET title = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    title,
                    datetime.now(timezone.utc).isoformat(),
                    chat_id,
                ),
            )


# ============================================================
# BACKEND CONNECTION
# ============================================================

def api_chat(prompt, chat_id=None):

    payload = {
        "prompt": prompt,
        "user_id": st.session_state.sentinel_user_id,
        "session_id": st.session_state.sentinel_session_id,
        "chat_id": chat_id
    }

    data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(
        f"{API_URL}/v1/chat",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            return response.status, json.loads(
                response.read().decode("utf-8")
            )

    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")

        try:
            return error.code, json.loads(body)
        except json.JSONDecodeError:
            return error.code, {"detail": body}

    except urllib.error.URLError as error:
        return 0, {"detail": str(error.reason)}

    except Exception as error:
        return 0, {"detail": str(error)}
    try:
        with urllib.request.urlopen(request, timeout=180) as response:

            raw = response.read().decode("utf-8")

            return response.status, json.loads(raw) if raw else {}

    except urllib.error.HTTPError as exc:

        try:
            detail = json.loads(exc.read().decode("utf-8"))
        except Exception:
            detail = {"detail": str(exc)}

        return exc.code, detail

    except Exception as exc:

        return 0, {"detail": str(exc)}


def assistant_text(result):

    response = result.get("response")

    if response:
        return str(response)

    decision = result.get("decision", "REQUEST_STOPPED")

    if decision == "BLOCKED_BY_INPUT_GUARD":
        return (
            "I can’t help with that request because it was blocked by "
            "the application's security checks."
        )

    if decision == "BLOCKED_BY_OUTPUT_FILTER":
        return (
            "The response was withheld because it matched a protected-data rule."
        )

    return "I couldn't generate a response. Please try again."


# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="LLM Sentinel",
    layout="wide",
    initial_sidebar_state="expanded",
)
st.markdown("""
<style>
[data-testid="stAppDeployButton"] {
    display: none !important;
}
</style>
""", unsafe_allow_html=True)

# ============================================================
# STYLING
# ============================================================

st.markdown(
    """
    <style>

    @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&display=swap');

    /* GENERAL */

    html, body, [class*="css"] {
        font-family: 'DM Sans', sans-serif;
    }

    .stApp {
        background: #F6F8FB;
        color: #202B3A;
    }

    .block-container {
        max-width: 1100px;
        padding-top: 3.5rem;
        padding-bottom: 6rem;
    }

    #MainMenu, footer {
        visibility: hidden;
    }


    /* SIDEBAR */

    [data-testid="stSidebar"] {
        background: #FFFFFF;
        border-right: 1px solid #E6EAF0;
    }

    [data-testid="stSidebar"] > div:first-child {
        padding-top: 3.5rem;
    }

    .brand {
        color: #202B3A;
        font-size: 1.55rem;
        font-weight: 700;
        letter-spacing: -1px;
        padding: 0.25rem 0.35rem 0;
    }

    .brand span {
        color: #3478C8;
    }

    .brand-subtitle {
        color: #929CAB;
        font-size: 0.72rem;
        font-weight: 600;
        letter-spacing: 1.3px;
        text-transform: uppercase;
        padding: 0.25rem 0.4rem 1.5rem;
    }


    /* SIDEBAR BUTTONS */

    [data-testid="stSidebar"] .stButton button {
        border-radius: 10px;
        min-height: 41px;
        text-align: left;
        font-size: 0.88rem;
        font-weight: 500;
        transition: background 0.15s ease, border 0.15s ease;
    }

    [data-testid="stSidebar"] .stButton button[kind="primary"] {
        background: #3478C8;
        border: 1px solid #3478C8;
        color: #FFFFFF;
        font-weight: 600;
    }

    [data-testid="stSidebar"] .stButton button[kind="primary"]:hover {
        background: #2867B0;
        border-color: #2867B0;
    }

    [data-testid="stSidebar"] .stButton button[kind="secondary"] {
        background: #EAF2FC;
        border: 1px solid #D8E6F7;
        color: #245F9F;
        font-weight: 600;
    }

    [data-testid="stSidebar"] .stButton button[kind="tertiary"] {
        background: transparent;
        border: 1px solid transparent;
        color: #465365;
    }

    [data-testid="stSidebar"] .stButton button[kind="tertiary"]:hover {
        background: #F1F5FA;
        border-color: #E6ECF3;
        color: #245F9F;
    }


    /* RECENT CHATS */

    .sidebar-label {
        color: #8994A3;
        font-size: 0.70rem;
        font-weight: 700;
        letter-spacing: 1.15px;
        text-transform: uppercase;
        padding: 1.45rem 0.35rem 0.65rem;
    }

    .sidebar-empty {
        color: #929CAB;
        font-size: 0.84rem;
        line-height: 1.6;
        padding: 0.35rem;
    }


    /* MAIN HEADER */

    .top-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        border-bottom: 1px solid #E6EAF0;
        padding: 0.15rem 0 1rem;
        margin-bottom: 1.5rem;
    }

    .header-title {
        color: #263447;
        font-size: 1.05rem;
        font-weight: 700;
        letter-spacing: -0.2px;
    }

    .header-status {
        color: #25865F;
        background: #E9F6EF;
        border: 1px solid #D5EDDF;
        border-radius: 20px;
        font-size: 0.72rem;
        font-weight: 600;
        padding: 0.32rem 0.7rem;
    }


    /* WELCOME SCREEN */

    .welcome {
        text-align: center;
        padding: 5.5rem 1rem 3rem;
    }

    .welcome h1 {
        color: #202B3A;
        font-size: 2.1rem;
        font-weight: 700;
        letter-spacing: -1.2px;
        margin: 0 0 0.65rem;
    }

    .welcome p {
        color: #8792A1;
        font-size: 0.98rem;
        margin: 0;
    }

    .welcome-accent {
        width: 42px;
        height: 3px;
        border-radius: 4px;
        background: #3478C8;
        margin: 1.35rem auto;
    }


    /* MESSAGE CARDS */

    [data-testid="stChatMessage"] {
        background: #FFFFFF;
        border: 1px solid #E6EAF0;
        border-radius: 14px;
        padding: 14px 18px;
        margin-bottom: 16px;
        box-shadow: 0 2px 8px rgba(30, 50, 80, 0.035);
    }


    /* RESPONSE TYPOGRAPHY */

    [data-testid="stMarkdownContainer"] {
        color: #293647;
        font-size: 0.96rem;
        line-height: 1.75;
        overflow-wrap: anywhere;
    }

    [data-testid="stMarkdownContainer"] h1,
    [data-testid="stMarkdownContainer"] h2,
    [data-testid="stMarkdownContainer"] h3 {
        color: #202B3A;
        line-height: 1.4;
        margin-top: 1.1rem;
        margin-bottom: 0.55rem;
    }

    [data-testid="stMarkdownContainer"] p {
        margin-bottom: 0.8rem;
    }

    [data-testid="stMarkdownContainer"] ul,
    [data-testid="stMarkdownContainer"] ol {
        padding-left: 1.5rem;
        margin-top: 0.4rem;
        margin-bottom: 0.9rem;
    }

    [data-testid="stMarkdownContainer"] li {
        margin-bottom: 0.35rem;
    }

    [data-testid="stMarkdownContainer"] code {
        background: #EFF3F8;
        color: #245F9F;
        border-radius: 5px;
        padding: 0.12rem 0.35rem;
        font-size: 0.86em;
    }

    [data-testid="stMarkdownContainer"] pre {
        background: #202B3A;
        border: 1px solid #34445A;
        border-radius: 10px;
    }

    [data-testid="stMarkdownContainer"] pre code {
        background: transparent;
        color: #F4F7FB;
        padding: 0;
    }


    /* CHAT INPUT */

    [data-testid="stChatInput"] {
        background: #FFFFFF;
        border: 1px solid #DCE3EC;
        border-radius: 16px;
        box-shadow: 0 5px 22px rgba(31, 50, 75, 0.07);
    }

    [data-testid="stChatInput"]:focus-within {
        border-color: #75A5D9;
        box-shadow: 0 5px 22px rgba(52, 120, 200, 0.12);
    }

    [data-testid="stChatInput"] textarea {
        color: #202B3A;
        font-family: 'DM Sans', sans-serif;
    }


    /* RESPONSIVE */

    @media (max-width: 768px) {

        .block-container {
            padding-left: 1rem;
            padding-right: 1rem;
        }

        .welcome {
            padding-top: 3rem;
        }

        .welcome h1 {
            font-size: 1.65rem;
        }

    }

    </style>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# SESSION AND ACTIVE CHAT
# ============================================================

all_chats = list_chats()
valid_chat_ids = [row["id"] for row in all_chats]

if st.session_state.get("active_chat_id") not in valid_chat_ids:
    st.session_state.active_chat_id = create_chat()

active_chat_id = st.session_state.active_chat_id


# ============================================================
# SIDEBAR
# ============================================================

with st.sidebar:

    st.markdown(
        '<div class="brand">LLM <span>Sentinel</span></div>'
        '<div class="brand-subtitle">AI Security Gateway</div>',
        unsafe_allow_html=True,
    )

    # NEW CHAT

    if st.button(
        "＋  New chat",
        use_container_width=True,
        type="primary",
    ):
        st.session_state.active_chat_id = create_chat()
        st.rerun()

    # RECENT CONVERSATIONS

    st.markdown(
        '<div class="sidebar-label">Recent conversations</div>',
        unsafe_allow_html=True,
    )

    chats = list_chats()

    if chats:

        for chat in chats:

            chat_id = chat["id"]
            title = chat["title"] or "New chat"

            short_title = (
                title if len(title) <= 30 else title[:27] + "..."
            )

            is_active = chat_id == active_chat_id

            label = (
                ("●  " if is_active else "○  ")
                + short_title
            )

            if st.button(
                label,
                key=f"open_chat_{chat_id}",
                use_container_width=True,
                type="secondary" if is_active else "tertiary",
            ):

                st.session_state.active_chat_id = chat_id
                st.rerun()

    else:

        st.markdown(
            '<div class="sidebar-empty">'
            'Your conversations will appear here.'
            '</div>',
            unsafe_allow_html=True,
        )

    # DELETE CURRENT CHAT

    st.markdown("---")

    if st.button(
        "Delete current chat",
        use_container_width=True,
    ):

        delete_chat(active_chat_id)

        remaining_chats = list_chats()

        if remaining_chats:
            st.session_state.active_chat_id = remaining_chats[0]["id"]
        else:
            st.session_state.active_chat_id = create_chat()

        st.rerun()


# ============================================================
# MAIN HEADER
# ============================================================

st.markdown(
    '<div class="top-header">'
    '<div class="header-title">LLM Sentinel</div>'
    '<div class="header-status">● Ready</div>'
    '</div>',
    unsafe_allow_html=True,
)


# ============================================================
# MESSAGE RENDERING
# ============================================================

def render_message(role, content):

    """
    Display messages using Streamlit's native chat component.

    Native Markdown rendering supports:
    - Headings
    - Bold and italic text
    - Bullet and numbered lists
    - Code blocks
    - Links
    """

    if role == "user":

        left_space, message_column = st.columns([1.2, 3.8])

        with message_column:

            with st.chat_message("user"):
                st.markdown(str(content))

    else:

        message_column, right_space = st.columns([4.2, 0.8])

        with message_column:

            with st.chat_message("assistant"):
                st.markdown(str(content))


# ============================================================
# LOAD AND DISPLAY CONVERSATION
# ============================================================

messages = get_messages(active_chat_id)

if not messages:

    st.markdown(
        '<div class="welcome">'
        '<h1>What can I help you with?</h1>'
        '<div class="welcome-accent"></div>'
        '<p>Start a conversation with LLM Sentinel.</p>'
        '</div>',
        unsafe_allow_html=True,
    )

else:

    for message in messages:

        render_message(
            message["role"],
            message["content"],
        )


# ============================================================
# CHAT INPUT AND BACKEND REQUEST
# ============================================================

prompt = st.chat_input(
    "Message LLM Sentinel..."
)

if prompt and prompt.strip():

    clean_prompt = prompt.strip()

    # SAVE USER MESSAGE

    save_message(
        active_chat_id,
        "user",
        clean_prompt,
    )

    # SET TITLE FROM FIRST MESSAGE

    if not messages:

        set_chat_title(
            active_chat_id,
            clean_prompt,
        )

    # SEND REQUEST TO BACKEND

    with st.spinner("LLM Sentinel is preparing a response..."):

        status_code, result = api_chat(clean_prompt, active_chat_id)
    # SUCCESSFUL RESPONSE

    if status_code == 200:

        answer = assistant_text(result)

        save_message(
            active_chat_id,
            "assistant",
            answer,
            result,
        )

    # BACKEND ERROR

    else:

        detail = result.get(
            "detail",
            "Could not connect to the server.",
        )

        if isinstance(detail, dict):

            detail = detail.get(
                "message",
                str(detail),
            )

        error_message = (
            "I couldn't connect to the LLM Sentinel server. "
            "Please make sure the backend is running, then try again.\n\n"
            f"Details: {detail}"
        )

        save_message(
            active_chat_id,
            "assistant",
            error_message,
        )

    # REFRESH CHAT

    st.rerun()

# ============================================================
# USER IDENTITY
# ============================================================

if "sentinel_user_id" not in st.session_state:
    st.session_state.sentinel_user_id = str(uuid.uuid4())

if "sentinel_session_id" not in st.session_state:
    st.session_state.sentinel_session_id = str(uuid.uuid4())