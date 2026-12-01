import json
import uuid
import threading

from pathlib import Path
from datetime import datetime, timezone


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent

LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "audit.jsonl"

LOG_LOCK = threading.Lock()

MAX_PROMPT_LENGTH = 4000


# ============================================================
# AUDIT LOGGER
# ============================================================

def log_security_event(
    event_type: str,
    source: str,
    inspection: dict,
    gateway_decision: str,
    response_filter_decision: str = None,
    user_id: str = None,
    session_id: str = None,
    chat_id: str = None,
    client_ip: str = None,
    prompt: str = None
) -> dict:

    rule_result = inspection.get("rule_based", {}) or {}
    ml_result = inspection.get("machine_learning", {}) or {}

    decision = inspection.get("decision")

    reasons = inspection.get("reasons", []) or []

    categories = rule_result.get("categories", []) or []

    # --------------------------------------------------------
    # IDENTIFY SECURITY INCIDENTS
    # --------------------------------------------------------

    suspicious_decisions = {
        "BLOCK",
        "REVIEW",
        "BLOCKED_BY_INPUT_GUARD",
        "BLOCKED_BY_OUTPUT_FILTER"
    }

    is_incident = (
        decision in suspicious_decisions
        or gateway_decision in suspicious_decisions
    )

    request_id = str(uuid.uuid4())

    incident_id = (
        str(uuid.uuid4())
        if is_incident
        else None
    )

    # --------------------------------------------------------
    # PROMPT STORAGE
    # --------------------------------------------------------

    prompt_text = None

    if prompt is not None:
        prompt_text = str(prompt)[:MAX_PROMPT_LENGTH]

    # --------------------------------------------------------
    # EVENT RECORD
    # --------------------------------------------------------

    event = {
        "request_id": request_id,

        "incident_id": incident_id,

        "timestamp": datetime.now(timezone.utc).isoformat(),

        "event_type": event_type,

        "source": source,

        "user_id": user_id or "anonymous",

        "session_id": session_id,

        "chat_id": chat_id,

        "client_ip": client_ip or "unknown",

        "prompt": prompt_text,

        "decision": decision,

        "gateway_decision": gateway_decision,

        "risk_score": inspection.get("risk_score"),

        "detected_categories": categories,

        "detection_reasons": reasons,

        "ml_prediction": ml_result.get("prediction"),

        "ml_confidence": ml_result.get("confidence"),

        "rule_detector": rule_result.get("detector"),

        "ml_model": ml_result.get("model"),

        "response_filter_decision": response_filter_decision,

        "is_incident": is_incident
    }

    # --------------------------------------------------------
    # WRITE JSONL AUDIT LOG
    # --------------------------------------------------------

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    with LOG_LOCK:

        with open(
            LOG_FILE,
            "a",
            encoding="utf-8"
        ) as file:

            file.write(
                json.dumps(event, ensure_ascii=False) + "\n"
            )

    return event