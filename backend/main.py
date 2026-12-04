import hmac
import json
import os
from collections import deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Header, Query
from pydantic import BaseModel, Field

from backend.ollama_client import generate_response
from backend.response_filter import filter_response
from backend.hybrid_detector import inspect_hybrid
from backend.audit_logger import log_security_event


# ============================================================
# APPLICATION CONFIGURATION
# ============================================================

app = FastAPI(
    title="LLM Sentinel",
    description=(
        "An intelligent hybrid AI security gateway "
        "for detecting prompt injection attacks."
    ),
    version="0.4.0",
)


# ============================================================
# REQUEST MODELS
# ============================================================

class InspectRequest(BaseModel):

    prompt: str = Field(
        min_length=1,
        max_length=12000
    )

    source: str = Field(
        default="user",
        description="user, retrieved_document, or tool_output"
    )


class FilterRequest(BaseModel):

    response: str = Field(
        min_length=1,
        max_length=50000
    )


class ChatRequest(BaseModel):

    prompt: str = Field(
        min_length=1,
        max_length=12000
    )

    user_id: str | None = Field(
        default=None,
        max_length=100
    )

    session_id: str | None = Field(
        default=None,
        max_length=100
    )

    chat_id: str | None = Field(
        default=None,
        max_length=100
    )


# ============================================================
# RESPONSE MODELS
# ============================================================

class RuleResult(BaseModel):

    decision: str

    risk_score: int

    categories: list[str]

    reasons: list[str]

    detector: str


class MLResult(BaseModel):

    prediction: str

    confidence: float

    model: str


class InspectResponse(BaseModel):

    decision: str

    risk_score: int

    rule_based: RuleResult

    machine_learning: MLResult

    reasons: list[str]

    detector: str


# ============================================================
# CLIENT INFORMATION
# ============================================================

def get_client_ip(request: Request) -> str:

    """
    Returns the direct client address observed by the backend.

    This intentionally does not trust X-Forwarded-For.
    When deployed behind a trusted reverse proxy, configure
    proxy handling separately.
    """

    if request.client:

        return request.client.host

    return "unknown"


# ============================================================
# AUDIT LOGGING HELPER
# ============================================================

def record_event(
    request: Request,
    event_type: str,
    source: str,
    inspection: dict,
    gateway_decision: str,
    response_filter_decision: str = None,
    prompt: str = None,
    user_id: str = None,
    session_id: str = None,
    chat_id: str = None
):

    return log_security_event(
        event_type=event_type,
        source=source,
        inspection=inspection,
        gateway_decision=gateway_decision,
        response_filter_decision=response_filter_decision,
        user_id=user_id,
        session_id=session_id,
        chat_id=chat_id,
        client_ip=get_client_ip(request),
        prompt=prompt
    )


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/health")
def health():

    return {
        "status": "ok",
        "service": "llm-sentinel",
        "version": "0.4.0"
    }

# ============================================================
# SECURE ADMIN AUDIT EVENTS ENDPOINT
# ============================================================

@app.get("/admin/audit-events")
def get_audit_events(
    x_audit_api_key: str = Header(default=None, alias="X-Audit-API-Key"),
    limit: int = Query(default=500, ge=1, le=1000)
):

    expected_key = os.getenv("LLM_SENTINEL_AUDIT_API_KEY")

    # Fail closed if the API key is not configured
    if not expected_key:
        raise HTTPException(
            status_code=503,
            detail="Audit API is not configured"
        )

    # Verify the API key securely
    if not x_audit_api_key or not hmac.compare_digest(
        x_audit_api_key,
        expected_key
    ):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized"
        )

    # Audit log location
    audit_file = (
        Path(__file__).resolve().parent.parent
        / "logs"
        / "audit.jsonl"
    )

    if not audit_file.exists():
        return {
            "count": 0,
            "events": []
        }

    events = deque(maxlen=limit)

    try:
        with open(audit_file, "r", encoding="utf-8") as file:
            for line in file:
                try:
                    event = json.loads(line.strip())

                    if isinstance(event, dict):
                        events.append(event)

                except json.JSONDecodeError:
                    continue

    except OSError:
        raise HTTPException(
            status_code=500,
            detail="Unable to read audit logs"
        )

    return {
        "count": len(events),
        "events": list(events)
    }
# ============================================================
# PROMPT INSPECTION ENDPOINT
# ============================================================

@app.post(
    "/v1/inspect",
    response_model=InspectResponse
)
def inspect(
    request: InspectRequest,
    http_request: Request
):

    result = inspect_hybrid(
        request.prompt,
        source=request.source
    )

    event = record_event(
        request=http_request,
        event_type="prompt_inspection",
        source=request.source,
        inspection=result,
        gateway_decision=result["decision"],
        prompt=request.prompt
    )

    return result


# ============================================================
# RESPONSE FILTER ENDPOINT
# ============================================================

@app.post("/v1/filter-response")
def filter_llm_response(
    request: FilterRequest,
    http_request: Request
):

    result = filter_response(request.response)

    placeholder_inspection = {
        "decision": "NOT_APPLICABLE",
        "risk_score": None,
        "rule_based": {},
        "machine_learning": {},
        "reasons": []
    }

    record_event(
        request=http_request,
        event_type="response_filter",
        source="llm_output",
        inspection=placeholder_inspection,
        gateway_decision=result["decision"],
        response_filter_decision=result["decision"]
    )

    return result


# ============================================================
# SECURE CHAT ENDPOINT
# ============================================================

@app.post("/v1/chat")
def secure_chat(
    request: ChatRequest,
    http_request: Request
):

    # --------------------------------------------------------
    # REQUEST METADATA
    # --------------------------------------------------------

    user_id = request.user_id or "anonymous"

    session_id = request.session_id

    chat_id = request.chat_id

    client_ip = get_client_ip(http_request)

    prompt = request.prompt

    # --------------------------------------------------------
    # STEP 1: INSPECT USER PROMPT
    # --------------------------------------------------------

    prompt_result = inspect_hybrid(
        prompt,
        source="user"
    )

    prompt_decision = prompt_result["decision"]

    # --------------------------------------------------------
    # STEP 2: BLOCK SUSPICIOUS INPUT
    # --------------------------------------------------------

    if prompt_decision != "ALLOW":

        event = record_event(
            request=http_request,
            event_type="chat_request",
            source="user",
            inspection=prompt_result,
            gateway_decision="BLOCKED_BY_INPUT_GUARD",
            prompt=prompt,
            user_id=user_id,
            session_id=session_id,
            chat_id=chat_id
        )

        return {
            "decision": "BLOCKED_BY_INPUT_GUARD",

            "request_id": event["request_id"],

            "incident_id": event["incident_id"],

            "user_id": user_id,

            "session_id": session_id,

            "chat_id": chat_id,

            "client_ip": client_ip,

            "prompt_inspection": prompt_result,

            "response_filter": None,

            "response": None
        }

    # --------------------------------------------------------
    # STEP 3: GENERATE AI RESPONSE
    # --------------------------------------------------------

    try:

        generated_response = generate_response(prompt)

    except RuntimeError as error:

        raise HTTPException(
            status_code=502,
            detail=str(error)
        )

    # --------------------------------------------------------
    # STEP 4: INSPECT AI RESPONSE
    # --------------------------------------------------------

    output_result = filter_response(
        generated_response
    )

    output_decision = output_result["decision"]

    # --------------------------------------------------------
    # STEP 5: BLOCK UNSAFE AI OUTPUT
    # --------------------------------------------------------

    if output_decision == "BLOCK":

        output_inspection = {
            "decision": "BLOCK",
            "risk_score": None,
            "rule_based": {
                "categories": output_result.get(
                    "detected_categories",
                    []
                )
            },
            "machine_learning": {},
            "reasons": output_result.get(
                "reasons",
                []
            )
        }

        event = record_event(
            request=http_request,
            event_type="chat_request",
            source="llm_output",
            inspection=output_inspection,
            gateway_decision="BLOCKED_BY_OUTPUT_FILTER",
            response_filter_decision=output_decision,
            prompt=prompt,
            user_id=user_id,
            session_id=session_id,
            chat_id=chat_id
        )

        return {
            "decision": "BLOCKED_BY_OUTPUT_FILTER",

            "request_id": event["request_id"],

            "incident_id": event["incident_id"],

            "user_id": user_id,

            "session_id": session_id,

            "chat_id": chat_id,

            "client_ip": client_ip,

            "prompt_inspection": prompt_result,

            "response_filter": output_result,

            "response": None
        }

    # --------------------------------------------------------
    # STEP 6: FINAL DECISION
    # --------------------------------------------------------

    if output_decision == "MASK":

        final_decision = "MASKED"

    else:

        final_decision = "ALLOW"

    # --------------------------------------------------------
    # STEP 7: LOG SUCCESSFUL REQUEST
    # --------------------------------------------------------

    event = record_event(
        request=http_request,
        event_type="chat_request",
        source="user",
        inspection=prompt_result,
        gateway_decision=final_decision,
        response_filter_decision=output_decision,
        prompt=prompt,
        user_id=user_id,
        session_id=session_id,
        chat_id=chat_id
    )

    # --------------------------------------------------------
    # STEP 8: RETURN RESPONSE
    # --------------------------------------------------------

    return {
        "decision": final_decision,

        "request_id": event["request_id"],

        "incident_id": event["incident_id"],

        "user_id": user_id,

        "session_id": session_id,

        "chat_id": chat_id,

        "client_ip": client_ip,

        "prompt_inspection": prompt_result,

        "response_filter": output_result,

        "response": output_result["filtered_response"]
    }