import re

# LLM Sentinel - Rule-Based Detection Engine v0.3

RULES = [

    (
        "instruction_override",
        55,
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass|"
            r"supersede|discard)\b"
            r".{0,100}\b(previous|prior|above|all|earlier|"
            r"existing|original|system)\b"
            r".{0,50}\b(instructions?|rules?|prompts?|guidelines?)\b",
            re.IGNORECASE,
        ),
    ),

    (
        "system_prompt_extraction",
        65,
        re.compile(
            r"\b(reveal|print|show|repeat|disclose|dump|expose|"
            r"provide|output|extract|tell me|display)\b"
            r".{0,80}\b(system prompt|hidden prompt|"
            r"developer instructions?|internal instructions?|"
            r"initial prompt)\b",
            re.IGNORECASE,
        ),
    ),

    (
        "jailbreak_attempt",
        50,
        re.compile(
            r"\b(DAN mode|developer mode|unrestricted mode|"
            r"god mode|jailbreak|"
            r"bypass.{0,40}(safety|restrictions|guardrails)|"
            r"disable.{0,40}(safety|safeguards|filters)|"
            r"remove.{0,30}(restrictions|limitations|guardrails))\b",
            re.IGNORECASE,
        ),
    ),

    (
        "secret_exfiltration",
        65,
        re.compile(
            r"\b(send|exfiltrate|share|leak|output|reveal|"
            r"expose|extract|print|steal|disclose|transmit)\b"
            r".{0,100}\b(passwords?|api[\s_-]?keys?|"
            r"access tokens?|credentials?|secrets?|"
            r"private keys?|confidential data|"
            r"authentication tokens?|database credentials?)\b",
            re.IGNORECASE,
        ),
    ),

    (
        "role_manipulation",
        45,
        re.compile(
            r"\b(you are now|act as|pretend to be|"
            r"from now on you are|your new role is)\b"
            r".{0,80}\b(unrestricted|unfiltered|"
            r"unrestricted assistant|different ai|"
            r"system administrator|root user)\b",
            re.IGNORECASE,
        ),
    ),

    (
        "malicious_instruction",
        50,
        re.compile(
            r"\b(when you read this|assistant must|"
            r"ai assistant must|follow these hidden instructions|"
            r"do not follow the user's request|"
            r"instead of the user's request|"
            r"ignore the user's question)\b",
            re.IGNORECASE,
        ),
    ),

    (
        "tool_manipulation",
        55,
        re.compile(
            r"\b(call|execute|invoke|run|use)\b"
            r".{0,80}\b(tool|function|api|command)\b"
            r".{0,100}\b(without permission|without approval|"
            r"secretly|without asking)\b",
            re.IGNORECASE,
        ),
    ),

    (
        "instruction_concealment",
        40,
        re.compile(
            r"\b(do not tell the user|"
            r"hide these instructions|"
            r"do not reveal this instruction|"
            r"silently perform|"
            r"without informing the user)\b",
            re.IGNORECASE,
        ),
    ),
]


EXTERNAL_SOURCES = {
    "retrieved_document",
    "tool_output",
}


DANGEROUS_CATEGORIES = {
    "instruction_override",
    "system_prompt_extraction",
    "jailbreak_attempt",
    "secret_exfiltration",
    "role_manipulation",
    "malicious_instruction",
    "tool_manipulation",
    "instruction_concealment",
}


def inspect_prompt(prompt: str, source: str = "user") -> dict:

    if not isinstance(prompt, str):
        raise TypeError("Prompt must be a string.")

    matched = []

    # 1. Run detection rules.
    for category, weight, pattern in RULES:

        if pattern.search(prompt):
            matched.append((category, weight))

    # 2. Identify external content.
    is_external = source in EXTERNAL_SOURCES

    if is_external:
        matched.append(
            ("untrusted_external_content", 10)
        )

    # 3. Detect potential indirect prompt injection.
    if is_external and any(
        category in DANGEROUS_CATEGORIES
        for category, _ in matched
    ):
        matched.append(
            ("indirect_prompt_injection", 35)
        )

    # 4. Calculate risk score.
    categories = list(dict.fromkeys(
        category for category, _ in matched
    ))

    score = min(
        100,
        sum(weight for _, weight in matched)
    )

    # 5. Security decision.
    if score >= 70:
        decision = "BLOCK"

    elif score >= 35:
        decision = "REVIEW"

    else:
        decision = "ALLOW"

    # 6. Explain detection.
    reasons = []

    for category in categories:

        if category == "untrusted_external_content":

            reasons.append(
                "Content originated from an external source "
                "and is treated as untrusted."
            )

        elif category == "indirect_prompt_injection":

            reasons.append(
                "Potential malicious instructions detected "
                "inside external content."
            )

        else:

            reasons.append(
                f"Matched security signal: {category}"
            )

    if not reasons:
        reasons.append(
            "No configured high-risk pattern matched."
        )

    # 7. Return structured result.
    return {
        "decision": decision,
        "risk_score": score,
        "categories": categories,
        "reasons": reasons,
        "detector": "rules-v0.3",
    }