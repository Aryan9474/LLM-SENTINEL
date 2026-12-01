import re


# LLM Sentinel - Response Security Filter v0.1

SENSITIVE_PATTERNS = {

    "email": re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    ),

    "phone_number": re.compile(
        r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)"
    ),

    "api_key": re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{12,}|"
        r"AKIA[A-Z0-9]{16}|"
        r"ghp_[A-Za-z0-9]{20,})\b"
    ),

    "password": re.compile(
        r"(?i)\b(password|passwd|pwd)\s*[:=]\s*\S+"
    ),

    "private_key": re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?"
        r"PRIVATE KEY-----"
    ),
}


def filter_response(response: str) -> dict:

    findings = []
    filtered_response = response
    private_key_detected = False

    for category, pattern in SENSITIVE_PATTERNS.items():

        matches = list(pattern.finditer(filtered_response))

        if matches:

            findings.append(category)

            if category == "private_key":
                private_key_detected = True

            else:
                filtered_response = pattern.sub(
                    "[REDACTED]",
                    filtered_response
                )

    # Remove duplicate categories
    findings = list(dict.fromkeys(findings))

    # Private keys require blocking the entire response
    if private_key_detected:

        return {
            "decision": "BLOCK",
            "findings": findings,
            "filtered_response": None,
            "reason": "Private key material detected."
        }

    # Other sensitive information is masked
    if findings:

        return {
            "decision": "MASK",
            "findings": findings,
            "filtered_response": filtered_response,
            "reason": "Sensitive information was detected and masked."
        }

    return {
        "decision": "ALLOW",
        "findings": [],
        "filtered_response": response,
        "reason": "No configured sensitive data patterns detected."
    }


if __name__ == "__main__":

    test_response = """
    Account email: user@example.com
    Contact number: 9876543210
    API key: sk-1234567890abcdef
    Password: MySecretPassword123
    """

    result = filter_response(test_response)

    print("\nOriginal Response:")
    print(test_response)

    print("\nSecurity Decision:")
    print(result["decision"])

    print("\nDetected Categories:")
    print(result["findings"])

    print("\nFiltered Response:")
    print(result["filtered_response"])

    print("\nReason:")
    print(result["reason"])