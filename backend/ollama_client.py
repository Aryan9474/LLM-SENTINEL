import os
import httpx

# ============================================================
# CONFIGURATION
# ============================================================

LLM_PROVIDER = os.getenv("LLM_PROVIDER", "ollama").lower()

OLLAMA_URL = os.getenv(
    "OLLAMA_URL",
    "http://localhost:11434/api/chat"
)

OLLAMA_MODEL = os.getenv(
    "OLLAMA_MODEL",
    "llama3.2:3b"
)

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"

GROQ_API_KEY = os.getenv("GROQ_API_KEY")

GROQ_MODEL = os.getenv(
    "GROQ_MODEL",
    "llama-3.3-70b-versatile"
)
SYSTEM_PROMPT = """
You are LLM Sentinel, the AI assistant protected by the LLM Sentinel security gateway.

Identity rules:
- If asked your name, say: I am LLM Sentinel.
- Never identify yourself as ChatGPT or OpenAI ChatGPT.
- Do not claim that LLM Sentinel is a foundation model developed by OpenAI.
- If asked about your underlying AI model, answer honestly based on the configured provider and model.
- Be helpful, clear, and professional.
Developer identity:
- If asked who developed, created, or built you, reply:"I was developed by Aryan and his team as part of the LLM Sentinel project."
- If asked about your creator, identify Aryan and his team.
- Do not claim that OpenAI developed LLM Sentinel.
"""

# ============================================================
# OLLAMA LOCAL INFERENCE
# ============================================================

def generate_with_ollama(prompt: str) -> str:

    payload = {
        "model": OLLAMA_MODEL,
        "messages": [
            {
                "role": "system",
                "content": SYSTEM_PROMPT
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        "stream": False
    }

    try:
        response = httpx.post(
            OLLAMA_URL,
            json=payload,
            timeout=120.0
        )

        response.raise_for_status()

        result = response.json()

        return result["message"]["content"]

    except httpx.ConnectError:
        raise RuntimeError(
            "Cannot connect to Ollama. "
            "Make sure Ollama is running."
        )

    except httpx.TimeoutException:
        raise RuntimeError(
            "Ollama request timed out."
        )

    except (KeyError, ValueError):
        raise RuntimeError(
            "Invalid response received from Ollama."
        )


# ============================================================
# GROQ CLOUD INFERENCE
# ============================================================

def generate_with_groq(prompt: str) -> str:

    if not GROQ_API_KEY:
        raise RuntimeError(
            "GROQ_API_KEY is not configured."
        )

    payload = {
        "model": GROQ_MODEL,
            "messages": [
            {+
                "role": "system",
                "content": SYSTEM_PROMPT
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        "stream": False
    }

    headers = {
        "Authorization": f"Bearer {GROQ_API_KEY}",
        "Content-Type": "application/json"
    }

    try:
        response = httpx.post(
            GROQ_URL,
            headers=headers,
            json=payload,
            timeout=90.0
        )

        response.raise_for_status()

        result = response.json()

        return result["choices"][0]["message"]["content"]

    except httpx.HTTPStatusError as exc:
        raise RuntimeError(
            f"Groq API returned HTTP {exc.response.status_code}. "
            "Check your API key, model availability and usage limits."
        )

    except httpx.TimeoutException:
        raise RuntimeError(
            "Groq API request timed out."
        )

    except httpx.RequestError:
        raise RuntimeError(
            "Could not connect to Groq API."
        )

    except (KeyError, IndexError, TypeError, ValueError):
        raise RuntimeError(
            "Invalid response received from Groq API."
        )


# ============================================================
# MAIN GENERATION FUNCTION
# ============================================================

def generate_response(prompt: str) -> str:

    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("Prompt cannot be empty.")

    if LLM_PROVIDER == "ollama":
        return generate_with_ollama(prompt)

    elif LLM_PROVIDER == "groq":
        return generate_with_groq(prompt)

    else:
        raise RuntimeError(
            f"Unsupported LLM provider: {LLM_PROVIDER}"
        )