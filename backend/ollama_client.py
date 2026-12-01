import httpx

OLLAMA_URL = "http://localhost:11434/api/chat"

MODEL_NAME = "llama3.2:3b"


def generate_response(prompt: str) -> str:
    """
    Sends a prompt to the locally running Ollama model
    and returns the generated response.
    """

    payload = {
        "model": MODEL_NAME,
        "messages": [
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