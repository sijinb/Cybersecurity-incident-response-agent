"""
core/ollama_client.py
──────────────────────
Cloud LLM client for Veridian Secure — Groq Cloud Edition.

This module is the drop-in replacement for the previous local Ollama client.
It provides the same public API (get_llm, invoke_llm) so all downstream agent
modules work without modification. Only the backend changes:

  Before: ChatOllama  → localhost:11434 (requires Docker + pulled model)
  After:  ChatGroq    → api.groq.com    (cloud API, zero local infrastructure)

Model: llama-3.1-8b-instant on Groq
  • Free tier: ~14,400 requests/day, 6,000 tokens/minute
  • Latency: ~200-400ms (much faster than local Ollama on CPU)
  • Temperature=0 maintained for deterministic SOC audit output

API Key: read from st.secrets["LLM_API_KEY"] (see config.py _get_secret()).
"""

from langchain_groq import ChatGroq
from config import get_llm_api_key, GROQ_MODEL, LLM_TEMPERATURE

# ── Module-level singleton LLM instance ──────────────────────────────────────
# Lazy-loaded on first access via get_llm(). Singleton avoids re-initialising
# the Groq HTTP client (which sets up connection pools) on every agent call.
_llm_instance: ChatGroq | None = None
_last_api_key: str | None = None


def get_llm(
    model: str | None = None,
    temperature: float | None = None,
) -> ChatGroq:
    """
    Return a configured ChatGroq instance.

    Uses the module-level singleton for default parameters. If custom model
    or temperature is requested, a fresh instance is created (useful for
    one-off experiments without affecting the shared singleton).

    Args:
        model:       Override the default model name from config.py.
                     Pass None to use the configured GROQ_MODEL.
        temperature: Override the default temperature from config.py.
                     Pass None to use the configured LLM_TEMPERATURE.

    Returns:
        ChatGroq: A ready-to-use LLM client connected to the Groq Cloud API.

    Raises:
        ValueError: If LLM_API_KEY is empty (not set in secrets).
    """
    api_key = get_llm_api_key()
    if not api_key:
        raise ValueError(
            "LLM_API_KEY is not set. "
            "Add it to .streamlit/secrets.toml (local) or the Streamlit Cloud "
            "Secrets UI (production). Get a free key at https://console.groq.com/keys"
        )

    # If caller wants non-default settings, create a fresh (non-singleton) instance
    if model is not None or temperature is not None:
        return ChatGroq(
            model=model or GROQ_MODEL,
            temperature=temperature if temperature is not None else LLM_TEMPERATURE,
            api_key=api_key,
        )

    # Default path: return (or lazily create/refresh) the shared singleton
    global _llm_instance, _last_api_key
    if _llm_instance is None or _last_api_key != api_key:
        _llm_instance = ChatGroq(
            model=GROQ_MODEL,
            temperature=LLM_TEMPERATURE,
            api_key=api_key,
        )
        _last_api_key = api_key
    return _llm_instance


def invoke_llm(prompt: str, **kwargs) -> str:
    """
    Convenience wrapper: invoke the default LLM with a plain-text prompt and
    return the response content as a string.

    This simplifies the common pattern of:
        llm = get_llm()
        response = llm.invoke(prompt)
        text = response.content

    Args:
        prompt:  The prompt string to send to the LLM.
        **kwargs: Additional keyword arguments forwarded to ChatGroq.invoke().

    Returns:
        str: The LLM's response text content.
    """
    llm = get_llm()
    response = llm.invoke(prompt, **kwargs)
    return response.content
