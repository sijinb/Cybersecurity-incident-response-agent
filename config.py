"""
config.py
─────────
Central configuration for Veridian Secure — Cloud-Native Edition.

All secrets are read from Streamlit secrets (st.secrets) with a graceful
fallback to environment variables / python-dotenv for local development.
This means the same config.py works both locally (via .env) and on
Streamlit Community Cloud (via the Secrets UI) without any code changes.

Secret loading priority:
  1. st.secrets["KEY"]          ← Streamlit Cloud / local .streamlit/secrets.toml
  2. os.environ["KEY"]          ← shell environment / .env loaded by dotenv
  3. Hard-coded default (safe)  ← non-secret tuneable parameters only
"""

import os

# ── Load .env for local development (no-op in production/Streamlit Cloud) ───
try:
    from dotenv import load_dotenv
    load_dotenv(override=True)
except ImportError:
    pass  # python-dotenv is optional; Streamlit Cloud doesn't need it


def _get_secret(key: str, default: str = "") -> str:
    """
    Retrieve a secret with Streamlit → env → default fallback chain.

    If the retrieved Streamlit secret is empty or a placeholder, it falls back
    to the environment variable, reloading .env to bypass any Streamlit-injected
    placeholders.
    """
    val = ""
    try:
        import streamlit as st
        # Log to Streamlit Cloud console for debugging
        print(f"DEBUG secrets: checking for key '{key}' in st.secrets. Loaded keys: {list(st.secrets.keys())}")
        val = st.secrets.get(key, "")
    except Exception as e:
        print(f"DEBUG secrets: exception reading st.secrets: {e}")
        pass

    if not val or "YOUR_GROQ_API_KEY" in val:
        try:
            from dotenv import load_dotenv
            load_dotenv(override=True)
        except ImportError:
            pass
        val = os.environ.get(key, default)

    return val if val else default


def get_llm_api_key() -> str:
    """Retrieve the LLM API key dynamically at runtime."""
    return _get_secret("LLM_API_KEY", "")


# ═══════════════════════════════════════════════════════════════════════════════
# Groq Cloud LLM — hosted llama3.1 inference (replaces local Ollama)
# ═══════════════════════════════════════════════════════════════════════════════
# Model options on Groq free tier (as of 2025):
#   llama-3.1-8b-instant   — fastest, best for real-time SOC dashboards
#   llama-3.1-70b-versatile — higher quality, slower (use for report synthesis)
#   mixtral-8x7b-32768      — large context window alternative

LLM_API_KEY      = get_llm_api_key()   # Keep for backwards compatibility
GROQ_MODEL       = os.getenv("GROQ_MODEL", "llama-3.1-8b-instant")
LLM_TEMPERATURE  = float(os.getenv("LLM_TEMPERATURE", "0.0"))  # 0 = deterministic for SOC audit trails

# ═══════════════════════════════════════════════════════════════════════════════
# Threat Detection thresholds — tune per deployment environment
# ═══════════════════════════════════════════════════════════════════════════════
# Window: how many minutes of recent logs to consider for brute-force detection
BRUTEFORCE_WINDOW_MIN = int(os.getenv("BRUTEFORCE_WINDOW_MIN", "1"))
# Threshold: minimum failed login count from a single IP to flag as suspicious
BRUTEFORCE_THRESHOLD  = int(os.getenv("BRUTEFORCE_THRESHOLD", "5"))

# ═══════════════════════════════════════════════════════════════════════════════
# NVD CVE API — National Vulnerability Database cross-referencing
# ═══════════════════════════════════════════════════════════════════════════════
NVD_API_URL     = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_MAX_RESULTS = int(os.getenv("NVD_MAX_RESULTS", "5"))
NVD_API_KEY     = _get_secret("NVD_API_KEY", "")  # optional — raises rate limit 5→50 req/30s

# ═══════════════════════════════════════════════════════════════════════════════
# Network Scanning — lab use only
# ═══════════════════════════════════════════════════════════════════════════════
# ⚠️ NEVER point at external IPs without explicit written authorisation.
# The default is localhost for safe out-of-the-box testing.
SCAN_TARGET_IP = os.getenv("SCAN_TARGET_IP", "127.0.0.1")

# ═══════════════════════════════════════════════════════════════════════════════
# RAG / Embeddings — HuggingFace sentence-transformers (CPU, no API key)
# ═══════════════════════════════════════════════════════════════════════════════
# Runs fully locally inside the Streamlit Cloud container.
# Model is ~90MB, cached after first download.
HF_EMBED_MODEL  = os.getenv("HF_EMBED_MODEL", "all-MiniLM-L6-v2")
