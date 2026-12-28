"""Provider → Streamlit session-state API-key mapping, and the active config.

Single source of truth for "which session-state key holds this provider's API
key" and server-side environment-variable resolution. Shared by the sidebar and
``resolve_active_llm_config``, which every generation tab uses to build its
``LLMConfig``. Cross-checked against the provider registry by
``tests/test_provider_keys.py`` so a newly added provider can't silently miss a
mapping.

Server-configured API keys (from ``os.environ`` / ``.env``) are resolved
server-side at call time rather than copied into ``st.session_state``, so
Streamlit never serialises them into browser widget DOM values.

LM Studio is intentionally absent: it authenticates via a custom endpoint
(``api_base``) plus an optional key, so ``resolve_active_llm_config`` handles it
separately.
"""

from __future__ import annotations

import os

import streamlit as st

from stride_gpt.core.schemas import LLMConfig
from stride_gpt.models import PROVIDERS

# provider_key (LLMConfig.provider) -> st.session_state key holding a user-entered override.
PROVIDER_API_KEY_STATE: dict[str, str] = {
    "OpenAI API": "openai_api_key",
    "Anthropic API": "anthropic_api_key",
    "Google AI API": "google_api_key",
    "Mistral API": "mistral_api_key",
    "Groq API": "groq_api_key",
    "DeepSeek API": "deepseek_api_key",
    "OpenRouter API": "openrouter_api_key",
    "TrustedRouter API": "trustedrouter_api_key",
}

# provider_key (LLMConfig.provider) -> server-side environment variable name.
# Derived from stride_gpt.models.PROVIDERS so the registry remains the single source of truth.
PROVIDER_API_KEY_ENV: dict[str, str] = {
    info.provider_key: info.env_var
    for info in PROVIDERS.values()
    if info.env_var
}


def resolve_provider_api_key(provider: str) -> str:
    """Return the active API key for ``provider``: user override first, then server env var."""
    state_key = PROVIDER_API_KEY_STATE.get(provider)
    if state_key:
        user_key: str = st.session_state.get(state_key, "")
        if user_key:
            return user_key
    env_var = PROVIDER_API_KEY_ENV.get(provider)
    if env_var:
        return os.getenv(env_var, "")
    return ""


def has_server_api_key(provider: str) -> bool:
    """Return True when a server-side environment API key is configured for ``provider``."""
    env_var = PROVIDER_API_KEY_ENV.get(provider)
    return bool(env_var and os.getenv(env_var))


def resolve_github_api_key() -> str:
    """Return the active GitHub token: user override first, then ``GITHUB_API_KEY``."""
    return st.session_state.get("github_api_key", "") or os.getenv("GITHUB_API_KEY", "")


def has_server_github_api_key() -> bool:
    """Return True when ``GITHUB_API_KEY`` is set in the server environment."""
    return bool(os.getenv("GITHUB_API_KEY"))


def lm_studio_api_key() -> str:
    """The key LM Studio requests send: the sidebar's, or a placeholder when it is empty.

    The OpenAI client refuses an empty key, and LM Studio ignores the key
    unless the server has authentication turned on.
    """
    return st.session_state.get("lm_studio_api_key", "") or "not-needed"


def resolve_active_llm_config(*, response_format="text"):
    """Build an LLMConfig for the provider/model/key currently active.

    Reads the provider, model, and any user-entered key override from session
    state, falling back to server-side environment variables for cloud
    providers. Returns ``None`` when no model is selected or no usable key is
    available, letting callers show an error or fall back gracefully.
    """
    provider = st.session_state.get("model_provider", "OpenAI API")
    model_name = st.session_state.get("selected_model", "")
    if not model_name:
        return None

    api_base = None
    if provider == "LM Studio Server":
        from lm_studio import validate_lm_studio_endpoint

        api_key = lm_studio_api_key()
        raw_api_base = st.session_state.get("lm_studio_endpoint", "http://localhost:1234")
        try:
            api_base = validate_lm_studio_endpoint(raw_api_base)
        except ValueError:
            return None
    else:
        if provider not in PROVIDER_API_KEY_STATE:
            return None
        api_key = resolve_provider_api_key(provider)
        if not api_key:
            return None

    return LLMConfig(
        provider=provider,
        model_name=model_name,
        api_key=api_key,
        api_base=api_base,
        response_format=response_format,
    )
