"""Tripwire tests for the provider -> session-state API-key mapping.

The web UI resolves each provider's API key from ``st.session_state`` via
``apps/web/provider_keys.PROVIDER_API_KEY_STATE`` (used by the sidebar, the DFD
tab, and the guided-draft resolver). If a provider is added to the registry in
``stride_gpt.models`` but not to that map, its guided draft / key lookup would
silently fall back or fail. These tests fail if the two ever drift.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

# apps/web isn't a package on the default path; add it so we can import the map.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "apps" / "web"))

import provider_keys

from stride_gpt.models import PROVIDERS


def test_every_api_key_provider_is_mapped():
    """Every registry provider that authenticates with an API key is mapped."""
    for info in PROVIDERS.values():
        # LM Studio authenticates via a custom endpoint (api_base) plus an
        # optional key, and is handled separately by resolve_active_llm_config.
        if info.needs_api_base or not info.needs_api_key:
            continue
        assert info.provider_key in provider_keys.PROVIDER_API_KEY_STATE, (
            f"Provider {info.provider_key!r} is in stride_gpt.models.PROVIDERS but "
            f"missing from PROVIDER_API_KEY_STATE (apps/web/provider_keys.py). "
            f"Add its session-state key."
        )


def test_no_stale_mappings():
    """Every mapped provider still exists in the registry."""
    valid_provider_keys = {info.provider_key for info in PROVIDERS.values()}
    for provider_key in provider_keys.PROVIDER_API_KEY_STATE:
        assert provider_key in valid_provider_keys, (
            f"PROVIDER_API_KEY_STATE maps {provider_key!r}, which is not a known "
            f"provider in stride_gpt.models.PROVIDERS."
        )


@pytest.fixture
def session_state(monkeypatch):
    state: dict = {}
    monkeypatch.setattr(provider_keys, "st", SimpleNamespace(session_state=state))
    for env_var in (*provider_keys.PROVIDER_API_KEY_ENV.values(), "GITHUB_API_KEY"):
        monkeypatch.delenv(env_var, raising=False)
    return state


def test_every_provider_env_var_matches_registry():
    """PROVIDER_API_KEY_ENV stays in sync with stride_gpt.models.PROVIDERS."""
    expected = {
        info.provider_key: info.env_var
        for info in PROVIDERS.values()
        if info.env_var
    }
    assert expected == provider_keys.PROVIDER_API_KEY_ENV


@pytest.mark.parametrize(
    "provider, state_key", sorted(provider_keys.PROVIDER_API_KEY_STATE.items())
)
def test_resolve_uses_the_providers_key(session_state, provider, state_key):
    session_state.update({"model_provider": provider, "selected_model": "m", state_key: "secret"})
    config = provider_keys.resolve_active_llm_config(response_format="json")
    assert (config.provider, config.model_name, config.api_key, config.api_base) == (
        provider,
        "m",
        "secret",
        None,
    )
    assert config.response_format == "json"


@pytest.mark.parametrize(
    "provider, env_var", sorted(provider_keys.PROVIDER_API_KEY_ENV.items())
)
def test_resolve_provider_api_key_falls_back_to_env(session_state, monkeypatch, provider, env_var):
    assert provider_keys.resolve_provider_api_key(provider) == ""
    assert not provider_keys.has_server_api_key(provider)

    monkeypatch.setenv(env_var, "env-secret")
    assert provider_keys.has_server_api_key(provider)
    assert provider_keys.resolve_provider_api_key(provider) == "env-secret"

    state_key = provider_keys.PROVIDER_API_KEY_STATE[provider]
    session_state[state_key] = "user-override"
    assert provider_keys.resolve_provider_api_key(provider) == "user-override"

    session_state[state_key] = ""
    assert provider_keys.resolve_provider_api_key(provider) == "env-secret"


@pytest.mark.parametrize(
    "provider, env_var", sorted(provider_keys.PROVIDER_API_KEY_ENV.items())
)
def test_resolve_active_llm_config_env_fallback_and_override(
    session_state, monkeypatch, provider, env_var
):
    monkeypatch.setenv(env_var, "env-secret")
    session_state.update({"model_provider": provider, "selected_model": "m"})

    config = provider_keys.resolve_active_llm_config()
    assert config is not None
    assert config.api_key == "env-secret"

    state_key = provider_keys.PROVIDER_API_KEY_STATE[provider]
    session_state[state_key] = "user-override"
    config = provider_keys.resolve_active_llm_config()
    assert config is not None
    assert config.api_key == "user-override"

    session_state[state_key] = ""
    config = provider_keys.resolve_active_llm_config()
    assert config is not None
    assert config.api_key == "env-secret"


def test_unknown_and_local_providers_have_no_server_key(session_state):
    assert provider_keys.resolve_provider_api_key("Unknown API") == ""
    assert not provider_keys.has_server_api_key("Unknown API")
    assert provider_keys.resolve_provider_api_key("LM Studio Server") == ""
    assert not provider_keys.has_server_api_key("LM Studio Server")


def test_github_api_key_env_fallback_and_override(session_state, monkeypatch):
    assert provider_keys.resolve_github_api_key() == ""
    assert not provider_keys.has_server_github_api_key()

    session_state["github_api_key"] = "ghp_user_only"
    assert not provider_keys.has_server_github_api_key()
    assert provider_keys.resolve_github_api_key() == "ghp_user_only"

    session_state["github_api_key"] = ""
    monkeypatch.setenv("GITHUB_API_KEY", "ghp_server_env")
    assert provider_keys.has_server_github_api_key()
    assert provider_keys.resolve_github_api_key() == "ghp_server_env"

    session_state["github_api_key"] = "ghp_user_override"
    assert provider_keys.resolve_github_api_key() == "ghp_user_override"

    session_state["github_api_key"] = ""
    assert provider_keys.resolve_github_api_key() == "ghp_server_env"


def test_resolve_lm_studio_uses_endpoint_and_optional_key(session_state, monkeypatch):
    monkeypatch.delenv("STRIDE_GPT_ALLOW_CUSTOM_ENDPOINTS", raising=False)
    monkeypatch.delenv("STRIDE_GPT_LM_STUDIO_HOST", raising=False)
    session_state.update(
        {
            "model_provider": "LM Studio Server",
            "selected_model": "local",
            "lm_studio_endpoint": "http://localhost:1234",
        }
    )
    config = provider_keys.resolve_active_llm_config()
    assert (config.api_base, config.api_key) == ("http://localhost:1234", "not-needed")


def test_resolve_lm_studio_returns_none_for_disallowed_endpoint(session_state, monkeypatch):
    monkeypatch.delenv("STRIDE_GPT_ALLOW_CUSTOM_ENDPOINTS", raising=False)
    monkeypatch.delenv("STRIDE_GPT_LM_STUDIO_HOST", raising=False)
    session_state.update(
        {
            "model_provider": "LM Studio Server",
            "selected_model": "local",
            "lm_studio_endpoint": "http://169.254.169.254/latest/meta-data/",
        }
    )
    assert provider_keys.resolve_active_llm_config() is None


def test_resolve_lm_studio_allows_allowlisted_host(session_state, monkeypatch):
    monkeypatch.delenv("STRIDE_GPT_ALLOW_CUSTOM_ENDPOINTS", raising=False)
    monkeypatch.setenv("STRIDE_GPT_LM_STUDIO_HOST", "box:1234")
    session_state.update(
        {
            "model_provider": "LM Studio Server",
            "selected_model": "local",
            "lm_studio_endpoint": "http://box:1234",
        }
    )
    config = provider_keys.resolve_active_llm_config()
    assert (config.api_base, config.api_key) == ("http://box:1234", "not-needed")


@pytest.mark.parametrize(
    "state",
    [
        {"model_provider": "OpenAI API", "openai_api_key": "secret"},
        {"model_provider": "OpenAI API", "selected_model": "m"},
        {"model_provider": "Unknown API", "selected_model": "m"},
    ],
    ids=["no-model", "no-key", "unknown-provider"],
)
def test_resolve_returns_none_without_model_or_key(session_state, state):
    session_state.update(state)
    assert provider_keys.resolve_active_llm_config() is None
