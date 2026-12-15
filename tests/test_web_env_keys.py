"""Verify server-configured API keys never leak into Streamlit DOM or session state."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from streamlit.testing.v1 import AppTest

# apps/web isn't a package on the default path; add it so we can import provider_keys.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "apps" / "web"))

import provider_keys

WEB_DIR = Path(provider_keys.__file__).parent

SERVER_OPENAI_KEY = "sk-server-openai-secret-do-not-leak"
SERVER_ANTHROPIC_KEY = "sk-ant-server-secret-do-not-leak"
SERVER_GITHUB_KEY = "ghp_server_github_secret_do_not_leak"
SERVER_SECRETS = (SERVER_OPENAI_KEY, SERVER_ANTHROPIC_KEY, SERVER_GITHUB_KEY)

PROVIDER_CAPTION = "Using server-configured API key (enter a key above to override)."
GITHUB_CAPTION = "Using server-configured GitHub token (enter a key above to override)."


def _session_state_snapshot(at: AppTest) -> dict:
    """Return a plain dict copy of the AppTest session state."""
    return dict(at.session_state.to_dict())


def _assert_no_secrets_leaked(at: AppTest, secrets: tuple[str, ...] = SERVER_SECRETS) -> None:
    """Assert none of the server secrets appear in DOM widgets, text, or session state."""
    text_values = [t.value or "" for t in at.text_input]
    captions = [c.value or "" for c in at.caption]
    markdowns = [m.value or "" for m in at.markdown]
    state_values = [str(v) for v in _session_state_snapshot(at).values()]

    for secret in secrets:
        assert all(secret not in val for val in text_values), (
            f"Secret leaked into st.text_input value: {text_values!r}"
        )
        assert all(secret not in val for val in state_values), (
            f"Secret leaked into st.session_state: {_session_state_snapshot(at)!r}"
        )
        assert all(secret not in val for val in captions), (
            f"Secret leaked into st.caption: {captions!r}"
        )
        assert all(secret not in val for val in markdowns), (
            f"Secret leaked into st.markdown: {markdowns!r}"
        )


def _bind_state(at: AppTest, monkeypatch) -> None:
    """Point provider_keys.st.session_state at the AppTest's current session state."""
    monkeypatch.setattr(
        provider_keys,
        "st",
        SimpleNamespace(session_state=_session_state_snapshot(at)),
    )


@pytest.fixture
def clean_env(monkeypatch):
    """Disable .env loading and clear all provider/GitHub env vars."""
    monkeypatch.setattr("dotenv.load_dotenv", lambda *args, **kwargs: False)
    for env_var in (*provider_keys.PROVIDER_API_KEY_ENV.values(), "GITHUB_API_KEY"):
        monkeypatch.delenv(env_var, raising=False)


@pytest.fixture
def server_env(clean_env, monkeypatch):
    """Populate server-side OpenAI, Anthropic, and GitHub secrets in os.environ."""
    monkeypatch.setenv("OPENAI_API_KEY", SERVER_OPENAI_KEY)
    monkeypatch.setenv("ANTHROPIC_API_KEY", SERVER_ANTHROPIC_KEY)
    monkeypatch.setenv("GITHUB_API_KEY", SERVER_GITHUB_KEY)


def _run_app() -> AppTest:
    at = AppTest.from_file(str(WEB_DIR / "main.py"), default_timeout=60)
    at.run()
    assert not at.exception
    return at


def test_server_env_secrets_never_leak_and_captions_render(server_env, monkeypatch):
    at = _run_app()

    _assert_no_secrets_leaked(at)
    assert at.text_input(key="openai_api_key_input").value == ""
    assert at.text_input(key="github_api_key_input").value == ""

    captions = [c.value for c in at.caption]
    assert PROVIDER_CAPTION in captions
    assert GITHUB_CAPTION in captions

    _bind_state(at, monkeypatch)
    config = provider_keys.resolve_active_llm_config()
    assert config is not None
    assert config.provider == "OpenAI API"
    assert config.api_key == SERVER_OPENAI_KEY
    assert provider_keys.resolve_github_api_key() == SERVER_GITHUB_KEY

    # Switching to Anthropic still keeps secrets out of DOM/session state and resolves env key.
    at.selectbox(key="model_provider").set_value("Anthropic API").run()
    assert not at.exception
    _assert_no_secrets_leaked(at)
    assert at.text_input(key="anthropic_api_key_input").value == ""
    captions = [c.value for c in at.caption]
    assert PROVIDER_CAPTION in captions
    assert GITHUB_CAPTION in captions

    _bind_state(at, monkeypatch)
    config = provider_keys.resolve_active_llm_config()
    assert config is not None
    assert config.provider == "Anthropic API"
    assert config.api_key == SERVER_ANTHROPIC_KEY


def test_user_override_replaces_server_key_and_clears_cleanly(server_env, monkeypatch):
    at = _run_app()

    # Override OpenAI key in the sidebar.
    at.text_input(key="openai_api_key_input").input("sk-user-openai-override").run()
    assert not at.exception
    _assert_no_secrets_leaked(at)
    assert PROVIDER_CAPTION not in [c.value for c in at.caption]
    assert GITHUB_CAPTION in [c.value for c in at.caption]

    _bind_state(at, monkeypatch)
    config = provider_keys.resolve_active_llm_config()
    assert config is not None
    assert config.api_key == "sk-user-openai-override"

    # Clear the OpenAI override -> falls back cleanly to the server env key.
    at.text_input(key="openai_api_key_input").input("").run()
    assert not at.exception
    _assert_no_secrets_leaked(at)
    assert at.session_state["openai_api_key"] == ""
    assert PROVIDER_CAPTION in [c.value for c in at.caption]

    _bind_state(at, monkeypatch)
    config = provider_keys.resolve_active_llm_config()
    assert config is not None
    assert config.api_key == SERVER_OPENAI_KEY

    # Override GitHub key, then clear it -> falls back cleanly to GITHUB_API_KEY.
    at.text_input(key="github_api_key_input").input("ghp_user_override").run()
    assert not at.exception
    _assert_no_secrets_leaked(at)
    assert GITHUB_CAPTION not in [c.value for c in at.caption]

    _bind_state(at, monkeypatch)
    assert provider_keys.resolve_github_api_key() == "ghp_user_override"

    at.text_input(key="github_api_key_input").input("").run()
    assert not at.exception
    _assert_no_secrets_leaked(at)
    assert at.session_state["github_api_key"] == ""
    assert GITHUB_CAPTION in [c.value for c in at.caption]

    _bind_state(at, monkeypatch)
    assert provider_keys.resolve_github_api_key() == SERVER_GITHUB_KEY


def test_no_server_key_captions_when_env_unset(clean_env, monkeypatch):
    at = _run_app()
    captions = [c.value for c in at.caption]
    assert PROVIDER_CAPTION not in captions
    assert GITHUB_CAPTION not in captions

    _bind_state(at, monkeypatch)
    assert provider_keys.resolve_active_llm_config() is None
    assert provider_keys.resolve_github_api_key() == ""


def test_github_repo_analysis_uses_server_env_token_without_leaking(server_env, monkeypatch):
    seen_tokens: list[str] = []

    def fake_github(token, *args, **kwargs):
        seen_tokens.append(token)
        raise ValueError("stop-before-network")

    monkeypatch.setattr("github.Github", fake_github)

    at = _run_app()
    at.text_input(key="github_url").input("https://github.com/octocat/hello-world").run()
    assert not at.exception
    assert seen_tokens == [SERVER_GITHUB_KEY]
    assert not [w for w in at.warning if "GitHub API key" in w.value]
    _assert_no_secrets_leaked(at)
