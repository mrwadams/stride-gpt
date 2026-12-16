"""Retries on provider errors in stride_gpt.core.llm (issue #255).

litellm's own ``num_retries`` path imports tenacity, which isn't a dependency,
so every provider error crashed on the import and nothing was ever retried.
``_completion`` now retries transient errors itself.
"""

from __future__ import annotations

from types import SimpleNamespace

import httpx
import litellm
import pytest

from stride_gpt.core import llm
from stride_gpt.core.llm import (
    MAX_RETRIES,
    _build_litellm_kwargs,
    call_llm,
    call_llm_with_image,
    call_llm_with_tools,
)
from stride_gpt.core.schemas import LLMConfig

_MESSAGES = [{"role": "user", "content": "hi"}]
_REAL_COMPLETION = litellm.completion


def _config() -> LLMConfig:
    return LLMConfig(provider="OpenAI API", model_name="gpt-4o", api_key="sk-test")


def _error(exc_class, status: int, headers: dict | None = None):
    response = httpx.Response(
        status, headers=headers, request=httpx.Request("POST", "https://example.invalid")
    )
    return exc_class(message="boom", model="gpt-4o", llm_provider="openai", response=response)


def _ok(**kwargs):
    """A real litellm response, without network."""
    return _REAL_COMPLETION(mock_response="ok", **kwargs)


@pytest.fixture
def sleeps(monkeypatch) -> list[float]:
    slept: list[float] = []
    monkeypatch.setattr(llm.time, "sleep", slept.append)
    return slept


def _script(monkeypatch, outcomes: list) -> list[dict]:
    """Patch litellm.completion to raise or succeed in order. Returns the calls."""
    calls: list[dict] = []

    def fake(**kwargs):
        calls.append(kwargs)
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return _ok(**kwargs)

    monkeypatch.setattr(litellm, "completion", fake)
    return calls


class TestProviderErrorReachesCaller:
    def test_provider_error_with_repo_kwargs_does_not_need_tenacity(self, monkeypatch, sleeps):
        """The real litellm.completion, with the kwargs the repo sends, must raise
        the provider's error, not litellm's "tenacity import failed"."""
        error = litellm.AuthenticationError(
            message="bad key", model="gpt-4o", llm_provider="openai"
        )
        monkeypatch.setattr(
            litellm, "completion", lambda **kw: _REAL_COMPLETION(mock_response=error, **kw)
        )
        with pytest.raises(litellm.AuthenticationError):
            call_llm(_config(), _MESSAGES)

    def test_num_retries_not_passed_to_litellm(self):
        assert "num_retries" not in _build_litellm_kwargs(_config())


class TestRetries:
    @pytest.mark.parametrize(
        ("exc_class", "status"),
        [
            (litellm.RateLimitError, 429),
            (litellm.InternalServerError, 500),
            (litellm.ServiceUnavailableError, 503),
        ],
    )
    def test_transient_error_is_retried_and_call_succeeds(
        self, monkeypatch, sleeps, exc_class, status
    ):
        calls = _script(monkeypatch, [_error(exc_class, status), "ok"])
        response = call_llm(_config(), _MESSAGES)
        assert response.content == "ok"
        assert len(calls) == 2
        assert len(sleeps) == 1

    def test_connection_error_is_retried(self, monkeypatch, sleeps):
        error = litellm.APIConnectionError(message="reset", model="gpt-4o", llm_provider="openai")
        calls = _script(monkeypatch, [error, "ok"])
        assert call_llm(_config(), _MESSAGES).content == "ok"
        assert len(calls) == 2

    def test_auth_error_is_not_retried(self, monkeypatch, sleeps):
        calls = _script(monkeypatch, [_error(litellm.AuthenticationError, 401)])
        with pytest.raises(litellm.AuthenticationError):
            call_llm(_config(), _MESSAGES)
        assert len(calls) == 1
        assert sleeps == []

    def test_gives_up_after_max_retries(self, monkeypatch, sleeps):
        errors = [_error(litellm.RateLimitError, 429) for _ in range(MAX_RETRIES + 1)]
        calls = _script(monkeypatch, errors)
        with pytest.raises(litellm.RateLimitError):
            call_llm(_config(), _MESSAGES)
        assert len(calls) == MAX_RETRIES + 1
        assert len(sleeps) == MAX_RETRIES
        # Exponential backoff (2s, 4s, 8s) plus up to 25% jitter.
        assert 2.0 <= sleeps[0] <= 2.5
        assert 4.0 <= sleeps[1] <= 5.0
        assert 8.0 <= sleeps[2] <= 10.0

    def test_retry_after_header_sets_the_delay(self, monkeypatch, sleeps):
        error = _error(litellm.RateLimitError, 429, headers={"retry-after": "17"})
        _script(monkeypatch, [error, "ok"])
        call_llm(_config(), _MESSAGES)
        assert sleeps == [17.0]

    def test_retry_after_header_is_case_insensitive_on_plain_dict(self, monkeypatch, sleeps):
        class _PlainHeaderError(Exception):
            status_code = 429
            response = SimpleNamespace(headers={"Retry-After": "12"})

        _script(monkeypatch, [_PlainHeaderError("slow down"), "ok"])
        assert call_llm(_config(), _MESSAGES).content == "ok"
        assert sleeps == [12.0]

    @pytest.mark.parametrize(
        "exc",
        [
            httpx.ConnectError("connection refused"),
            httpx.ReadTimeout("timed out"),
            ConnectionResetError("peer reset"),
            TimeoutError("socket timeout"),
            litellm.Timeout(message="timed out", model="gpt-6-astra", llm_provider="openai"),
        ],
    )
    def test_network_and_timeout_errors_without_status_code_are_retried(
        self, monkeypatch, sleeps, exc
    ):
        calls = _script(monkeypatch, [exc, "ok"])
        assert call_llm(_config(), _MESSAGES).content == "ok"
        assert len(calls) == 2
        assert len(sleeps) == 1


class TestResponseExtraction:
    @pytest.mark.parametrize(
        ("provider", "model_name"),
        [
            ("Google AI API", "gemini-3.8-flash"),
            ("Anthropic API", "claude-sonnet-5-5"),
        ],
    )
    def test_extracts_dict_and_object_thinking_blocks(self, monkeypatch, provider, model_name):
        fake_response = SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content="Final answer",
                        thinking_blocks=[
                            {"type": "thinking", "thinking": "step 1 from dict"},
                            SimpleNamespace(type="thinking", thinking="step 2 from object"),
                        ],
                        provider_specific_fields=None,
                    )
                )
            ],
            usage=None,
        )
        monkeypatch.setattr(litellm, "completion", lambda **kw: fake_response)

        cfg = LLMConfig(provider=provider, model_name=model_name, api_key="sk-test")
        res = call_llm(cfg, _MESSAGES)
        assert res.content == "Final answer"
        assert res.thinking == "step 1 from dict\n\nstep 2 from object"

    def test_empty_choices_raises_value_error(self, monkeypatch):
        empty = SimpleNamespace(choices=[], usage=None)
        monkeypatch.setattr(litellm, "completion", lambda **kw: empty)
        cfg = _config()

        with pytest.raises(ValueError, match="contained no choices"):
            call_llm(cfg, _MESSAGES)
        with pytest.raises(ValueError, match="contained no choices"):
            call_llm_with_tools(cfg, _MESSAGES, tools=[])
        with pytest.raises(ValueError, match="contained no choices"):
            call_llm_with_image(cfg, "Describe", "Zm9v")
