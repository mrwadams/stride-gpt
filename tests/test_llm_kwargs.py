"""Regression tests for _build_litellm_kwargs — provider-specific kwarg shape."""

from __future__ import annotations

from unittest.mock import patch

import httpx
import litellm

from stride_gpt.core.llm import _build_litellm_kwargs, call_llm
from stride_gpt.core.schemas import LLMConfig


class TestGeminiKwargs:
    def test_no_thinking_kwarg(self):
        """Gemini's litellm provider rejects the Anthropic-shaped
        `thinking={"type": "enabled", ...}` kwarg for newer models such as
        gemini-3.1-flash-lite. Thinking-capable Gemini models have it enabled
        by default; we just consume `thinking_blocks` from the response."""
        cfg = LLMConfig(
            provider="Google AI API",
            model_name="gemini-3.1-flash-lite",
            api_key="fake",
        )
        kwargs = _build_litellm_kwargs(cfg)
        assert "thinking" not in kwargs

    def test_safety_settings_still_applied(self):
        cfg = LLMConfig(
            provider="Google AI API",
            model_name="gemini-3.8-flash",
            api_key="fake",
        )
        kwargs = _build_litellm_kwargs(cfg)
        assert "safety_settings" in kwargs

    def test_schema_kept_as_json_schema(self):
        """Only DeepSeek downgrades a schema (#328); Gemini still gets it enforced."""
        schema = {"type": "object", "properties": {}}
        cfg = LLMConfig(
            provider="Google AI API",
            model_name="gemini-3.8-flash",
            api_key="fake",
            response_format=schema,
        )
        kwargs = _build_litellm_kwargs(cfg)
        assert kwargs["response_format"] == {
            "type": "json_schema",
            "json_schema": {"name": "response", "schema": schema},
        }

    def test_max_tokens_and_timeout_forwarded(self):
        cfg = LLMConfig(
            provider="Google AI API",
            model_name="gemini-3.8-flash",
            api_key="fake",
            max_tokens=4096,
            timeout=90,
        )
        kwargs = _build_litellm_kwargs(cfg)
        assert kwargs["max_tokens"] == 4096
        assert kwargs["timeout"] == 90
        assert "safety_settings" in kwargs

    def test_prefixed_model_name_not_double_prefixed(self):
        cfg = LLMConfig(
            provider="Google AI API",
            model_name="gemini/gemini-3.8-flash",
            api_key="fake",
        )
        kwargs = _build_litellm_kwargs(cfg)
        assert kwargs["model"] == "gemini/gemini-3.8-flash"


class TestAnthropicKwargs:
    def test_thinking_kwarg_never_sent(self):
        """Current Claude models think by default and reject budget_tokens with a 400."""
        cfg = LLMConfig(
            provider="Anthropic API",
            model_name="claude-sonnet-5-5",
            api_key="fake",
        )
        kwargs = _build_litellm_kwargs(cfg)
        assert "thinking" not in kwargs
        assert kwargs["timeout"] == 300

    def test_prefixed_model_name_not_double_prefixed(self):
        cfg = LLMConfig(
            provider="Anthropic API",
            model_name="anthropic/claude-sonnet-5-5",
            api_key="fake",
            timeout=45,
        )
        kwargs = _build_litellm_kwargs(cfg)
        assert kwargs["model"] == "anthropic/claude-sonnet-5-5"
        assert kwargs["timeout"] == 45


class TestDeepSeekKwargs:
    def test_model_gets_deepseek_prefix(self):
        """DeepSeek routes through LiteLLM's native `deepseek/` provider, which
        knows the hosted endpoint — so no explicit api_base is needed."""
        cfg = LLMConfig(
            provider="DeepSeek API",
            model_name="deepseek-v4-pro",
            api_key="fake",
        )
        kwargs = _build_litellm_kwargs(cfg)
        assert kwargs["model"] == "deepseek/deepseek-v4-pro"
        assert "api_base" not in kwargs

    def test_max_tokens_left_to_provider_by_default(self):
        """No explicit output cap unless the user sets one; DeepSeek applies its
        own default (mirrors the Groq/Mistral behaviour)."""
        cfg = LLMConfig(
            provider="DeepSeek API",
            model_name="deepseek-v4-flash",
            api_key="fake",
        )
        kwargs = _build_litellm_kwargs(cfg)
        assert "max_tokens" not in kwargs

    def test_schema_falls_back_to_json_object(self):
        """DeepSeek rejects json_schema ("This response_format type is
        unavailable now"), which failed every /analyze at planning (#328)."""
        cfg = LLMConfig(
            provider="DeepSeek API",
            model_name="deepseek-flash",
            api_key="fake",
            response_format={"type": "object", "properties": {}},
        )
        kwargs = _build_litellm_kwargs(cfg)
        assert kwargs["response_format"] == {"type": "json_object"}


class TestLMStudioKwargs:
    def test_placeholder_api_key_when_none_configured(self):
        """LM Studio routes through the `openai/` prefix, and the OpenAI SDK
        refuses to build a client without an api_key — even for localhost. A
        missing key must become a placeholder rather than None, or every call
        dies with "The api_key client option must be set" (issue #159)."""
        cfg = LLMConfig(
            provider="LM Studio Server",
            model_name="google/gemma-4-e4b",
            api_key="",
            api_base="http://localhost:1234",
        )
        kwargs = _build_litellm_kwargs(cfg)
        assert kwargs["api_key"] == "not-needed"
        assert kwargs["model"] == "openai/google/gemma-4-e4b"
        assert kwargs["api_base"] == "http://localhost:1234/v1"

    def test_real_key_preserved_when_server_requires_auth(self):
        """LM Studio Server can be put behind auth, so an explicit key wins."""
        cfg = LLMConfig(
            provider="LM Studio Server",
            model_name="google/gemma-4-e4b",
            api_key="sk-user-supplied",
            api_base="http://localhost:1234",
        )
        kwargs = _build_litellm_kwargs(cfg)
        assert kwargs["api_key"] == "sk-user-supplied"

    def test_cloud_provider_without_key_still_passes_none(self):
        """The placeholder is scoped to non-authenticating providers — a cloud
        provider with no key must not be handed a bogus one, which would turn a
        clear auth error into a confusing 401 from the provider."""
        cfg = LLMConfig(provider="OpenAI API", model_name="gpt-6-astra", api_key="")
        kwargs = _build_litellm_kwargs(cfg)
        assert kwargs["api_key"] is None

    def test_api_base_normalizes_trailing_slash_and_avoids_double_v1(self):
        for raw in (
            "http://localhost:1234",
            "http://localhost:1234/",
            "http://localhost:1234/v1",
            "http://localhost:1234/v1/",
        ):
            cfg = LLMConfig(
                provider="LM Studio Server",
                model_name="local-model",
                api_key="",
                api_base=raw,
                timeout=60,
            )
            kwargs = _build_litellm_kwargs(cfg)
            assert kwargs["api_base"] == "http://localhost:1234/v1"
            assert kwargs["timeout"] == 60

    def test_lm_studio_keeps_openai_routing_prefix_for_openai_named_models(self):
        """LM Studio routes via LiteLLM's `openai/` protocol prefix, so a local
        model literally named `openai/gpt-oss-20b` needs `openai/openai/...`."""
        cfg = LLMConfig(
            provider="LM Studio Server",
            model_name="openai/gpt-oss-20b",
            api_key="",
            api_base="http://localhost:1234",
        )
        kwargs = _build_litellm_kwargs(cfg)
        assert kwargs["model"] == "openai/openai/gpt-oss-20b"


class TestTrustedRouterKwargs:
    @staticmethod
    def _config(**overrides) -> LLMConfig:
        return LLMConfig(
            **{
                "provider": "TrustedRouter API",
                "model_name": "openai/gpt-6.1-sol",
                "api_key": "tr-key",
                **overrides,
            }
        )

    def test_vendor_prefix_survives_and_endpoint_is_set(self):
        """LiteLLM strips one openai/, so an openai/ model id needs ours in front."""
        kwargs = _build_litellm_kwargs(self._config())
        assert kwargs["model"] == "openai/openai/gpt-6.1-sol"
        assert kwargs["api_base"] == "https://api.trustedrouter.com/v1"
        assert kwargs["extra_headers"] == {"X-Title": "STRIDE GPT"}
        # The header is ours alone; no other provider's request changes.
        assert "extra_headers" not in _build_litellm_kwargs(self._config(provider="OpenRouter API"))

    def test_openai_key_is_never_sent(self, monkeypatch):
        """With no key, LiteLLM's openai/ path would pick up OPENAI_API_KEY."""
        monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-secret")
        kwargs = _build_litellm_kwargs(self._config(api_key=""))
        assert kwargs["api_key"] == "not-needed"

    def test_request_on_the_wire(self):
        """Run LiteLLM for real against a mocked transport."""
        sent: list[httpx.Request] = []

        def reply(_client, request, **_kwargs):
            sent.append(request)
            return httpx.Response(
                200,
                request=request,
                json={
                    "id": "x",
                    "object": "chat.completion",
                    "created": 0,
                    "model": "openai/gpt-6.1-sol",
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": "ok"},
                        }
                    ],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                },
            )

        litellm.in_memory_llm_clients_cache.flush_cache()
        with patch.object(httpx.Client, "send", reply):
            response = call_llm(self._config(), [{"role": "user", "content": "hi"}])

        assert response.content == "ok"
        (request,) = sent
        assert str(request.url) == "https://api.trustedrouter.com/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer tr-key"
        assert request.headers["x-title"] == "STRIDE GPT"
        assert b'"model":"openai/gpt-6.1-sol"' in request.content.replace(b": ", b":")
