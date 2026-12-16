"""Unit tests for SSRF-hardened LM Studio endpoint validation and model fetching."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

# apps/web isn't a package on the default path; add it so we can import helpers directly.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "apps" / "web"))

import lm_studio
import provider_keys


@pytest.fixture(autouse=True)
def _clean_lm_studio_env(monkeypatch):
    monkeypatch.delenv("STRIDE_GPT_ALLOW_CUSTOM_ENDPOINTS", raising=False)
    monkeypatch.delenv("STRIDE_GPT_LM_STUDIO_HOST", raising=False)


class TestValidateLmStudioEndpoint:
    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("http://localhost:1234", "http://localhost:1234"),
            ("http://localhost:1234/", "http://localhost:1234"),
            ("  https://localhost:8443/v1/  ", "https://localhost:8443/v1"),
            ("http://127.0.0.1:1234", "http://127.0.0.1:1234"),
            ("http://127.0.0.2:1234", "http://127.0.0.2:1234"),
            ("http://[::1]:1234", "http://[::1]:1234"),
        ],
    )
    def test_loopback_allowed_by_default(self, raw, expected):
        assert lm_studio.validate_lm_studio_endpoint(raw) == expected

    @pytest.mark.parametrize(
        "blocked_url",
        [
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1:1234",
            "http://172.16.0.5:1234",
            "http://192.168.1.5:1234",
            "http://0.0.0.0:1234",
            "http://evil.example.com",
            "https://evil.example.com:1234",
        ],
    )
    def test_non_loopback_rejected_by_default(self, blocked_url):
        with pytest.raises(ValueError) as exc_info:
            lm_studio.validate_lm_studio_endpoint(blocked_url)
        msg = str(exc_info.value)
        assert "LM Studio Server" in msg
        assert "STRIDE_GPT_LM_STUDIO_HOST" in msg

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "file:///etc/passwd",
            "ftp://localhost:1234",
            "javascript:alert(1)",
            "http://",
            "http://user:pass@localhost:1234",
            "http://token@127.0.0.1:1234",
            "http://localhost:notaport",
        ],
    )
    def test_invalid_scheme_credentials_or_host_rejected(self, bad_url):
        with pytest.raises(ValueError):
            lm_studio.validate_lm_studio_endpoint(bad_url)

    def test_allowlist_permits_configured_hosts_and_rejects_others(self, monkeypatch):
        monkeypatch.setenv(
            "STRIDE_GPT_LM_STUDIO_HOST",
            "https://GPU-Box.Internal/, http://lm.corp:1234/, 10.1.2.3:8080",
        )
        assert (
            lm_studio.validate_lm_studio_endpoint("http://gpu-box.internal:1234/")
            == "http://gpu-box.internal:1234"
        )
        assert (
            lm_studio.validate_lm_studio_endpoint("http://lm.corp:1234")
            == "http://lm.corp:1234"
        )
        assert (
            lm_studio.validate_lm_studio_endpoint("http://10.1.2.3:8080")
            == "http://10.1.2.3:8080"
        )
        # Wrong port on a host:port allowlist entry is still rejected.
        with pytest.raises(ValueError):
            lm_studio.validate_lm_studio_endpoint("http://lm.corp:9999")
        # Unlisted host is still rejected.
        with pytest.raises(ValueError):
            lm_studio.validate_lm_studio_endpoint("http://169.254.169.254")

    @pytest.mark.parametrize("flag", ["0", "false", "FALSE", "no", "off"])
    def test_allow_custom_endpoints_false_rejects_even_loopback(self, monkeypatch, flag):
        monkeypatch.setenv("STRIDE_GPT_ALLOW_CUSTOM_ENDPOINTS", flag)
        with pytest.raises(ValueError, match="disabled in this deployment"):
            lm_studio.validate_lm_studio_endpoint("http://localhost:1234")

    @pytest.mark.parametrize("flag", ["1", "true", "TRUE", "yes", "on"])
    def test_allow_custom_endpoints_true_permits_any_valid_http_host(self, monkeypatch, flag):
        monkeypatch.setenv("STRIDE_GPT_ALLOW_CUSTOM_ENDPOINTS", flag)
        assert (
            lm_studio.validate_lm_studio_endpoint("https://remote-lm.example.com:1234/")
            == "https://remote-lm.example.com:1234"
        )
        # Scheme and embedded-credential rules still apply.
        with pytest.raises(ValueError):
            lm_studio.validate_lm_studio_endpoint("file:///etc/passwd")
        with pytest.raises(ValueError):
            lm_studio.validate_lm_studio_endpoint("http://user:pass@remote-lm.example.com")


class TestFetchLmStudioModels:
    def test_blocked_endpoint_makes_zero_http_requests(self, monkeypatch):
        called = False

        def fail_if_called(*args, **kwargs):
            nonlocal called
            called = True
            raise AssertionError("httpx.get must not be called for blocked endpoints")

        monkeypatch.setattr(lm_studio.httpx, "get", fail_if_called)

        for url in (
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1:1234",
            "http://192.168.1.5:1234",
            "http://evil.example.com",
        ):
            models, err = lm_studio.fetch_lm_studio_models(url, "not-needed")
            assert models == ["local-model"]
            assert err is not None
            assert "LM Studio Server" in err
        assert called is False

    @pytest.mark.parametrize(
        "endpoint, expected_url",
        [
            ("http://localhost:1234", "http://localhost:1234/v1/models"),
            ("http://localhost:1234/", "http://localhost:1234/v1/models"),
            ("http://localhost:1234/v1", "http://localhost:1234/v1/models"),
            ("http://localhost:1234/v1/", "http://localhost:1234/v1/models"),
        ],
    )
    def test_normalizes_trailing_v1_and_passes_safe_httpx_options(
        self, monkeypatch, endpoint, expected_url
    ):
        captured: dict = {}

        def fake_get(url, *, headers, timeout, follow_redirects):
            captured.update(
                {
                    "url": url,
                    "headers": headers,
                    "timeout": timeout,
                    "follow_redirects": follow_redirects,
                }
            )
            return httpx.Response(
                200,
                json={"object": "list", "data": [{"id": "llama-3"}, {"id": "qwen-2.5"}]},
                request=httpx.Request("GET", url),
            )

        monkeypatch.setattr(lm_studio.httpx, "get", fake_get)

        models, err = lm_studio.fetch_lm_studio_models(endpoint, "sk-local")
        assert err is None
        assert models == ["llama-3", "qwen-2.5"]
        assert captured == {
            "url": expected_url,
            "headers": {"Authorization": "Bearer sk-local"},
            "timeout": 5.0,
            "follow_redirects": False,
        }

    def test_connection_error_returns_generic_message_without_raw_exception(
        self, monkeypatch, caplog
    ):
        secret_detail = "INTERNAL_PORT_9123_ECONNREFUSED_MARKER"

        def fake_get(url, **kwargs):
            raise httpx.ConnectError(secret_detail, request=httpx.Request("GET", url))

        monkeypatch.setattr(lm_studio.httpx, "get", fake_get)

        with caplog.at_level(logging.WARNING, logger="lm_studio"):
            models, err = lm_studio.fetch_lm_studio_models("http://127.0.0.1:1234", "sk-secret-key")

        assert models == ["local-model"]
        assert err is not None
        assert "LM Studio Server" in err
        assert secret_detail not in err
        assert "sk-secret-key" not in caplog.text
        assert secret_detail in caplog.text

    def test_timeout_error_returns_generic_message_without_raw_exception(self, monkeypatch):
        raw_detail = "INTERNAL_TIMEOUT_TRACE_MARKER"

        def fake_get(url, **kwargs):
            raise httpx.ReadTimeout(raw_detail, request=httpx.Request("GET", url))

        monkeypatch.setattr(lm_studio.httpx, "get", fake_get)

        models, err = lm_studio.fetch_lm_studio_models("http://localhost:1234", "not-needed")
        assert models == ["local-model"]
        assert err is not None
        assert "LM Studio Server" in err
        assert raw_detail not in err

    @pytest.mark.parametrize(
        "status_code, body, headers",
        [
            (500, b"SECRET_STACKTRACE_BODY_DO_NOT_LEAK", {}),
            (302, b"Redirecting", {"Location": "http://169.254.169.254/latest/meta-data/"}),
            (200, b"not-json-SECRET_BODY", {}),
            (200, b'{"unexpected": "SECRET_KEY"}', {}),
        ],
    )
    def test_http_and_parse_errors_never_leak_response_body(
        self, monkeypatch, status_code, body, headers
    ):
        def fake_get(url, **kwargs):
            return httpx.Response(
                status_code,
                content=body,
                headers=headers,
                request=httpx.Request("GET", url),
            )

        monkeypatch.setattr(lm_studio.httpx, "get", fake_get)

        models, err = lm_studio.fetch_lm_studio_models("http://localhost:1234", "not-needed")
        assert models == ["local-model"]
        assert err is not None
        assert "LM Studio Server" in err
        assert "SECRET" not in err
        assert "169.254.169.254" not in err


class TestResolveActiveLlmConfigSsrf:
    def test_returns_none_when_lm_studio_endpoint_is_disallowed(self, monkeypatch):
        state = {
            "model_provider": "LM Studio Server",
            "selected_model": "local-model",
            "lm_studio_endpoint": "http://169.254.169.254",
        }
        monkeypatch.setattr(provider_keys, "st", SimpleNamespace(session_state=state))
        assert provider_keys.resolve_active_llm_config() is None

    def test_returns_none_when_custom_endpoints_disabled(self, monkeypatch):
        monkeypatch.setenv("STRIDE_GPT_ALLOW_CUSTOM_ENDPOINTS", "false")
        state = {
            "model_provider": "LM Studio Server",
            "selected_model": "local-model",
            "lm_studio_endpoint": "http://localhost:1234",
        }
        monkeypatch.setattr(provider_keys, "st", SimpleNamespace(session_state=state))
        assert provider_keys.resolve_active_llm_config() is None
