"""Tests for ModelInfo.supports_vision and Streamlit image upload deduplication."""

from __future__ import annotations

import base64
import sys
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "apps" / "web"))

import provider_keys
from image_upload import encode_image_bytes, upload_fingerprint

from stride_gpt.core.schemas import LLMResponse
from stride_gpt.models import (
    MODELS,
    get_models_for_provider,
    model_supports_vision,
)

WEB_DIR = Path(provider_keys.__file__).parent


class _FakeUploadedFile:
    """Mimics Streamlit UploadedFile: `.getvalue()` is repeatable, `.read()` drains once."""

    def __init__(self, name: str, data: bytes, file_type: str = "image/png") -> None:
        self.name = name
        self._data = data
        self.size = len(data)
        self.type = file_type
        self._read_called = False

    def getvalue(self) -> bytes:
        return self._data

    def read(self) -> bytes:
        if self._read_called:
            return b""
        self._read_called = True
        return self._data


@pytest.fixture
def web_env(monkeypatch):
    """Disable .env loading and provide deterministic server API keys."""
    monkeypatch.setattr("dotenv.load_dotenv", lambda *args, **kwargs: False)
    for env_var in (*provider_keys.PROVIDER_API_KEY_ENV.values(), "GITHUB_API_KEY"):
        monkeypatch.delenv(env_var, raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-openai")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-deepseek")


class TestModelRegistryVision:
    def test_all_openai_models_support_vision(self):
        openai_models = get_models_for_provider("OpenAI API")
        assert openai_models
        for model in openai_models:
            assert model.supports_vision is True
            assert model_supports_vision("OpenAI API", model.model_id) is True

    def test_anthropic_and_google_models_support_vision(self):
        for provider in ("Anthropic API", "Google AI API"):
            models = get_models_for_provider(provider)
            assert models
            for model in models:
                assert model_supports_vision(provider, model.model_id) is True

    def test_text_only_and_unknown_models_return_false(self):
        assert model_supports_vision("DeepSeek API", "deepseek-flash") is False
        assert model_supports_vision("OpenAI API", "nonexistent-model") is False
        assert model_supports_vision("LM Studio Server", "local-model") is False

    def test_supports_vision_matches_lookup_for_every_registered_model(self):
        for model in MODELS:
            assert model_supports_vision(model.provider_key, model.model_id) is model.supports_vision


class TestUploadFingerprint:
    def test_uses_getvalue_and_detects_content_changes_with_same_name_and_size(self):
        first = _FakeUploadedFile("arch.png", b"AAAA", "image/png")
        second = _FakeUploadedFile("arch.png", b"BBBB", "image/png")

        key1, bytes1, media1 = upload_fingerprint(first)
        key1_again, bytes1_again, _ = upload_fingerprint(first)
        key2, bytes2, _ = upload_fingerprint(second)

        assert key1 == key1_again
        assert bytes1 == bytes1_again == b"AAAA"
        assert media1 == "image/png"
        assert key1 != key2
        assert bytes2 == b"BBBB"
        assert encode_image_bytes(bytes1) == base64.b64encode(b"AAAA").decode("utf-8")


class TestWebVisionAndUploadDedup:
    def test_openai_gpt6_enables_both_image_uploaders_and_deepseek_disables_them(self, web_env):
        at = AppTest.from_file(str(WEB_DIR / "main.py"), default_timeout=60)
        at.run()
        assert not at.exception

        # Default provider is OpenAI API with a gpt-6-* model.
        assert at.session_state["model_provider"] == "OpenAI API"
        assert at.session_state["selected_model"].startswith("gpt-6-")
        assert not any("vision-capable model" in info.value for info in at.info)
        assert not any("vision-capable model" in cap.value for cap in at.caption)

        # Switching to DeepSeek disables both uploaders and shows the fallback messages.
        at.selectbox(key="model_provider").set_value("DeepSeek API").run()
        assert not at.exception
        assert any("vision-capable model" in info.value for info in at.info)
        assert any("vision-capable model" in cap.value for cap in at.caption)

    def test_tab1_image_upload_deduplicates_reruns_and_preserves_user_edits(
        self, web_env, monkeypatch
    ):
        fake_file = _FakeUploadedFile("arch.png", b"\x89PNG\r\nfake-bytes", "image/png")
        current_uploads: dict[str, _FakeUploadedFile | None] = {
            "arch_image_uploader": fake_file,
            "dfd_image_uploader": None,
        }
        calls: list[tuple[str, str]] = []

        def fake_file_uploader(*args, **kwargs):
            return current_uploads.get(kwargs.get("key", ""))

        def fake_analyze_image(config, base64_image, media_type="image/jpeg"):
            calls.append((base64_image, media_type))
            return LLMResponse(content=f"Generated description #{len(calls)}")

        monkeypatch.setattr("streamlit.file_uploader", fake_file_uploader)
        monkeypatch.setattr("stride_gpt.core.threat_model.analyze_image", fake_analyze_image)

        at = AppTest.from_file(str(WEB_DIR / "main.py"), default_timeout=60)
        at.run()
        assert not at.exception
        assert len(calls) == 1
        assert calls[0] == (
            base64.b64encode(b"\x89PNG\r\nfake-bytes").decode("utf-8"),
            "image/png",
        )
        assert at.session_state["app_input"] == "Generated description #1"

        # Simulate the user editing the description and triggering a rerun.
        at.text_area(key="app_desc").input("User edited description").run()
        assert not at.exception
        # Must NOT re-call analyze_image or overwrite the user's edits.
        assert len(calls) == 1
        assert at.session_state["app_input"] == "User edited description"

        # Another unrelated rerun still does not re-call analyze_image.
        at.run()
        assert not at.exception
        assert len(calls) == 1
        assert at.session_state["app_input"] == "User edited description"

        # Clearing the upload and uploading a new file (even with the same name/size)
        # triggers a fresh vision call.
        current_uploads["arch_image_uploader"] = None
        at.run()
        assert not at.exception
        assert len(calls) == 1

        current_uploads["arch_image_uploader"] = _FakeUploadedFile(
            "arch.png", b"\x89PNG\r\nnew--bytes", "image/png"
        )
        at.run()
        assert not at.exception
        assert len(calls) == 2
        assert at.session_state["app_input"] == "Generated description #2"

    def test_dfd_image_upload_uses_getvalue_and_deduplicates_reruns(
        self, web_env, monkeypatch
    ):
        fake_dfd = _FakeUploadedFile("dfd.jpg", b"\xff\xd8fake-jpeg", "image/jpeg")
        current_uploads: dict[str, _FakeUploadedFile | None] = {
            "arch_image_uploader": None,
            "dfd_image_uploader": fake_dfd,
        }
        calls: list[tuple[str, str]] = []

        def fake_file_uploader(*args, **kwargs):
            return current_uploads.get(kwargs.get("key", ""))

        def fake_parse_dfd(config, base64_image, media_type="image/jpeg"):
            calls.append((base64_image, media_type))
            return "flowchart TD\n    user --> api", LLMResponse(content="ok")

        monkeypatch.setattr("streamlit.file_uploader", fake_file_uploader)
        monkeypatch.setattr("stride_gpt.core.dfd.parse_dfd_from_image", fake_parse_dfd)

        at = AppTest.from_file(str(WEB_DIR / "main.py"), default_timeout=60)
        at.run()
        assert not at.exception
        assert len(calls) == 1
        assert calls[0] == (
            base64.b64encode(b"\xff\xd8fake-jpeg").decode("utf-8"),
            "image/jpeg",
        )
        assert at.session_state["dfd_mermaid"] == "flowchart TD\n    user --> api"

        # Rerun must not re-parse or consume the stream.
        at.run()
        assert not at.exception
        assert len(calls) == 1
