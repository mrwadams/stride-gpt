"""The web UI's LM Studio sidebar, driven through Streamlit's AppTest (#385).

The app runs for real against a local OpenAI-compatible server that records
the Authorization header of each ``GET /v1/models``, so the tests see the key
the model list actually sends rather than the argument a helper received.
"""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from streamlit.testing.v1 import AppTest

# apps/web isn't a package on the default path; add it so we can import provider_keys.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "apps" / "web"))

import provider_keys

WEB_DIR = Path(provider_keys.__file__).parent
KEY_FIELD = "Enter your LM Studio API key (optional):"
ENDPOINT_FIELD = "Enter your LM Studio Server endpoint:"


@pytest.fixture
def lm_studio():
    """A models endpoint listing two models, recording each Authorization header."""
    auth_headers: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            auth_headers.append(self.headers.get("Authorization"))
            data = json.dumps({"object": "list", "data": [
                {"id": "model-a", "object": "model"},
                {"id": "model-b", "object": "model"},
            ]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield SimpleNamespace(url=f"http://127.0.0.1:{server.server_address[1]}", auth=auth_headers)
    server.shutdown()
    server.server_close()


def _text_input(at: AppTest, label: str):
    return next(t for t in at.text_input if t.label == label)


@pytest.fixture
def app(lm_studio, monkeypatch):
    """The web UI with LM Studio selected and pointed at the recording server."""
    # main.py loads the repo-root .env into os.environ, which would put a
    # developer's real keys in the process for the rest of the session.
    monkeypatch.setattr("dotenv.load_dotenv", lambda *args, **kwargs: False)
    at = AppTest.from_file(str(WEB_DIR / "main.py"), default_timeout=60)
    at.run()
    at.selectbox(key="model_provider").set_value("LM Studio Server").run()
    _text_input(at, ENDPOINT_FIELD).input(lm_studio.url).run()
    assert not at.exception
    return at


def _model_options(at: AppTest) -> list[str]:
    return list(at.selectbox(key="selected_model").options)


def _generation_key(at: AppTest, monkeypatch) -> str:
    """The key a generation tab would send, resolved from the app's session state."""
    state = {k: at.session_state[k] for k in
             ("model_provider", "selected_model", "lm_studio_endpoint", "lm_studio_api_key")
             if k in at.session_state}
    monkeypatch.setattr(provider_keys, "st", SimpleNamespace(session_state=state))
    return provider_keys.resolve_active_llm_config().api_key


def test_empty_key_lists_models_with_the_placeholder(app, lm_studio, monkeypatch):
    assert not [e.value for e in app.error]
    assert _model_options(app) == ["model-a", "model-b"]
    assert lm_studio.auth[-1] == "Bearer not-needed"
    assert _generation_key(app, monkeypatch) == "not-needed"


def test_entered_key_is_sent(app, lm_studio):
    _text_input(app, KEY_FIELD).input("sk-local").run()
    assert lm_studio.auth[-1] == "Bearer sk-local"
    assert _model_options(app) == ["model-a", "model-b"]


def test_cleared_key_stops_being_sent(app, lm_studio, monkeypatch):
    _text_input(app, KEY_FIELD).input("sk-local").run()
    _text_input(app, KEY_FIELD).input("").run()
    placeholder = _generation_key(app, monkeypatch)
    assert placeholder != "sk-local"
    assert lm_studio.auth[-1] == f"Bearer {placeholder}"


def test_unreachable_server_falls_back_to_local_model(app):
    _text_input(app, ENDPOINT_FIELD).input("http://127.0.0.1:9").run()
    assert [e for e in app.error if "LM Studio Server" in e.value]
    assert _model_options(app) == ["local-model"]
