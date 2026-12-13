"""Tests for scripts/stub_llm.py, the canned-reply server for manual verification.

The script lives outside the importable package, so the test loads it via
importlib.util and runs the server on an ephemeral port in a thread.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "stub_llm.py"


@pytest.fixture(scope="module")
def stub_module():
    spec = importlib.util.spec_from_file_location("stub_llm", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["stub_llm"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def serve(stub_module, tmp_path):
    servers = []

    def start(capture: bool = False) -> str:
        server = stub_module.make_server(0, tmp_path, capture)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def _post(url: str, prompt: str) -> tuple[int, dict]:
    body = json.dumps({"model": "stub", "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(f"{url}/v1/chat/completions", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def _content(payload: dict) -> str:
    return payload["choices"][0]["message"]["content"]


class TestStubLLM:
    def test_reply_is_chosen_by_stem_in_body_else_default(self, serve, tmp_path):
        replies = tmp_path / "replies"
        replies.mkdir()
        (replies / "DREAD.txt").write_text("dread reply")
        (replies / "default.txt").write_text("default reply")
        url = serve()

        assert _content(_post(url, "Score this with DREAD")[1]) == "dread reply"
        assert _content(_post(url, "Build a threat model")[1]) == "default reply"
        assert sorted(p.name for p in (tmp_path / "requests").iterdir()) == ["001.json", "002.json"]

    def test_no_match_and_no_default_is_an_error(self, serve, tmp_path):
        (tmp_path / "replies").mkdir()
        status, payload = _post(serve(), "anything")
        assert status == 500
        assert "default.txt" in payload["error"]["message"]

    def test_capture_saves_the_request_and_answers_400(self, serve, tmp_path):
        status, _ = _post(serve(capture=True), "the exact prompt")
        assert status == 400
        saved = json.loads((tmp_path / "requests" / "001.json").read_text())
        assert saved["messages"][0]["content"] == "the exact prompt"

    def test_models_endpoint_lists_the_stub(self, serve):
        with urllib.request.urlopen(f"{serve()}/v1/models") as resp:
            assert [m["id"] for m in json.loads(resp.read())["data"]] == ["stub"]
