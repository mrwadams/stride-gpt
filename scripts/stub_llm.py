#!/usr/bin/env python3
"""Serve canned chat completions so the real CLI or web UI runs without a provider.

An OpenAI-compatible stand-in for manual verification: point the CLI or the
web UI at it and every LLM call gets a reply read from a directory. Unit tests
use ``tests/fakes.py:ScriptedLLM`` instead; this is for driving the product
itself end to end.

Replies live in ``<dir>/replies/``. For each request the server checks the
``*.txt`` files in name order and answers with the first one whose stem
appears in the request body. ``default.txt`` answers anything else. Files are
read per request, so a reply can be swapped mid-run. Every request body is
saved to ``<dir>/requests/NNN.json``.

With ``--capture`` the server saves the request and answers HTTP 400, which
stops the CLI after its first call. Use it to read the exact prompt sent.

Replies are plain assistant text. The server never returns tool calls, so it
fits single-shot paths (planner, web UI threat model, DREAD, attack tree) and
not the per-subsystem agent loop.

Usage::

    python scripts/stub_llm.py --port 8737 --dir /tmp/stub

CLI: ``--worker-model openai/openai/stub --worker-api-key dummy
--worker-api-base http://127.0.0.1:8737/v1``. The CLI strips the first
``openai/``, so a single one reaches litellm as a bare ``stub`` and fails.

Web UI: choose LM Studio and enter ``http://127.0.0.1:8737`` with no ``/v1``.
Enter any API key: the field says optional, but left empty the model list
fails with "Missing credentials". The list comes from ``GET /v1/models``.
"""

from __future__ import annotations

import argparse
import itertools
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MODEL_ID = "stub"


def pick_reply(replies: Path, body: str) -> str | None:
    """Return the first reply whose file stem appears in the body, else default.txt."""
    for path in sorted(replies.glob("*.txt")):
        if path.stem != "default" and path.stem in body:
            return path.read_text()
    default = replies / "default.txt"
    return default.read_text() if default.exists() else None


def completion(content: str) -> dict:
    return {
        "id": "stub",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": MODEL_ID,
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": content},
            }
        ],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }


def make_server(port: int, root: Path, capture: bool = False) -> ThreadingHTTPServer:
    replies = root / "replies"
    requests = root / "requests"
    requests.mkdir(parents=True, exist_ok=True)
    counter = itertools.count(1)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status: int, obj: dict) -> None:
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path.rstrip("/").endswith("/models"):
                self._send(200, {"object": "list", "data": [{"id": MODEL_ID, "object": "model"}]})
            else:
                self._send(404, {"error": {"message": f"no route for {self.path}"}})

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            (requests / f"{next(counter):03d}.json").write_bytes(raw)
            if capture:
                self._send(400, {"error": {"message": "stub_llm: request captured",
                                           "type": "invalid_request_error"}})
                return
            content = pick_reply(replies, raw.decode("utf-8", "replace"))
            if content is None:
                self._send(500, {"error": {"message": f"stub_llm: no reply matched and no {replies}/default.txt"}})
                return
            self._send(200, completion(content))

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8737)
    parser.add_argument("--dir", type=Path, required=True,
                        help="Holds replies/*.txt; requests/ is written here.")
    parser.add_argument("--capture", action="store_true",
                        help="Save each request and answer 400 instead of replying.")
    args = parser.parse_args()
    server = make_server(args.port, args.dir, args.capture)
    print(f"stub_llm serving on http://127.0.0.1:{server.server_address[1]}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
