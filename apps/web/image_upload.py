"""Helpers for deduplicating Streamlit image uploads across reruns."""

from __future__ import annotations

import base64
import hashlib
from typing import Any


def upload_fingerprint(uploaded_file: Any) -> tuple[str, bytes, str]:
    """Return `(upload_key, raw_bytes, media_type)` without advancing the stream.

    Uses `.getvalue()` instead of `.read()` so subsequent Streamlit reruns never
    observe an empty payload, and hashes the bytes so replacing a file with
    another of the same name and size still triggers re-analysis.
    """
    raw_bytes = uploaded_file.getvalue()
    digest = hashlib.sha256(raw_bytes).hexdigest()[:16]
    upload_key = f"{uploaded_file.name}:{uploaded_file.size}:{digest}"
    media_type = "image/png" if uploaded_file.type == "image/png" else "image/jpeg"
    return upload_key, raw_bytes, media_type


def encode_image_bytes(raw_bytes: bytes) -> str:
    """Base64-encode raw image bytes for multimodal LLM calls."""
    return base64.b64encode(raw_bytes).decode("utf-8")
