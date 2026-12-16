"""SSRF-safe endpoint validation and model discovery for LM Studio Server.

Kept free of Streamlit so it can be unit-tested independently and shared by
``main.py`` and ``provider_keys.py``.
"""

from __future__ import annotations

import ipaddress
import logging
import os
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)

_FALSE_VALUES = frozenset({"0", "false", "no", "off"})
_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})

_CONNECT_ERROR_MESSAGE = (
    "Unable to connect to LM Studio Server. Please ensure:\n"
    "1. LM Studio is running and the local server is started\n"
    "2. The endpoint URL is correct (default: http://localhost:1234)\n"
    "3. No firewall is blocking the connection"
)
_TIMEOUT_ERROR_MESSAGE = (
    "Timed out connecting to LM Studio Server. Please ensure LM Studio is "
    "running and reachable at the configured endpoint."
)
_GENERIC_ERROR_MESSAGE = (
    "Unable to fetch models from LM Studio Server. Please check:\n"
    "1. LM Studio is properly configured and running\n"
    "2. You have loaded a model in LM Studio\n"
    "3. The server is running in local inference mode\n"
    "4. If using authentication, verify your API key is correct"
)


def _is_loopback_host(hostname: str) -> bool:
    """Return True if ``hostname`` is localhost or a loopback IP address."""
    if hostname in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _parse_allowlisted_hosts(raw: str) -> list[tuple[str, int | None]]:
    """Parse ``STRIDE_GPT_LM_STUDIO_HOST`` into ``(hostname, port)`` pairs.

    Accepts a comma-separated list of hostnames or ``host:port`` entries, with
    optional ``http://``/``https://`` prefixes and trailing slashes.
    """
    entries: list[tuple[str, int | None]] = []
    for item in raw.split(","):
        token = item.strip().rstrip("/")
        if not token:
            continue
        candidate = (
            token
            if token.lower().startswith(("http://", "https://"))
            else f"http://{token}"
        )
        parsed = urlparse(candidate)
        if not parsed.hostname:
            continue
        try:
            port = parsed.port
        except ValueError:
            continue
        entries.append((parsed.hostname.lower(), port))
    return entries


def _host_is_allowlisted(
    hostname: str,
    port: int | None,
    scheme: str,
    allowlist: list[tuple[str, int | None]],
) -> bool:
    """Return True if ``(hostname, port)`` matches an entry in ``allowlist``."""
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    for allowed_host, allowed_port in allowlist:
        if hostname != allowed_host:
            continue
        if allowed_port is None or effective_port == allowed_port:
            return True
    return False


def validate_lm_studio_endpoint(url: str) -> str:
    """Validate and normalize an LM Studio Server endpoint URL.

    Enforces ``http``/``https`` scheme, non-empty hostname, no embedded
    credentials, and deployment SSRF policy via
    ``STRIDE_GPT_ALLOW_CUSTOM_ENDPOINTS`` and ``STRIDE_GPT_LM_STUDIO_HOST``.

    Returns the normalized URL with trailing slashes stripped.
    Raises ``ValueError`` if the URL is invalid or blocked by policy.
    """
    if not isinstance(url, str):
        raise ValueError("LM Studio Server endpoint URL must be a string.")

    stripped = url.strip()
    if not stripped:
        raise ValueError("LM Studio Server endpoint URL must start with http:// or https://.")

    parsed = urlparse(stripped)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("LM Studio Server endpoint URL must start with http:// or https://.")
    if not parsed.hostname:
        raise ValueError("LM Studio Server endpoint URL must include a valid hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("LM Studio Server endpoint URL must not include embedded credentials.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("LM Studio Server endpoint URL has an invalid port.") from exc

    allow_custom = os.getenv("STRIDE_GPT_ALLOW_CUSTOM_ENDPOINTS", "").strip().lower()
    if allow_custom in _FALSE_VALUES:
        raise ValueError("LM Studio Server custom endpoints are disabled in this deployment.")

    if allow_custom not in _TRUE_VALUES:
        hostname = parsed.hostname.lower()
        allowlist = _parse_allowlisted_hosts(os.getenv("STRIDE_GPT_LM_STUDIO_HOST", ""))
        if not _is_loopback_host(hostname) and not _host_is_allowlisted(
            hostname, port, parsed.scheme, allowlist
        ):
            raise ValueError(
                f"Refusing to connect to LM Studio Server at '{hostname}'. "
                "Only loopback addresses (localhost, 127.0.0.1, ::1) are allowed by default; "
                "set STRIDE_GPT_LM_STUDIO_HOST to allowlist a specific host."
            )

    return stripped.rstrip("/")


def fetch_lm_studio_models(
    endpoint: str, api_key: str, *, timeout: float = 5.0
) -> tuple[list[str], str | None]:
    """Fetch available model IDs from an LM Studio Server endpoint.

    Returns ``(models, error_message)``. On validation failure or any
    network/HTTP/parse error, returns ``(["local-model"], error_message)``
    where ``error_message`` never exposes raw exception details or response
    bodies.
    """
    try:
        validated = validate_lm_studio_endpoint(endpoint)
    except ValueError as exc:
        return ["local-model"], str(exc)

    base = validated.removesuffix("/v1")
    models_url = f"{base}/v1/models"

    try:
        response = httpx.get(
            models_url,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=timeout,
            follow_redirects=False,
        )
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
            raise ValueError("Unexpected LM Studio models response payload")
        models = [
            str(item["id"])
            for item in payload["data"]
            if isinstance(item, dict) and item.get("id")
        ]
        return models or ["local-model"], None
    except httpx.ConnectError as exc:
        logger.warning("Could not connect to LM Studio Server at %s: %s", models_url, exc)
        return ["local-model"], _CONNECT_ERROR_MESSAGE
    except httpx.TimeoutException as exc:
        logger.warning(
            "Timed out fetching models from LM Studio Server at %s: %s", models_url, exc
        )
        return ["local-model"], _TIMEOUT_ERROR_MESSAGE
    except Exception as exc:
        logger.warning("Error fetching models from LM Studio Server at %s: %s", models_url, exc)
        return ["local-model"], _GENERIC_ERROR_MESSAGE
