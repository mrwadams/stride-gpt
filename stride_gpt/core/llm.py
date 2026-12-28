"""Unified LLM interface. All providers routed through LiteLLM."""

from __future__ import annotations

import json as _json
import random
import re
import time
from typing import TypedDict

import httpx
import litellm

from stride_gpt.core.schemas import LLMConfig, LLMResponse, ToolCallResult
from stride_gpt.models import (
    get_litellm_prefix,
    get_model,
    get_provider_by_key,
    model_uses_completion_tokens,
)

# Local OpenAI-compatible servers (LM Studio) ignore the key, but the OpenAI SDK
# refuses to construct a client without one. Matches apps/web's convention.
LOCAL_PLACEHOLDER_API_KEY = "not-needed"


def _default_output_tokens(config: LLMConfig, fallback: int) -> int:
    """Resolve the output-token cap: caller override > registry default > fallback."""
    if config.max_tokens:
        return config.max_tokens
    registered = get_model(config.provider, config.model_name)
    if registered is not None:
        return registered.default_tokens
    return fallback

# Suppress LiteLLM's verbose logging
litellm.suppress_debug_info = True

# Gemini safety settings — allow security-related content generation
GEMINI_SAFETY_SETTINGS = [
    {"category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE"},
    {"category": "HARM_CATEGORY_HATE_SPEECH", "threshold": "BLOCK_NONE"},
    {"category": "HARM_CATEGORY_SEXUALLY_EXPLICIT", "threshold": "BLOCK_NONE"},
    {"category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "BLOCK_NONE"},
]


def call_llm(config: LLMConfig, messages: list[dict]) -> LLMResponse:
    """Call an LLM with the given messages."""
    return _call_litellm(config, messages)


def call_llm_with_tools(
    config: LLMConfig, messages: list[dict], tools: list[dict]
) -> LLMResponse:
    """Call an LLM with tool definitions. Returns response with optional tool_calls."""
    return _call_litellm_with_tools(config, messages, tools)


def call_llm_with_image(
    config: LLMConfig,
    prompt: str,
    base64_image: str,
    media_type: str = "image/jpeg",
) -> LLMResponse:
    """Call an LLM with an image for analysis."""
    return _call_litellm_with_image(config, prompt, base64_image, media_type)


# ---------------------------------------------------------------------------
# LiteLLM path (all providers)
# ---------------------------------------------------------------------------


def _build_litellm_kwargs(config: LLMConfig) -> dict:
    """Build kwargs dict for litellm.completion() from config."""
    prefix = get_litellm_prefix(config.provider)
    if (
        prefix
        and config.provider not in ("LM Studio Server", "TrustedRouter API")
        and config.model_name.startswith(prefix)
    ):
        model = config.model_name
    else:
        model = prefix + config.model_name

    provider_info = get_provider_by_key(config.provider)
    api_key = config.api_key or None
    if api_key is None and provider_info is not None and not provider_info.needs_api_key:
        api_key = LOCAL_PLACEHOLDER_API_KEY

    # No `num_retries`: litellm's retry path imports tenacity, which isn't a
    # dependency, so every provider error crashed on the import. `_completion`
    # retries transient errors instead.
    kwargs: dict = {
        "model": model,
        "api_key": api_key,
    }

    # Custom endpoint (normalize trailing slash and avoid doubling /v1 for LM Studio)
    if config.api_base:
        base = config.api_base.rstrip("/")
        if config.provider == "LM Studio Server":
            kwargs["api_base"] = base if base.endswith("/v1") else f"{base}/v1"
        else:
            kwargs["api_base"] = base

    # --- TrustedRouter specifics ---
    if config.provider == "TrustedRouter API" and provider_info is not None:
        # Routed through LiteLLM's openai/ prefix. Without an explicit key that
        # path falls back to OPENAI_API_KEY, which must not go to another host.
        kwargs["api_key"] = api_key or LOCAL_PLACEHOLDER_API_KEY
        kwargs.setdefault("api_base", provider_info.default_api_base)
        kwargs["extra_headers"] = {"X-Title": "STRIDE GPT"}

    # JSON mode
    if isinstance(config.response_format, dict) and config.provider == "DeepSeek API":
        # DeepSeek rejects json_schema ("This response_format type is
        # unavailable now"). The planner, the only caller that sends DeepSeek a
        # schema, already describes the shape in its prompt and parses the reply.
        kwargs["response_format"] = {"type": "json_object"}
    elif isinstance(config.response_format, dict):
        # Caller provided an explicit JSON schema — use json_schema mode.
        kwargs["response_format"] = {
            "type": "json_schema",
            "json_schema": {"name": "response", "schema": config.response_format},
        }
    elif config.response_format == "json" and config.provider != "LM Studio Server":
        # Generic JSON mode — use json_object where supported.
        # LM Studio only accepts json_schema or text.
        kwargs["response_format"] = {"type": "json_object"}

    # --- Google AI API specifics ---
    if config.provider == "Google AI API":
        kwargs["safety_settings"] = GEMINI_SAFETY_SETTINGS
        # Gemini thinking-capable models have thinking enabled by default and
        # surface it via `thinking_blocks` on the response — no explicit
        # opt-in kwarg is required. Don't send Anthropic's
        # `thinking={"type": "enabled", ...}` shape here; litellm's Gemini
        # provider rejects it for newer models (e.g. gemini-3.1-flash-lite).

    # --- Timeout (honour caller override for all providers; Anthropic defaults to 300s) ---
    if config.timeout:
        kwargs["timeout"] = config.timeout
    elif config.provider == "Anthropic API":
        kwargs["timeout"] = 300

    # --- Output token caps ---
    if config.provider == "Anthropic API":
        kwargs["max_tokens"] = _default_output_tokens(config, 32768)
    elif model_uses_completion_tokens(config.model_name):
        kwargs["max_completion_tokens"] = _default_output_tokens(config, 20000)
    elif config.provider == "LM Studio Server":
        kwargs["max_tokens"] = config.max_tokens or 8000
    elif config.max_tokens:
        kwargs["max_tokens"] = config.max_tokens

    return kwargs


# Retry transient errors (408 timeouts, 429 rate limits, 5xx, dropped
# connections). Necessary because the agent loop bursts many calls in close
# succession and easily trips TPM caps on tight org tiers.
MAX_RETRIES = 3
MAX_RETRY_DELAY = 60.0

_TRANSIENT_EXCEPTIONS = (
    litellm.APIConnectionError,
    litellm.Timeout,
    httpx.TransportError,
    httpx.TimeoutException,
    ConnectionError,
    TimeoutError,
)


def _is_transient(exc: Exception) -> bool:
    """Whether a failed call is worth repeating. Auth and bad requests are not."""
    status = getattr(exc, "status_code", None)
    if isinstance(status, int):
        return status in (408, 429) or status >= 500
    return isinstance(exc, _TRANSIENT_EXCEPTIONS)


def _retry_delay(exc: Exception, attempt: int) -> float:
    """Seconds to wait before retry ``attempt`` (0-based).

    Honours the provider's Retry-After header when it gives one in seconds,
    otherwise backs off exponentially (2s, 4s, 8s) with bounded jitter.
    """
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None) or {}
    retry_after_raw = None
    if hasattr(headers, "items"):
        for key, value in headers.items():
            if str(key).lower() == "retry-after":
                retry_after_raw = value
                break
    try:
        retry_after = float(retry_after_raw) if retry_after_raw is not None else None
    except (TypeError, ValueError):
        retry_after = None
    if retry_after is not None and retry_after >= 0:
        return min(retry_after, MAX_RETRY_DELAY)
    base = min(2.0 * 2.0**attempt, MAX_RETRY_DELAY)
    jitter = random.uniform(0.0, base * 0.25)  # nosec B311
    return min(base + jitter, MAX_RETRY_DELAY)


def _completion(**kwargs):
    """``litellm.completion`` with retries on transient provider errors."""
    for attempt in range(MAX_RETRIES):
        try:
            return litellm.completion(**kwargs)
        except Exception as e:
            if not _is_transient(e):
                raise
            time.sleep(_retry_delay(e, attempt))
    return litellm.completion(**kwargs)


class _Usage(TypedDict):
    """Token usage fields, as passed to ``LLMResponse``."""

    prompt_tokens: int | None
    completion_tokens: int | None
    cached_prompt_tokens: int | None
    uncached_prompt_tokens: int | None


def _extract_usage(response) -> _Usage:
    """Pull token usage off a raw provider response, as ``LLMResponse`` fields.

    Returns ``prompt_tokens``, ``completion_tokens``, ``cached_prompt_tokens``
    and ``uncached_prompt_tokens``; any the provider didn't report are ``None``.

    Some providers/backends (local Ollama models via LM Studio, for example)
    omit ``usage`` entirely. That must read as unknown, not zero — a caller
    that treated it as zero would think a token budget had nothing spent and
    run unbounded.

    LiteLLM never hands back a response without a ``usage`` attribute: when
    the provider omits the field, ``ModelResponse`` still carries
    ``Usage(prompt_tokens=0, completion_tokens=0, ...)``. Checking only for a
    missing attribute therefore reads "not reported" as a real zero, which is
    the exact confusion this function exists to prevent. A completion that
    actually happened always consumed prompt tokens, so an all-zero usage is
    "the provider didn't say", not "the call was free".
    """
    unknown: _Usage = {
        "prompt_tokens": None,
        "completion_tokens": None,
        "cached_prompt_tokens": None,
        "uncached_prompt_tokens": None,
    }
    usage = getattr(response, "usage", None)
    if usage is None:
        return unknown
    prompt_tokens = getattr(usage, "prompt_tokens", None)
    completion_tokens = getattr(usage, "completion_tokens", None)
    if not prompt_tokens and not completion_tokens:
        return unknown
    cached, uncached = _extract_cache_split(usage, prompt_tokens)
    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "cached_prompt_tokens": cached,
        "uncached_prompt_tokens": uncached,
    }


def _extract_cache_split(usage, prompt_tokens: int | None) -> tuple[int | None, int | None]:
    """Split ``prompt_tokens`` into ``(cached, uncached)`` prompt-cache tokens.

    LiteLLM normalises every provider's cache-hit count (OpenAI and Gemini's
    ``cached_tokens``, DeepSeek's ``prompt_cache_hit_tokens``, Anthropic's
    ``cache_read_input_tokens``) into ``prompt_tokens_details.cached_tokens``;
    the raw provider fields are checked too in case a response bypassed that.
    The uncached side is derived from ``prompt_tokens`` so the two always
    reconcile with it. Returns ``(None, None)`` when the provider reported
    nothing about caching.
    """
    details = getattr(usage, "prompt_tokens_details", None)
    cached = getattr(details, "cached_tokens", None) if details is not None else None
    if not isinstance(cached, int):
        cached = None
        for name in ("prompt_cache_hit_tokens", "cache_read_input_tokens"):
            value = getattr(usage, name, None)
            if isinstance(value, int):
                cached = value
                break
    if cached is None or not isinstance(prompt_tokens, int):
        return None, None
    cached = min(cached, prompt_tokens)
    return cached, prompt_tokens - cached


def _extract_thinking(config: LLMConfig, response) -> tuple[str | None, str | None]:
    """Extract thinking/reasoning content from a response based on provider."""
    thinking = None
    reasoning = None

    if config.provider in ("Google AI API", "Anthropic API"):
        thinking = _extract_thinking_blocks(response)
    elif config.provider == "Groq API":
        # Groq/DeepSeek reasoning is extracted from content, handled separately
        pass

    return thinking, reasoning


def _extract_thinking_blocks(response) -> str | None:
    """Extract thinking text from LiteLLM ``thinking_blocks`` (dict or object) or provider fields."""
    thinking_parts: list[str] = []
    choices = getattr(response, "choices", None)
    if choices:
        message = choices[0].message
        thinking_blocks = getattr(message, "thinking_blocks", None)
        if thinking_blocks:
            for block in thinking_blocks:
                if isinstance(block, dict):
                    text = block.get("thinking")
                else:
                    text = getattr(block, "thinking", None)
                if text:
                    thinking_parts.append(str(text))
        provider_specific = getattr(message, "provider_specific_fields", None)
        if isinstance(provider_specific, dict) and provider_specific.get("thinking"):
            thinking_parts.append(str(provider_specific["thinking"]))
    return "\n\n".join(thinking_parts) if thinking_parts else None


def _first_choice_message(response, model_name: str):
    """Return the first choice message or raise a clear ValueError when choices is empty."""
    choices = getattr(response, "choices", None)
    if not choices:
        raise ValueError(f"LLM response for model '{model_name}' contained no choices")
    return choices[0].message


def _call_litellm(config: LLMConfig, messages: list[dict]) -> LLMResponse:
    """Call LLM via LiteLLM (all providers)."""
    kwargs = _build_litellm_kwargs(config)
    response = _completion(messages=messages, **kwargs)

    message = _first_choice_message(response, config.model_name)
    content = message.content or ""

    # Some reasoning models (e.g. qwen3 via LM Studio) emit the full structured
    # output into `reasoning_content` and leave `content` empty. When that
    # happens, treat the reasoning text as the answer — providers with genuine
    # thinking + answer separation (Anthropic, Google) populate content
    # normally, so this fallback only triggers when there's nothing else to use.
    if not content.strip():
        fallback = getattr(message, "reasoning_content", None)
        if fallback:
            content = fallback

    thinking, reasoning = _extract_thinking(config, response)
    usage = _extract_usage(response)

    if config.provider == "Groq API":
        reasoning, content = extract_deepseek_reasoning(content)

    return LLMResponse(
        content=content,
        thinking=thinking,
        reasoning=reasoning,
        model=config.model_name,
        **usage,
    )


def _parse_tool_arguments(raw: object) -> tuple[dict, str | None]:
    """Parse a tool call's arguments without raising.

    Returns ``(arguments, parse_error)``. Models sometimes send truncated or
    badly escaped JSON, or an empty string for no-argument tools. Raising here
    would discard the whole exploration, so the error is handed back for the
    agent loop to report to the model instead.
    """
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return {}, None
    if isinstance(raw, str):
        try:
            raw = _json.loads(raw)
        except _json.JSONDecodeError as e:
            return {}, f"arguments were not valid JSON ({e})"
    if not isinstance(raw, dict):
        return {}, f"arguments must be a JSON object, not {type(raw).__name__}"
    return raw, None


# Anthropic caches only up to cache_control breakpoints; the other providers
# cache prefixes on their own. A tool loop re-sends the whole conversation each
# round, so mark the system prompt (with the tools, the same for every call)
# and the latest message, which the next round reads back from the cache.
# litellm adds the markers to a copy of the request; the caller's messages
# are untouched. Single calls (planning, synthesis) have nothing to reuse and
# a cache write costs more than plain input, so call_llm sends none (#339).
ANTHROPIC_TOOL_LOOP_CACHE_POINTS = (
    {"location": "message", "role": "system"},
    {"location": "message", "index": -1},
)


def _call_litellm_with_tools(
    config: LLMConfig, messages: list[dict], tools: list[dict]
) -> LLMResponse:
    """Call LLM with tool definitions via LiteLLM."""
    kwargs = _build_litellm_kwargs(config)
    # Don't send JSON response_format when using tools — the model decides the format
    kwargs.pop("response_format", None)
    if config.provider == "Anthropic API":
        kwargs["cache_control_injection_points"] = [dict(p) for p in ANTHROPIC_TOOL_LOOP_CACHE_POINTS]
    response = _completion(messages=messages, tools=tools, **kwargs)

    message = _first_choice_message(response, config.model_name)
    content = message.content or ""

    # Same fallback as _call_litellm, but only on a turn with no tool calls.
    # A tool-call turn legitimately has empty content, and its reasoning would
    # otherwise be appended to the history as assistant text and resent.
    if not content.strip() and not message.tool_calls:
        fallback = getattr(message, "reasoning_content", None)
        if fallback:
            content = fallback

    tool_calls = None
    if message.tool_calls:
        tool_calls = []
        for tc in message.tool_calls:
            arguments, parse_error = _parse_tool_arguments(tc.function.arguments)
            tool_calls.append(
                ToolCallResult(
                    id=tc.id,
                    function_name=tc.function.name,
                    arguments=arguments,
                    parse_error=parse_error,
                )
            )

    thinking, _ = _extract_thinking(config, response)
    usage = _extract_usage(response)

    return LLMResponse(
        content=content,
        thinking=thinking,
        model=config.model_name,
        tool_calls=tool_calls,
        **usage,
    )


def _call_litellm_with_image(
    config: LLMConfig,
    prompt: str,
    base64_image: str,
    media_type: str,
) -> LLMResponse:
    """Call LLM with an image via LiteLLM multimodal support."""
    kwargs = _build_litellm_kwargs(config)
    # Build multimodal message
    messages = [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": prompt},
                {
                    "type": "image_url",
                    "image_url": {"url": f"data:{media_type};base64,{base64_image}"},
                },
            ],
        }
    ]

    # For reasoning models, add system message
    if model_uses_completion_tokens(config.model_name):
        from stride_gpt.core.prompts import create_reasoning_system_prompt

        system_prompt = create_reasoning_system_prompt(
            task_description="Analyze the provided architecture diagram and explain it to a Security Architect.",
            approach_description="""1. Carefully examine the diagram
2. Identify all components and their relationships
3. Note any technologies, protocols, or security measures shown
4. Create a clear, structured explanation with these sections:
   - Overall Architecture: Brief overview of the system
   - Key Components: List and explain each major component
   - Data Flow: How information moves through the system
   - Technologies Used: Identify technologies, frameworks, or platforms
   - Security Considerations: Note any visible security measures""",
        )
        messages.insert(0, {"role": "system", "content": system_prompt})

    response = _completion(messages=messages, **kwargs)
    content = _first_choice_message(response, config.model_name).content or ""
    thinking, _ = _extract_thinking(config, response)
    usage = _extract_usage(response)
    return LLMResponse(
        content=content,
        thinking=thinking,
        model=config.model_name,
        **usage,
    )


# ---------------------------------------------------------------------------
# Response-parsing helpers
# ---------------------------------------------------------------------------


def extract_deepseek_reasoning(response_text: str) -> tuple[str | None, str]:
    """Extract reasoning from <think></think> tags in DeepSeek R1 responses.

    Returns:
        Tuple of (reasoning, final_output). Reasoning is None if no tags found.
    """
    think_pattern = r"<think>(.*?)</think>"
    think_match = re.search(think_pattern, response_text, re.DOTALL)
    if think_match:
        reasoning = think_match.group(1).strip()
        final_output = re.sub(think_pattern, "", response_text, flags=re.DOTALL).strip()
        return reasoning, final_output
    return None, response_text
