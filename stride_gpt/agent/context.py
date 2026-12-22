"""Context management — token counting and message compression."""

from __future__ import annotations

import json
from enum import Enum
from typing import cast

import httpx
import litellm
from litellm.types.llms.openai import ChatCompletionToolParam

from stride_gpt.core.llm import call_llm
from stride_gpt.core.schemas import LLMConfig, TokenUsage
from stride_gpt.models import get_model

# Default context limits per model family (input tokens).
# Conservative — leaves room for output.
DEFAULT_LIMITS: dict[str, int] = {
    "claude": 180_000,
    "gpt": 120_000,
    "gemini": 900_000,
    "llama": 120_000,
    "mistral": 28_000,
    "default": 28_000,
}

# Compress when the conversation reaches 80% of the context window. This keeps
# the worker's conversation inside the model's window, so it is an overflow
# guard, not a cost control. It is a fraction of the window because overflow
# depends on the window size: it fires on small-context models (LM Studio, the
# 28,000-token fallback) and is not expected to fire on 1M-token models. See
# #227 for the measurement.
COMPRESSION_THRESHOLD = 0.80
# Share of the context window for recent turns kept verbatim. The newest turn
# is always kept, even if it alone is over budget.
KEEP_RECENT_FRACTION = 0.25
SUMMARY_HEADER = "[Previous exploration summary]"
PINNED_REFS_HEADER = "[Loaded reference cards]"

SUMMARY_PROMPT = f"""You are compressing the history of a security-focused codebase exploration. The agent will continue from your summary alone, so it must record what has been concluded and what is left to do.

Write exactly these four sections, with these headings, in this order. Never omit a section; if one has nothing to report, write "none" under it.

## Threats identified so far
Each threat found, with the files and code involved.

## Files examined and conclusions
What each tool call established, including negative results (e.g. "no raw SQL in `db/`").

## Pending work
Files or questions the agent still meant to look at.

## Current focus
What the agent was doing when this summary was written.

If the input begins with a {SUMMARY_HEADER}, merge it into your sections: carry its threats and conclusions forward, and drop pending items that have since been done.

Be brief, but keep file paths, function names and other specifics."""


class TokenBudgetSource(Enum):
    """How the context window size was determined."""

    QUERIED = "queried"  # Got the actual configured value from the provider API
    INFERRED = "inferred"  # Guessed from model name
    EXPLICIT = "explicit"  # Caller provided context_window directly


class ContextManager:
    """Track token usage and compress messages when approaching the context limit."""

    def __init__(self, config: LLMConfig, context_window: int | None = None):
        self.model = config.model_name
        self._compress_failures = 0
        self._compress_cooldown = 0
        if context_window:
            self.context_window = context_window
            self.budget_source = TokenBudgetSource.EXPLICIT
        else:
            self.context_window, self.budget_source = self._resolve_limit(config)

    def count_tokens(
        self, messages: list[dict], *, tools: list[dict] | None = None
    ) -> int:
        """Count tokens in a message list (plus optional tool schemas) via LiteLLM."""
        try:
            if tools:
                return litellm.token_counter(
                    model=self.model,
                    messages=messages,
                    tools=cast(list[ChatCompletionToolParam], tools),
                )
            return litellm.token_counter(model=self.model, messages=messages)
        except Exception:
            # Rough fallback: ~4 chars per token, including tool_calls and tool schemas.
            total_chars = sum(
                len(str(m.get("content") or ""))
                + (len(json.dumps(m["tool_calls"])) if m.get("tool_calls") else 0)
                for m in messages
            )
            if tools:
                total_chars += len(json.dumps(tools))
            return total_chars // 4

    def needs_compression(
        self, messages: list[dict], *, tools: list[dict] | None = None
    ) -> bool:
        """Check if messages (plus optional tool schemas) are approaching the context limit."""
        if self._compress_cooldown > 0:
            self._compress_cooldown -= 1
            return False
        tokens = self.count_tokens(messages, tools=tools)
        return tokens > int(self.context_window * COMPRESSION_THRESHOLD)

    def shorten_tool_results(self, messages: list[dict]) -> list[dict]:
        """Keep tool pairs and reference cards intact when no summary call remains."""
        results = [
            i for i, msg in enumerate(messages)
            if msg["role"] == "tool" and not _is_loaded_reference_message(msg)
        ]
        if not results:
            return messages
        # Share a quarter of the window using the fallback estimate of four
        # characters per token. Leave room for the task, cards and reporting.
        limit = max(1, int(self.context_window * KEEP_RECENT_FRACTION * 4) // len(results))
        shortened = messages.copy()
        for i in results:
            content = messages[i]["content"]
            if len(content) <= limit:
                continue
            excerpt = json.dumps(
                {"truncated": True, "excerpt": content[:limit]}, ensure_ascii=False
            )
            if len(excerpt) < len(content):
                shortened[i] = {**messages[i], "content": excerpt}
        return shortened

    def compress(
        self,
        config: LLMConfig,
        messages: list[dict],
        *,
        usage: TokenUsage | None = None,
        call_counts: dict[str, int] | None = None,
    ) -> list[dict]:
        """Compress older turns into a summary.

        Keeps the leading system message(s), the task (the first user
        message), and the most recent whole turns within
        ``KEEP_RECENT_FRACTION`` of the context window. Everything in between
        is summarised and appended to the task message, so user and assistant
        messages still alternate.

        A turn is a message plus the ``tool`` results that follow it. Turns
        are never split: providers reject a tool result whose assistant
        ``tool_calls`` message is missing.

        Returns ``messages`` itself (the same object) when there is nothing
        to compress or the summary couldn't be produced.
        A returned response counts as one LLM call, even if empty.
        Exceptions and skipped summaries leave the counter unchanged.

        `config` is the LLM used to *perform* the summarization (an architect-
        tier reasoning task). The context window the ContextManager tracks is
        the worker's — that's the model whose conversation we're compressing.
        """
        head_len = 0
        while head_len < len(messages) and messages[head_len]["role"] == "system":
            head_len += 1
        head = messages[:head_len]
        rest = messages[head_len:]

        task: dict | None = None
        task_text = ""
        previous_summary: str | None = None
        pinned_refs: list[str] = []
        if rest and rest[0]["role"] == "user" and isinstance(rest[0].get("content"), str):
            task, rest = rest[0], rest[1:]
            task_text, previous_summary, pinned_refs = _split_task_sections(task["content"])

        turns = _group_turns(rest)
        budget = int(self.context_window * KEEP_RECENT_FRACTION)
        keep_from = len(turns)
        kept_tokens = 0
        while keep_from > 0:
            cost = self.count_tokens(turns[keep_from - 1])
            if keep_from < len(turns) and kept_tokens + cost > budget:
                break
            kept_tokens += cost
            keep_from -= 1

        if keep_from == 0:
            return messages  # Nothing older than the kept turns

        to_compress = [msg for turn in turns[:keep_from] for msg in turn]
        to_keep = [msg for turn in turns[keep_from:] for msg in turn]

        for msg in to_compress:
            if _is_loaded_reference_message(msg):
                card_body = str(msg.get("content") or "").strip()
                if card_body and card_body not in pinned_refs:
                    pinned_refs.append(card_body)

        try:
            summary = self._summarize(config, to_compress, previous_summary or None, usage=usage)
        except Exception:
            # Carrying on uncompressed beats failing the whole subsystem; back off
            # before retrying so a broken summariser doesn't fail on every turn.
            self._compress_failures += 1
            self._compress_cooldown = min(2 ** (self._compress_failures - 1), 8)
            return messages
        if call_counts is not None:
            call_counts["llm"] = 1
        if not summary.strip():
            self._compress_failures += 1
            self._compress_cooldown = min(2 ** (self._compress_failures - 1), 8)
            return messages

        self._compress_failures = 0
        self._compress_cooldown = 0

        summary_sections: list[str] = []
        if task is not None and task_text:
            summary_sections.append(task_text)
        if pinned_refs:
            summary_sections.append(f"{PINNED_REFS_HEADER}\n" + "\n\n---\n\n".join(pinned_refs))
        summary_sections.append(f"{SUMMARY_HEADER}\n{summary}")
        summary_content = "\n\n".join(summary_sections)

        if task is not None:
            summary_msg = {**task, "content": summary_content}
        else:
            summary_msg = {"role": "user", "content": summary_content}

        # Avoid consecutive user messages (HTTP 400 on strict providers) when
        # the kept tail starts with a user turn (e.g. a nudge prompt).
        while to_keep and to_keep[0]["role"] == "user":
            extra = str(to_keep.pop(0).get("content") or "").strip()
            if extra:
                summary_msg = {
                    **summary_msg,
                    "content": f"{summary_msg['content']}\n\n{extra}",
                }

        return [*head, summary_msg, *to_keep]

    def _summarize(
        self,
        config: LLMConfig,
        messages: list[dict],
        previous_summary: str | None = None,
        *,
        usage: TokenUsage | None = None,
    ) -> str:
        """Summarize a list of messages into the sections of ``SUMMARY_PROMPT``."""
        # Build a text representation of the messages. An earlier summary is
        # included in full so a second compression doesn't lose its findings.
        parts: list[str] = []
        if previous_summary:
            parts.append(f"{SUMMARY_HEADER}\n{previous_summary}")
        for msg in messages:
            role = msg.get("role", "unknown")
            if _is_loaded_reference_message(msg):
                parts.append(
                    "[tool] (loaded reference card — preserved verbatim in context)"
                )
                continue
            content = str(msg.get("content") or "")[:2000]  # Truncate long entries
            # Tool calls carry no content, but show which files were examined
            if msg.get("tool_calls"):
                calls = ", ".join(
                    f"{tc.get('function', {}).get('name', '?')}({tc.get('function', {}).get('arguments', '')})"
                    for tc in msg["tool_calls"]
                )
                content = f"{content}\nCalled: {calls}" if content.strip() else f"Called: {calls}"
            parts.append(f"[{role}] {content}")

        conversation = "\n---\n".join(parts)

        summary_messages = [
            {"role": "system", "content": SUMMARY_PROMPT},
            {"role": "user", "content": conversation},
        ]

        response = call_llm(config, summary_messages)
        if usage is not None:
            usage.record(response)
        return response.content

    @staticmethod
    def _resolve_limit(config: LLMConfig) -> tuple[int, TokenBudgetSource]:
        """Resolve the context token limit for the model.

        Queries LM Studio for the actual loaded context length.
        Otherwise reads the per-model context window from the registry,
        falling back to name-based inference for unregistered models.
        """
        if config.provider == "LM Studio Server" and config.api_base:
            result = _query_lm_studio_context(config.api_base, config.model_name)
            if result:
                return result, TokenBudgetSource.QUERIED

        registered = get_model(config.provider, config.model_name)
        if registered is not None:
            return registered.max_tokens, TokenBudgetSource.QUERIED

        return _infer_limit_from_name(config.model_name), TokenBudgetSource.INFERRED


def _is_loaded_reference_message(msg: dict) -> bool:
    """True if ``msg`` is a successful ``load_reference`` tool result worth pinning."""
    if msg.get("role") != "tool" or msg.get("name") != "load_reference":
        return False
    content = str(msg.get("content") or "").strip()
    if not content:
        return False
    return not content.startswith(("Error:", "You already loaded"))


def _split_task_sections(content: str) -> tuple[str, str | None, list[str]]:
    """Split a task message into ``(task_text, previous_summary, pinned_refs)``."""
    before_summary, sum_sep, prev_summary = content.partition(f"\n\n{SUMMARY_HEADER}\n")
    task_text, ref_sep, refs_blob = before_summary.partition(f"\n\n{PINNED_REFS_HEADER}\n")
    pinned_refs: list[str] = []
    if ref_sep and refs_blob.strip():
        pinned_refs = [part.strip() for part in refs_blob.split("\n\n---\n\n") if part.strip()]
    return task_text, (prev_summary if sum_sep else None), pinned_refs


def _group_turns(messages: list[dict]) -> list[list[dict]]:
    """Group messages into turns: a message plus the tool results after it."""
    turns: list[list[dict]] = []
    for msg in messages:
        if msg["role"] == "tool" and turns:
            turns[-1].append(msg)
        else:
            turns.append([msg])
    return turns


def _infer_limit_from_name(model: str) -> int:
    """Infer context limit from model name keywords."""
    lower = model.lower()
    for key, limit in DEFAULT_LIMITS.items():
        if key in lower:
            return limit
    return DEFAULT_LIMITS["default"]


def _query_lm_studio_context(api_base: str, model_name: str) -> int | None:
    """Query LM Studio's native API for the model's loaded context length."""
    try:
        url = api_base.rstrip("/") + "/api/v1/models"
        resp = httpx.get(url, timeout=5)
        resp.raise_for_status()
        for model in resp.json().get("models", []):
            if model.get("key") != model_name:
                continue
            loaded_instances = model.get("loaded_instances", [])
            if not loaded_instances:
                continue
            loaded_ctx = loaded_instances[0].get("config", {}).get("context_length", 0)
            if isinstance(loaded_ctx, int) and loaded_ctx > 0:
                return loaded_ctx
    except (httpx.HTTPError, KeyError, TypeError, ValueError):
        # Best-effort probe of the optional LM Studio server. If it is down or
        # the response shape is unfamiliar, the context length is simply
        # unknown, which is the None below, and callers fall back to a default.
        pass
    return None
