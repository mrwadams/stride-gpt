"""Quick single-shot threat model — agent loop without filesystem tools.

The user provides an application description (free-form text). The agent
reads it, decides which OWASP / insider-threat reference cards apply, calls
``load_reference`` for each, then emits a STRIDE threat model as JSON.

This is the same progressive-disclosure pattern as the codebase-driven
``/analyze`` path, but slimmed down: no codebase, no filesystem tools, no
planner / per-subsystem split / synthesis pass. Just description in, threat
model out, with the agent picking the right reference lenses along the way.
"""

from __future__ import annotations

import json
from pathlib import Path

from stride_gpt.agent.tools import AGENT_TOOLS, execute_tool
from stride_gpt.core.json_extract import extract_json_object
from stride_gpt.core.llm import call_llm, call_llm_with_tools
from stride_gpt.core.prompts import quick_base_prompt
from stride_gpt.core.schemas import LLMConfig, ModelPair, ThreatModelOutput, TokenUsage

# Quick analysis only gets the reference-card tools — no filesystem since
# there's no codebase to explore.
QUICK_TOOLS = [
    t for t in AGENT_TOOLS if t["function"]["name"] in {"load_reference", "list_references"}
]


def run_quick_analysis(
    models: ModelPair,
    app_description: str,
    *,
    hint: str | None = None,
    max_llm_calls: int = 4,
) -> ThreatModelOutput:
    """Produce a STRIDE threat model from an application description.

    Args:
        models: Worker + optional architect LLM configuration. All quick
            analysis turns (including the forced-JSON retry) use the architect
            tier via ``models.for_architect()``.
        app_description: Free-form description of the application to model.
        hint: Optional declared application type (``"Web application"`` /
            ``"Generative AI application"`` / ``"Agentic AI application"``).
            Passed to the model as a hint in the user message — the model
            still decides which reference cards to load.
        max_llm_calls: Hard cap on LLM calls (including any tool-handling
            turns and a final retry). The last call is kept for that retry,
            so the agent gets ``max_llm_calls - 1`` turns. 4 is typically
            plenty: one turn to load cards, one to emit JSON, plus headroom.

    Returns:
        ``ThreatModelOutput`` with ``threat_model`` (list of threat dicts)
        and ``improvement_suggestions`` (list of strings).
    """
    user_content = _build_user_content(app_description, hint)
    messages: list[dict] = [
        {"role": "system", "content": quick_base_prompt()},
        {"role": "user", "content": user_content},
    ]

    llm_calls = 0
    tool_calls = 0
    tools_used: dict[str, int] = {}
    token_usage = TokenUsage()
    # Cache load_reference results so the model doesn't waste turns calling
    # the same card twice. Card content is idempotent so the cache is safe.
    tool_cache: dict[str, str] = {}
    # Names the agent loads via the ``load_reference`` tool. Surfaced on the
    # returned ``ThreatModelOutput`` so the run manifest can record which
    # cards actually shaped the output.
    loaded_refs: set[str] = set()

    target_path = Path("/")  # load_reference ignores the root parameter

    # One call stays in reserve: whichever way this loop ends, it needs at most
    # one forced-JSON call, and that call counts against the cap.
    while llm_calls < max_llm_calls - 1:
        response = call_llm_with_tools(models.for_architect(), messages, QUICK_TOOLS)
        llm_calls += 1
        token_usage.record(response)

        if response.tool_calls:
            messages.append({
                "role": "assistant",
                "content": response.content or "",
                "tool_calls": [
                    {"id": tc.id, "type": "function",
                     "function": {"name": tc.function_name,
                                  "arguments": json.dumps(tc.arguments)}}
                    for tc in response.tool_calls
                ],
            })
            for tc in response.tool_calls:
                key = tc.function_name + ":" + json.dumps(tc.arguments, sort_keys=True)
                if not tc.parse_error and key in tool_cache:
                    result = (
                        "You already loaded this reference card. Refer to the "
                        "earlier tool response instead of requesting it again."
                    )
                else:
                    result = execute_tool(target_path, tc, loaded_refs=loaded_refs)
                    if not tc.parse_error:
                        tool_cache[key] = result
                tool_calls += 1
                tools_used[tc.function_name] = tools_used.get(tc.function_name, 0) + 1
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "name": tc.function_name,
                    "content": result,
                })
            continue

        # No tool calls — model produced (or attempted) the final JSON.
        parsed = _parse_threat_model(response.content)
        if parsed is None:
            # Keep the architect's failed output in the conversation so the
            # forced-JSON retry reformats it instead of starting from scratch.
            if (response.content or "").strip():
                messages.append({"role": "assistant", "content": response.content})
            parsed = _retry_as_json(models.for_architect(), messages, usage=token_usage)
            llm_calls += 1
        return _attach_counts(
            parsed, llm_calls, tool_calls, tools_used, loaded_refs, token_usage
        )

    # Out of agent turns before getting a final JSON — coerce one last attempt
    # on the architect tier (don't silently downgrade to the worker model).
    messages.append({
        "role": "user",
        "content": (
            "You've reached the analysis call limit. Produce your STRIDE threat "
            "model now as JSON in the schema specified, based on what you have. "
            "Do not call any more tools."
        ),
    })
    parsed = _retry_as_json(models.for_architect(), messages, usage=token_usage)
    llm_calls += 1
    return _attach_counts(
        parsed, llm_calls, tool_calls, tools_used, loaded_refs, token_usage
    )


def _attach_counts(
    output: ThreatModelOutput,
    llm_calls: int,
    tool_calls: int,
    tools_used: dict[str, int],
    loaded_refs: set[str],
    token_usage: TokenUsage | None = None,
) -> ThreatModelOutput:
    output.llm_calls = llm_calls
    output.tool_calls = tool_calls
    output.tools_used = tools_used
    output.references_loaded = sorted(loaded_refs)
    if token_usage is not None:
        output.token_usage = token_usage
    return output


def _build_user_content(app_description: str, hint: str | None) -> str:
    if hint:
        return (
            f"The user has indicated this is a **{hint}**. Treat that as a "
            f"strong hint about which reference cards apply, but verify it "
            f"against the description below before loading cards.\n\n"
            f"## Application description\n\n{app_description}"
        )
    return f"## Application description\n\n{app_description}"


def _parse_threat_model(content: str) -> ThreatModelOutput | None:
    """Extract a ThreatModelOutput from model text. Returns None on failure."""
    data = extract_json_object(content)
    if not isinstance(data, dict):
        return None
    raw_threats = data.get("threat_model")
    if raw_threats is None and "threats" in data:
        raw_threats = data["threats"]
    if not isinstance(raw_threats, list):
        return None
    threats = [t for t in raw_threats if isinstance(t, dict)]
    if raw_threats and not threats:
        return None

    raw_suggestions = data.get("improvement_suggestions")
    if isinstance(raw_suggestions, str):
        suggestions = [raw_suggestions] if raw_suggestions.strip() else []
    elif isinstance(raw_suggestions, list):
        suggestions = [str(s) for s in raw_suggestions if s is not None]
    else:
        suggestions = []

    return ThreatModelOutput(
        threat_model=threats,
        improvement_suggestions=suggestions,
    )


def _retry_as_json(
    config: LLMConfig,
    messages: list[dict],
    *,
    usage: TokenUsage | None = None,
) -> ThreatModelOutput:
    """Retry with forced JSON mode after a parse failure.

    A plain call can't carry function-calling metadata, so the conversation is
    flattened first. The loaded reference cards stay in it as text.
    """
    clean = _flatten_for_plain_call([
        *messages,
        {
            "role": "user",
            "content": (
                "Respond with ONLY a valid JSON object matching the schema in your "
                "instructions. No prose, no markdown fences, no commentary."
            ),
        },
    ])
    json_config = config.model_copy(update={"response_format": "json"})
    response = call_llm(json_config, clean)
    if usage is not None:
        usage.record(response)
    parsed = _parse_threat_model(response.content)
    if parsed is not None:
        return parsed
    return ThreatModelOutput(
        threat_model=[],
        improvement_suggestions=["Failed to parse model response as JSON."],
    )


def _flatten_for_plain_call(messages: list[dict]) -> list[dict]:
    """Rewrite a tool conversation as plain alternating text messages.

    Tool results become user text, so reference cards survive. Empty assistant
    turns are dropped and adjacent messages from the same role are merged, since
    a plain call may not carry tool artefacts or repeat a role.
    """
    flat: list[dict] = []
    for msg in messages:
        role, content = msg["role"], msg.get("content") or ""
        if role == "tool":
            role, content = "user", f"Result of {msg['name']}:\n\n{content}"
        if not content:
            continue
        if flat and flat[-1]["role"] == role:
            flat[-1] = {"role": role, "content": f"{flat[-1]['content']}\n\n{content}"}
        else:
            flat.append({"role": role, "content": content})
    return flat
