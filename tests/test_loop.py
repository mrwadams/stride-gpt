"""Tests for stride_gpt.agent.loop — agent loop and helper functions."""

from __future__ import annotations

import io
import json
import logging
from unittest.mock import MagicMock, patch

import pytest
from rich.console import Console

from stride_gpt.agent.budget import llm_call_ceiling
from stride_gpt.agent.context import ContextManager
from stride_gpt.agent.evidence import MAX_SNIPPET_CHARS
from stride_gpt.agent.html_report import render_html
from stride_gpt.agent.loop import (
    GRACE_ROUND_PROMPT,
    MAX_THREATS_PER_SUBSYSTEM,
    NUDGE_PROMPT,
    SubsystemAbortedError,
    SynthesisParseError,
    _append_user,
    _synthesize,
    run_analysis,
)
from stride_gpt.agent.progress import ProgressCallback, RichProgress
from stride_gpt.agent.report import (
    render_json,
    render_markdown,
    render_markdown_from_json,
    render_sarif,
)
from stride_gpt.agent.tools import MAX_EVIDENCE_ITEMS
from stride_gpt.core.report_utils import outcome_note
from stride_gpt.core.schemas import (
    AnalysisPlan,
    Subsystem,
    SubsystemFinding,
    TokenUsage,
    ToolCallResult,
)
from tests.fakes import (
    REPORTING_TOOL_NAMES,
    SUBSYSTEM_TOOL_NAMES,
    ScriptedLLM,
    call_tools,
    fail,
    reply,
)

# The system-level DFD call at the end of run_analysis.
_DFD = reply("```mermaid\nflowchart LR\n  A --> B\n```")


class TestAppendUser:
    def test_joins_trailing_user_message(self):
        msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "task"}]
        result = _append_user(msgs, "now answer")
        assert result == [msgs[0], {"role": "user", "content": "task\n\nnow answer"}]
        assert msgs[1]["content"] == "task"  # input not mutated

    def test_adds_message_after_assistant(self):
        msgs = [{"role": "user", "content": "task"}, {"role": "assistant", "content": "notes"}]
        result = _append_user(msgs, "now answer")
        assert result[-1] == {"role": "user", "content": "now answer"}
        assert len(result) == 3


# ---------------------------------------------------------------------------
# _synthesize
# ---------------------------------------------------------------------------


class TestSynthesize:
    def test_returns_cross_cutting_threats(self, model_pair):
        synthesis = reply(json.dumps({
            "cross_cutting_threats": [
                {"Threat Type": "Tampering", "Scenario": "No CSRF", "Potential Impact": "bad",
                 "Affected Subsystems": ["Auth", "API"]}
            ]
        }))
        findings = [
            SubsystemFinding(subsystem="Auth", threats=[{"Threat Type": "Spoofing"}]),
            SubsystemFinding(subsystem="API", threats=[{"Threat Type": "Tampering"}]),
        ]
        with ScriptedLLM([synthesis]):
            result = _synthesize(model_pair, findings)
        assert len(result) == 1
        assert result[0]["Threat Type"] == "Tampering"

    def test_raises_on_parse_failure(self, model_pair):
        """An unreadable synthesis is a failure, not an empty result: the run
        reports it through synthesis_failed instead of 0 cross-cutting threats."""
        findings = [SubsystemFinding(subsystem="A", threats=[])]
        with ScriptedLLM([
            reply("I can't produce valid JSON right now"),
            reply("Still no JSON"),
        ]) as fake, pytest.raises(SynthesisParseError):
            _synthesize(model_pair, findings)
        # The retry carries the failed answer, then asks again
        assert [m["role"] for m in fake.requests[1].messages] == [
            "system", "user", "assistant", "user",
        ]


# ---------------------------------------------------------------------------
# run_analysis (integration, scripted LLM)
# ---------------------------------------------------------------------------


class TestRunAnalysis:
    def test_full_analysis_with_plan(self, model_pair, tmp_path):
        """Test analysis with a pre-approved plan (the split API)."""
        plan = AnalysisPlan(
            target_path=str(tmp_path),
            overall_description="Test app",
            subsystems=[
                Subsystem(name="Auth", description="Auth module",
                          key_files=["auth.py"], focus_areas=["Spoofing"]),
            ],
        )

        # Agent loop: report and finish straight away (no exploration)
        finding = _tool_turn(
            _report("r", threat_type="Spoofing", scenario="Weak auth", impact="Takeover"),
            _finish("f", "Use MFA"),
        )

        # Synthesis skipped (only 1 subsystem)
        progress = MagicMock()
        with ScriptedLLM([finding, _DFD]):
            report = run_analysis(model_pair, tmp_path, plan=plan, progress=progress)

        assert len(report.findings) == 1
        assert report.findings[0].subsystem == "Auth"
        assert len(report.findings[0].threats) == 1
        assert report.metadata["subsystems_analyzed"] == 1
        assert report.data_flow_diagram
        # Verify progress callbacks were invoked
        progress.phase_start.assert_called()
        progress.subsystem_start.assert_called()
        progress.subsystem_done.assert_called_with("Auth", 1, "completed")
        progress.complete.assert_called()

    def test_tool_call_flow(self, model_pair, sandbox_dir):
        """Test that the agent executes tool calls before producing findings."""
        plan = AnalysisPlan(
            target_path=str(sandbox_dir),
            overall_description="Test app",
            subsystems=[
                Subsystem(name="App", description="Main app",
                          key_files=["app.py"], focus_areas=["Spoofing"]),
            ],
        )

        steps = [
            # First call: agent makes a tool call
            call_tools(
                ToolCallResult(id="tc1", function_name="read_file", arguments={"path": "app.py"}),
                content="Let me read the file", tools=SUBSYSTEM_TOOL_NAMES,
            ),
            # Second call: agent reports its finding and finishes
            _tool_turn(
                _report("r", threat_type="Information Disclosure", scenario="Debug mode",
                        impact="Leak"),
                _finish("f", "Disable debug"),
            ),
            _DFD,
        ]

        progress = MagicMock()
        with ScriptedLLM(steps) as fake:
            report = run_analysis(model_pair, sandbox_dir, plan=plan, progress=progress)

        assert len(report.findings) == 1
        assert report.findings[0].threats[0]["Threat Type"] == "Information Disclosure"
        assert report.metadata["tool_calls"] >= 1
        tool_msgs = [m for m in fake.requests[1].messages if m["role"] == "tool"]
        assert "Flask" in tool_msgs[0]["content"]
        # Verify tool call was reported to progress
        progress.tool_call.assert_called()

    def test_grep_pattern_with_markup_characters_does_not_abort_the_run(
        self, model_pair, sandbox_dir
    ):
        plan = AnalysisPlan(
            target_path=str(sandbox_dir),
            overall_description="Test app",
            subsystems=[
                Subsystem(name="App", description="Main app",
                          key_files=["app.py"], focus_areas=["Tampering"]),
            ],
        )
        steps = [
            call_tools(
                ToolCallResult(id="tc1", function_name="grep_content",
                               arguments={"pattern": r"\.\.[/\\]"}),
                tools=SUBSYSTEM_TOOL_NAMES,
            ),
            _tool_turn(_finish("f")),
            _DFD,
        ]

        out = io.StringIO()
        with ScriptedLLM(steps):
            report = run_analysis(
                model_pair, sandbox_dir, plan=plan,
                progress=RichProgress(Console(file=out, width=200)),
            )

        assert len(report.findings) == 1
        assert "grep_content" in out.getvalue()

    @patch("stride_gpt.agent.loop._synthesize", return_value=[])
    @patch("stride_gpt.agent.loop._analyze_subsystem")
    def test_both_budgets_are_per_subsystem(
        self, mock_analyze, _mock_synth, model_pair, tmp_path
    ):
        """Every subsystem gets the full LLM and tool caps, so a cap bounds
        each subsystem's work instead of truncating the plan (#306)."""
        plan = AnalysisPlan(
            target_path=str(tmp_path),
            overall_description="Test app",
            subsystems=[
                Subsystem(name="A", description="A", key_files=[], focus_areas=[]),
                Subsystem(name="B", description="B", key_files=[], focus_areas=[]),
            ],
        )

        # Each subsystem "spends" 3 LLM calls and 2 exploration calls.
        def fake_analyze(**kwargs):
            kwargs["call_counts"]["llm"] = 3
            kwargs["call_counts"]["tool"] = 2
            kwargs["call_counts"]["explore"] = 2
            return SubsystemFinding(subsystem=kwargs["subsystem_name"], threats=[])

        mock_analyze.side_effect = fake_analyze

        progress = MagicMock()
        # Only the DFD pass reaches the LLM: subsystems and synthesis are patched.
        with ScriptedLLM([_DFD]):
            run_analysis(
                model_pair,
                tmp_path,
                plan=plan,
                max_llm_calls=10,
                max_tool_calls=8,
                progress=progress,
            )

        # Both subsystems get the full 10 LLM calls and 8 tool calls.
        assert mock_analyze.call_count == 2
        first_kwargs = mock_analyze.call_args_list[0].kwargs
        second_kwargs = mock_analyze.call_args_list[1].kwargs
        assert first_kwargs["max_llm_calls"] == 10
        assert first_kwargs["max_tool_calls"] == 8
        assert second_kwargs["max_llm_calls"] == 10
        assert second_kwargs["max_tool_calls"] == 8

    @patch("stride_gpt.agent.loop._synthesize", return_value=[])
    @patch("stride_gpt.agent.loop._analyze_subsystem")
    def test_reports_the_context_window_not_a_token_budget(
        self, mock_analyze, _mock_synth, model_pair, tmp_path
    ):
        """The limit shown at the start of a run is the worker's context
        window. It drives compression and is not a spending cap, so the
        callback isn't named for one (#343)."""
        plan = AnalysisPlan(
            target_path=str(tmp_path),
            overall_description="Test app",
            subsystems=[Subsystem(name="A", description="A", key_files=[], focus_areas=[])],
        )
        mock_analyze.side_effect = lambda **kwargs: SubsystemFinding(
            subsystem=kwargs["subsystem_name"], threats=[]
        )

        # spec= makes any call to the old ``token_budget`` name raise.
        progress = MagicMock(spec=ProgressCallback)
        with ScriptedLLM([_DFD]):
            run_analysis(model_pair, tmp_path, plan=plan, progress=progress)

        progress.context_window.assert_called_once()
        args, kwargs = progress.context_window.call_args
        assert args[0] == model_pair.worker.model_name
        assert args[1] > 0
        assert kwargs["source"] in {"queried", "inferred", "explicit"}

    @patch("stride_gpt.agent.loop._synthesize", return_value=[])
    @patch("stride_gpt.agent.loop._analyze_subsystem")
    def test_unlimited_budget_passes_zero(
        self, mock_analyze, _mock_synth, model_pair, tmp_path
    ):
        """When global budget is 0 (unlimited), each subsystem should also
        receive 0 — not a negative remainder."""
        plan = AnalysisPlan(
            target_path=str(tmp_path),
            overall_description="Test app",
            subsystems=[
                Subsystem(name="A", description="A", key_files=[], focus_areas=[]),
                Subsystem(name="B", description="B", key_files=[], focus_areas=[]),
            ],
        )

        def fake_analyze(**kwargs):
            kwargs["call_counts"]["llm"] = 5
            kwargs["call_counts"]["tool"] = 5
            return SubsystemFinding(subsystem=kwargs["subsystem_name"], threats=[])

        mock_analyze.side_effect = fake_analyze

        progress = MagicMock()
        with ScriptedLLM([_DFD]):
            run_analysis(model_pair, tmp_path, plan=plan, progress=progress)

        for call in mock_analyze.call_args_list:
            assert call.kwargs["max_llm_calls"] == 0
            assert call.kwargs["max_tool_calls"] == 0


# ---------------------------------------------------------------------------
# Resuming from a checkpoint (#197)
# ---------------------------------------------------------------------------


class TestResume:
    def test_reused_subsystem_skips_llm_call_and_checkpoints_grow(self, model_pair, tmp_path):
        plan = AnalysisPlan(
            target_path=str(tmp_path),
            overall_description="Test app",
            subsystems=[
                Subsystem(name="Auth", description="Auth", key_files=[], focus_areas=[]),
                Subsystem(name="API", description="API", key_files=[], focus_areas=[]),
            ],
        )
        reused_finding = SubsystemFinding(
            subsystem="Auth", threats=[{"Threat Type": "Spoofing"}], outcome="completed",
        )
        api_finding = _tool_turn(
            _report("r", threat_type="Tampering", scenario="s", impact="i"), _finish("f"),
        )

        checkpoints: list[list[SubsystemFinding]] = []
        progress = MagicMock()
        synthesis_reply = reply(json.dumps({"cross_cutting_threats": []}))
        with ScriptedLLM([api_finding, synthesis_reply, _DFD]):
            report = run_analysis(
                model_pair, tmp_path, plan=plan, progress=progress,
                resume_findings={"Auth": reused_finding},
                on_checkpoint=lambda fs: checkpoints.append(list(fs)),
            )

        assert [f.subsystem for f in report.findings] == ["Auth", "API"]
        # The reused finding is the exact object passed in — no re-analysis.
        assert report.findings[0] is reused_finding
        assert report.findings[1].threats[0]["Threat Type"] == "Tampering"

        assert report.metadata["resumed_subsystems"] == ["Auth"]
        assert report.metadata["rerun_subsystems"] == ["API"]

        # Checkpointed once for the free reuse, once for the fresh finding.
        assert [len(c) for c in checkpoints] == [1, 2]
        assert checkpoints[0][0] is reused_finding

    def test_reuse_bypasses_an_exhausted_budget(self, model_pair, tmp_path):
        plan = AnalysisPlan(
            target_path=str(tmp_path),
            overall_description="Test app",
            subsystems=[Subsystem(name="Auth", description="Auth", key_files=[], focus_areas=[])],
        )
        reused_finding = SubsystemFinding(
            subsystem="Auth", threats=[{"Threat Type": "Spoofing"}], outcome="completed",
        )

        progress = MagicMock()
        with ScriptedLLM([_DFD]):
            report = run_analysis(
                model_pair, tmp_path, plan=plan, progress=progress,
                max_llm_calls=1,
                resume_findings={"Auth": reused_finding},
            )

        assert report.findings == [reused_finding]
        assert report.metadata["resumed_subsystems"] == ["Auth"]

    def test_non_resumed_run_has_empty_resumed_list_and_full_rerun_list(self, model_pair, tmp_path):
        plan = AnalysisPlan(
            target_path=str(tmp_path),
            overall_description="Test app",
            subsystems=[Subsystem(name="Auth", description="Auth", key_files=[], focus_areas=[])],
        )
        with ScriptedLLM([_tool_turn(_finish("f")), _DFD]):
            report = run_analysis(model_pair, tmp_path, plan=plan, progress=MagicMock())

        assert report.metadata["resumed_subsystems"] == []
        assert report.metadata["rerun_subsystems"] == ["Auth"]


class TestWorkerScope:
    def test_worker_is_told_what_the_other_subsystems_cover(self, model_pair, tmp_path):
        """Issue #264: a worker that only knows its own files re-reports
        weaknesses it finds by following calls into another subsystem."""
        plan = AnalysisPlan(
            target_path=str(tmp_path),
            overall_description="X",
            subsystems=[
                Subsystem(name="API service", description="d", key_files=["app/api.py"], focus_areas=[]),
                Subsystem(name="Worker", description="d", key_files=["worker/jobs.py"], focus_areas=[]),
            ],
        )
        finding = _tool_turn(_finish("f"))

        with ScriptedLLM([finding, finding, reply(json.dumps({"cross_cutting_threats": []})), _DFD]) as fake:
            run_analysis(model_pair, tmp_path, plan=plan, progress=MagicMock())

        first, second = (
            next(m for m in fake.requests[i].messages if m.get("role") == "user")["content"]
            for i in (0, 1)
        )
        assert "Worker: worker/jobs.py" in first
        assert "API service:" not in first
        assert "API service: app/api.py" in second


# ---------------------------------------------------------------------------
# App-type propagation (planner hint → agent prompt → metadata)
# ---------------------------------------------------------------------------

class TestAppTypeFlow:
    @pytest.mark.parametrize("app_type", ["agentic", "genai", "web"])
    def test_user_prompt_carries_no_card_hints(self, app_type, model_pair, tmp_path):
        """The per-subsystem user prompt must not hardcode card-specific hints
        regardless of the planner's `detected_app_type`. Card discovery is
        the agent's job — it calls `list_references` (advertised in the
        system prompt) and decides which cards apply from the catalogue.
        Hardcoding hints here would re-introduce the coupling the
        frontmatter-driven refactor removed."""
        plan = AnalysisPlan(
            target_path=str(tmp_path),
            overall_description="X",
            detected_app_type=app_type,
            subsystems=[
                Subsystem(name="A", description="A",
                          key_files=["a.py"], focus_areas=["S"]),
            ],
        )

        with ScriptedLLM([_tool_turn(_finish("f")), _DFD]) as fake:
            run_analysis(model_pair, tmp_path, plan=plan, progress=MagicMock())

        messages = fake.requests[0].messages
        user_msg = next(m for m in messages if m.get("role") == "user")
        assert "load_reference" not in user_msg["content"]
        assert "genai" not in user_msg["content"]
        assert "agentic" not in user_msg["content"]

    def test_metadata_records_app_type(self, model_pair, tmp_path):
        plan = AnalysisPlan(
            target_path=str(tmp_path),
            overall_description="X",
            detected_app_type="agentic",
            subsystems=[
                Subsystem(name="A", description="A", key_files=[], focus_areas=[]),
            ],
        )

        with ScriptedLLM([_tool_turn(_finish("f")), _DFD]):
            report = run_analysis(model_pair, tmp_path, plan=plan, progress=MagicMock())
        assert report.metadata["app_type"] == "agentic"

    def test_agent_can_call_load_reference_tool(self, model_pair, tmp_path):
        """End-to-end: agent calls load_reference, gets the card, then emits
        findings. Verifies the tool is actually reachable via the dispatch."""
        plan = AnalysisPlan(
            target_path=str(tmp_path),
            overall_description="agentic",
            detected_app_type="agentic",
            subsystems=[
                Subsystem(name="A", description="A", key_files=[], focus_areas=[]),
            ],
        )

        steps = [
            call_tools(
                ToolCallResult(id="tc1", function_name="load_reference",
                               arguments={"name": "agentic"}),
                content="I need the agentic card", tools=SUBSYSTEM_TOOL_NAMES,
            ),
            _tool_turn(
                _report("r", threat_type="Tampering", scenario="ASI06 memory poisoning",
                        impact="Bad", owasp_asi="ASI06"),
                _finish("f"),
            ),
            _DFD,
        ]
        with ScriptedLLM(steps) as fake:
            report = run_analysis(model_pair, tmp_path, plan=plan, progress=MagicMock())

        assert len(report.findings) == 1
        assert report.findings[0].threats[0]["OWASP_ASI"] == "ASI06"
        # The card content should now be in the messages history of the
        # second call.
        tool_results = [m for m in fake.requests[1].messages if m.get("role") == "tool"]
        assert any("ASI01" in m["content"] for m in tool_results)


# ---------------------------------------------------------------------------
# Tier routing — verify which LLMConfig reaches which call site
# ---------------------------------------------------------------------------


def _two_subsystem_run() -> list:
    """Planner → two subsystems that answer at once → synthesis → DFD."""
    plan = reply(json.dumps({
        "overall_description": "X",
        "detected_app_type": "web",
        "subsystems": [
            {"name": "A", "description": "A", "key_files": [], "focus_areas": []},
            {"name": "B", "description": "B", "key_files": [], "focus_areas": []},
        ],
    }))
    return [
        plan,
        _tool_turn(_finish("f")),
        _tool_turn(_finish("f")),
        reply('{"cross_cutting_threats": []}'),
        _DFD,
    ]


class TestTierRouting:
    """When the user configures a separate architect, the architect must drive
    planning, synthesis, and compression — the worker must drive per-subsystem
    tool-use iteration and the JSON-coercion fallback. With no architect set,
    every call falls through to the worker."""

    def test_tiered_routes_to_correct_tiers(self, tiered_pair, tmp_path):
        """planner → architect; tool-loop → worker; synthesis and DFD → architect."""
        with ScriptedLLM(_two_subsystem_run()) as fake:
            report = run_analysis(tiered_pair, tmp_path, progress=MagicMock())

        assert [f.subsystem for f in report.findings] == ["A", "B"]
        worker = tiered_pair.worker.model_name
        architect = tiered_pair.architect.model_name
        assert [(r.kind, r.config.model_name) for r in fake.requests] == [
            ("plain", architect),  # planner
            ("tools", worker),  # subsystem A
            ("tools", worker),  # subsystem B
            ("plain", architect),  # synthesis
            ("plain", architect),  # DFD
        ]

    def test_single_tier_uses_worker_everywhere(self, model_pair, tmp_path):
        """With architect=None, every call routes to worker."""
        with ScriptedLLM(_two_subsystem_run()) as fake:
            run_analysis(model_pair, tmp_path, progress=MagicMock())

        worker_name = model_pair.worker.model_name
        assert len(fake.requests) == 5
        assert {r.config.model_name for r in fake.requests} == {worker_name}

    def test_metadata_records_both_tiers(self, tiered_pair, model_pair, tmp_path):
        """Metadata shape is worker_*/architect_* for both tier states."""
        from stride_gpt.agent.loop import _build_metadata

        plan = AnalysisPlan(
            target_path=str(tmp_path), overall_description="X",
            subsystems=[Subsystem(name="A", description="A", key_files=[], focus_areas=[])],
        )

        finding = SubsystemFinding(subsystem="A", threats=[])
        m1 = _build_metadata(tiered_pair, plan, llm_calls=2, tool_calls=3, findings=[finding])
        assert m1["worker_model"] == tiered_pair.worker.model_name
        assert m1["worker_provider"] == tiered_pair.worker.provider
        assert m1["architect_model"] == tiered_pair.architect.model_name
        assert m1["architect_provider"] == tiered_pair.architect.provider

        m2 = _build_metadata(model_pair, plan, llm_calls=0, tool_calls=0, findings=[])
        assert m2["worker_model"] == model_pair.worker.model_name
        assert m2["architect_model"] is None
        assert m2["architect_provider"] is None


# ---------------------------------------------------------------------------
# _analyze_subsystem — driven directly with a scripted LLM
# ---------------------------------------------------------------------------


def _run_subsystem(model_pair, target, steps, ctx=None, *, max_llm_calls=0, max_tool_calls=0):
    """Drive _analyze_subsystem with scripted steps.

    Returns ``(fake, counts, finding)``; ``fake.requests`` holds every request.
    """
    from stride_gpt.agent.loop import _analyze_subsystem

    if ctx is None:
        ctx = MagicMock()
        ctx.needs_compression.return_value = False
    counts: dict[str, int] = {}
    with ScriptedLLM(steps) as fake:
        finding = _analyze_subsystem(
            models=model_pair, target_path=target, subsystem_name="App",
            subsystem_description="Main app", key_files=[], focus_areas=[],
            ctx=ctx, max_llm_calls=max_llm_calls, max_tool_calls=max_tool_calls,
            progress=MagicMock(), call_counts=counts,
        )
    return fake, counts, finding


def _last_tools_messages(fake) -> list[dict]:
    return [r for r in fake.requests if r.kind == "tools"][-1].messages


def _tool_turn(*calls: ToolCallResult, content: str = ""):
    return call_tools(*calls, tools=SUBSYSTEM_TOOL_NAMES, content=content)


def _grace_turn(*calls: ToolCallResult, content: str = ""):
    """A turn in the final round, where only the reporting tools are offered."""
    return call_tools(*calls, tools=REPORTING_TOOL_NAMES, content=content)


def _read(tc_id: str, path: str = "app.py") -> ToolCallResult:
    return ToolCallResult(id=tc_id, function_name="read_file", arguments={"path": path})


def _report(
    tc_id: str,
    *,
    threat_type: str = "Spoofing",
    scenario: str = "Weak auth",
    impact: str = "Takeover",
    evidence: list[dict] | None = None,
    **extra,
) -> ToolCallResult:
    return ToolCallResult(
        id=tc_id,
        function_name="report_threat",
        arguments={
            "threat_type": threat_type,
            "scenario": scenario,
            "potential_impact": impact,
            "evidence": evidence if evidence is not None else [],
            **extra,
        },
    )


def _finish(tc_id: str, *suggestions: str) -> ToolCallResult:
    return ToolCallResult(
        id=tc_id,
        function_name="finish",
        arguments={"improvement_suggestions": list(suggestions)},
    )


# The model reports one threat and stops. Most tests only care about what
# happened before this.
_FINAL = _tool_turn(_report("r0"), _finish("f0", "Use MFA"))

_AUTH_SNIPPET = "def login(user, password):\n    return check_db(user, password)"

_THREAT_FINDING = json.dumps({
    "threats": [{"Threat Type": "Spoofing", "Scenario": "s", "Potential Impact": "i"}],
    "improvement_suggestions": [],
    "files_analyzed": ["app.py"],
})


class TestAnalyzeSubsystemToolHandling:
    def test_repeat_call_served_from_cache(self, model_pair, sandbox_dir):
        fake, _, _ = _run_subsystem(
            model_pair, sandbox_dir,
            [_tool_turn(_read("a")), _tool_turn(_read("b")), _FINAL],
        )
        tool_msgs = [m for m in _last_tools_messages(fake) if m["role"] == "tool"]
        assert "Flask" in tool_msgs[0]["content"]
        assert "already have this result" in tool_msgs[1]["content"]

    def test_cache_cleared_after_compression(self, model_pair, sandbox_dir):
        """Once compression has summarised the earlier result away, a repeat
        call must return the file again, not point at a message that's gone."""
        ctx = MagicMock()
        ctx.needs_compression.side_effect = [True, False]
        ctx.compress.side_effect = lambda _cfg, msgs, **_kwargs: [
            msgs[0], {"role": "user", "content": "task + summary"},
        ]

        fake, _, _ = _run_subsystem(
            model_pair, sandbox_dir,
            [_tool_turn(_read("a")), _tool_turn(_read("b")), _FINAL], ctx,
        )
        tool_msgs = [m for m in _last_tools_messages(fake) if m["role"] == "tool"]
        assert [m["tool_call_id"] for m in tool_msgs] == ["b"]
        assert "Flask" in tool_msgs[0]["content"]

    def test_cache_kept_when_compression_is_a_noop(self, model_pair, sandbox_dir):
        ctx = MagicMock()
        ctx.needs_compression.side_effect = [True, False]
        ctx.compress.side_effect = lambda _cfg, msgs, **_kwargs: msgs

        fake, _, _ = _run_subsystem(
            model_pair, sandbox_dir,
            [_tool_turn(_read("a")), _tool_turn(_read("b")), _FINAL], ctx,
        )
        assert "already have this result" in _last_tools_messages(fake)[-1]["content"]

    def test_malformed_arguments_reported_to_model(self, model_pair, sandbox_dir):
        bad = ToolCallResult(
            id="bad", function_name="list_directory", arguments={},
            parse_error="arguments were not valid JSON (Expecting value: line 1 column 1)",
        )
        good = ToolCallResult(id="good", function_name="list_directory", arguments={})

        fake, counts, _ = _run_subsystem(
            model_pair, sandbox_dir, [_tool_turn(bad), _tool_turn(good), _FINAL],
        )

        tool_msgs = {
            m["tool_call_id"]: m["content"]
            for m in _last_tools_messages(fake) if m["role"] == "tool"
        }
        assert tool_msgs["bad"].startswith("Error: arguments were not valid JSON")
        assert "valid JSON object" in tool_msgs["bad"]
        # The failed call wasn't cached as list_directory({}), so the retry runs
        assert "app.py" in tool_msgs["good"]
        # A malformed call still cost the model a turn, so it still costs
        # budget. _FINAL's report_threat and finish count as tool calls but
        # not as exploration — the tool cap bounds reading the code, not
        # reporting what was found in it.
        assert (counts["tool"], counts["explore"]) == (4, 2)


class TestSubsystemRunToolHandling:
    """What each reporting tool answers the model with.

    Driven directly, because the results of the final batch are appended
    after the last request and so never appear in ``fake.requests``.
    """

    @pytest.fixture
    def run(self, sandbox_dir):
        from stride_gpt.agent.loop import _SubsystemRun

        return _SubsystemRun(
            target_path=sandbox_dir, subsystem_name="App", progress=MagicMock(),
            max_tool_calls=0, loaded_refs=None,
        )

    def test_verified_evidence_is_reported_back(self, run):
        result = run.handle(
            _report("r", evidence=[{"path": "src/auth.py", "snippet": _AUTH_SNIPPET}])
        )
        assert result.startswith("Recorded threat #1 (Spoofing).")
        assert "src/auth.py lines 1-2 verified" in result

    def test_unverified_evidence_says_the_threat_survived(self, run):
        result = run.handle(
            _report("r", evidence=[{"path": "app.py", "snippet": "not in the file"}])
        )
        assert "NOT verified" in result
        assert "kept" in result
        assert "Do not re-report" in result
        assert len(run.threats) == 1

    def test_report_fields_also_accepted_under_their_report_names(self, run):
        """A model that has "Threat Type" in context from a reference card
        sometimes sends that instead of the snake_case argument. The threat
        is otherwise fully formed, so take it."""
        run.handle(
            ToolCallResult(
                id="r", function_name="report_threat",
                arguments={
                    "Threat Type": "Tampering",
                    "Scenario": "Amount not revalidated",
                    "Potential Impact": "Underpayment",
                    "OWASP_LLM": "LLM01",
                    "evidence": [],
                },
            )
        )
        assert run.threats == [{
            "Threat Type": "Tampering",
            "Scenario": "Amount not revalidated",
            "Potential Impact": "Underpayment",
            "OWASP_LLM": "LLM01",
        }]

    def test_optional_fields_land_under_their_report_names(self, run):
        run.handle(
            _report(
                "r", owasp_asi="ASI05", insider_category="Data Exfiltration",
                autonomy_level="L3",
                mitre_attack=[{"id": "T1190", "name": "Exploit Public-Facing Application"}],
            )
        )
        threat = run.threats[0]
        assert threat["OWASP_ASI"] == "ASI05"
        assert threat["INSIDER_CATEGORY"] == "Data Exfiltration"
        assert threat["autonomy_level"] == "L3"
        assert threat["MITRE_ATTACK"][0]["id"] == "T1190"

    def test_missing_scenario_is_refused(self, run):
        assert "non-empty 'scenario'" in run.handle(_report("r", scenario="  "))
        assert run.threats == []

    def test_duplicate_is_refused(self, run):
        run.handle(_report("r1", scenario="Same  thing"))
        assert "already recorded" in run.handle(_report("r2", scenario="same thing"))
        assert len(run.threats) == 1

    def test_threat_limit(self, run):
        for i in range(MAX_THREATS_PER_SUBSYSTEM):
            run.handle(_report(f"r{i}", scenario=f"Threat {i}"))
        result = run.handle(_report("over", scenario="One too many"))
        assert "limit" in result
        assert len(run.threats) == MAX_THREATS_PER_SUBSYSTEM

    def test_finish_summarises_and_tells_the_model_to_stop(self, run):
        run.handle(_report("r", evidence=[{"path": "src/auth.py", "snippet": _AUTH_SNIPPET}]))
        result = run.handle(_finish("f", "Do x", "Do y"))
        assert "1 threats recorded (1 with verified evidence)" in result
        assert "2 improvement suggestions" in result
        assert "do not call any more tools" in result

    def test_finish_twice_is_refused(self, run):
        run.handle(_finish("f1"))
        assert "already been called" in run.handle(_finish("f2"))

    def test_exploration_is_refused_in_the_final_round(self, run):
        run.reporting_only = True
        result = run.handle(_read("late"))
        assert "not available in the final round" in result
        assert run.explore_calls == 0

    def test_over_budget_exploration_still_answers(self, sandbox_dir):
        from stride_gpt.agent.loop import _SubsystemRun

        run = _SubsystemRun(
            target_path=sandbox_dir, subsystem_name="App", progress=MagicMock(),
            max_tool_calls=1, loaded_refs=None,
        )
        assert "Flask" in run.handle(_read("a"))
        assert "budget for this subsystem is exhausted" in run.handle(_read("b", "config.yaml"))
        assert run.explore_calls == 1

    def test_reporting_does_not_spend_the_exploration_budget(self, sandbox_dir):
        """The tool cap bounds reading the code, not reporting what was found."""
        from stride_gpt.agent.loop import _SubsystemRun

        run = _SubsystemRun(
            target_path=sandbox_dir, subsystem_name="App", progress=MagicMock(),
            max_tool_calls=1, loaded_refs=None,
        )
        for i in range(3):
            run.handle(_report(f"r{i}", scenario=f"Threat {i}"))
        assert "Flask" in run.handle(_read("a"))
        assert run.explore_calls == 1
        assert run.tool_calls == 4


class TestToolReportedThreats:
    """Threats arrive through report_threat, not as a JSON blob at the end."""

    def test_threat_dict_keeps_its_old_shape_and_gains_evidence(
        self, model_pair, sandbox_dir
    ):
        """One turn carrying a read, a report and a finish — the mixed batch."""
        steps = [
            _tool_turn(_read("a", "src/auth.py")),
            _tool_turn(
                _report(
                    "r",
                    threat_type="Information Disclosure",
                    scenario="Credentials compared in the clear",
                    impact="Account takeover",
                    owasp_llm="LLM02",
                    evidence=[{"path": "src/auth.py", "snippet": _AUTH_SNIPPET}],
                ),
                _finish("f", "Hash the password"),
            ),
        ]

        _, counts, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        (threat,) = finding.threats
        assert threat == {
            "Threat Type": "Information Disclosure",
            "Scenario": "Credentials compared in the clear",
            "Potential Impact": "Account takeover",
            "OWASP_LLM": "LLM02",
            "evidence": [
                {
                    "path": "src/auth.py",
                    "snippet": _AUTH_SNIPPET,
                    "verified": True,
                    "start_line": 1,
                    "end_line": 2,
                }
            ],
        }
        assert finding.improvement_suggestions == ["Hash the password"]
        assert (counts["tool"], counts["explore"]) == (3, 1)  # read + report + finish

    def test_files_analyzed_comes_from_what_was_read(self, model_pair, sandbox_dir):
        """Not from the model's claim, and not from grep hits."""
        steps = [
            _tool_turn(
                _read("a", "app.py"),
                ToolCallResult(
                    id="g", function_name="grep_content",
                    arguments={"pattern": "SECRET", "path": "src"},
                ),
                _read("b", "src/auth.py"),
                _read("c", "does-not-exist.py"),
            ),
            _FINAL,
        ]

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        assert finding.files_analyzed == ["app.py", "src/auth.py"]

    @pytest.mark.parametrize("path", ["does-not-exist.py", "src", ".git/HEAD"])
    def test_a_repeated_failed_read_is_not_listed(self, model_pair, sandbox_dir, path):
        """The repeat gets the "already have this" reply, not the original
        error, and that reply must not count as having read the file."""
        steps = [_tool_turn(_read("a", path)), _tool_turn(_read("b", path)), _FINAL]

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        assert finding.files_analyzed == []

    def test_a_repeated_successful_read_is_listed_once(self, model_pair, sandbox_dir):
        steps = [_tool_turn(_read("a")), _tool_turn(_read("b")), _FINAL]

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        assert finding.files_analyzed == ["app.py"]

    def test_no_evidence_threat_is_shaped_like_a_pre_change_one(
        self, model_pair, sandbox_dir
    ):
        """An absence-of-control threat has nothing to quote."""
        _, _, finding = _run_subsystem(
            model_pair, sandbox_dir,
            [_tool_turn(_report("r", evidence=[]), _finish("f"))],
        )
        assert "evidence" not in finding.threats[0]

    def test_report_mid_exploration(self, model_pair, sandbox_dir):
        """A threat can be filed the moment it's found, then work continues."""
        steps = [
            _tool_turn(_read("a", "app.py"), _report("r1", scenario="First")),
            _tool_turn(_read("b", "src/auth.py")),
            _tool_turn(_report("r2", scenario="Second"), _finish("f")),
        ]

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        assert [t["Scenario"] for t in finding.threats] == ["First", "Second"]

    def test_duplicate_report_is_dropped(self, model_pair, sandbox_dir):
        """Compression can summarise away the model's own report turns."""
        steps = [
            _tool_turn(_report("r1", scenario="Same  thing"), _report("r2", scenario="same thing")),
            _tool_turn(_finish("f")),
        ]

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        assert len(finding.threats) == 1

    def test_threats_survive_compression(self, model_pair, sandbox_dir):
        """Reported threats live in loop state, not in the conversation."""
        ctx = ContextManager(model_pair.worker, context_window=1)
        steps = [
            _tool_turn(_read("a"), _report("r", scenario="Found early")),
            _tool_turn(_read("b", "src/auth.py")),
            reply("summary of the first turn"),  # compression
            _tool_turn(_finish("f")),
        ]

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps, ctx)

        assert [t["Scenario"] for t in finding.threats] == ["Found early"]



class TestMalformedEvidence:
    """Evidence the model sent in the wrong shape is kept as unverified, not lost."""

    def _report_threat(self, model_pair, sandbox_dir, tc: ToolCallResult):
        """Run one report_threat call; return the threat and its tool result."""
        fake, _, finding = _run_subsystem(
            model_pair, sandbox_dir, [_tool_turn(tc), _tool_turn(_finish("f"))],
        )
        results = {
            m["tool_call_id"]: m["content"]
            for m in _last_tools_messages(fake) if m["role"] == "tool"
        }
        (threat,) = finding.threats
        return threat, results[tc.id]

    def test_a_non_object_item_is_kept_unverified(self, model_pair, sandbox_dir):
        item = "a.py: x = eval(user_input)"
        good = {"path": "src/auth.py", "snippet": _AUTH_SNIPPET}

        threat, result = self._report_threat(
            model_pair, sandbox_dir, _report("r", evidence=[item, good]),
        )

        malformed, verified = threat["evidence"]
        assert malformed["path"] == ""
        assert malformed["snippet"] == item
        assert malformed["verified"] is False
        assert "{path, snippet} object" in malformed["reason"]
        assert verified["verified"] is True
        assert "NOT verified" in result

    def test_a_non_object_item_is_trimmed(self, model_pair, sandbox_dir):
        threat, _ = self._report_threat(
            model_pair, sandbox_dir,
            _report("r", evidence=["x" * (MAX_SNIPPET_CHARS + 100)]),
        )

        assert len(threat["evidence"][0]["snippet"]) == MAX_SNIPPET_CHARS

    def test_an_unparseable_string_is_one_unverified_item(self, model_pair, sandbox_dir):
        raw = "a.py: x = eval(user_input)"

        threat, result = self._report_threat(model_pair, sandbox_dir, _report("r", evidence=raw))

        (item,) = threat["evidence"]
        assert (item["path"], item["snippet"], item["verified"]) == ("", raw, False)
        assert "list of {path, snippet} objects" in item["reason"]
        assert "No evidence was supplied" not in result
        assert "NOT verified" in result

    @pytest.mark.parametrize("raw", [42, 3.5, True])
    def test_other_non_list_values_are_one_unverified_item(
        self, model_pair, sandbox_dir, raw
    ):
        threat, result = self._report_threat(model_pair, sandbox_dir, _report("r", evidence=raw))

        (item,) = threat["evidence"]
        assert (item["path"], item["snippet"], item["verified"]) == ("", str(raw), False)
        assert "list of {path, snippet} objects" in item["reason"]
        assert "No evidence was supplied" not in result

    @pytest.mark.parametrize("raw", [None, [], "missing"])
    def test_absent_evidence_is_still_no_evidence(self, model_pair, sandbox_dir, raw):
        tc = _report("r", evidence=raw)
        if raw == "missing":
            del tc.arguments["evidence"]

        threat, result = self._report_threat(model_pair, sandbox_dir, tc)

        assert "evidence" not in threat
        assert "No evidence was supplied" in result

    def test_items_past_the_cap_are_counted_not_recorded(self, model_pair, sandbox_dir):
        items = [{"path": "src/auth.py", "snippet": _AUTH_SNIPPET}] * (MAX_EVIDENCE_ITEMS + 2)

        threat, result = self._report_threat(model_pair, sandbox_dir, _report("r", evidence=items))

        assert len(threat["evidence"]) == MAX_EVIDENCE_ITEMS
        assert "2 evidence items were ignored" in result
        assert f"limit of {MAX_EVIDENCE_ITEMS}" in result

    def test_malformed_items_render_and_add_no_sarif_location(self, model_pair, sandbox_dir):
        plan = AnalysisPlan(
            target_path=str(sandbox_dir),
            overall_description="Test app",
            subsystems=[Subsystem(name="App", description="d", key_files=[], focus_areas=[])],
        )
        good = {"path": "src/auth.py", "snippet": _AUTH_SNIPPET}
        steps = [
            _tool_turn(
                _report("r1", scenario="Mixed", evidence=["a.py: eval(x)", good]),
                _report("r2", scenario="Unparseable", evidence="a.py: eval(x)"),
                _finish("f"),
            ),
            _DFD,
        ]
        with ScriptedLLM(steps):
            report = run_analysis(model_pair, sandbox_dir, plan=plan, progress=MagicMock())

        assert "(unverified)" in render_markdown(report)
        assert "(unverified)" in render_markdown_from_json(render_json(report))
        assert "Unparseable" in render_html(report)
        mixed, unparseable = render_sarif(report)["runs"][0]["results"]
        uris = [loc["physicalLocation"]["artifactLocation"]["uri"] for loc in mixed["locations"]]
        assert uris == ["src/auth.py"]
        assert unparseable.get("locations", []) == []


_GOOD_EVIDENCE = {"path": "src/auth.py", "snippet": _AUTH_SNIPPET}


class TestEvidenceCorrection:
    """A threat whose evidence had the wrong shape can be reported again once,
    and the repeat replaces its evidence instead of being dropped."""


    def _run(self, model_pair, sandbox_dir, *reports: ToolCallResult):
        """One report per turn, then finish; return the threats and every tool result."""
        steps = [_tool_turn(r) for r in reports] + [_tool_turn(_finish("f"))]
        fake, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)
        results = {
            m["tool_call_id"]: m["content"]
            for m in _last_tools_messages(fake) if m["role"] == "tool"
        }
        return finding.threats, results

    def test_a_shape_error_invites_a_resend_that_replaces_the_evidence(
        self, model_pair, sandbox_dir
    ):
        threats, results = self._run(
            model_pair, sandbox_dir,
            _report("r1", evidence="src/auth.py: def login(user, password):"),
            _report("r2", impact="Something else", evidence=[_GOOD_EVIDENCE]),
        )

        assert "Report this threat again" in results["r1"]
        assert "Do not re-report" not in results["r1"]
        (threat,) = threats
        assert threat["Potential Impact"] == "Takeover"
        (item,) = threat["evidence"]
        assert (item["path"], item["verified"]) == ("src/auth.py", True)
        assert results["r2"].startswith("Updated the evidence on threat #1.")
        assert "src/auth.py lines 1-2 verified" in results["r2"]

    def test_only_one_correction_per_threat(self, model_pair, sandbox_dir):
        threats, results = self._run(
            model_pair, sandbox_dir,
            _report("r1", evidence=["not an object"]),
            _report("r2", evidence=["still not an object"]),
            _report("r3", evidence=[_GOOD_EVIDENCE]),
        )

        assert "Do not re-report" in results["r2"]
        assert "already recorded" in results["r3"]
        (threat,) = threats
        assert threat["evidence"][0]["snippet"] == "still not an object"

    def test_a_correction_is_accepted_at_the_threat_limit(
        self, model_pair, sandbox_dir, monkeypatch
    ):
        monkeypatch.setattr("stride_gpt.agent.loop.MAX_THREATS_PER_SUBSYSTEM", 1)
        threats, results = self._run(
            model_pair, sandbox_dir,
            _report("r1", evidence=["not an object"]),
            _report("r2", evidence=[_GOOD_EVIDENCE]),
        )

        assert results["r2"].startswith("Updated the evidence on threat #1.")
        (threat,) = threats
        assert threat["evidence"][0]["verified"] is True

    @pytest.mark.parametrize("empty", [[], None])
    def test_a_resend_without_evidence_keeps_the_evidence(
        self, model_pair, sandbox_dir, empty
    ):
        threats, results = self._run(
            model_pair, sandbox_dir,
            _report("r1", evidence=["not an object"]),
            _report("r2", evidence=empty),
        )

        assert "unchanged" in results["r2"]
        (threat,) = threats
        assert threat["evidence"][0]["snippet"] == "not an object"

    def test_a_snippet_not_found_is_not_correctable(self, model_pair, sandbox_dir):
        threats, results = self._run(
            model_pair, sandbox_dir,
            _report("r1", evidence=[{"path": "app.py", "snippet": "not in the file"}]),
            _report("r2", evidence=[_GOOD_EVIDENCE]),
        )

        assert "Do not re-report" in results["r1"]
        assert "already recorded" in results["r2"]
        (threat,) = threats
        assert threat["evidence"][0]["verified"] is False


class TestSubsystemFailure:
    def test_threats_already_reported_survive_a_crash(self, model_pair, sandbox_dir):
        """A rate limit on turn 3 must not discard what turns 1-2 filed.

        Threats used to exist only in the final answer, so a mid-analysis
        failure had nothing to lose. They accumulate turn by turn now.
        """
        steps = [
            _tool_turn(_read("a"), _report("r", scenario="Found before the crash")),
            fail(RuntimeError("rate limited"), tools=SUBSYSTEM_TOOL_NAMES),
        ]

        with pytest.raises(SubsystemAbortedError) as excinfo:
            _run_subsystem(model_pair, sandbox_dir, steps)

        finding = excinfo.value.finding
        assert [t["Scenario"] for t in finding.threats] == ["Found before the crash"]
        assert finding.files_analyzed == ["app.py"]
        assert str(excinfo.value.cause) == "rate limited"

    def test_run_analysis_keeps_them_and_still_reports_the_error(
        self, model_pair, sandbox_dir
    ):
        plan = AnalysisPlan(
            target_path=str(sandbox_dir), overall_description="app",
            subsystems=[Subsystem(name="App", description="d", key_files=[], focus_areas=[])],
        )
        steps = [
            _tool_turn(_report("r", scenario="Found before the crash")),
            fail(RuntimeError("boom"), tools=SUBSYSTEM_TOOL_NAMES),
            _DFD,
        ]

        progress = MagicMock()
        with ScriptedLLM(steps):
            report = run_analysis(model_pair, sandbox_dir, plan=plan, progress=progress)

        (finding,) = report.findings
        assert [t["Scenario"] for t in finding.threats] == ["Found before the crash"]
        assert any("stopped early" in s for s in finding.improvement_suggestions)
        assert finding.outcome == "error"
        progress.error.assert_called_once()
        # The failed subsystem's spend is still charged to the run.
        assert report.metadata["tool_calls"] == 1

    def test_the_error_class_comes_from_the_exception(self, model_pair, sandbox_dir):
        """Not from its message — that's what classify_error is for."""
        import litellm

        plan = AnalysisPlan(
            target_path=str(sandbox_dir), overall_description="app",
            subsystems=[Subsystem(name="App", description="d", key_files=[], focus_areas=[])],
        )
        rate_limit = litellm.RateLimitError(
            message="slow down", model="m", llm_provider="openai"
        )
        steps = [fail(rate_limit, tools=SUBSYSTEM_TOOL_NAMES), _DFD]

        with ScriptedLLM(steps):
            report = run_analysis(
                model_pair, sandbox_dir, plan=plan, progress=MagicMock()
            )

        (finding,) = report.findings
        assert finding.outcome == "error"
        assert finding.error_class == "rate_limited"
        assert report.metadata["subsystems_analyzed"] == 0
        assert report.metadata["subsystem_outcomes"] == {"error": 1}


class TestSubsystemOutcomes:
    """Every subsystem records why it stopped, and the run is judged on that."""

    def _plan(self, target, *names: str) -> AnalysisPlan:
        return AnalysisPlan(
            target_path=str(target),
            overall_description="app",
            subsystems=[
                Subsystem(name=n, description="d", key_files=[], focus_areas=[])
                for n in names
            ],
        )

    def test_a_clean_subsystem_with_no_threats_counts_as_analysed(
        self, model_pair, sandbox_dir
    ):
        """Zero threats is an answer, not a failure.

        The summary used to count a subsystem as succeeded only if it found
        threats, so a clean one made the whole run read as partial.
        """
        plan = self._plan(sandbox_dir, "App")
        progress = MagicMock()

        with ScriptedLLM([_tool_turn(_finish("f", "Looks fine")), _DFD]):
            report = run_analysis(model_pair, sandbox_dir, plan=plan, progress=progress)

        (finding,) = report.findings
        assert finding.threats == []
        assert finding.outcome == "completed"
        assert report.metadata["subsystems_analyzed"] == 1
        assert progress.complete.call_args.args[0].startswith("Analysis complete!")

    def test_a_grace_rounded_subsystem_still_counts_as_analysed(
        self, model_pair, sandbox_dir
    ):
        """It ran out of budget but reported real threats, so it isn't a failure."""
        _, _, finding = _run_subsystem(
            model_pair, sandbox_dir,
            [
                _tool_turn(_read("a")),
                _grace_turn(_report("r", scenario="Found late"), _finish("f")),
            ],
            max_tool_calls=1,
        )

        assert finding.outcome == "budget_exhausted"
        assert [t["Scenario"] for t in finding.threats] == ["Found late"]

    def test_an_unreadable_final_answer_is_parse_failed(self, model_pair, sandbox_dir):
        """Text, a nudge, then text again — nothing came back."""
        steps = [
            reply("I could not analyse this", tools=SUBSYSTEM_TOOL_NAMES),
            reply("still just prose", tools=SUBSYSTEM_TOOL_NAMES),
        ]

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        assert finding.outcome == "parse_failed"
        assert finding.threats == []

    def test_ending_on_text_after_threats_is_unfinished(self, model_pair, sandbox_dir):
        """It never called finish, so the threats are kept but the subsystem
        isn't reported as a complete analysis."""
        steps = [
            _tool_turn(_report("r", scenario="Found early")),
            reply("that's all folks", tools=SUBSYSTEM_TOOL_NAMES),
            reply("really, that's all", tools=SUBSYSTEM_TOOL_NAMES),
        ]

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        assert finding.outcome == "unfinished"
        assert [t["Scenario"] for t in finding.threats] == ["Found early"]

    def test_the_tool_cap_bounds_every_subsystem_and_skips_none(
        self, model_pair, sandbox_dir
    ):
        """A cap that the first subsystem spends used to skip the rest (#306).
        Each subsystem now gets the full cap and reports through the grace round."""
        plan = self._plan(sandbox_dir, "One", "Two", "Three")
        progress = MagicMock()
        synthesis = reply(json.dumps({"cross_cutting_threats": []}))

        steps = []
        for n in range(3):
            steps += [
                _tool_turn(_read(f"a{n}")),
                _grace_turn(_report(f"r{n}"), _finish(f"f{n}")),
            ]
        with ScriptedLLM([*steps, synthesis, _DFD]):
            report = run_analysis(
                model_pair, sandbox_dir, plan=plan, progress=progress,
                max_tool_calls=1,
            )

        assert [f.outcome for f in report.findings] == ["budget_exhausted"] * 3
        assert all(len(f.threats) == 1 for f in report.findings)

    def test_the_llm_call_cap_bounds_every_subsystem_and_skips_none(
        self, model_pair, sandbox_dir
    ):
        """A cap of R gives each subsystem R rounds plus the grace round: every
        subsystem is analysed under the bound and none is skipped for it."""
        plan = self._plan(sandbox_dir, "One", "Two", "Three")
        progress = MagicMock()
        synthesis = reply(json.dumps({"cross_cutting_threats": []}))

        steps = []
        for n in range(3):
            steps += [
                _tool_turn(_read(f"a{n}")),
                _tool_turn(_read(f"b{n}", "config.yaml")),
                _grace_turn(_report(f"r{n}"), _finish(f"f{n}")),
            ]
        with ScriptedLLM([*steps, synthesis, _DFD]):
            report = run_analysis(
                model_pair, sandbox_dir, plan=plan, progress=progress,
                max_llm_calls=2,
            )

        assert [f.outcome for f in report.findings] == ["budget_exhausted"] * 3
        assert all(len(f.threats) == 1 for f in report.findings)
        # 3 subsystems x (2 rounds + 1 grace) + synthesis + DFD, one under
        # the ceiling, which also allows for synthesis retrying.
        assert report.metadata["llm_calls"] == 11
        assert llm_call_ceiling(3, 2) == 12

    def test_a_synthesis_retry_is_counted_and_stays_within_the_ceiling(
        self, model_pair, sandbox_dir
    ):
        """Synthesis retries once on a non-JSON reply. Both calls count, and a
        run where every budget is spent still lands on the ceiling, not over it."""
        plan = self._plan(sandbox_dir, "One", "Two", "Three")
        progress = MagicMock()

        steps = []
        for n in range(3):
            steps += [
                _tool_turn(_read(f"a{n}")),
                _tool_turn(_read(f"b{n}", "config.yaml")),
                _grace_turn(_report(f"r{n}"), _finish(f"f{n}")),
            ]
        with ScriptedLLM([
            *steps,
            reply("not JSON"),
            reply(json.dumps({"cross_cutting_threats": []})),
            _DFD,
        ]) as fake:
            report = run_analysis(
                model_pair, sandbox_dir, plan=plan, progress=progress,
                max_llm_calls=2,
            )

        assert len(fake.requests) == 12
        assert report.metadata["llm_calls"] == len(fake.requests) == llm_call_ceiling(3, 2)


class TestTokenAccounting:
    """Token usage is recorded per phase and per subsystem, and "the provider
    didn't report usage" stays distinct from "the call was free"."""

    def _plan(self, target, *names: str) -> AnalysisPlan:
        return AnalysisPlan(
            target_path=str(target),
            overall_description="app",
            subsystems=[
                Subsystem(name=n, description="d", key_files=[], focus_areas=[])
                for n in names
            ],
        )

    def test_a_run_where_no_provider_reports_usage_records_unavailable(
        self, model_pair, sandbox_dir
    ):
        """Not a single zero anywhere: a provider that never reports usage
        must leave the totals unknown, so a later reader can't mistake the
        run for a free one."""
        plan = self._plan(sandbox_dir, "One", "Two", "Three")
        steps = [
            call_tools(_finish("f1"), tools=SUBSYSTEM_TOOL_NAMES),
            call_tools(_finish("f2"), tools=SUBSYSTEM_TOOL_NAMES),
            call_tools(_finish("f3"), tools=SUBSYSTEM_TOOL_NAMES),
            reply('{"cross_cutting_threats": []}'),
            _DFD,
        ]
        with ScriptedLLM(steps):
            report = run_analysis(
                model_pair, sandbox_dir, plan=plan, progress=MagicMock(),
            )
        assert report.metadata["token_usage"]["available"] is False
        assert report.metadata["token_usage"]["total"] == {
            "prompt_tokens": None, "completion_tokens": None,
            "cached_prompt_tokens": None, "uncached_prompt_tokens": None,
        }
        assert all(not f.token_usage.available for f in report.findings)

    def test_manifest_metadata_breaks_usage_down_by_phase_and_subsystem(
        self, model_pair, sandbox_dir
    ):
        plan = self._plan(sandbox_dir, "A", "B")
        steps = [
            call_tools(_finish("fa"), tools=SUBSYSTEM_TOOL_NAMES,
                       prompt_tokens=100, completion_tokens=10),
            call_tools(_finish("fb"), tools=SUBSYSTEM_TOOL_NAMES,
                       prompt_tokens=200, completion_tokens=20),
            reply('{"cross_cutting_threats": []}', prompt_tokens=50, completion_tokens=5),
            reply("```mermaid\nflowchart LR\n  A --> B\n```",
                  prompt_tokens=60, completion_tokens=6),
        ]
        with ScriptedLLM(steps):
            report = run_analysis(model_pair, sandbox_dir, plan=plan, progress=MagicMock())

        usage = report.metadata["token_usage"]
        assert usage["available"] is True
        no_cache = {"cached_prompt_tokens": None, "uncached_prompt_tokens": None}
        assert usage["by_phase"]["exploration"] == {
            "prompt_tokens": 300, "completion_tokens": 30, **no_cache,
        }
        assert usage["by_phase"]["synthesis"] == {
            "prompt_tokens": 50, "completion_tokens": 5, **no_cache,
        }
        assert usage["by_phase"]["dfd"] == {"prompt_tokens": 60, "completion_tokens": 6, **no_cache}
        assert usage["total"] == {"prompt_tokens": 410, "completion_tokens": 41, **no_cache}
        assert report.findings[0].token_usage.total_tokens == 110
        assert report.findings[1].token_usage.total_tokens == 220

    def test_a_resumed_subsystem_keeps_its_original_cost_out_of_this_run_s_total(
        self, model_pair, sandbox_dir
    ):
        """The run total is what this invocation spent, so a subsystem reused
        from a checkpoint (which costs no LLM call now) doesn't add its
        original cost to it. The finding keeps that cost, so the manifest can
        still say what the subsystem cost to produce — which means the
        per-subsystem figures deliberately don't sum to the total on a
        resumed run."""
        plan = self._plan(sandbox_dir, "Reused", "Fresh")
        reused = SubsystemFinding(
            subsystem="Reused",
            threats=[{"Threat Type": "Spoofing"}],
            outcome="completed",
            token_usage=TokenUsage(prompt_tokens=9_000, completion_tokens=1_000),
        )
        steps = [
            call_tools(_finish("f"), tools=SUBSYSTEM_TOOL_NAMES,
                       prompt_tokens=100, completion_tokens=10),
            reply('{"cross_cutting_threats": []}', prompt_tokens=20, completion_tokens=2),
            reply("```mermaid\nflowchart LR\n  A --> B\n```",
                  prompt_tokens=30, completion_tokens=3),
        ]
        with ScriptedLLM(steps):
            report = run_analysis(
                model_pair, sandbox_dir, plan=plan, progress=MagicMock(),
                resume_findings={"Reused": reused},
            )

        # This run's total: the fresh subsystem, synthesis and the DFD only.
        assert report.metadata["token_usage"]["total"] == {
            "prompt_tokens": 150, "completion_tokens": 15,
            "cached_prompt_tokens": None, "uncached_prompt_tokens": None,
        }
        # The reused finding still carries what it cost the run that made it.
        assert report.findings[0].token_usage.total_tokens == 10_000
        assert report.findings[1].token_usage.total_tokens == 110

    def test_console_summary_shows_unavailable_with_no_usage(self, model_pair, sandbox_dir):
        plan = self._plan(sandbox_dir, "A")
        progress = MagicMock()
        with ScriptedLLM([call_tools(_finish("f"), tools=SUBSYSTEM_TOOL_NAMES), _DFD]):
            run_analysis(model_pair, sandbox_dir, plan=plan, progress=progress)
        summary = progress.complete.call_args.args[0]
        assert "Token usage: unavailable" in summary

    def test_console_summary_shows_totals_when_usage_is_available(
        self, model_pair, sandbox_dir
    ):
        plan = self._plan(sandbox_dir, "A")
        progress = MagicMock()
        with ScriptedLLM([call_tools(_finish("f"), tools=SUBSYSTEM_TOOL_NAMES,
                                      prompt_tokens=100, completion_tokens=25), _DFD]):
            run_analysis(model_pair, sandbox_dir, plan=plan, progress=progress)
        summary = progress.complete.call_args.args[0]
        assert "Token usage: 125" in summary
        assert "prompt: 100" in summary
        assert "completion: 25" in summary
        assert "cached" not in summary

    def test_manifest_metadata_carries_the_cache_split_per_phase_and_subsystem(
        self, model_pair, sandbox_dir
    ):
        plan = self._plan(sandbox_dir, "A", "B")
        steps = [
            call_tools(_finish("fa"), tools=SUBSYSTEM_TOOL_NAMES,
                       prompt_tokens=100, completion_tokens=10,
                       cached_prompt_tokens=80, uncached_prompt_tokens=20),
            call_tools(_finish("fb"), tools=SUBSYSTEM_TOOL_NAMES,
                       prompt_tokens=200, completion_tokens=20,
                       cached_prompt_tokens=150, uncached_prompt_tokens=50),
            reply('{"cross_cutting_threats": []}', prompt_tokens=50, completion_tokens=5,
                  cached_prompt_tokens=0, uncached_prompt_tokens=50),
            reply("```mermaid\nflowchart LR\n  A --> B\n```",
                  prompt_tokens=60, completion_tokens=6,
                  cached_prompt_tokens=10, uncached_prompt_tokens=50),
        ]
        progress = MagicMock()
        with ScriptedLLM(steps):
            report = run_analysis(model_pair, sandbox_dir, plan=plan, progress=progress)

        usage = report.metadata["token_usage"]
        assert usage["by_phase"]["exploration"] == {
            "prompt_tokens": 300, "completion_tokens": 30,
            "cached_prompt_tokens": 230, "uncached_prompt_tokens": 70,
        }
        assert usage["by_phase"]["synthesis"]["cached_prompt_tokens"] == 0
        total = usage["total"]
        assert total["cached_prompt_tokens"] == 240
        assert total["uncached_prompt_tokens"] == 170
        assert total["cached_prompt_tokens"] + total["uncached_prompt_tokens"] == (
            total["prompt_tokens"]
        )
        assert report.findings[0].token_usage.cached_prompt_tokens == 80
        assert report.findings[1].token_usage.uncached_prompt_tokens == 50

        summary = progress.complete.call_args.args[0]
        assert "prompt: 410 [cached: 240, uncached: 170]" in summary
        assert "unreported" not in summary

    def test_console_summary_flags_prompt_tokens_with_no_cache_report(
        self, model_pair, sandbox_dir
    ):
        """A run mixing providers that do and don't report a cache split
        mustn't let the unreported prompt tokens vanish from the breakdown."""
        plan = self._plan(sandbox_dir, "A")
        progress = MagicMock()
        steps = [
            call_tools(_finish("f"), tools=SUBSYSTEM_TOOL_NAMES,
                       prompt_tokens=100, completion_tokens=10,
                       cached_prompt_tokens=60, uncached_prompt_tokens=40),
            reply("```mermaid\nflowchart LR\n  A --> B\n```",
                  prompt_tokens=30, completion_tokens=3),
        ]
        with ScriptedLLM(steps):
            run_analysis(model_pair, sandbox_dir, plan=plan, progress=progress)
        summary = progress.complete.call_args.args[0]
        assert "[cached: 60, uncached: 40, cache unreported: 30]" in summary


class TestGraceRound:
    """When the budget runs out, one last round on the real conversation."""

    def test_offers_only_the_reporting_tools_and_does_not_summarise(
        self, model_pair, sandbox_dir
    ):
        steps = [
            _tool_turn(_read("a"), _read("b", "config.yaml")),
            _grace_turn(_report("r", scenario="Found late"), _finish("f", "Do x")),
        ]

        fake, counts, finding = _run_subsystem(
            model_pair, sandbox_dir, steps, max_tool_calls=1
        )

        # Two tool-using calls and nothing else: the old cap path spent a
        # plain summarisation call plus a forced-JSON call here.
        assert [r.kind for r in fake.requests] == ["tools", "tools"]
        assert fake.requests[1].tools == REPORTING_TOOL_NAMES
        assert "final round" in fake.requests[1].messages[-1]["content"]
        assert [t["Scenario"] for t in finding.threats] == ["Found late"]
        assert finding.improvement_suggestions == ["Do x"]
        assert counts["llm"] == 2

    def test_grace_round_replays_the_real_conversation(self, model_pair, sandbox_dir):
        """Not a summarised copy — the tool results are still there."""
        steps = [
            _tool_turn(_read("a")),
            _grace_turn(_finish("f")),
        ]

        fake, _, _ = _run_subsystem(model_pair, sandbox_dir, steps, max_tool_calls=1)

        final = fake.requests[1].messages
        assert any(m["role"] == "tool" and "Flask" in m["content"] for m in final)

    def test_over_budget_tool_calls_still_get_a_result(self, model_pair, sandbox_dir):
        """A tool call with no result is a conversation a provider rejects.

        The loop used to break mid-batch and leave one dangling, which only
        worked because the cap path threw the history away.
        """
        steps = [
            _tool_turn(_read("a"), _read("b", "config.yaml")),
            _grace_turn(_finish("f")),
        ]

        fake, counts, _ = _run_subsystem(
            model_pair, sandbox_dir, steps, max_tool_calls=1
        )

        results = {
            m["tool_call_id"]: m["content"]
            for m in fake.requests[1].messages if m["role"] == "tool"
        }
        assert set(results) == {"a", "b"}
        assert "budget for this subsystem is exhausted" in results["b"]
        assert counts["explore"] == 1

    def test_llm_budget_exhaustion_also_gets_a_final_round(
        self, model_pair, sandbox_dir
    ):
        steps = [
            _tool_turn(_read("a")),
            _grace_turn(_report("r"), _finish("f")),
        ]

        _, counts, finding = _run_subsystem(
            model_pair, sandbox_dir, steps, max_llm_calls=1
        )

        # One over the cap, where the old path went two over.
        assert counts["llm"] == 2
        assert len(finding.threats) == 1

    def test_plain_text_in_the_final_round_falls_back_to_json(
        self, model_pair, sandbox_dir, caplog
    ):
        steps = [
            _tool_turn(_read("a")),
            reply(_THREAT_FINDING, tools=REPORTING_TOOL_NAMES),
        ]

        with caplog.at_level(logging.WARNING):
            fake, _, finding = _run_subsystem(
                model_pair, sandbox_dir, steps, max_tool_calls=1
            )

        assert len(finding.threats) == 1
        assert len(fake.requests) == 2  # no second attempt
        assert "deprecated fallback" in caplog.text

    def test_reporting_without_finishing_keeps_the_threats(
        self, model_pair, sandbox_dir
    ):
        steps = [
            _tool_turn(_read("a")),
            _grace_turn(_report("r", scenario="Last gasp")),
        ]

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps, max_tool_calls=1)

        assert [t["Scenario"] for t in finding.threats] == ["Last gasp"]



class TestPlainTextFallback:
    """Deprecated transition path for models with weak tool calling."""

    def test_json_in_text_is_still_parsed(self, model_pair, sandbox_dir, caplog):
        with caplog.at_level(logging.WARNING):
            fake, _, finding = _run_subsystem(
                model_pair, sandbox_dir,
                [
                    reply(_THREAT_FINDING, tools=SUBSYSTEM_TOOL_NAMES),
                    reply(_THREAT_FINDING, tools=SUBSYSTEM_TOOL_NAMES),
                ],
            )

        assert len(finding.threats) == 1
        assert finding.files_analyzed == ["app.py"]
        assert finding.outcome == "completed"
        # The first JSON reply is nudged towards the tools like any other text.
        assert len(fake.requests) == 2
        assert "deprecated fallback" in caplog.text

    def test_text_without_json_is_nudged_once(self, model_pair, sandbox_dir):
        """One nudge on the real history, where the old retry spent two calls
        on a summarised copy of it."""
        steps = [
            _tool_turn(_read("a")),
            reply("I found some issues but forgot to call anything", tools=SUBSYSTEM_TOOL_NAMES),
            _tool_turn(_report("r"), _finish("f")),
        ]

        fake, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        assert len(finding.threats) == 1
        nudge = fake.requests[2].messages[-1]
        assert nudge == {"role": "user", "content": NUDGE_PROMPT}
        # The nudge went onto the real conversation, tool results intact.
        assert any(m["role"] == "tool" for m in fake.requests[2].messages)

    def test_a_second_text_turn_ends_the_subsystem(self, model_pair, sandbox_dir):
        steps = [
            reply("no tools here", tools=SUBSYSTEM_TOOL_NAMES),
            reply("still nothing", tools=SUBSYSTEM_TOOL_NAMES),
        ]

        fake, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        assert finding.threats == []
        assert len(fake.requests) == 2

    def test_tool_reported_threats_are_not_doubled_by_the_text(
        self, model_pair, sandbox_dir
    ):
        """A belt-and-braces model that reports AND writes the JSON blob."""
        steps = [
            _tool_turn(_report("r", scenario="Reported by tool")),
            reply(_THREAT_FINDING, tools=SUBSYSTEM_TOOL_NAMES),
            reply(_THREAT_FINDING, tools=SUBSYSTEM_TOOL_NAMES),
        ]

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        assert [t["Scenario"] for t in finding.threats] == ["Reported by tool"]


class TestTextReplies:
    """A reply with no tool call is nudged once per tool round. Only two text
    replies in a row end the subsystem without finish."""

    def test_text_after_threats_is_nudged_not_final(self, model_pair, sandbox_dir):
        steps = [
            _tool_turn(_report("r", scenario="First")),
            reply("Now let me look at the auth module next", tools=SUBSYSTEM_TOOL_NAMES),
            _tool_turn(_read("a")),
            _tool_turn(_report("r2", scenario="Second"), _finish("f", "Use MFA")),
        ]

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        assert [t["Scenario"] for t in finding.threats] == ["First", "Second"]
        assert finding.improvement_suggestions == ["Use MFA"]
        assert finding.outcome == "completed"

    def test_the_nudge_keeps_the_models_own_reply(self, model_pair, sandbox_dir):
        steps = [
            _tool_turn(_read("a")),
            reply("Now let me look at the auth module next", tools=SUBSYSTEM_TOOL_NAMES),
            _FINAL,
        ]

        fake, _, _ = _run_subsystem(model_pair, sandbox_dir, steps)

        assert fake.requests[2].messages[-2:] == [
            {"role": "assistant", "content": "Now let me look at the auth module next"},
            {"role": "user", "content": NUDGE_PROMPT},
        ]

    def test_each_tool_round_earns_a_fresh_nudge(self, model_pair, sandbox_dir):
        """A model that narrates between tool calls does it more than once."""
        steps = [
            _tool_turn(_read("a")),
            reply("Next I'll check the routes", tools=SUBSYSTEM_TOOL_NAMES),
            _tool_turn(_read("b", "config.yaml")),
            reply("Next I'll check the config", tools=SUBSYSTEM_TOOL_NAMES),
            _FINAL,
        ]

        fake, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        assert len(fake.requests) == 5
        assert finding.outcome == "completed"

    def test_recovering_after_a_nudge_is_completed(self, model_pair, sandbox_dir):
        """The first text reply isn't the final answer, so it can't make a
        clean finish with no threats parse_failed."""
        steps = [
            reply("Nothing to see here", tools=SUBSYSTEM_TOOL_NAMES),
            _tool_turn(_read("a")),
            _tool_turn(_finish("f")),
        ]

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        assert finding.threats == []
        assert finding.outcome == "completed"

    def test_prose_evidence_is_verified_not_trusted(self, model_pair, sandbox_dir):
        prose = json.dumps({"threats": [{
            "Threat Type": "Spoofing", "Scenario": "Forged login", "Potential Impact": "i",
            "evidence": [{
                "path": "no/such/file.py", "snippet": "def login(user, password):",
                "verified": True, "start_line": 9,
            }],
        }]})
        steps = [reply(prose, tools=SUBSYSTEM_TOOL_NAMES)] * 2

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        [evidence] = finding.threats[0]["evidence"]
        assert evidence["verified"] is False
        assert evidence.get("start_line") is None

    def test_prose_threats_are_deduped_and_capped(self, model_pair, sandbox_dir):
        threats = [
            {"Threat Type": "Tampering", "Scenario": f"Case {i}", "Potential Impact": "i"}
            for i in range(MAX_THREATS_PER_SUBSYSTEM + 5)
        ]
        threats.insert(1, dict(threats[0]))
        prose = json.dumps({"threats": threats})
        steps = [reply(prose, tools=SUBSYSTEM_TOOL_NAMES)] * 2

        _, _, finding = _run_subsystem(model_pair, sandbox_dir, steps)

        scenarios = [t["Scenario"] for t in finding.threats]
        assert len(scenarios) == MAX_THREATS_PER_SUBSYSTEM
        assert len(set(scenarios)) == len(scenarios)

    def test_an_unfinished_subsystem_makes_the_run_partial(self, model_pair, sandbox_dir):
        plan = AnalysisPlan(
            target_path=str(sandbox_dir),
            overall_description="Test app",
            subsystems=[
                Subsystem(name="App", description="Main app",
                          key_files=["app.py"], focus_areas=["Spoofing"]),
            ],
        )
        progress = MagicMock()
        with ScriptedLLM([
            _tool_turn(_report("r", scenario="Found early")),
            reply("that's all folks", tools=SUBSYSTEM_TOOL_NAMES),
            reply("really, that's all", tools=SUBSYSTEM_TOOL_NAMES),
            _DFD,
        ]):
            report = run_analysis(model_pair, sandbox_dir, plan=plan, progress=progress)

        assert report.findings[0].outcome == "unfinished"
        assert len(report.findings[0].threats) == 1
        assert report.metadata["subsystems_analyzed"] == 0
        progress.subsystem_done.assert_called_with("App", 1, "unfinished")
        assert outcome_note("unfinished") is not None


class TestCompressionAccounting:
    def test_compression_with_nothing_to_compress_costs_no_call(
        self, model_pair, sandbox_dir
    ):
        ctx = MagicMock()
        ctx.needs_compression.side_effect = [True, False]
        ctx.compress.side_effect = lambda _cfg, msgs, **_kwargs: msgs

        fake, counts, _ = _run_subsystem(
            model_pair, sandbox_dir, [_tool_turn(_read("a")), _FINAL], ctx,
        )

        assert counts["llm"] == len(fake.requests) == 2

    def test_compression_that_summarises_counts_its_call(self, model_pair, sandbox_dir):
        ctx = ContextManager(model_pair.worker, context_window=1)
        steps = [
            _tool_turn(_read("a")),
            _tool_turn(_read("b", "config.yaml")),
            reply("Summary of earlier turns."),
            _FINAL,
        ]

        fake, counts, _ = _run_subsystem(model_pair, sandbox_dir, steps, ctx)

        assert counts["llm"] == len(fake.requests)


class TestSynthesisParseFailure:
    def test_an_unreadable_synthesis_is_reported_as_failed(self, model_pair, sandbox_dir):
        plan = AnalysisPlan(
            target_path=str(sandbox_dir),
            overall_description="Test app",
            subsystems=[
                Subsystem(name=name, description=name, key_files=["app.py"],
                          focus_areas=["Spoofing"])
                for name in ("One", "Two")
            ],
        )
        progress = MagicMock()
        with ScriptedLLM([
            _FINAL, _FINAL,
            reply("not JSON"), reply("still not JSON"),
            _DFD,
        ]):
            report = run_analysis(model_pair, sandbox_dir, plan=plan, progress=progress)

        assert report.metadata["synthesis_error_class"] == "SynthesisParseError"
        progress.synthesis_failed.assert_called_once()
        progress.synthesis_done.assert_not_called()
        assert len(report.findings) == 2


class TestAgentLoopProtocol:
    """Every request the loop sends must be one a strict provider accepts.

    The scripted LLM checks this on each request, so these tests mostly just
    drive a path through the loop and let the fake fail them.
    """

    def test_compression_keeps_tool_turns_whole(self, model_pair, sandbox_dir):
        """#187: compressing mid-exploration must not orphan tool results.

        A one-token window makes the loop compress after every turn, keeping
        only the newest. Three calls per turn is what broke the old
        keep-the-last-6-messages cut.
        """
        ctx = ContextManager(model_pair.worker, context_window=1)
        steps = [
            _tool_turn(
                ToolCallResult(id="a0", function_name="list_directory", arguments={"path": "."}),
                _read("b0", "app.py"),
                _read("c0", "config.yaml"),
            ),
            _tool_turn(
                ToolCallResult(id="a1", function_name="list_directory", arguments={"path": "src"}),
                _read("b1", "src/auth.py"),
                _read("c1", "src/utils.py"),
            ),
            reply("summary of the first turn"),  # compression
            _FINAL,
        ]

        fake, _, _ = _run_subsystem(model_pair, sandbox_dir, steps, ctx)

        assert "summary of the first turn" in _last_tools_messages(fake)[1]["content"]

    def test_oversized_last_read_leaves_only_the_grace_call(self, model_pair, sandbox_dir):
        (sandbox_dir / "large.txt").write_text("example line\n" * 2000)
        ctx = ContextManager(model_pair.worker, context_window=1024)
        fake, counts, finding = _run_subsystem(
            model_pair, sandbox_dir,
            [_tool_turn(_read("a")), _tool_turn(_read("b", "large.txt")),
             _grace_turn(_finish("f"))],
            ctx, max_llm_calls=2,
        )

        assert counts["llm"] == len(fake.requests) == 3
        assert finding.outcome == "budget_exhausted"
        last_read = _last_tools_messages(fake)[-2]
        assert last_read["tool_call_id"] == "b"
        assert "example line" in last_read["content"]
        assert json.loads(last_read["content"])["truncated"] is True

    def test_compresses_oversized_history_before_grace_round_on_tool_budget_break(
        self, model_pair, sandbox_dir
    ):
        """Breaking out of exploration on max_tool_calls must still compress an
        oversized history before sending it into _grace_round."""
        ctx = ContextManager(model_pair.worker, context_window=1)
        steps = [
            _tool_turn(_read("a", "app.py")),
            _tool_turn(_read("b", "config.yaml")),
            reply("summary before grace"),  # compression triggered before grace round
            call_tools(_finish("f"), tools=REPORTING_TOOL_NAMES),
        ]

        fake, _, finding = _run_subsystem(
            model_pair, sandbox_dir, steps, ctx, max_tool_calls=2
        )

        assert finding.outcome == "budget_exhausted"
        assert "summary before grace" in _last_tools_messages(fake)[1]["content"]

    def test_text_reply_on_final_llm_round_skips_contradictory_nudge_before_grace(
        self, model_pair, sandbox_dir
    ):
        """On the last allowed LLM call, a text reply should go straight into
        _grace_round without first appending NUDGE_PROMPT."""
        steps = [
            reply("Here are my preliminary notes.", tools=SUBSYSTEM_TOOL_NAMES),
            call_tools(_finish("f"), tools=REPORTING_TOOL_NAMES),
        ]

        fake, _, finding = _run_subsystem(
            model_pair, sandbox_dir, steps, max_llm_calls=1
        )

        assert finding.outcome == "budget_exhausted"
        grace_messages = fake.requests[-1].messages
        assert all(NUDGE_PROMPT not in m.get("content", "") for m in grace_messages)
        assert GRACE_ROUND_PROMPT in grace_messages[-1]["content"]


# ---------------------------------------------------------------------------
# Threat ids (#212)
# ---------------------------------------------------------------------------


def _threat(scenario="Weak auth", threat_type="Spoofing", **extra) -> dict:
    return {
        "Threat Type": threat_type,
        "Scenario": scenario,
        "Potential Impact": "Takeover",
        **extra,
    }


class TestMakeThreatId:
    def test_is_deterministic(self):
        from stride_gpt.agent.loop import make_threat_id

        assert make_threat_id("Auth", "Spoofing", "Weak auth") == make_threat_id(
            "Auth", "Spoofing", "Weak auth"
        )

    def test_differs_when_the_subsystem_differs(self):
        from stride_gpt.agent.loop import make_threat_id

        assert make_threat_id("Auth", "Spoofing", "Weak auth") != make_threat_id(
            "API", "Spoofing", "Weak auth"
        )

    def test_ignores_scenario_whitespace(self):
        from stride_gpt.agent.loop import make_threat_id

        assert make_threat_id("Auth", "Spoofing", "Weak  auth\n") == make_threat_id(
            "Auth", "Spoofing", " Weak auth"
        )


class TestAssignThreatIds:
    def test_every_threat_gets_an_id_including_cross_cutting(self):
        from stride_gpt.agent.loop import assign_threat_ids

        findings = [
            SubsystemFinding(subsystem="Auth", threats=[_threat("a"), _threat("b")]),
            SubsystemFinding(subsystem="API", threats=[_threat("c")]),
        ]
        cross = [_threat("d")]
        assign_threat_ids(findings, cross)
        ids = [t["id"] for f in findings for t in f.threats] + [t["id"] for t in cross]
        assert len(ids) == 4
        assert len(set(ids)) == 4

    def test_identical_threat_in_two_subsystems_gets_distinct_ids(self):
        from stride_gpt.agent.loop import assign_threat_ids

        findings = [
            SubsystemFinding(subsystem="Auth", threats=[_threat()]),
            SubsystemFinding(subsystem="API", threats=[_threat()]),
        ]
        assign_threat_ids(findings, [_threat()])
        ids = [t["id"] for f in findings for t in f.threats]
        assert ids[0] != ids[1]

    def test_collision_gets_a_counter_suffix(self):
        from stride_gpt.agent.loop import assign_threat_ids

        # Same subsystem name twice, identical type and scenario: a true collision.
        findings = [
            SubsystemFinding(subsystem="Auth", threats=[_threat(**{"Potential Impact": "x"})]),
            SubsystemFinding(subsystem="Auth", threats=[_threat(**{"Potential Impact": "y"})]),
        ]
        assign_threat_ids(findings, [])
        a, b = (f.threats[0]["id"] for f in findings)
        assert a != b
        assert a.split("-")[0] == b.split("-")[0]
        assert {a.count("-"), b.count("-")} == {0, 1}

    def test_ids_do_not_depend_on_order(self):
        from stride_gpt.agent.loop import assign_threat_ids

        def build(reverse: bool):
            auth = [_threat("a"), _threat("b"), _threat("b", **{"Potential Impact": "z"})]
            api = [_threat("a")]
            cross = [_threat("x"), _threat("y")]
            if reverse:
                auth.reverse()
                cross.reverse()
            findings = [
                SubsystemFinding(subsystem="Auth", threats=auth),
                SubsystemFinding(subsystem="API", threats=api),
            ]
            if reverse:
                findings.reverse()
            assign_threat_ids(findings, cross)
            return {
                (f.subsystem, t["Scenario"], t["Potential Impact"]): t["id"]
                for f in findings
                for t in f.threats
            } | {("cross", t["Scenario"], ""): t["id"] for t in cross}

        assert build(False) == build(True)

    def test_run_analysis_assigns_ids_before_returning(self, model_pair, sandbox_dir):
        plan = AnalysisPlan(
            target_path=str(sandbox_dir), overall_description="app",
            subsystems=[Subsystem(name="App", description="d", key_files=[], focus_areas=[])],
        )
        with ScriptedLLM([_tool_turn(_report("r"), _finish("f")), _DFD]):
            report = run_analysis(model_pair, sandbox_dir, plan=plan, progress=MagicMock())

        (threat,) = report.findings[0].threats
        assert threat["id"]

    def test_ids_round_trip_through_findings_json_and_redaction(self, tmp_path, monkeypatch):
        from datetime import UTC, datetime

        from stride_gpt.agent.loop import assign_threat_ids
        from stride_gpt.agent.persistence import (
            ModelDescriptor,
            RunManifest,
            RunSummary,
            write_intermediates,
        )

        monkeypatch.chdir(tmp_path)
        abs_path = str(tmp_path / "src" / "auth.py")
        finding = SubsystemFinding(
            subsystem="Auth",
            threats=[_threat(evidence=[{"path": abs_path, "snippet": "x = 1"}])],
        )
        cross = [_threat("shared", threat_type="Tampering")]
        assign_threat_ids([finding], cross)
        expected = (finding.threats[0]["id"], cross[0]["id"])

        manifest = RunManifest(
            stride_gpt_version="0.0.0-test",
            python_version="3.12.0",
            started_at=datetime.now(UTC),
            finished_at=datetime.now(UTC),
            architect=ModelDescriptor(provider="A", model_name="m1"),
            worker=ModelDescriptor(provider="A", model_name="m2"),
            detected_app_type="web",
            app_type_source="planner",
            target_path="./",
            target_git_sha=None,
            config_hash="0" * 64,
            references_loaded=[],
            run_summary=RunSummary(
                status="completed", subsystems_planned=1, subsystems_analyzed=1,
                llm_calls=1, tool_calls=1,
            ),
            mode="analyze",
        )
        output = tmp_path / "report.md"
        write_intermediates(
            output, manifest=manifest, findings=[finding], cross_cutting=cross,
        )

        saved = json.loads((tmp_path / "report.findings.json").read_text())
        saved_threat = saved["findings"][0]["threats"][0]
        assert saved_threat["evidence"][0]["path"] == "./src/auth.py"
        assert (saved_threat["id"], saved["cross_cutting_threats"][0]["id"]) == expected
        # The in-memory threat keeps its verbatim path and its id.
        assert finding.threats[0]["evidence"][0]["path"] == abs_path
        assert finding.threats[0]["id"] == expected[0]
