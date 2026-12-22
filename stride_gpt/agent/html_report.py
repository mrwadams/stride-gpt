"""HTML report renderer — self-contained, inline-CSS view of a STRIDE report.

Output is a single self-contained HTML document with static inline CSS and a
strict Content-Security-Policy header. Reports without a Data Flow Diagram ship
zero JavaScript and make zero external requests (fully air-gap ready). When a
DFD is present, the exact version-pinned Mermaid runtime (with SRI) is loaded
on demand with ``securityLevel: 'strict'``; offline viewers still see the
escaped Mermaid source inside the diagram block.
"""

from __future__ import annotations

import base64
import hashlib
import html
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from stride_gpt.core.report_utils import (
    SYSTEMIC_OBSERVATIONS_NOTE,
    affected_subsystems,
    evidence_items,
    evidence_location,
    mitre_url,
    normalize_mitre_techniques,
    outcome_note,
    related_threat_labels,
)
from stride_gpt.core.schemas import AnalysisReport

# STRIDE category → Tailwind badge classes. Six categories carry distinct
# hues because category is the dominant visual signal, but each pairs a -50
# fill with a matching ring so chips read as categorized tags rather than
# highlighter marks against the slate chrome.
_STRIDE_BADGE_CLASSES: dict[str, str] = {
    "Spoofing": "bg-indigo-50 text-indigo-800 ring-indigo-200",
    "Tampering": "bg-amber-50 text-amber-800 ring-amber-200",
    "Repudiation": "bg-slate-100 text-slate-800 ring-slate-300",
    "Information Disclosure": "bg-rose-50 text-rose-800 ring-rose-200",
    "Denial of Service": "bg-orange-50 text-orange-800 ring-orange-200",
    "Elevation of Privilege": "bg-red-50 text-red-800 ring-red-200",
}
_DEFAULT_BADGE = "bg-slate-50 text-slate-800 ring-slate-200"
_BADGE_BASE = (
    "inline-flex items-center rounded-full px-3 py-1 text-xs font-medium "
    "ring-1 ring-inset"
)
_PILL_BASE = (
    "inline-flex items-center rounded-full ring-1 ring-inset ring-slate-300 "
    "px-2.5 py-0.5 text-xs font-mono text-slate-700"
)
# MITRE pills lean on a subtle sky tint so they're distinguishable from the
# OWASP / Insider pills without competing with the dominant STRIDE badge.
_MITRE_PILL_BASE = (
    "inline-flex items-center rounded-full ring-1 ring-inset ring-sky-300 "
    "bg-sky-50 px-2.5 py-0.5 text-xs font-mono text-sky-800 hover:bg-sky-100"
)
# Small uppercase captions inside cards — Scenario, Potential impact, etc.
# Mono ties them to the CLI aesthetic without leaning hard on a "terminal" theme.
_CAPTION = "caption-label font-mono uppercase tracking-wider text-slate-500"

# Exact pinned Mermaid UMD bundle + verified SRI hash (loaded ONLY when a DFD
# is present in the report).
_MERMAID_CDN_URL = "https://cdn.jsdelivr.net/npm/mermaid@12.4.1/dist/mermaid.min.js"
_MERMAID_CDN_SRI = (
    "sha384-z0cuOi4jvuyyFKlaE/uufTDT1IuX+FasUgwIYWcQpTQbzihEruzZs4waB7YMxREO"
)
_MERMAID_INIT_JS = (
    "if (window.mermaid) { "
    "window.mermaid.initialize({ startOnLoad: true, securityLevel: 'strict' }); "
    "}"
)
_MERMAID_INIT_SHA256 = base64.b64encode(
    hashlib.sha256(_MERMAID_INIT_JS.encode("utf-8")).digest()
).decode("ascii")

_INLINE_CSS = """
*, *::before, *::after { box-sizing: border-box; }
body { margin: 0; background-color: #f8fafc; color: #0f172a; font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; line-height: 1.5; -webkit-font-smoothing: antialiased; }
h1, h2, h3, p, dl, dd, dt, ul, pre { margin: 0; }
a { color: inherit; text-decoration: none; }
pre, code, .font-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace; }
.font-sans { font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
.max-w-5xl { max-width: 64rem; }
.mx-auto { margin-left: auto; margin-right: auto; }
.px-6 { padding-left: 1.5rem; padding-right: 1.5rem; }
.py-12 { padding-top: 3rem; padding-bottom: 3rem; }
.p-5 { padding: 1.25rem; }
.p-4 { padding: 1rem; }
.p-2 { padding: 0.5rem; }
.px-3 { padding-left: 0.75rem; padding-right: 0.75rem; }
.py-1 { padding-top: 0.25rem; padding-bottom: 0.25rem; }
.py-2 { padding-top: 0.5rem; padding-bottom: 0.5rem; }
.px-2\\.5 { padding-left: 0.625rem; padding-right: 0.625rem; }
.py-0\\.5 { padding-top: 0.125rem; padding-bottom: 0.125rem; }
.pb-8 { padding-bottom: 2rem; }
.pt-6 { padding-top: 1.5rem; }
.pt-2 { padding-top: 0.5rem; }
.pl-5 { padding-left: 1.25rem; }
.mb-2 { margin-bottom: 0.5rem; }
.mb-3 { margin-bottom: 0.75rem; }
.mt-1 { margin-top: 0.25rem; }
.space-y-12 > * + * { margin-top: 3rem; }
.space-y-5 > * + * { margin-top: 1.25rem; }
.space-y-4 > * + * { margin-top: 1rem; }
.space-y-3 > * + * { margin-top: 0.75rem; }
.space-y-2 > * + * { margin-top: 0.5rem; }
.space-y-1 > * + * { margin-top: 0.25rem; }
.flex { display: flex; }
.inline-flex { display: inline-flex; }
.flex-wrap { flex-wrap: wrap; }
.items-center { align-items: center; }
.gap-2 { gap: 0.5rem; }
.gap-1 { gap: 0.25rem; }
.overflow-auto { overflow: auto; }
.overflow-x-auto { overflow-x: auto; }
.list-disc { list-style-type: disc; }
ul:not(.list-disc) { list-style: none; padding-left: 0; }
.text-3xl { font-size: 1.875rem; line-height: 2.25rem; }
.text-xl { font-size: 1.25rem; line-height: 1.75rem; }
.text-base { font-size: 1rem; line-height: 1.5rem; }
.text-sm { font-size: 0.875rem; line-height: 1.25rem; }
.text-xs { font-size: 0.75rem; line-height: 1rem; }
.caption-label { font-size: 11px; line-height: 1rem; }
.font-semibold { font-weight: 600; }
.font-medium { font-weight: 500; }
.italic { font-style: italic; }
.uppercase { text-transform: uppercase; }
.tracking-tight { letter-spacing: -0.025em; }
.tracking-wider { letter-spacing: 0.05em; }
.leading-relaxed { line-height: 1.625; }
.rounded-full { border-radius: 9999px; }
.rounded-lg { border-radius: 0.5rem; }
.rounded-r { border-top-right-radius: 0.25rem; border-bottom-right-radius: 0.25rem; }
.rounded { border-radius: 0.25rem; }
.border { border: 1px solid #e2e8f0; }
.border-b { border-bottom: 1px solid #e2e8f0; }
.border-t { border-top: 1px solid #e2e8f0; }
.border-l-4 { border-left: 4px solid #fbbf24; }
.border-dashed { border-style: dashed; }
.border-slate-200 { border-color: #e2e8f0; }
.border-slate-300 { border-color: #cbd5e1; }
.border-amber-400 { border-color: #fbbf24; }
.ring-1 { box-shadow: inset 0 0 0 1px var(--ring-color, #e2e8f0); }
.ring-inset { box-shadow: inset 0 0 0 1px var(--ring-color, #e2e8f0); }
.ring-slate-200 { --ring-color: #e2e8f0; }
.ring-slate-300 { --ring-color: #cbd5e1; }
.ring-indigo-200 { --ring-color: #c7d2fe; }
.ring-amber-200 { --ring-color: #fde68a; }
.ring-rose-200 { --ring-color: #fecdd3; }
.ring-orange-200 { --ring-color: #fed7aa; }
.ring-red-200 { --ring-color: #fecaca; }
.ring-sky-300 { --ring-color: #7dd3fc; }
.bg-white { background-color: #ffffff; }
.bg-slate-50 { background-color: #f8fafc; }
.bg-slate-100 { background-color: #f1f5f9; }
.bg-indigo-50 { background-color: #eef2ff; }
.bg-amber-50 { background-color: #fffbeb; }
.bg-amber-callout { background-color: rgba(255, 251, 235, 0.6); }
.bg-rose-50 { background-color: #fff1f2; }
.bg-orange-50 { background-color: #fff7ed; }
.bg-red-50 { background-color: #fef2f2; }
.bg-sky-50 { background-color: #f0f9ff; }
a.bg-sky-50:hover { background-color: #e0f2fe; }
.text-slate-900 { color: #0f172a; }
.text-slate-800 { color: #1e293b; }
.text-slate-700 { color: #334155; }
.text-slate-600 { color: #475569; }
.text-slate-500 { color: #64748b; }
.text-slate-400 { color: #94a3b8; }
.text-indigo-800 { color: #3730a3; }
.text-amber-800 { color: #92400e; }
.text-amber-900 { color: #78350f; }
.text-rose-800 { color: #9f1239; }
.text-orange-800 { color: #9a3412; }
.text-red-800 { color: #991b1b; }
.text-sky-800 { color: #075985; }
pre.mermaid { white-space: pre; font-size: 0.8125rem; color: #334155; }
@media print { body { background: #ffffff; } .max-w-5xl { max-width: none; } }
""".strip()


def render_html(report: AnalysisReport) -> str:
    """Render an in-memory AnalysisReport as a self-contained HTML document.

    Builds the JSON-shape view inline rather than calling `render_json` from
    `agent.report` — that would create an import cycle (report.py
    lazy-imports this module to write the HTML companion).
    """
    data: dict[str, Any] = {
        "version": "1.0",
        "generated_at": datetime.now(UTC).isoformat(),
        "target": report.plan.target_path,
        "overview": report.plan.overall_description,
        "data_flow_diagram": report.data_flow_diagram,
        "subsystems": [
            {
                "name": f.subsystem,
                "threats": f.threats,
                "improvement_suggestions": f.improvement_suggestions,
                "files_analyzed": f.files_analyzed,
                "outcome": f.outcome,
                "error_class": f.error_class,
            }
            for f in report.findings
        ],
        "cross_cutting_threats": report.cross_cutting_threats,
        "systemic_observations": report.systemic_observations,
        "metadata": report.metadata,
    }
    return render_html_from_json(data)


def render_html_from_json(data: dict[str, Any]) -> str:
    """Render a saved JSON report (the disk format) as HTML.

    The two entry points share this implementation so the live `/analyze`
    output and the `/reports` replay path produce byte-identical HTML.
    """
    target = data.get("target") or ""
    target_name = Path(target).name or target or "(unknown target)"
    generated_at = _format_generated_at(data.get("generated_at", ""))
    overview = (data.get("overview") or "").strip()
    dfd_mermaid = (data.get("data_flow_diagram") or "").strip()
    subsystems = data.get("subsystems") or []
    cross_cutting = data.get("cross_cutting_threats") or []
    systemic = data.get("systemic_observations") or []
    metadata = data.get("metadata") or {}

    total_threats = sum(len(s.get("threats") or []) for s in subsystems)
    total_threats += len(cross_cutting)

    parts: list[str] = []
    parts.append(_render_header(
        target_name=target_name,
        generated_at=generated_at,
        metadata=metadata,
        total_threats=total_threats,
        subsystem_count=len(subsystems),
        cross_cutting_count=len(cross_cutting),
        systemic_count=len(systemic),
        synthesis_dropped_count=len(metadata.get("synthesis_dropped") or []),
    ))

    if overview:
        parts.append(_render_overview(overview))

    if dfd_mermaid:
        parts.append(_render_dfd(dfd_mermaid))

    parts.extend(_render_subsystem(sub) for sub in subsystems)

    if cross_cutting:
        parts.append(_render_cross_cutting(cross_cutting))

    if systemic:
        parts.append(_render_systemic_observations(systemic, subsystems))

    parts.append(_render_footer(metadata))

    body = "\n".join(parts)
    return _scaffold(target_name=target_name, body=body, has_dfd=bool(dfd_mermaid))


# ---------------------------------------------------------------------------
# Scaffold + page chrome
# ---------------------------------------------------------------------------


def _scaffold(*, target_name: str, body: str, has_dfd: bool = False) -> str:
    title = html.escape(f"STRIDE Threat Model — {target_name}")
    if has_dfd:
        csp = (
            "default-src 'none'; "
            "style-src 'unsafe-inline'; "
            f"script-src {_MERMAID_CDN_URL} 'sha256-{_MERMAID_INIT_SHA256}'; "
            "img-src data:; "
            "base-uri 'none'; "
            "form-action 'none';"
        )
        mermaid_scripts = (
            f'\n    <script src="{_MERMAID_CDN_URL}" '
            f'integrity="{_MERMAID_CDN_SRI}" '
            f'crossorigin="anonymous"></script>\n'
            f"    <script>{_MERMAID_INIT_JS}</script>"
        )
    else:
        csp = (
            "default-src 'none'; "
            "style-src 'unsafe-inline'; "
            "img-src data:; "
            "base-uri 'none'; "
            "form-action 'none';"
        )
        mermaid_scripts = ""

    return f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <meta http-equiv="Content-Security-Policy" content="{csp}" />
    <title>{title}</title>
    <style>
{_INLINE_CSS}
    </style>
  </head>
  <body class="bg-slate-50 text-slate-900 font-sans">
    <main class="max-w-5xl mx-auto px-6 py-12 space-y-12">
{body}
    </main>{mermaid_scripts}
  </body>
</html>
"""


def _render_header(
    *,
    target_name: str,
    generated_at: str,
    metadata: dict[str, Any],
    total_threats: int,
    subsystem_count: int,
    cross_cutting_count: int,
    systemic_count: int = 0,
    synthesis_dropped_count: int = 0,
) -> str:
    model_line = _format_model_line(metadata)
    chip = (
        "inline-flex items-center rounded-full bg-white ring-1 ring-inset ring-slate-200 "
        "px-3 py-1 text-xs font-mono text-slate-700"
    )

    summary_chips = [
        f'<span class="{chip}">{total_threats} threats</span>',
    ]
    # /quick reports collapse to one synthetic "Application" subsystem; showing
    # "1 subsystem" there would be misleading, so suppress when ≤1.
    if subsystem_count > 1:
        summary_chips.append(f'<span class="{chip}">{subsystem_count} subsystems</span>')
    if cross_cutting_count:
        summary_chips.append(
            f'<span class="{chip}">{cross_cutting_count} cross-cutting</span>'
        )
    if systemic_count:
        summary_chips.append(
            f'<span class="{chip}">{systemic_count} systemic observations</span>'
        )
    synthesis_error_class = metadata.get("synthesis_error_class")
    if isinstance(synthesis_error_class, str) and synthesis_error_class:
        summary_chips.append(
            f'<span class="{chip}">Synthesis failed ({html.escape(synthesis_error_class)})</span>'
        )
    # Otherwise a run whose every synthesis item was dropped reads the same as
    # one where synthesis genuinely found nothing.
    if synthesis_dropped_count:
        summary_chips.append(
            f'<span class="{chip}">{synthesis_dropped_count} synthesis items dropped</span>'
        )

    meta_line_parts: list[str] = []
    if generated_at:
        meta_line_parts.append(f"Generated {html.escape(generated_at)}")
    if model_line:
        meta_line_parts.append(html.escape(model_line))
    meta_line = " · ".join(meta_line_parts)

    return f"""      <header class="border-b border-slate-200 pb-8 space-y-4">
        <p class="font-mono text-xs tracking-tight text-slate-500">
          <span class="text-slate-400">&rsaquo;</span>
          <span class="text-slate-700">stride-gpt</span>
          <span class="text-slate-400">threat-model</span>
        </p>
        <h1 class="text-3xl font-semibold tracking-tight text-slate-900">{html.escape(target_name)}</h1>
        <p class="text-sm text-slate-600">{meta_line}</p>
        <div class="flex flex-wrap gap-2 pt-2">{"".join(summary_chips)}</div>
      </header>"""


def _render_overview(overview: str) -> str:
    return f"""      <section id="overview" class="space-y-3">
        <h2 class="{_CAPTION}">Overview</h2>
        <p class="text-base leading-relaxed text-slate-800">{html.escape(overview)}</p>
      </section>"""


def _render_dfd(dfd_mermaid: str) -> str:
    """Render the system-level Data Flow Diagram as a Mermaid block.

    Escapes the diagram source — LLM-generated, so treat as untrusted markup
    even though Mermaid would re-escape internally. The CDN-loaded Mermaid
    runtime in the scaffold picks up `.mermaid` blocks on startup.
    """
    return f"""      <section id="data-flow-diagram" class="space-y-3">
        <h2 class="{_CAPTION}">Data Flow Diagram</h2>
        <div class="rounded-lg bg-white ring-1 ring-slate-200 p-4 overflow-auto">
          <pre class="mermaid">{html.escape(dfd_mermaid)}</pre>
        </div>
      </section>"""


def _render_footer(metadata: dict[str, Any]) -> str:
    bits: list[str] = []
    llm_calls = metadata.get("llm_calls")
    tool_calls = metadata.get("tool_calls")
    if llm_calls is not None:
        bits.append(f"{llm_calls} LLM calls")
    if tool_calls is not None:
        bits.append(f"{tool_calls} tool calls")
    model_line = _format_model_line(metadata)
    if model_line:
        bits.append(model_line)
    line = " · ".join(bits)
    return f"""      <footer class="border-t border-slate-200 pt-6 font-mono text-xs text-slate-500">
        <span class="text-slate-400">&rsaquo;</span> generated by stride-gpt{(" · " + html.escape(line)) if line else ""}
      </footer>"""


# ---------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------


# A subsystem that didn't finish is a caveat about the report, not a threat
# category — so it reads as a bordered callout rather than another round chip.
# Every Tailwind hue is already spoken for by the six STRIDE badges, and a
# seventh pill would compete with the one signal the page is built around.
_OUTCOME_CALLOUT = (
    "rounded-r border-l-4 border-amber-400 bg-amber-callout px-3 py-2 text-sm "
    "text-amber-900"
)


def _render_outcome_callout(outcome: str, error_class: str | None) -> str:
    """Why a subsystem didn't complete, or "" when it did.

    Reports that show only threats make a crashed subsystem indistinguishable
    from a clean one, which is the whole point of recording the outcome.
    """
    note = outcome_note(outcome, error_class)
    if note is None:
        return ""
    label = outcome.replace("_", " ")
    return (
        f'        <p class="{_OUTCOME_CALLOUT}">'
        f"<span class=\"font-medium\">{html.escape(label)}</span> — "
        f"{html.escape(note)}.</p>"
    )


def _render_subsystem(sub: dict[str, Any]) -> str:
    name = sub.get("name") or "(unnamed)"
    description = (sub.get("description") or "").strip()
    files = sub.get("files_analyzed") or []
    threats = sub.get("threats") or []
    suggestions = sub.get("improvement_suggestions") or []
    # Reports saved before outcomes existed have no key; anything written out
    # at all had been analysed.
    outcome = sub.get("outcome") or "completed"
    callout = _render_outcome_callout(outcome, sub.get("error_class"))

    parts: list[str] = []
    parts.append(f"""        <header class="space-y-1">
          <h2 class="text-xl font-semibold tracking-tight text-slate-900">{html.escape(name)}</h2>""")
    if description:
        parts.append(
            f'          <p class="text-sm text-slate-600">{html.escape(description)}</p>'
        )
    parts.append("        </header>")

    if callout:
        parts.append(callout)

    if files:
        parts.append(_render_files_analyzed(files))

    if threats:
        cards = "\n".join(_render_threat_card(t, cross_cutting=False) for t in threats)
        parts.append(f"""        <div class="space-y-4">
{cards}
        </div>""")
    elif outcome == "completed":
        parts.append(
            '        <p class="text-sm italic text-slate-500">No threats identified.</p>'
        )

    if suggestions:
        parts.append(_render_recommendations(suggestions))

    body = "\n".join(parts)
    return f"""      <section class="space-y-5">
{body}
      </section>"""


def _render_cross_cutting(threats: list[dict[str, Any]]) -> str:
    cards = "\n".join(_render_threat_card(t, cross_cutting=True) for t in threats)
    return f"""      <section id="cross-cutting" class="space-y-5">
        <header class="space-y-1">
          <h2 class="text-xl font-semibold tracking-tight text-slate-900">Cross-cutting threats</h2>
          <p class="text-sm text-slate-600">Issues that span multiple subsystems.</p>
        </header>
        <div class="space-y-4">
{cards}
        </div>
      </section>"""


def _render_systemic_observations(
    observations: list[dict[str, Any]], subsystems: list[dict[str, Any]]
) -> str:
    pairs = [(sub.get("name") or "", sub.get("threats") or []) for sub in subsystems]
    cards = "\n".join(_render_observation_card(o, pairs) for o in observations)
    return f"""      <section id="systemic-observations" class="space-y-5">
        <header class="space-y-1">
          <h2 class="text-xl font-semibold tracking-tight text-slate-900">Systemic observations</h2>
          <p class="text-sm text-slate-600">{html.escape(SYSTEMIC_OBSERVATIONS_NOTE)}</p>
        </header>
        <div class="space-y-4">
{cards}
        </div>
      </section>"""


def _render_observation_card(
    observation: dict[str, Any], subsystems: list[tuple[str, list[dict[str, Any]]]]
) -> str:
    threat_type = observation.get("Threat Type") or "Unknown"
    badge_classes = _STRIDE_BADGE_CLASSES.get(threat_type, _DEFAULT_BADGE)
    rows: list[str] = []
    if observation.get("Scenario"):
        rows.append(_dl_row("Observation", html.escape(str(observation["Scenario"]))))
    if observation.get("Potential Impact"):
        rows.append(_dl_row("Potential impact", html.escape(str(observation["Potential Impact"]))))
    affected = affected_subsystems(observation)
    if affected:
        pills = "".join(
            f'<span class="{_PILL_BASE}">{html.escape(str(a))}</span> ' for a in affected
        )
        rows.append(_dl_row("Affects", f'<div class="flex flex-wrap gap-1">{pills}</div>'))
    links = related_threat_labels(observation, subsystems)
    if links:
        items = "".join(
            f'<li><span class="font-mono text-xs">{html.escape(tid)}</span>'
            + (f" &mdash; {html.escape(label)}" if label else "")
            + "</li>"
            for tid, label in links
        )
        rows.append(_dl_row("Summarises", f'<ul class="list-disc pl-5 space-y-1">{items}</ul>'))
    body = "\n".join(rows)
    return f"""          <article class="rounded-lg border border-dashed border-slate-300 bg-white p-5 space-y-3">
            <div class="flex flex-wrap gap-2"><span class="{_BADGE_BASE} {badge_classes}">{html.escape(str(threat_type))}</span></div>
            <dl class="space-y-3">
{body}
            </dl>
          </article>"""


def _render_files_analyzed(files: list[str]) -> str:
    items = "\n".join(
        f'            <li class="font-mono text-xs text-slate-700">{html.escape(f)}</li>'
        for f in files
    )
    return f"""        <div>
          <h3 class="{_CAPTION} mb-2">Files analyzed</h3>
          <ul class="space-y-1">
{items}
          </ul>
        </div>"""


def _render_recommendations(suggestions: list[str]) -> str:
    items = "\n".join(
        f'            <li>{html.escape(str(s))}</li>' for s in suggestions
    )
    return f"""        <div class="rounded-lg border border-slate-200 bg-white p-5">
          <h3 class="{_CAPTION} mb-3">Recommendations</h3>
          <ul class="list-disc pl-5 space-y-1 text-sm text-slate-800">
{items}
          </ul>
        </div>"""


# ---------------------------------------------------------------------------
# Threat card
# ---------------------------------------------------------------------------


def _render_threat_card(threat: dict[str, Any], *, cross_cutting: bool) -> str:
    threat_type = threat.get("Threat Type") or "Unknown"
    scenario = str(threat.get("Scenario") or "")
    impact = str(threat.get("Potential Impact") or "")
    owasp_llm = threat.get("OWASP_LLM")
    owasp_asi = threat.get("OWASP_ASI")
    insider = threat.get("INSIDER_CATEGORY")
    mitre = threat.get("MITRE_ATTACK")
    affected = affected_subsystems(threat)

    badge_classes = _STRIDE_BADGE_CLASSES.get(threat_type, _DEFAULT_BADGE)

    badges: list[str] = [
        f'<span class="{_BADGE_BASE} {badge_classes}">{html.escape(str(threat_type))}</span>'
    ]
    if owasp_llm:
        badges.append(f'<span class="{_PILL_BASE}">OWASP {html.escape(str(owasp_llm))}</span>')
    if owasp_asi:
        badges.append(f'<span class="{_PILL_BASE}">ASI {html.escape(str(owasp_asi))}</span>')
    if insider:
        badges.append(
            f'<span class="{_PILL_BASE}">Insider: {html.escape(str(insider))}</span>'
        )
    badges.extend(_render_mitre_pills(mitre))

    rows: list[str] = []
    if scenario:
        rows.append(_dl_row("Scenario", html.escape(scenario)))
    if impact:
        rows.append(_dl_row("Potential impact", html.escape(impact)))
    if evidence_items(threat):
        rows.append(_dl_row("Evidence", _render_evidence(threat)))
    if cross_cutting and affected:
        pills = "".join(
            f'<span class="{_PILL_BASE}">{html.escape(str(a))}</span> '
            for a in affected
        )
        rows.append(_dl_row("Affects", f'<div class="flex flex-wrap gap-1">{pills}</div>'))

    badge_row = "".join(b + " " for b in badges)
    body = "\n".join(rows)
    return f"""          <article class="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
            <div class="flex flex-wrap gap-2">{badge_row}</div>
            <dl class="space-y-3">
{body}
            </dl>
          </article>"""


def _render_mitre_pills(value: Any) -> list[str]:
    """Render MITRE ATT&CK techniques as linked pills.

    Delegates shape handling to
    :func:`stride_gpt.core.report_utils.normalize_mitre_techniques`, so the
    canonical list-of-objects, the list-of-strings fallback, and the comma-
    separated-string shape all render. Each pill links to attack.mitre.org /
    atlas.mitre.org when the ID matches a known prefix; otherwise it renders
    as plain text. Returns an empty list if the field is absent / empty /
    malformed — threat cards without MITRE mappings render exactly as before.
    """
    techniques = normalize_mitre_techniques(value)
    if not techniques:
        return []
    pills: list[str] = []
    for tid, name in techniques:
        label = f"{tid} {name}" if name else tid
        url = mitre_url(tid)
        if url:
            pills.append(
                f'<a class="{_MITRE_PILL_BASE}" href="{html.escape(url)}" '
                f'target="_blank" rel="noopener noreferrer" title="{html.escape(label)}">'
                f'{html.escape(tid)}</a>'
            )
        else:
            pills.append(
                f'<span class="{_MITRE_PILL_BASE}" title="{html.escape(label)}">'
                f'{html.escape(tid)}</span>'
            )
    return pills


def _render_evidence(threat: dict[str, Any]) -> str:
    """The code a threat cites, with the line range the snippet matched.

    An unverified item is shown, not hidden: the snippet is still what the
    model based the threat on, and saying we couldn't find it is more useful
    than dropping it silently.
    """
    rows: list[str] = []
    for item in evidence_items(threat):
        location = html.escape(evidence_location(item))
        snippet = html.escape(str(item.get("snippet") or ""))
        occurrences = item.get("occurrences")
        if not item.get("verified"):
            flag = f' <span class="{_PILL_BASE}">unverified</span>'
        elif isinstance(occurrences, int) and occurrences > 1:
            # The range is the first match; say so rather than imply it is
            # the only one.
            flag = f' <span class="{_PILL_BASE}">{occurrences} matches</span>'
        else:
            flag = ""
        rows.append(
            f"""                <li>
                  <div class="font-mono text-xs text-slate-600">{location}{flag}</div>
                  <pre class="mt-1 overflow-x-auto rounded bg-slate-50 p-2 text-xs \
font-mono text-slate-800"><code>{snippet}</code></pre>
                </li>"""
        )
    return f"""<ul class="space-y-2">
{chr(10).join(rows)}
              </ul>"""


def _dl_row(label: str, value_html: str) -> str:
    return f"""              <div>
                <dt class="{_CAPTION}">{label}</dt>
                <dd class="text-sm leading-relaxed text-slate-800">{value_html}</dd>
              </div>"""


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def _format_generated_at(raw: str) -> str:
    """Convert ISO-8601 to a humane 'YYYY-MM-DD HH:MM UTC' form.

    Falls back to the raw string if parsing fails — we never want a report
    timestamp to break the renderer.
    """
    if not raw:
        return ""
    try:
        cleaned = raw.rstrip("Z")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, TypeError):
        return raw


def _format_model_line(metadata: dict[str, Any]) -> str:
    worker = metadata.get("worker_model")
    worker_provider = metadata.get("worker_provider", "")
    architect = metadata.get("architect_model")
    architect_provider = metadata.get("architect_provider", "")
    if architect:
        return (
            f"Architect: {architect_provider}/{architect} · "
            f"Worker: {worker_provider}/{worker}"
        )
    if worker:
        return f"Model: {worker_provider}/{worker}"
    return ""
