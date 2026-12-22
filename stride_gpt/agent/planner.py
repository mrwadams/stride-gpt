"""Analysis planning — scan a codebase and propose subsystems for STRIDE analysis."""

from __future__ import annotations

import fnmatch
import json
import os
from collections import deque
from pathlib import Path

from stride_gpt.agent.tools import (
    SKIP_DIRS,
    _link_target_allowed,
    is_sensitive_file,
    list_directory,
)
from stride_gpt.core.json_extract import extract_json_object
from stride_gpt.core.llm import call_llm
from stride_gpt.core.prompt_safety import UNTRUSTED_DATA_DIRECTIVE, wrap_untrusted
from stride_gpt.core.schemas import AnalysisPlan, LLMConfig, Subsystem, TokenUsage

# File patterns that signal interesting subsystems
KEY_PATTERNS = [
    "*.py", "*.js", "*.ts", "*.tsx", "*.go", "*.java", "*.rs", "*.rb", "*.cs",
    "Dockerfile", "docker-compose*", "*.tf", "*.yaml", "*.yml",
    "*.toml", "*.json", ".env.example", ".env.sample", ".env.template",
    "Makefile", "*.sh",
    "go.mod", "package.json", "requirements.txt", "Cargo.toml", "pom.xml",
    "*.proto", "*.graphql", "*.sql",
]

# Cap on how many of the discovered key files get shown to the planner LLM.
KEY_FILE_SAMPLE_LIMIT = 200

# Cap on the total lines in the planner's two-level directory listing. Each
# directory is already capped at MAX_DIR_ENTRIES, but without a total the
# worst case is about 200 x 200 lines (issue #327). Must be at least
# 3 * MAX_DIR_ENTRIES + 2: the whole top level (plus its own truncation
# line), one child and one cut marker under each top-level directory, and
# the closing marker below always fit.
MAX_OVERVIEW_LINES = 1000
OVERVIEW_TRUNCATED_MARKER = "... (listing truncated: more subdirectory entries not shown)"
# Shown in place of a directory's entries that were cut, whether by
# list_directory's per-directory cap or by the overview's total cap.
ENTRIES_CUT_MARKER = "... (more entries not shown)"

PLANNER_SYSTEM_PROMPT = """You are a security architect planning a STRIDE threat model analysis of a codebase.

Based on the file structure and key files provided, identify up to 7 subsystems to analyze for security threats. A subsystem is a deployable unit or a trust boundary: a service, a background worker, a frontend, a data store, or the deployment configuration. It is not a security concern. Authentication, input validation and secret handling are concerns that most services have, so list them as focus areas of the subsystem whose code implements them, not as subsystems of their own.

Each subsystem is analyzed separately, so give each file to exactly one subsystem. If two subsystems would list the same file, they are one subsystem. A small codebase with one service may have only one or two subsystems. A service too large to review in one pass, such as one with dozens of route or handler modules, can be split by module or directory (for example, groups of routes), as long as each file still goes to one subsystem.

Tests, test fixtures and developer tooling are not subsystems unless they ship or run in production.

Good subsystem examples:
- "Public API service" — the web process: routes, request validation, and the login and session code it calls
- "Background worker" — job consumers, schedulers, and what they do with queued data
- "Web frontend" — client-side code, input handling, state management
- "Data store" — schema, migrations, and data access code shared by several services
- "Third-party integration client" — outbound calls to external APIs, webhooks
- "Infrastructure & deployment" — Dockerfiles, CI/CD, Terraform, deployment configs

You must also classify the overall application type so the downstream STRIDE agent knows which OWASP reference cards apply. Choose exactly one of:

- "web" — a traditional web/CRUD/data/infra application with no LLM-driven behaviour
- "genai" — uses LLMs as a meaningful part of the application (LLM SDKs like openai/anthropic/mistralai/google-generativeai, RAG pipelines, embeddings, LLM-powered endpoints) but does NOT run autonomous agents
- "agentic" — uses agent frameworks (langchain/langgraph, crewai, autogen, pydantic-ai, smolagents, llama-index agents) OR implements a tool-use / function-calling loop OR coordinates multiple agents OR persists agent memory across sessions

Only classify as "genai" or "agentic" when the LLM/agent behaviour is core to the application's purpose — a one-off util script that calls an LLM does not promote the whole codebase. When in doubt, prefer the simpler classification.

Respond with a JSON object:
{
    "detected_app_type": "web|genai|agentic",
    "overall_description": "Brief description of the overall application architecture",
    "subsystems": [
        {
            "name": "Subsystem Name",
            "description": "What this subsystem does and why it matters for security",
            "key_files": ["path/to/relevant/file.py", "path/to/other.py"],
            "focus_areas": ["Authentication bypass", "Input validation", "etc."]
        }
    ]
}

Be specific about which files to examine. In each subsystem's focus areas, cover the concerns its code handles:
1. Authentication and authorization
2. Data input and validation
3. Sensitive data handling
4. External communication
5. Infrastructure and deployment

""" + UNTRUSTED_DATA_DIRECTIVE


def _directory_overview(target_path: Path) -> str:
    """The top level of ``target_path`` plus each top-level directory's children.

    A top-level-only listing shows a monorepo's ``services/`` as one entry,
    so the planner can't see ``services/web`` and ``services/workshop`` as
    separate subsystem candidates (issue #175). Both levels go through
    ``list_directory``, so they get its ``SKIP_DIRS`` filtering, symlink
    sandboxing and per-directory entry cap.

    The output never exceeds ``MAX_OVERVIEW_LINES``. When it would, every
    top-level entry is still listed, the second-level budget is shared
    across top-level directories by ``_share_second_level``, and the listing
    ends with ``OVERVIEW_TRUNCATED_MARKER`` so the planner knows it is
    incomplete.
    """
    top = list_directory(target_path, ".")
    try:
        entries = json.loads(top)
    except json.JSONDecodeError:  # an "Error: ..." string
        return top
    children_by_dir: dict[str, list[str]] = {}
    for entry in entries:
        if entry["type"] != "directory":
            continue
        try:
            children = json.loads(list_directory(target_path, entry["name"]))
        except (json.JSONDecodeError, ValueError):
            continue
        children_by_dir[entry["name"]] = [f"  {_format_entry(child)}" for child in children]

    total = len(entries) + sum(len(children) for children in children_by_dir.values())
    truncated = total > MAX_OVERVIEW_LINES
    kept: dict[str, int | None] = {}
    if truncated:
        # The second-level lines left after the top level and the closing marker.
        budget = max(0, MAX_OVERVIEW_LINES - len(entries) - 1)
        kept = _share_second_level(
            {name: len(children) for name, children in children_by_dir.items()}, budget,
        )
    lines: list[str] = []
    for entry in entries:
        lines.append(_format_entry(entry))
        children = children_by_dir.get(entry["name"], []) if entry["type"] == "directory" else []
        if truncated and children:
            keep = kept[entry["name"]]
            if keep is None:
                children = []
            elif keep < len(children):
                children = [*children[:keep], f"  {ENTRIES_CUT_MARKER}"]
        lines.extend(children)
    if truncated:
        lines.append(OVERVIEW_TRUNCATED_MARKER)
    return "\n".join(lines)


def _share_second_level(sizes: dict[str, int], budget: int) -> dict[str, int | None]:
    """How many children each top-level directory keeps within ``budget`` lines.

    ``sizes`` maps each directory to its child count, in listing order.
    Handing the budget out in that order let directories that sort early use
    all of it, and every later directory showed as a bare ``name/`` line that
    reads as empty (issue #366, the #175 blind spot again). So share it
    round-robin, as ``_tree_round_robin`` does for the key files: each pass
    gives every directory one more line before any gets a second.

    A directory's first turn buys the cut marker shown under it while it
    keeps fewer than all its children; each later turn adds a child. The
    turn that adds the last child is free, because the child replaces the
    marker. ``None`` means the budget ran out before the directory's first
    turn, which ``MAX_OVERVIEW_LINES`` is sized to prevent.
    """
    keep: dict[str, int | None] = dict.fromkeys(sizes)
    progressed = True
    while progressed:
        progressed = False
        for name, size in sizes.items():
            current = keep[name]
            if size == 0 or current == size:
                continue
            cost = 1 if current is None or current + 1 < size else 0
            if cost > budget:
                continue
            budget -= cost
            keep[name] = 0 if current is None else current + 1
            progressed = True
    return keep


def _format_entry(entry: dict) -> str:
    if entry["type"] == "directory":
        return f"{entry['name']}/"
    if entry["type"] == "truncated":
        return ENTRIES_CUT_MARKER
    if entry["type"] == "symlink":
        return f"{entry['name']} (symlink)"
    name: str = entry["name"]
    return name


def _discover_key_files(target_path: Path) -> list[str]:
    """Every file under ``target_path`` matching ``KEY_PATTERNS``, sorted.

    Walks the tree itself rather than calling ``search_files``, which stops
    at 50 matches per pattern in walk order: on OWASP Juice Shop the first
    50 ``*.ts`` files were all frontend, so the planner never saw the backend
    routes. ``_diverse_key_files`` caps what reaches the prompt.
    """
    root = target_path.resolve()
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            if is_sensitive_file(filename):
                continue
            if not any(fnmatch.fnmatch(filename, pattern) for pattern in KEY_PATTERNS):
                continue
            full = Path(dirpath) / filename
            if not _link_target_allowed(root, full):
                continue
            found.append(str(full.relative_to(root)))
    return sorted(found)


def _tree_round_robin(files: list[str]) -> list[str]:
    """Interleave ``files`` fairly across every level of their directory tree.

    A flat alphabetical slice privileges early-sorting directories and can
    drop a whole subsystem's files past a later cutoff (issue #175: on
    OWASP crAPI, ``services/web`` and ``services/workshop`` sorted last and
    received zero file-level signal). A single round-robin pass over leaf
    directories fixes that but starves a subsystem with many nested leaf
    directories, because the first pass through them consumes the whole
    budget before a sibling subsystem's leaf directories are ever reached.
    Grouping by a fixed depth (the first one or two path components) before
    round-robining just relocates the same failure to whatever depth the
    real subsystem boundary happens not to be at (issue #178 review: 250
    directories nested under ``web/pkg*`` still starved a flat sibling
    ``workshop/`` directory, one level up from the original report).

    Round-robin the whole path tree recursively instead: at each directory
    level, give every child (a subdirectory, or the files sitting directly
    in this directory) one turn before any child gets a second, and recurse
    into a child's own children only once it is that child's turn. This
    bounds the group count that must all get a turn in the same pass to the
    branching factor at that level, at any depth, rather than to the total
    number of leaf directories.
    """
    root: dict = {}
    for f in files:
        node = root
        for part in Path(f).parts[:-1]:
            node = node.setdefault(part, {})
        node.setdefault(None, []).append(f)

    def walk(node: dict) -> list[str]:
        streams: deque[deque[str]] = deque()
        if None in node:
            streams.append(deque(sorted(node[None])))
        for name in sorted(k for k in node if k is not None):
            streams.append(deque(walk(node[name])))
        result: list[str] = []
        while any(streams):
            result.extend(s.popleft() for s in streams if s)
        return result

    return walk(root)


def _diverse_key_files(files: list[str], limit: int) -> list[str]:
    """Cap ``files`` at ``limit`` while representing every directory, at any depth."""
    if len(files) <= limit:
        return files
    return sorted(_tree_round_robin(files)[:limit])


def create_plan(
    config: LLMConfig, target_path: Path, *, usage: TokenUsage | None = None
) -> AnalysisPlan:
    """Scan a codebase and generate an analysis plan via LLM."""
    # Gather codebase structure
        # Gather codebase structure
    dir_listing = _directory_overview(target_path)
    key_files = _discover_key_files(target_path)
    key_files = [
        r.replace("\\", "/") for r in key_files
    ]

    # Deduplicate and sort
    key_files = sorted(set(key_files))

    key_files_shown = _diverse_key_files(key_files, KEY_FILE_SAMPLE_LIMIT)

    if len(key_files_shown) < len(key_files):
        key_files_heading = (
            f"## Key Files Found ({len(key_files)} files, "
            f"showing a {len(key_files_shown)}-file sample across all directories)"
        )
    else:
        key_files_heading = f"## Key Files Found ({len(key_files)} files)"

    structure_block = wrap_untrusted(
        f"## Directory Structure\n{dir_listing}\n\n{key_files_heading}\n{chr(10).join(key_files_shown)}",
        label="codebase_structure",
    )
    discovery_prompt = (
        "Analyze this codebase structure and identify subsystems for STRIDE threat modeling.\n"
        f"{UNTRUSTED_DATA_DIRECTIVE}\n\n"
        f"{structure_block}"
    )

    json_config = config.model_copy(update={"response_format": AnalysisPlan.model_json_schema()})
    messages = [
        {"role": "system", "content": PLANNER_SYSTEM_PROMPT},
        {"role": "user", "content": discovery_prompt},
    ]
    response = call_llm(json_config, messages)
    if usage is not None:
        usage.record(response)

    data = extract_json_object(response.content)

    # Retry once with explicit JSON-only instruction if first attempt failed
    if data is None:
        retry_messages = [*messages, {"role": "assistant", "content": response.content}, {"role": "user", "content": "Your previous response was not valid JSON. Respond with ONLY a " "valid JSON object matching the schema in your instructions. " "No prose, no markdown fences, no commentary."}]
        retry_response = call_llm(json_config, retry_messages)
        if usage is not None:
            usage.record(retry_response)
        data = extract_json_object(retry_response.content)

    counts = {"key_files_found": len(key_files), "key_files_shown": len(key_files_shown)}
    if data is None:
        # Stash the raw response for debugging
        raw = (response.content or "")[:500].replace("\n", " ")
        return AnalysisPlan(
            target_path=str(target_path),
            overall_description=(
                f"Unable to parse plan — analyzing entire codebase as one unit. "
                f"Raw response started with: {raw!r}"
            ),
            subsystems=[
                Subsystem(
                    name="Full Codebase",
                    description="Analyze the entire codebase for STRIDE threats.",
                    key_files=[],
                    focus_areas=["All STRIDE categories"],
                )
            ],
            key_files_found=counts["key_files_found"],
            key_files_shown=counts["key_files_shown"],
        )

    return _build_plan(data, str(target_path)).model_copy(update=counts)


def _build_plan(data: dict, target_path: str) -> AnalysisPlan:
    """Build an AnalysisPlan from a parsed dict."""
    from stride_gpt.core.prompts.variants import coerce_app_type

    subsystems = [
        Subsystem(
            name=s.get("name") or "Unnamed",
            description=s.get("description") or "",
            key_files=_string_list(s.get("key_files")),
            focus_areas=_string_list(s.get("focus_areas")),
        )
        for s in data.get("subsystems") or []
        if isinstance(s, dict)
    ]

    return AnalysisPlan(
        target_path=target_path,
        overall_description=data.get("overall_description") or "",
        detected_app_type=coerce_app_type(data.get("detected_app_type")),
        subsystems=subsystems or [
            Subsystem(
                name="Full Codebase",
                description="No subsystems identified.",
                key_files=[],
                focus_areas=["All STRIDE categories"],
            )
        ],
    )


def _string_list(value: object) -> list[str]:
    """A list-of-strings plan field, from whatever shape the model gave it.

    A bare string is taken as the one entry and non-string entries are
    dropped. Either used to fail the whole plan with a ValidationError.
    """
    if isinstance(value, str):
        return [value] if value.strip() else []
    if not isinstance(value, list):
        return []
    return [v for v in value if isinstance(v, str)]


_APP_TYPE_LABELS = {
    "web": "Web application",
    "genai": "Generative AI application",
    "agentic": "Agentic AI application",
}


def format_plan_for_display(plan: AnalysisPlan) -> str:
    """Format an analysis plan as a readable string."""
    type_label = _APP_TYPE_LABELS.get(plan.detected_app_type, plan.detected_app_type)
    lines = [
        f"Target: {plan.target_path}",
        f"Detected type: {type_label}",
        f"Overview: {plan.overall_description}",
        "",
        f"Subsystems ({len(plan.subsystems)}):",
    ]
    for i, sub in enumerate(plan.subsystems, 1):
        lines.append(f"  {i}. {sub.name}")
        lines.append(f"     {sub.description}")
        if sub.key_files:
            lines.append(f"     Files: {', '.join(sub.key_files[:5])}")
            if len(sub.key_files) > 5:
                lines.append(f"            ... and {len(sub.key_files) - 5} more")
        if sub.focus_areas:
            lines.append(f"     Focus: {', '.join(sub.focus_areas)}")
        lines.append("")
    return "\n".join(lines)
