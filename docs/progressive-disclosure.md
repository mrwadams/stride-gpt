# Reusing the progressive disclosure pattern

How STRIDE-GPT's reference-card pattern (see "Progressive disclosure pattern" in `AGENTS.md`) can be lifted into another project.

## Reusing this pattern in another project

The pattern is decoupled from threat modelling. The recipe:

1. **Carve out the reference content as markdown files**, one per topic. Keep each card self-contained — framing, body, any output-schema additions. The base prompt should never need to re-explain a card's contents.
2. **Put a YAML frontmatter block at the top of each card** describing when to load it, what schema fields it adds, source, and version. This metadata is the cheap discovery surface — the model reads it without paying for the whole body. See any card in `stride_gpt/core/prompts/threat_model/` for the shape.
3. **Ship two tools, not one**: `list_references` returns just the parsed frontmatter for every card (cheap discovery), `load_reference(name=...)` returns the body for a specific card (heavy payload). Both implementations are packaged-data lookups — `importlib.resources.files(...).read_text()`. See `stride_gpt/core/prompts/variants.py` for the discovery + loader, and `stride_gpt/agent/tools.py` for the tool definitions + dispatch. `load_reference` returns an error string for unknown names; the model recovers gracefully.
4. **Package the markdown files as data** in `pyproject.toml`:
   ```toml
   [tool.setuptools.package-data]
   "your_pkg.cards" = ["*.md"]
   ```
   And make the cards directory a real package (`__init__.py` present) so `find_packages` discovers it — otherwise package-data silently no-ops and the wheel ships without the files.
5. **Name the common cards inline in the base prompt, alongside the `list_references` pointer.** Pure discovery-only prompts (just "call `list_references` first") work with frontier models but regress with smaller/faster ones (Gemini Flash skipped the catalogue call entirely in testing). Inline names act as a reliability fallback; `list_references` remains the authoritative current catalogue, so adding a new card is still a single-file commit.
6. **Record tool-call activity in saved output** so a model skipping the discovery flow is visible without re-running with logs. `tool_calls: 0` or a `tools_used` block missing `load_reference` is the diagnostic signal. See `ThreatModelOutput.tools_used` and `save_quick_report`.
7. **Render any per-card schema additions conditionally** — only show the column if at least one item in the report carries the field. See `core/report_utils.py:detect_extra_columns` and `threat_table_header`.

## When this pattern is the right fit

- You have multiple "modes" or "frameworks" where loading them all up front would be wasteful.
- The selection rule isn't strictly deterministic — different parts of the same job may want different references.
- You want analysts (not just engineers) to be able to edit the reference content.

## When it's not

- Two or three short branches with a clear deterministic split — just compose the prompt eagerly, you're doing option-2 with extra steps.
- The reference content is small enough that loading all of it costs negligibly.
- The model can't be trusted to make the selection. The hybrid pattern (inline common-card list + `list_references`) covers most of this; if even that fails for your target models, you're better off eagerly composing the prompt and forcing the selection upstream.
