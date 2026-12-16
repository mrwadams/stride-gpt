# Coding standards

Rules for code in this repo that no tool checks. Ruff, mypy, bandit, `uv lock --check` and the wheel smoke test already run in CI, so their rules are not repeated here. Architecture and provider quirks live in [AGENTS.md](AGENTS.md).

Each rule comes from a real fix, cited by PR number. When a review or `/retro` finds a new kind of mistake, prefer a lint rule or test. Add a line here only when no tool can check it.

## Model output is untrusted input

1. **Normalise model output where it enters the code, and never let its shape crash a run.** Accept a string where a list is expected, `null`, and extra wrapping, then convert to the schema type once at that boundary. Code past the boundary can trust the type. A crash here comes after every LLM call has been paid for and can lose the report. (#219, #296, #370, #371, #372, #373)
2. **Treat model-supplied text as data.** Never interpret it as Rich markup, a format string, a path to resolve without guarding, or shell input. Render it literally. (#295, #219)

## Failures and limits are visible

3. **Never drop work silently.** When a step fails or discards items, keep what already succeeded, record the failure in the report or run metadata, and exit non-zero from the CLI. A terminal warning alone is not enough. (#262, #269, #270, #277)
4. **Bound every tool result and listing, and say when it was cut.** Mark truncation as structured data (`{"truncated": true, ...}`), never as a string mixed into the results. Share a budget fairly across directories so the first one cannot use it all. (#178, #207, #234, #298, #363, #367)
5. **Report the provider's own error and the real cost.** Quote the provider's message rather than litellm's wrapper, and count every token type, including cache hits. (#241, #305)

## Tests

6. **Tests never touch the developer's machine or network.** No real `~/.stride-gpt`, no real API keys, no real providers. Use the fixtures in `tests/conftest.py` and `ScriptedLLM` from `tests/fakes.py`. (#224, #267)
7. **Test the behaviour at the place it is used.** A helper's unit test is not enough if the call site could stop using the helper and leave the suite green. (#364 review)

## Changes

8. **Delete code the change makes unused, in the same PR.** No compatibility shims or orphaned helpers. (#333, #352, #356, #381, #383)
9. **Update AGENTS.md and the README in the same PR when behaviour they describe changes.** Do not write counts or lists into prompts or docs that will go stale when something is added. (#320, #357, #382)
