"""Check that a threat's cited code actually exists, without an LLM.

The agent reports each threat through the ``report_threat`` tool and quotes
the code the threat lives in. This module finds that quote in the sandboxed
file and records the line range it matched. Nothing here calls a model: a
snippet either appears in the file or it doesn't.

Matching tolerates whitespace — indentation depth, tabs against spaces,
trailing space, and blank lines the model dropped or added. Multi-line
quotes may start and end mid-line, with whole-line matches preferred over
boundary fragments. Omitted whole-line comments are skipped within a bound.
Matching does not tolerate case, punctuation or smart-quote changes: a model that
rewrote those didn't quote the code, and we want that flagged.

An unverified snippet never loses the threat. It is recorded with
``verified: false`` and a reason written for the model to act on, because the
reason is handed straight back as the tool result.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from itertools import pairwise
from pathlib import Path
from typing import Any

from stride_gpt.agent.tools import MAX_EVIDENCE_ITEMS, resolve_safe_path

# A snippet is meant to be the few lines where the weakness lives. Past these
# bounds we refuse rather than truncate-then-match: a partial match reports a
# line range that is confidently wrong, which is worse than no range at all.
MAX_SNIPPET_CHARS = 2_000
MAX_SNIPPET_LINES = 60

# Below this a snippet identifies nothing: `d` or `}` matches almost any file.
# Five keeps the shortest statements (`x = 1`) and refuses bare tokens such as
# `def`, `pass` or `try:`. Counted on the normalised text, across all its lines.
MIN_SNIPPET_CHARS = 5

# ``read_file`` caps its *output* at 50 KB but pages, so the model can legally
# cite line 4000 of a 300 KB file. Verification reads whole files and needs
# its own, larger ceiling.
MAX_VERIFY_BYTES = 1_048_576

# Matches the line gutter ``read_file`` writes: ``f"{n:>{width}}\t{line}"``.
_GUTTER_RE = re.compile(r"^ *(\d+)\t")
_FENCE_OPEN_RE = re.compile(r"^\s*```[\w.+-]*\s*$")
_FENCE_CLOSE_RE = re.compile(r"^\s*```\s*$")

# Whole-line comments in the languages this tool reads. A model quoting a
# function body routinely drops them, which is still a faithful quote of the
# code, so matching steps over them the way it steps over blank lines.
_COMMENT_RE = re.compile(r"^\s*(#|//|/\*|\*/|\*|<!--|--|;)")

# A quote's first line may be the end of a file line, and a single-line quote
# may be a fragment of one. Starting it inside an identifier names a different
# identifier, and starting it after a unary `!` or `~` drops the operator that
# gives the condition its meaning. A fragment that itself opens with
# punctuation, such as `.execute(query)`, starts a token wherever it sits.
_IDENTIFIER_CHARS = frozenset("_$")
_UNARY_PREFIXES = frozenset("!~")

# How many elided comment lines to step over between two matched code lines.
# Past this the model isn't quoting a passage, it's stitching two of them.
MAX_COMMENT_SKIP = 20


@dataclass(frozen=True)
class EvidenceCheck:
    """One ``{path, snippet}`` item the model cited, plus what we found."""

    path: str
    snippet: str
    verified: bool
    start_line: int | None = None  # 1-based inclusive, only when verified
    end_line: int | None = None  # 1-based inclusive, only when verified
    occurrences: int = 0  # >1 means the snippet appears more than once
    reason: str | None = None  # model-facing failure text, only when unverified
    # The item wasn't a {path, snippet} object, so the model can fix it by
    # resending. Not serialised: the report only needs the reason.
    malformed: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialise for the threat dict, omitting fields that don't apply."""
        out: dict[str, Any] = {
            "path": self.path,
            "snippet": self.snippet,
            "verified": self.verified,
        }
        if self.start_line is not None:
            out["start_line"] = self.start_line
        if self.end_line is not None:
            out["end_line"] = self.end_line
        if self.occurrences > 1:
            out["occurrences"] = self.occurrences
        if self.reason:
            out["reason"] = self.reason
        return out


def normalise_path(value: Any) -> str:
    """Put a model-supplied path into the one form the report uses.

    Forward slashes, no leading ``./`` or ``/``. Evidence paths and
    ``files_analyzed`` both go through this so a file cited and a file read
    are the same string.
    """
    text = str(value or "").strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


def verify_evidence(
    root: Path, raw: Any, *, max_items: int = MAX_EVIDENCE_ITEMS
) -> list[EvidenceCheck]:
    """Check every evidence item the model supplied. Never raises.

    ``raw`` is whatever arrived in the tool arguments: a list of dicts if the
    model followed the schema, a JSON-encoded string if it double-encoded, or
    anything at all if it didn't. Anything in the wrong shape is kept as an
    unverified item, so the threat still shows what the model cited.
    """
    items = _evidence_items(raw)
    if items is None:
        return [_malformed(raw, "evidence must be a list of {path, snippet} objects")]

    checks: list[EvidenceCheck] = []
    for item in items[:max_items]:
        if not isinstance(item, dict):
            checks.append(_malformed(item, "evidence must be a {path, snippet} object"))
            continue
        path = item.get("path")
        snippet = item.get("snippet")
        if not isinstance(path, str) or not isinstance(snippet, str):
            checks.append(
                EvidenceCheck(
                    path=normalise_path(path),
                    snippet=snippet if isinstance(snippet, str) else "",
                    verified=False,
                    reason="evidence needs a 'path' string and a 'snippet' string",
                    malformed=True,
                )
            )
            continue
        checks.append(verify_one(root, path, snippet))
    return checks


def ignored_evidence(raw: Any) -> int:
    """How many evidence items ``verify_evidence`` skipped for being past the cap."""
    items = _evidence_items(raw)
    return max(0, len(items) - MAX_EVIDENCE_ITEMS) if items is not None else 0


def _evidence_items(raw: Any) -> list[Any] | None:
    """The items in ``raw``, or ``None`` when it isn't a list of anything.

    Missing evidence, ``null`` and an empty string are an empty list: the model
    cited nothing, which is allowed.
    """
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return []
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return None
        if raw is None:
            return []
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return raw
    return None


def _malformed(value: Any, reason: str) -> EvidenceCheck:
    """An unverified item holding whatever the model sent, as text."""
    return EvidenceCheck(
        path="",
        snippet=str(value)[:MAX_SNIPPET_CHARS],
        verified=False,
        reason=reason,
        malformed=True,
    )


def verify_one(root: Path, path: str, snippet: str) -> EvidenceCheck:
    """Locate ``snippet`` in ``path`` under ``root``. Never raises."""
    clean_path = normalise_path(path)

    if len(snippet) > MAX_SNIPPET_CHARS or snippet.count("\n") + 1 > MAX_SNIPPET_LINES:
        return _unverified(
            clean_path,
            snippet,
            "snippet is too long — quote only the few lines where the weakness lives",
        )

    try:
        resolved = resolve_safe_path(root, clean_path)
    except ValueError as e:
        return _unverified(clean_path, snippet, str(e))
    except OSError as e:  # symlink loop, unreadable parent
        return _unverified(clean_path, snippet, f"could not resolve {clean_path}: {e}")

    if not resolved.is_file():
        return _unverified(clean_path, snippet, "not a file in the analysed codebase")

    try:
        stat = resolved.stat()
        if stat.st_size > MAX_VERIFY_BYTES:
            return _unverified(clean_path, snippet, "file is too large to verify")
        haystack = _compacted(str(resolved), stat.st_mtime_ns, stat.st_size)
    except OSError as e:
        return _unverified(clean_path, snippet, f"could not read {clean_path}: {e}")

    needles = _candidate_needles(snippet)
    if not needles:
        return _unverified(clean_path, snippet, "snippet is empty")
    needles = [n for n in needles if sum(map(len, n)) >= MIN_SNIPPET_CHARS]
    if not needles:
        return _unverified(
            clean_path,
            snippet,
            "snippet is too short to identify the code — quote the whole line or lines "
            "where the weakness lives",
        )

    match = None
    for needle in needles:
        match = _find(haystack, needle)
        if match is not None:
            break
    if match is None:
        return _unverified(
            clean_path,
            snippet,
            "snippet not found in this file — quote the code exactly as read_file "
            "returned it, without the leading line number and tab",
        )
    start, end, occurrences = match
    return EvidenceCheck(
        path=clean_path,
        snippet=snippet,
        verified=True,
        start_line=start,
        end_line=end,
        occurrences=occurrences,
    )


def summarise_checks(
    checks: Sequence[EvidenceCheck], *, ignored: int = 0, resend: bool = False
) -> str:
    """Describe the verification outcome for the model, as the tool result.

    ``ignored`` is the count from ``ignored_evidence``, items past the cap.
    ``resend`` offers the model one chance to replace malformed evidence by
    reporting the threat again; the caller decides whether it still has it.
    """
    if not checks:
        return (
            "No evidence was supplied. Prefer citing a snippet whenever the threat "
            "comes from code you read."
        )
    parts: list[str] = []
    for check in checks:
        if check.verified:
            where = (
                f"line {check.start_line}"
                if check.start_line == check.end_line
                else f"lines {check.start_line}-{check.end_line}"
            )
            extra = f" ({check.occurrences} occurrences)" if check.occurrences > 1 else ""
            parts.append(f"{check.path} {where} verified{extra}")
        else:
            parts.append(f"{check.path or '(no path)'} NOT verified — {check.reason}")
    summary = "Evidence: " + "; ".join(parts) + "."
    if resend and any(c.malformed for c in checks):
        summary += (
            " The threat has been kept. Report this threat again with the same "
            "threat_type and scenario, and evidence as a list of {path, snippet} "
            "objects, to replace its evidence. This works once."
        )
    elif any(not c.verified for c in checks):
        summary += (
            " The threat has been kept and will be reported as unverified. "
            "Do not re-report this threat."
        )
    if ignored:
        items = "item was" if ignored == 1 else "items were"
        summary += (
            f" {ignored} evidence {items} ignored for being past the limit of "
            f"{MAX_EVIDENCE_ITEMS}."
        )
    return summary


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


def _unverified(path: str, snippet: str, reason: str) -> EvidenceCheck:
    return EvidenceCheck(path=path, snippet=snippet, verified=False, reason=reason)


def _normalise_line(line: str) -> str:
    """Collapse every whitespace difference; keep everything else."""
    # Argument-less split() splits on all Unicode whitespace, so tabs against
    # spaces, indentation depth, trailing space and NBSP all collapse. NFC
    # fixes decomposed accents in identifiers and string literals.
    return " ".join(unicodedata.normalize("NFC", line).split())


@lru_cache(maxsize=64)
def _compacted(path_str: str, mtime_ns: int, size: int) -> tuple[tuple[str, int, bool], ...]:
    """Normalised non-blank lines of a file: text, 1-based number, is-comment.

    Keyed on mtime and size so an edited file drops out of the cache. Only the
    compacted form is held, never the raw text.

    Splitting with ``splitlines()`` is load-bearing: ``read_file`` and
    ``grep_content`` both use it, so the line numbers reported here are the
    same ones the model saw.
    """
    content = Path(path_str).read_text(errors="replace")
    out = []
    for n, line in enumerate(content.splitlines(), 1):
        norm = _normalise_line(line)
        if norm:
            out.append((norm, n, bool(_COMMENT_RE.match(line))))
    return tuple(out)


def _candidate_needles(snippet: str) -> list[list[str]]:
    """The normalised forms of a snippet worth trying, best guess first.

    Usually one. A snippet carrying ``read_file``'s gutter gets a second,
    more permissive reading: a model that copies the numbered output but
    writes an intervening blank line bare leaves a gap in the numbers, which
    the strict check reads as "these aren't line numbers at all".
    """
    lines = snippet.splitlines()
    if lines and _FENCE_OPEN_RE.match(lines[0]):
        lines = lines[1:]
        if lines and _FENCE_CLOSE_RE.match(lines[-1]):
            lines = lines[:-1]

    candidates: list[list[str]] = []
    for lenient in (False, True):
        needle = [
            norm
            for line in _strip_gutter(lines, lenient=lenient)
            if (norm := _normalise_line(line))
        ]
        if needle and needle not in candidates:
            candidates.append(needle)
    return candidates


def _strip_gutter(lines: list[str], *, lenient: bool = False) -> list[str]:
    """Remove the line-number prefix ``read_file`` writes, when it's certain.

    Every non-blank line must carry the prefix, and the numbers must be
    strictly consecutive — or merely increasing, once ``lenient``. The guards
    exist so a Makefile or a TSV whose lines start with digits isn't mangled.
    The lenient reading is only tried after the strict one has failed to
    match, so a wrong strip costs a false negative rather than a confidently
    wrong line range.
    """
    body = [line for line in lines if line.strip()]
    if not body:
        return lines
    matches = [_GUTTER_RE.match(line) for line in body]
    if not all(matches):
        return lines
    numbers = [int(m.group(1)) for m in matches if m is not None]
    step_ok = (
        all(b > a for a, b in pairwise(numbers))
        if lenient
        else all(b - a == 1 for a, b in pairwise(numbers))
    )
    if len(numbers) > 1 and not step_ok:
        return lines
    return [_GUTTER_RE.sub("", line, count=1) if line.strip() else line for line in lines]


def _find(
    haystack: tuple[tuple[str, int, bool], ...], needle: list[str]
) -> tuple[int, int, int] | None:
    """Return ``(start_line, end_line, occurrences)`` for the first match.

    Both sides have blank lines removed, which is what makes the match
    tolerant of a blank line the model dropped or added. The reported range
    still spans any blanks inside the matched run, which is the right region
    to highlight.
    """
    if not haystack:
        return None

    if len(needle) == 1:
        target = needle[0]
        exact = [n for text, n, _ in haystack if text == target]
        if exact:
            return exact[0], exact[0], len(exact)
        # A fragment quoted out of a longer line, e.g. `eval(user_input)`
        # lifted from `    result = eval(user_input)  # TODO`. It must start where a
        # token starts, as a multi-line quote's first line must.
        fragments = [n for text, n, _ in haystack if _contains_at_token_start(text, target)]
        if fragments:
            return fragments[0], fragments[0], len(fragments)
        return None

    # Multi-line quotes may start/end mid-line, but must describe one passage:
    # a suffix first, whole middle lines, and a prefix last. Arbitrary
    # per-line substring matching would admit ragged quotes.
    # As with single-line quotes, only fall back to fragments when no
    # whole-line run exists anywhere. Count occurrences in the winning pass.
    for partial in (False, True):
        hits: list[tuple[int, int]] = []
        for i, (text, line, _) in enumerate(haystack):
            if text != needle[0] and not (partial and _is_boundary_suffix(text, needle[0])):
                continue
            end = _match_run(haystack, i, needle, partial=partial)
            if end is not None:
                hits.append((line, end))
        if hits:
            return hits[0][0], hits[0][1], len(hits)
    return None


def _match_run(
    haystack: tuple[tuple[str, int, bool], ...],
    start: int,
    needle: list[str],
    *,
    partial: bool = False,
) -> int | None:
    """Match ``needle[1:]`` from ``start + 1``, returning the last line matched.

    Comment-only lines the snippet doesn't reproduce are stepped over: a model
    that quotes a function body and drops its comments has still quoted the
    code, and refusing that would mark most real citations unverified.
    """
    j, k, skipped = start + 1, 1, 0
    while k < len(needle) and j < len(haystack):
        text, _, is_comment = haystack[j]
        if text == needle[k] or (
            partial and k == len(needle) - 1 and _is_boundary_prefix(text, needle[k])
        ):
            k += 1
            j += 1
            skipped = 0
        elif is_comment and skipped < MAX_COMMENT_SKIP:
            j += 1
            skipped += 1
        else:
            return None
    if k < len(needle):
        return None
    return haystack[j - 1][1]


def _is_boundary_suffix(text: str, fragment: str) -> bool:
    """Whether a quote's first line can be ``fragment``, cut from the end of ``text``.

    Like a whole snippet, a boundary fragment needs ``MIN_SNIPPET_CHARS``: a
    lone ``{`` ends half the lines in a file. It must also start where a token
    starts (see ``_starts_token``).
    """
    if len(fragment) < MIN_SNIPPET_CHARS or not text.endswith(fragment):
        return False
    return _starts_token(text, len(text) - len(fragment), fragment)


def _contains_at_token_start(text: str, fragment: str) -> bool:
    """Whether ``fragment`` occurs in ``text`` starting where a token starts.

    Any occurrence will do, so a later one can rescue an earlier loose one.
    """
    i = text.find(fragment)
    while i != -1:
        if _starts_token(text, i, fragment):
            return True
        i = text.find(fragment, i + 1)
    return False


def _starts_token(text: str, i: int, fragment: str) -> bool:
    """Whether ``fragment``, found at ``text[i]``, starts where a token starts.

    It must not continue an identifier or follow a unary ``!`` or ``~``.
    """
    if i == 0:
        return True
    before = text[i - 1]
    if before in _UNARY_PREFIXES:
        return False
    return not (_is_identifier_char(before) and _is_identifier_char(fragment[0]))


def _is_identifier_char(ch: str) -> bool:
    return ch.isalnum() or ch in _IDENTIFIER_CHARS


def _is_boundary_prefix(text: str, fragment: str) -> bool:
    """Whether a quote's last line can be ``fragment``, cut from the start of ``text``."""
    return len(fragment) >= MIN_SNIPPET_CHARS and text.startswith(fragment)
