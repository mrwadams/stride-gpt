"""Shared helpers for LLM → JSON → Mermaid conversion.

Used by both `core/attack_tree.py` and `core/dfd.py`. Kept provider-agnostic
and free of Streamlit imports.
"""

from __future__ import annotations

import re


def clean_json_response(response_text: str) -> str:
    """Strip markdown code fences from an LLM response, returning the JSON body."""
    json_pattern = r"```json\s*(.*?)\s*```"
    match = re.search(json_pattern, response_text, re.DOTALL)
    if match:
        return match.group(1).strip()

    code_pattern = r"```\s*(.*?)\s*```"
    match = re.search(code_pattern, response_text, re.DOTALL)
    if match:
        return match.group(1).strip()

    return response_text.strip()


def extract_mermaid_code(text: str, start_keywords: tuple[str, ...] = ("graph", "flowchart")) -> str:
    """Pull a Mermaid diagram out of free-form text.

    Looks for fenced ```mermaid ... ``` or plain ``` ... ``` blocks containing
    one of the recognised diagram keywords. Falls through to the original
    text if nothing usable is found.
    """
    keyword_alternation = "|".join(re.escape(k) for k in start_keywords)
    mermaid_pattern = rf"```mermaid\s*((?:{keyword_alternation})[\s\S]*?)```"
    match = re.search(mermaid_pattern, text, re.MULTILINE)

    if not match:
        code_pattern = rf"```\s*((?:{keyword_alternation})[\s\S]*?)```"
        match = re.search(code_pattern, text, re.MULTILINE)

    code = match.group(1).strip() if match else text.strip()

    # Anchor fallback keyword detection to line starts so prose like
    # "This graph shows..." does not get sliced in the middle of a sentence.
    header_pattern = re.compile(
        rf"^[ \t]*(?:{keyword_alternation})(?:[ \t]+\S|[ \t]*$)",
        re.MULTILINE,
    )
    if not header_pattern.match(code):
        header_match = header_pattern.search(code)
        if not header_match:
            return text
        code = code[header_match.start() :].lstrip()

    return clean_mermaid_syntax(code)


def _quote_plain_bracket_label(match: re.Match[str]) -> str:
    """Quote unquoted plain rectangle labels that contain spaces or parentheses.

    Leaves already-quoted labels (`["..."]`), cylinders (`[("...")]` / `[(...)]`),
    and parallelograms/trapezoids (`[/.../]`, `[\\...\\]`, etc.) untouched.
    """
    label = match.group(1)
    if len(label) >= 2 and (
        (label[0] == '"' and label[-1] == '"')
        or (label[0] == "(" and label[-1] == ")")
        or (label[0] in "/\\" and label[-1] in "/\\")
    ):
        return f"[{label}]"
    if " " in label or "(" in label or ")" in label:
        safe = label.replace('"', "'")
        return f'["{safe}"]'
    return f"[{label}]"


def clean_mermaid_syntax(code: str) -> str:
    """Best-effort cleanup of arrow spacing and plain bracket labels in Mermaid."""
    code = code.replace("\r\n", "\n").replace("\r", "\n")
    code = re.sub(r"(\w+|\]|\)|\})(-->|==>|-.->)(\w+|\[|\(|\{)", r"\1 \2 \3", code)
    # Only target single-bracket labels (`[...]`), skipping subroutine `[[...]]`.
    code = re.sub(r"(?<!\[)\[([^\[\]\n]+?)\](?!\])", _quote_plain_bracket_label, code)
    return code.strip()
