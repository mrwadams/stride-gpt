"""Tests for stride_gpt.core.mermaid_utils with exact output assertions."""

from __future__ import annotations

from stride_gpt.core.mermaid_utils import (
    clean_json_response,
    clean_mermaid_syntax,
    extract_mermaid_code,
)


class TestCleanMermaidSyntax:
    def test_preserves_headers_subgraphs_keywords_and_bare_nodes(self):
        diagram = (
            "flowchart TD\n"
            "    subgraph tb0[\"Internal VPC\"]\n"
            "        api((\"API Server\"))\n"
            "        db[(\"User Database\")]\n"
            "    end\n"
            "    user --> api\n"
            "    api -->|Query| db\n"
            "    class tb0 trustBoundary"
        )
        assert clean_mermaid_syntax(diagram) == diagram

    def test_preserves_graph_td_header(self):
        diagram = "graph TD\n    A1[Root]\n    A1 --> B1[Child]"
        assert clean_mermaid_syntax(diagram) == diagram

    def test_adds_spaces_around_tight_arrows(self):
        assert clean_mermaid_syntax("flowchart TD\n    a-->b\n    b==>c\n    c-.->d") == (
            "flowchart TD\n    a --> b\n    b ==> c\n    c -.-> d"
        )

    def test_quotes_unquoted_labels_with_spaces_or_parens_once(self):
        diagram = (
            "flowchart TD\n"
            "    A[User (Admin)] --> B[Hello World]\n"
            "    C[Simple] --> D[Brute(force)]"
        )
        expected = (
            "flowchart TD\n"
            '    A["User (Admin)"] --> B["Hello World"]\n'
            '    C[Simple] --> D["Brute(force)"]'
        )
        assert clean_mermaid_syntax(diagram) == expected

    def test_does_not_double_quote_already_quoted_labels_with_parens(self):
        diagram = 'flowchart TD\n    A["User (Admin)"] --> B["API (v2)"]'
        assert clean_mermaid_syntax(diagram) == diagram

    def test_preserves_cylinder_subroutine_and_trapezoid_shapes(self):
        diagram = (
            "flowchart TD\n"
            '    db[("User DB (Primary)")]\n'
            "    db2[(Logs DB)]\n"
            "    sub[[Auth Flow (OAuth)]]\n"
            "    io[/Raw Input (JSON)/]"
        )
        assert clean_mermaid_syntax(diagram) == diagram

    def test_normalises_crlf_line_endings(self):
        assert clean_mermaid_syntax("graph TD\r\n    a-->b\r\n") == "graph TD\n    a --> b"


class TestExtractMermaidCode:
    def test_extracts_fenced_mermaid_block(self):
        raw = "Here is the diagram:\n```mermaid\nflowchart TD\n    a-->b\n```\nDone."
        assert extract_mermaid_code(raw) == "flowchart TD\n    a --> b"

    def test_extracts_plain_fenced_block(self):
        raw = "```\ngraph TD\n    A[Start Here] --> B[End]\n```"
        assert extract_mermaid_code(raw) == 'graph TD\n    A["Start Here"] --> B[End]'

    def test_anchors_fallback_keyword_to_line_start(self):
        raw = (
            "This graph shows the trust boundaries and flowchart layout:\n"
            "flowchart TD\n"
            "    user --> api\n"
        )
        assert extract_mermaid_code(raw) == "flowchart TD\n    user --> api"

    def test_returns_original_text_when_no_diagram_header_present(self):
        raw = "This graph explains our approach, not a Mermaid diagram."
        assert extract_mermaid_code(raw) == raw


class TestCleanJsonResponse:
    def test_strips_json_fence(self):
        assert clean_json_response('```json\n{"a": 1}\n```') == '{"a": 1}'

    def test_strips_plain_fence(self):
        assert clean_json_response('```\n{"a": 1}\n```') == '{"a": 1}'

    def test_returns_trimmed_plain_json(self):
        assert clean_json_response('  {"a": 1}  ') == '{"a": 1}'
