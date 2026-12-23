"""Parse draw.io XML (mxGraphModel format) into structured text for LLM prompts.

Only handles uncompressed XML — which is what the diagrams.net embed API exports.
Compressed .drawio files (base64+deflate) are not supported; the embed component
always returns raw XML so this is fine in practice.
"""
from __future__ import annotations

import html as _html
import re
from xml.etree.ElementTree import Element, ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring as _safe_fromstring

from stride_gpt.core.prompt_safety import UNTRUSTED_DATA_DIRECTIVE, wrap_untrusted

# draw.io saves a cell that carries custom data (Edit Data, a link, a tooltip,
# C4 shapes) inside one of these wrappers, and moves the cell's id and label
# onto the wrapper, so the inner <mxCell> has neither.
_WRAPPER_TAGS = ("object", "UserObject")
_PLACEHOLDER_RE = re.compile(r"%([^%\s]+)%")
_HTML_BREAK_RE = re.compile(r"(?i)<br\s*/?>|</(?:div|p|li)>")
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _clean_label(raw: str | None) -> str:
    """Strip HTML tags/entities and collapse newlines in untrusted draw.io labels."""
    if not raw:
        return ""
    text = _HTML_BREAK_RE.sub(" ", raw)
    text = _HTML_TAG_RE.sub("", text)
    text = _html.unescape(text)
    return " ".join(text.split())


def _wrapper_label(wrapper: Element) -> str:
    """The label draw.io shows for a wrapped cell.

    With ``placeholders="1"``, each ``%attr%`` in the label stands for the
    wrapper's ``attr`` attribute (C4 shapes are labelled ``%c4Name%``). A
    placeholder with no matching attribute is left as it is.
    """
    label = wrapper.get("label") or ""
    if wrapper.get("placeholders") == "1":
        label = _PLACEHOLDER_RE.sub(lambda m: wrapper.get(m.group(1), m.group(0)), label)
    return label


def parse_drawio_xml(xml: str) -> dict:
    """Extract components, connections, and trust boundaries from draw.io XML.

    Returns:
        {
          "components":       [{"id": str, "label": str, "group": str|None}],
          "connections":      [{"label": str, "from": str, "to": str}],
          "trust_boundaries": [{"name": str, "members": [str]}],
        }
    All lists are empty on parse error.
    """
    try:
        # defusedxml blocks entity-expansion / DTD / external-entity attacks on
        # this untrusted, user-supplied XML; malformed input raises ParseError.
        root = _safe_fromstring(xml.strip())
    except (ParseError, DefusedXmlException):
        return {"components": [], "connections": [], "trust_boundaries": []}

    # Support both bare <mxGraphModel> and <mxfile><diagram>...<mxGraphModel> wrappers.
    graph_model = root if root.tag == "mxGraphModel" else root.find(".//mxGraphModel")
    if graph_model is None:
        return {"components": [], "connections": [], "trust_boundaries": []}

    cells = graph_model.findall(".//mxCell")
    wrappers = {
        cell: wrapper
        for wrapper in graph_model.iter()
        if wrapper.tag in _WRAPPER_TAGS
        for cell in wrapper.findall("mxCell")
    }

    # Build id → (label, parent, style) lookup
    cell_ids: dict[Element, str] = {}
    cell_labels: dict[Element, str] = {}
    id_label: dict[str, str] = {}
    id_parent: dict[str, str] = {}
    id_style: dict[str, str] = {}
    edge_ids: set[str] = set()
    for c in cells:
        wrapper = wrappers.get(c)
        cid = cell_ids[c] = (c if wrapper is None else wrapper).get("id", "")
        label = c.get("value") if wrapper is None else _wrapper_label(wrapper)
        id_label[cid] = cell_labels[c] = _clean_label(label)
        id_parent[cid] = c.get("parent", "")
        id_style[cid] = (c.get("style") or "").lower()
        if cid and c.get("edge") == "1":
            edge_ids.add(cid)

    # draw.io stores text placed on a connector ("Connector with Label", or a
    # second label) as a vertex inside the edge. It names the data flow; it is
    # not a component, and it doesn't make the edge a group.
    edge_labels: dict[str, list[str]] = {}
    for c in cells:
        if c.get("vertex") == "1" and c.get("parent") in edge_ids and cell_labels[c]:
            edge_labels.setdefault(c.get("parent", ""), []).append(cell_labels[c])

    # Identify group cells (swimlane or any vertex that acts as parent).
    # pontytail: O(n) scan; fine for any diagram a human would draw.
    parent_count: dict[str, int] = {}
    for c in cells:
        p = c.get("parent", "")
        if p not in ("0", "1") and p not in edge_ids:
            parent_count[p] = parent_count.get(p, 0) + 1

    group_ids: set[str] = {
        cid
        for cid, style in id_style.items()
        if "swimlane" in style or cid in parent_count
    }

    # Components: labeled vertices that are not root/default-layer cells.
    components = []
    for c in cells:
        cid = cell_ids[c]
        if cid in ("0", "1") or c.get("vertex") != "1":
            continue
        label = id_label.get(cid, "")
        if not label:
            continue
        parent = id_parent.get(cid, "")
        if parent in edge_ids:
            continue
        group_label = id_label.get(parent, "") if parent not in ("0", "1") else ""
        components.append({
            "id": cid,
            "label": label,
            "group": group_label or None,
        })

    # Connections: edge cells with source+target.
    connections = []
    for c in cells:
        if c.get("edge") != "1":
            continue
        src_id = c.get("source", "")
        tgt_id = c.get("target", "")
        src = id_label.get(src_id, src_id) or src_id
        tgt = id_label.get(tgt_id, tgt_id) or tgt_id
        if src and tgt:
            connections.append({
                "label": ", ".join(filter(None, [cell_labels[c], *edge_labels.get(cell_ids[c], [])])),
                "from": src,
                "to": tgt,
            })

    # Trust boundaries: labeled group cells with their direct vertex children.
    trust_boundaries = []
    for gid in group_ids:
        name = id_label.get(gid, "").strip()
        if not name:
            continue
        members = [
            id_label[cell_ids[c]]
            for c in cells
            if c.get("parent") == gid
            and c.get("vertex") == "1"
            and id_label.get(cell_ids[c], "").strip()
        ]
        trust_boundaries.append({"name": name, "members": members})

    return {
        "components": components,
        "connections": connections,
        "trust_boundaries": trust_boundaries,
    }


def drawio_to_prompt_section(xml: str) -> str:
    """Convert draw.io XML to a structured prompt section for threat modelling.

    Returns an empty string if the XML has no useful content (parse error,
    empty diagram, etc.) so callers can safely check truthiness.
    """
    parsed = parse_drawio_xml(xml)
    if not parsed["components"] and not parsed["connections"]:
        return ""

    diagram_lines: list[str] = []
    if parsed["components"]:
        diagram_lines.append("Components:")
        for comp in parsed["components"]:
            entry = f"  - {comp['label']}"
            if comp["group"]:
                entry += f"  [zone: {comp['group']}]"
            diagram_lines.append(entry)
        diagram_lines.append("")

    if parsed["connections"]:
        diagram_lines.append("Data Flows:")
        for conn in parsed["connections"]:
            arrow = f"  {conn['from']} -> {conn['to']}"
            if conn["label"]:
                arrow += f"  ({conn['label']})"
            diagram_lines.append(arrow)
        diagram_lines.append("")

    if parsed["trust_boundaries"]:
        diagram_lines.append("Trust Boundaries / Security Zones:")
        for tb in parsed["trust_boundaries"]:
            members = ", ".join(tb["members"]) if tb["members"] else "—"
            diagram_lines.append(f"  - {tb['name']}: {members}")
        diagram_lines.append("")

    wrapped = wrap_untrusted("\n".join(diagram_lines), label="architecture_diagram")
    return (
        "ARCHITECTURE DIAGRAM (from draw.io):\n"
        "The user created the following architecture diagram. Use it as the\n"
        "authoritative model of components and data flows when identifying threats.\n"
        f"{UNTRUSTED_DATA_DIRECTIVE}\n\n"
        f"{wrapped}\n"
    )


if __name__ == "__main__":
    _SAMPLE = """<mxGraphModel><root>
      <mxCell id="0"/><mxCell id="1" parent="0"/>
      <mxCell id="2" value="User" vertex="1" parent="1" style="ellipse;"><mxGeometry/></mxCell>
      <mxCell id="3" value="Web App" vertex="1" parent="1" style="rounded=1;"><mxGeometry/></mxCell>
      <mxCell id="4" value="Database" vertex="1" parent="1" style="shape=cylinder;"><mxGeometry/></mxCell>
      <mxCell id="5" value="HTTPS" edge="1" source="2" target="3" parent="1"><mxGeometry/></mxCell>
      <mxCell id="6" value="SQL" edge="1" source="3" target="4" parent="1"><mxGeometry/></mxCell>
    </root></mxGraphModel>"""

    _r = parse_drawio_xml(_SAMPLE)
    assert len(_r["components"]) == 3, f"Expected 3 components, got {len(_r['components'])}"
    assert len(_r["connections"]) == 2, f"Expected 2 connections, got {len(_r['connections'])}"

    _section = drawio_to_prompt_section(_SAMPLE)
    assert "User" in _section
    assert "HTTPS" in _section
    assert "->" in _section

    # Empty/invalid XML returns empty string without crashing.
    assert drawio_to_prompt_section("") == ""
    assert drawio_to_prompt_section("<bad xml") == ""

    print("All assertions passed.\n")
    print(_section)
