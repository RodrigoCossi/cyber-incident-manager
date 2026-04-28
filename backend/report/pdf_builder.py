"""PDF builder for the Incident Response Report (S3-B3).

Pure function — no Azure dependencies. Accepts dicts already loaded from
Cosmos DB and returns PDF bytes via reportlab.
"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# ── Colour palette ────────────────────────────────────────────────────────────
_DARK_BLUE = colors.HexColor("#1a2e4a")
_MID_BLUE = colors.HexColor("#2e5fa3")
_LIGHT_BLUE = colors.HexColor("#dce8f7")
_RED = colors.HexColor("#c0392b")
_ORANGE = colors.HexColor("#e67e22")
_GREEN = colors.HexColor("#27ae60")
_GREY = colors.HexColor("#7f8c8d")
_LIGHT_GREY = colors.HexColor("#f2f3f4")

_PRIORITY_COLOUR = {
    "critical": _RED,
    "high": _ORANGE,
    "medium": _GREEN,
}

# ── Styles ────────────────────────────────────────────────────────────────────

def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "cover_title": ParagraphStyle(
            "cover_title",
            parent=base["Title"],
            fontSize=28,
            textColor=_DARK_BLUE,
            spaceAfter=8,
            alignment=TA_CENTER,
        ),
        "cover_sub": ParagraphStyle(
            "cover_sub",
            parent=base["Normal"],
            fontSize=13,
            textColor=_MID_BLUE,
            spaceAfter=4,
            alignment=TA_CENTER,
        ),
        "cover_meta": ParagraphStyle(
            "cover_meta",
            parent=base["Normal"],
            fontSize=10,
            textColor=_GREY,
            alignment=TA_CENTER,
        ),
        "section_heading": ParagraphStyle(
            "section_heading",
            parent=base["Heading1"],
            fontSize=14,
            textColor=_DARK_BLUE,
            spaceBefore=16,
            spaceAfter=6,
            borderPad=4,
        ),
        "body": ParagraphStyle(
            "body",
            parent=base["Normal"],
            fontSize=10,
            textColor=colors.black,
            spaceAfter=6,
            leading=14,
        ),
        "bullet": ParagraphStyle(
            "bullet",
            parent=base["Normal"],
            fontSize=10,
            leftIndent=16,
            spaceAfter=4,
            bulletIndent=6,
            leading=13,
        ),
        "table_header": ParagraphStyle(
            "table_header",
            parent=base["Normal"],
            fontSize=9,
            textColor=colors.white,
            alignment=TA_CENTER,
        ),
        "table_cell": ParagraphStyle(
            "table_cell",
            parent=base["Normal"],
            fontSize=9,
            alignment=TA_LEFT,
            leading=12,
        ),
        "confidential": ParagraphStyle(
            "confidential",
            parent=base["Normal"],
            fontSize=9,
            textColor=_RED,
            alignment=TA_CENTER,
        ),
    }


# ── Table helpers ─────────────────────────────────────────────────────────────

def _base_table_style(header_colour: Any = _DARK_BLUE) -> TableStyle:
    return TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), header_colour),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 9),
        ("ALIGN", (0, 0), (-1, 0), "CENTER"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _LIGHT_GREY]),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 1), (-1, -1), 9),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ])


def _cell(text: str, s: dict) -> Paragraph:
    return Paragraph(str(text), s["table_cell"])


# ── Section builders ──────────────────────────────────────────────────────────

def _cover_page(incident_id: str, generated_at: str, s: dict) -> list:
    return [
        Spacer(1, 3 * cm),
        Paragraph("CYBER INCIDENT RESPONSE REPORT", s["cover_title"]),
        HRFlowable(width="80%", thickness=2, color=_MID_BLUE, spaceAfter=12),
        Paragraph(f"Incident: <b>{incident_id}</b>", s["cover_sub"]),
        Spacer(1, 0.4 * cm),
        Paragraph(f"Generated: {generated_at}", s["cover_meta"]),
        Spacer(1, 0.4 * cm),
        Paragraph("⚠ CONFIDENTIAL — For Authorized Personnel Only", s["confidential"]),
        PageBreak(),
    ]


def _executive_summary(narrative: dict, s: dict) -> list:
    elements = [Paragraph("Executive Summary", s["section_heading"]),
                HRFlowable(width="100%", thickness=1, color=_LIGHT_BLUE, spaceAfter=8)]
    summary = narrative.get("summary") or narrative.get("executive_summary") or "No summary available."
    elements.append(Paragraph(str(summary), s["body"]))
    elements.append(Spacer(1, 0.3 * cm))
    return elements


def _storyline(narrative: dict, s: dict) -> list:
    text = narrative.get("storyline") or narrative.get("attack_chain_narrative") or ""
    if not text:
        return []
    return [
        Paragraph("Incident Storyline", s["section_heading"]),
        HRFlowable(width="100%", thickness=1, color=_LIGHT_BLUE, spaceAfter=8),
        Paragraph(str(text), s["body"]),
        Spacer(1, 0.3 * cm),
    ]


def _mitre_table(classification: dict | None, s: dict) -> list:
    elements = [
        Paragraph("MITRE ATT&CK Chain", s["section_heading"]),
        HRFlowable(width="100%", thickness=1, color=_LIGHT_BLUE, spaceAfter=8),
    ]
    if classification is None:
        elements.append(Paragraph("⏳ Threat analysis not yet completed.", s["body"]))
        return elements

    steps = classification.get("steps") or []
    confidence = classification.get("overall_confidence") or 0
    elements.append(Paragraph(
        f"Overall confidence: <b>{confidence:.0%}</b> — {len(steps)} technique(s) detected.",
        s["body"],
    ))
    elements.append(Spacer(1, 0.2 * cm))

    if not steps:
        elements.append(Paragraph("No MITRE techniques detected.", s["body"]))
        return elements

    headers = [
        [_cell("Step", s), _cell("Tactic", s), _cell("Technique", s),
         _cell("Name", s), _cell("Conf.", s), _cell("Evidence Events", s)],
    ]
    rows = headers + [
        [
            _cell(str(step.get("step_id", i + 1)), s),
            _cell(step.get("tactic", ""), s),
            _cell(step.get("technique_id", ""), s),
            _cell(step.get("technique_name", ""), s),
            _cell(f"{(step.get('confidence') or 0):.0%}", s),
            _cell(", ".join((step.get("evidence_event_ids") or [])[:3]) + (" …" if len(step.get("evidence_event_ids") or []) > 3 else ""), s),
        ]
        for i, step in enumerate(steps) if isinstance(step, dict)
    ]
    col_widths = [1.2 * cm, 3 * cm, 2.2 * cm, 4.5 * cm, 1.5 * cm, 4.5 * cm]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    t.setStyle(_base_table_style(_DARK_BLUE))
    elements += [t, Spacer(1, 0.4 * cm)]

    # Sigma rule matches
    sigma = classification.get("sigma_rule_matches") or []
    if sigma:
        elements.append(Paragraph("Sigma Rule Matches", s["section_heading"]))
        elements.append(HRFlowable(width="100%", thickness=1, color=_LIGHT_BLUE, spaceAfter=8))
        sigma_rows = [[_cell("Rule ID", s), _cell("Title", s), _cell("Matched Events", s)]] + [
            [
                _cell(r.get("rule_id", ""), s),
                _cell(r.get("title", ""), s),
                _cell(", ".join((r.get("matched_event_ids") or [])[:3]) + (" …" if len(r.get("matched_event_ids") or []) > 3 else ""), s),
            ]
            for r in sigma if isinstance(r, dict)
        ]
        st = Table(sigma_rows, colWidths=[4 * cm, 8 * cm, 5 * cm], repeatRows=1)
        st.setStyle(_base_table_style(_MID_BLUE))
        elements += [st, Spacer(1, 0.4 * cm)]

    return elements


def _containment_table(containment: dict | None, s: dict) -> list:
    elements = [
        Paragraph("Containment Actions", s["section_heading"]),
        HRFlowable(width="100%", thickness=1, color=_LIGHT_BLUE, spaceAfter=8),
    ]
    if containment is None:
        elements.append(Paragraph("⏳ Containment plan not yet generated.", s["body"]))
        return elements

    actions = containment.get("actions") or []
    if not actions:
        elements.append(Paragraph("No containment actions defined.", s["body"]))
        return elements

    headers = [[
        _cell("ID", s), _cell("Type", s), _cell("Priority", s),
        _cell("Target", s), _cell("Status", s), _cell("Approved By", s),
    ]]
    rows = headers + [
        [
            _cell(a.get("action_id", ""), s),
            _cell(a.get("type", a.get("action_type", "")), s),
            _cell((a.get("priority") or "").upper(), s),
            _cell(a.get("target", ""), s),
            _cell(a.get("approval_status", "pending"), s),
            _cell(a.get("approved_by") or "—", s),
        ]
        for a in actions if isinstance(a, dict)
    ]

    style = _base_table_style(_DARK_BLUE)
    # Colour-code priority cells
    for row_idx, action in enumerate(
        (a for a in actions if isinstance(a, dict)), start=1
    ):
        priority = action.get("priority", "medium")
        col = _PRIORITY_COLOUR.get(priority, _GREEN)
        style.add("BACKGROUND", (2, row_idx), (2, row_idx), col)
        style.add("TEXTCOLOR", (2, row_idx), (2, row_idx), colors.white)
        style.add("FONTNAME", (2, row_idx), (2, row_idx), "Helvetica-Bold")

    col_widths = [2 * cm, 3.5 * cm, 2 * cm, 4 * cm, 2.5 * cm, 3 * cm]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    t.setStyle(style)
    elements += [t, Spacer(1, 0.4 * cm)]
    return elements


def _recommendations(narrative: dict, s: dict) -> list:
    recs = narrative.get("recommendations") or []
    if not isinstance(recs, list) or not recs:
        return []
    elements = [
        Paragraph("Recommendations", s["section_heading"]),
        HRFlowable(width="100%", thickness=1, color=_LIGHT_BLUE, spaceAfter=8),
    ]
    for rec in recs:
        if rec:
            elements.append(Paragraph(f"• {rec}", s["bullet"]))
    elements.append(Spacer(1, 0.3 * cm))
    return elements


def _metadata_footer(incident_id: str, generated_at: str, s: dict) -> list:
    rows = [
        [_cell("Field", s), _cell("Value", s)],
        [_cell("Incident ID", s), _cell(incident_id, s)],
        [_cell("Report Generated", s), _cell(generated_at, s)],
        [_cell("Report Version", s), _cell("1.0", s)],
        [_cell("Classification", s), _cell("CONFIDENTIAL", s)],
    ]
    t = Table(rows, colWidths=[5 * cm, 12 * cm])
    t.setStyle(_base_table_style(_DARK_BLUE))
    return [
        Paragraph("Report Metadata", s["section_heading"]),
        HRFlowable(width="100%", thickness=1, color=_LIGHT_BLUE, spaceAfter=8),
        t,
    ]


# ── Public API ────────────────────────────────────────────────────────────────

def build_pdf(
    incident_id: str,
    narrative: dict[str, Any],
    classification: dict[str, Any] | None = None,
    containment: dict[str, Any] | None = None,
) -> bytes:
    """Generate a PDF IR report and return the raw bytes.

    Args:
        incident_id: The incident identifier (e.g. INC-ABCDEF12).
        narrative:   Dict from get_narrative() — must contain summary/storyline/recommendations.
        classification: Dict from get_classification() — may be None if analysis pending.
        containment: Dict from get_containment() — may be None if plan not yet generated.

    Returns:
        PDF bytes ready to serve as application/pdf or upload to Blob Storage.
    """
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
        title=f"Incident Response Report — {incident_id}",
        author="Cyber Incident Manager",
        subject="Confidential IR Report",
    )

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    s = _styles()

    story: list = []
    story += _cover_page(incident_id, generated_at, s)
    story += _executive_summary(narrative, s)
    story += _storyline(narrative, s)
    story += _mitre_table(classification, s)
    story += _containment_table(containment, s)
    story += _recommendations(narrative, s)
    story += _metadata_footer(incident_id, generated_at, s)

    doc.build(story)
    return buf.getvalue()
