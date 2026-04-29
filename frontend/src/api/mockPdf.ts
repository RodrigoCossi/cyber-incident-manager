// Client-side PDF generator used when VITE_USE_MOCK=true.
// Mirrors report/pdf_builder.py exactly:
//   palette, section order, column widths, priority colours, HR rules.

import { jsPDF } from "jspdf";
import autoTable from "jspdf-autotable";
import type {
  ContainmentPlan,
  MitreClassificationOutput,
  NarrativeResponse,
} from "./client";

interface BuildArgs {
  incidentId: string;
  narrative: NarrativeResponse;
  classification: MitreClassificationOutput;
  containment: ContainmentPlan;
}

// ── Palette — exact match to pdf_builder.py ────────────────────────────────
// _DARK_BLUE  = "#1a2e4a"
// _MID_BLUE   = "#2e5fa3"
// _LIGHT_BLUE = "#dce8f7"
// _RED / _ORANGE / _GREEN for priorities
const DARK_BLUE:   [number, number, number] = [26,  46,  74];
const MID_BLUE:    [number, number, number] = [46,  95, 163];
const LIGHT_BLUE:  [number, number, number] = [220, 232, 247];
const C_BODY:      [number, number, number] = [0,   0,   0];
const C_GREY:      [number, number, number] = [127, 140, 141];
const C_RED:       [number, number, number] = [192,  57,  43];   // critical
const C_ORANGE:    [number, number, number] = [230, 126,  34];   // high
const C_GREEN:     [number, number, number] = [39,  174,  96];   // medium
const C_WHITE:     [number, number, number] = [255, 255, 255];
const C_ROW_ALT:   [number, number, number] = [242, 243, 244];

// A4 layout — 2 cm margins each side (same as pdf_builder.py)
const MARGIN    = 20;   // mm  (≈ 2 cm)
const PAGE_W    = 210;
const PAGE_H    = 297;
const CONTENT_W = PAGE_W - MARGIN * 2;  // 170 mm

// ── Helpers ────────────────────────────────────────────────────────────────

/** Drop characters outside latin-1 so default jsPDF fonts render cleanly. */
function s(text: string): string {
  return String(text ?? "")
    .replace(/\u2026/g, "...")
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201c\u201d]/g, '"')
    .replace(/\u2013/g, "-")
    .replace(/\u2014/g, "--")
    .replace(/\u2192/g, "->")
    .replace(/\u26a0/g, "!")
    .replace(/[^\x00-\xFF]/g, "?");
}

function evtList(ids: string[]): string {
  const trimmed = ids.slice(0, 3);
  return s(trimmed.join(", ") + (ids.length > 3 ? " ..." : ""));
}

function priorityColor(raw: string): [number, number, number] {
  switch (raw.toLowerCase()) {
    case "critical": return C_RED;
    case "high":     return C_ORANGE;
    default:         return C_GREEN;
  }
}

function tableY(doc: jsPDF): number {
  const lt = (doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable;
  return lt?.finalY ?? MARGIN;
}

// ── Shared table config ────────────────────────────────────────────────────

const BASE_STYLES = {
  fontSize: 9,
  cellPadding: { top: 3, bottom: 3, left: 3, right: 3 },
  textColor: C_BODY,
  lineColor: [204, 204, 204] as [number, number, number],
  lineWidth: 0.3,
  valign: "top" as const,
};

function headStyles(fillColor: [number, number, number]) {
  return {
    fillColor,
    textColor: C_WHITE,
    fontStyle: "bold" as const,
    halign: "center" as const,
    fontSize: 9,
  };
}

// ── Section layout helpers ─────────────────────────────────────────────────

function drawSectionHeading(doc: jsPDF, title: string, y: number): number {
  doc.setFont("helvetica", "bold");
  doc.setFontSize(14);
  doc.setTextColor(...DARK_BLUE);
  doc.text(s(title), MARGIN, y);
  y += 3;
  // HRFlowable equivalent in _LIGHT_BLUE
  doc.setDrawColor(...LIGHT_BLUE);
  doc.setLineWidth(0.6);
  doc.line(MARGIN, y, PAGE_W - MARGIN, y);
  y += 6;
  doc.setTextColor(...C_BODY);
  return y;
}

function drawBody(doc: jsPDF, text: string, y: number): number {
  doc.setFont("helvetica", "normal");
  doc.setFontSize(10);
  doc.setTextColor(...C_BODY);
  const lines = doc.splitTextToSize(s(text), CONTENT_W) as string[];
  for (const line of lines) {
    if (y > PAGE_H - MARGIN - 6) { doc.addPage(); y = MARGIN; }
    doc.text(line, MARGIN, y);
    y += 5.5;
  }
  return y + 2;
}

function drawBullet(doc: jsPDF, text: string, y: number): number {
  doc.setFont("helvetica", "normal");
  doc.setFontSize(10);
  doc.setTextColor(...C_BODY);
  const lines = doc.splitTextToSize(s(text), CONTENT_W - 8) as string[];
  lines.forEach((line, i) => {
    if (y > PAGE_H - MARGIN - 6) { doc.addPage(); y = MARGIN; }
    doc.text(i === 0 ? `\u2022 ${line}` : `   ${line}`, MARGIN, y);
    y += 5;
  });
  return y;
}

// ── Public API ─────────────────────────────────────────────────────────────

export function buildMockReportPdf(args: BuildArgs): Blob {
  const { incidentId, narrative, classification, containment } = args;
  const doc = new jsPDF({ unit: "mm", format: "a4" });
  let y = MARGIN;

  // ── Cover page (mirrors _cover_page) ──────────────────────────────────────
  doc.setFont("helvetica", "bold");
  doc.setFontSize(28);
  doc.setTextColor(...DARK_BLUE);
  doc.text("CYBER INCIDENT RESPONSE", PAGE_W / 2, 60, { align: "center" });
  doc.text("REPORT",                  PAGE_W / 2, 74, { align: "center" });

  // HR line in _MID_BLUE
  doc.setDrawColor(...MID_BLUE);
  doc.setLineWidth(1.2);
  doc.line(PAGE_W * 0.1, 80, PAGE_W * 0.9, 80);

  // "Incident: <bold incidentId>" in MID_BLUE (cover_sub style)
  doc.setFontSize(13);
  doc.setFont("helvetica", "normal");
  doc.setTextColor(...MID_BLUE);
  const label = "Incident: ";
  const lw = doc.getTextWidth(label);
  doc.setFont("helvetica", "bold");
  const iw = doc.getTextWidth(s(incidentId));
  const cx = PAGE_W / 2 - (lw + iw) / 2;
  doc.setFont("helvetica", "normal");
  doc.text(label, cx, 93);
  doc.setFont("helvetica", "bold");
  doc.text(s(incidentId), cx + lw, 93);

  // Generated date (cover_meta / grey)
  doc.setFont("helvetica", "normal");
  doc.setFontSize(10);
  doc.setTextColor(...C_GREY);
  doc.text(`Generated: ${s(narrative.generated_at)}`, PAGE_W / 2, 103, { align: "center" });

  // Confidential label (red)
  doc.setFont("helvetica", "bold");
  doc.setFontSize(9);
  doc.setTextColor(...C_RED);
  doc.text("! CONFIDENTIAL - For Authorized Personnel Only", PAGE_W / 2, 113, { align: "center" });

  // ── Content starts on page 2 ───────────────────────────────────────────────
  doc.addPage();
  y = MARGIN;

  // Executive Summary
  y = drawSectionHeading(doc, "Executive Summary", y);
  y = drawBody(doc, narrative.executive_summary, y);
  y += 3;

  // Incident Storyline  ← before MITRE, matching backend section order
  y = drawSectionHeading(doc, "Incident Storyline", y);
  for (const para of narrative.storyline.split("\n\n")) {
    if (para.trim()) y = drawBody(doc, para.trim(), y);
  }
  y += 3;

  // MITRE ATT&CK Chain
  if (y > PAGE_H - 60) { doc.addPage(); y = MARGIN; }
  y = drawSectionHeading(doc, "MITRE ATT&CK Chain", y);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(10);
  doc.setTextColor(...C_BODY);
  doc.text(
    `Overall confidence: ${Math.round(classification.overall_confidence * 100)}% - ` +
    `${classification.steps.length} technique(s) detected.`,
    MARGIN, y
  );
  y += 7;

  // Column widths from pdf_builder.py: [1.2,3,2.2,4.5,1.5,4.5] cm → scaled to 170 mm
  autoTable(doc, {
    startY: y,
    head: [["Step", "Tactic", "Technique", "Name", "Conf.", "Evidence Events"]],
    body: classification.steps.map((step) => [
      String(step.step_id),
      s(step.tactic),
      s(step.technique_id),
      s(step.technique_name),
      `${Math.round(step.confidence * 100)}%`,
      evtList(step.evidence_event_ids),
    ]),
    theme: "grid",
    styles: BASE_STYLES,
    headStyles: headStyles(DARK_BLUE),
    alternateRowStyles: { fillColor: C_ROW_ALT },
    columnStyles: {
      0: { cellWidth: 12, halign: "center" },
      1: { cellWidth: 30 },
      2: { cellWidth: 22 },
      3: { cellWidth: 45 },
      4: { cellWidth: 15, halign: "center" },
      5: { cellWidth: "auto" },
    },
    margin: { left: MARGIN, right: MARGIN },
  });
  y = tableY(doc) + 8;

  // Sigma Rule Matches (sub-section inside MITRE block, mid-blue header)
  if (classification.sigma_rule_matches.length > 0) {
    if (y > PAGE_H - 50) { doc.addPage(); y = MARGIN; }
    y = drawSectionHeading(doc, "Sigma Rule Matches", y);

    // Column widths: [4, 8, 5] cm → [40, 80, 50] mm
    autoTable(doc, {
      startY: y,
      head: [["Rule ID", "Title", "Matched Events"]],
      body: classification.sigma_rule_matches.map((r) => [
        s(r.rule_id),
        s(r.title),
        evtList(r.matched_event_ids),
      ]),
      theme: "grid",
      styles: BASE_STYLES,
      headStyles: headStyles(DARK_BLUE),
      alternateRowStyles: { fillColor: C_ROW_ALT },
      columnStyles: {
        0: { cellWidth: 40 },
        1: { cellWidth: 80 },
        2: { cellWidth: "auto" },
      },
      margin: { left: MARGIN, right: MARGIN },
    });
    y = tableY(doc) + 8;
  }

  // Containment Actions
  if (y > PAGE_H - 60) { doc.addPage(); y = MARGIN; }
  y = drawSectionHeading(doc, "Containment Actions", y);

  // Column widths: [2, 3.5, 2, 4, 2.5, 3] cm → [20, 35, 20, 40, 25, 30] mm
  autoTable(doc, {
    startY: y,
    head: [["ID", "Type", "Priority", "Target", "Status", "Approved By"]],
    body: (containment.actions ?? []).map((a) => [
      s(a.action_id),
      s(a.action_type),
      a.priority.toUpperCase(),
      s(a.target),
      s(a.status),
      a.status === "approved" ? "analyst" : "-",
    ]),
    theme: "grid",
    styles: BASE_STYLES,
    headStyles: headStyles(DARK_BLUE),
    alternateRowStyles: { fillColor: C_ROW_ALT },
    columnStyles: {
      0: { cellWidth: 18 },
      1: { cellWidth: 32 },
      2: { cellWidth: 26 },
      3: { cellWidth: 40 },
      4: { cellWidth: 25 },
      5: { cellWidth: "auto" },
    },
    didParseCell: (data) => {
      if (data.section === "body" && data.column.index === 2) {
        const color = priorityColor(data.cell.raw as string);
        data.cell.styles.fillColor = color;
        data.cell.styles.textColor = C_WHITE;
        data.cell.styles.fontStyle = "bold";
        data.cell.styles.halign = "center";
      }
    },
    margin: { left: MARGIN, right: MARGIN },
  });
  y = tableY(doc) + 8;

  // Recommendations
  if (y > PAGE_H - 50) { doc.addPage(); y = MARGIN; }
  y = drawSectionHeading(doc, "Recommendations", y);
  for (const r of narrative.recommendations) {
    y = drawBullet(doc, r, y);
  }
  y += 3;

  // Report Metadata (column widths: [5, 12] cm → [50, 120] mm)
  if (y > PAGE_H - 60) { doc.addPage(); y = MARGIN; }
  y = drawSectionHeading(doc, "Report Metadata", y);
  autoTable(doc, {
    startY: y,
    head: [["Field", "Value"]],
    body: [
      ["Incident ID",      s(incidentId)],
      ["Report Generated", s(narrative.generated_at)],
      ["Report Version",   "1.0"],
      ["Classification",   "CONFIDENTIAL"],
    ],
    theme: "grid",
    styles: BASE_STYLES,
    headStyles: headStyles(DARK_BLUE),
    alternateRowStyles: { fillColor: C_ROW_ALT },
    columnStyles: {
      0: { cellWidth: 50 },
      1: { cellWidth: "auto" },
    },
    margin: { left: MARGIN, right: MARGIN },
  });

  // ── Footer on every page ───────────────────────────────────────────────────
  const totalPages = doc.getNumberOfPages();
  for (let i = 1; i <= totalPages; i++) {
    doc.setPage(i);
    doc.setFont("helvetica", "italic");
    doc.setFontSize(8);
    doc.setTextColor(...C_GREY);
    if (i === 1) {
      doc.text("CONFIDENTIAL - Cyber Incident Manager", PAGE_W / 2, PAGE_H - 10, { align: "center" });
    } else {
      doc.text(
        `Cyber Incident Manager  |  Page ${i - 1} / ${totalPages - 1}`,
        PAGE_W / 2, PAGE_H - 10,
        { align: "center" }
      );
    }
  }

  return doc.output("blob");
}
