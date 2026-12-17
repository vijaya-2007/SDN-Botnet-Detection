"""PDF report generation using ReportLab."""
from io import BytesIO
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
)

# Color palette matching the dark UI
C_BG       = colors.HexColor("#131e35")
C_ACCENT   = colors.HexColor("#75d6c2")
C_NORMAL   = colors.HexColor("#27ae60")
C_BOTNET   = colors.HexColor("#e74c3c")
C_DDOS     = colors.HexColor("#e67e22")
C_SCAN     = colors.HexColor("#3498db")
C_HIGH     = colors.HexColor("#e74c3c")
C_MEDIUM   = colors.HexColor("#e67e22")
C_LOW      = colors.HexColor("#27ae60")
C_WHITE    = colors.HexColor("#e8edf8")
C_GREY     = colors.HexColor("#9eacc5")
C_DARK     = colors.HexColor("#0b1020")


LABEL_COLOR = {
    "Normal": C_NORMAL,
    "Botnet": C_BOTNET,
    "DDoS":   C_DDOS,
    "Scan":   C_SCAN,
}
RISK_COLOR = {"High": C_HIGH, "Medium": C_MEDIUM, "Low": C_LOW}


def _label_color(label):
    return LABEL_COLOR.get(label, C_WHITE)


def _risk_color(risk):
    return RISK_COLOR.get(risk, C_GREY)


def generate_single_pdf(result: dict) -> bytes:
    """Generate a PDF for one prediction result."""
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=2*cm, rightMargin=2*cm,
        topMargin=2*cm, bottomMargin=2*cm,
        title="SDN Botnet Detection Report"
    )
    styles = getSampleStyleSheet()
    story = []

    # ---- Header ----
    story.append(Paragraph(
        '<font color="#75d6c2"><b>🛡️ SDN Guard — Detection Report</b></font>',
        ParagraphStyle("h", fontSize=20, spaceAfter=4, textColor=C_ACCENT)
    ))
    story.append(Paragraph(
        f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
        ParagraphStyle("sub", fontSize=10, textColor=C_GREY, spaceAfter=14)
    ))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT))
    story.append(Spacer(1, 14))

    # ---- Classification Result ----
    lc = _label_color(result.get("label", ""))
    rc = _risk_color(result.get("risk", ""))
    summary_data = [
        ["Field", "Value"],
        ["Classification", result.get("label", "—")],
        ["Confidence",     f"{result.get('confidence', 0)}%"],
        ["Risk Level",     result.get("risk", "—")],
        ["Anomaly Flag",   "Yes" if result.get("anomaly") else "No"],
        ["Action",         result.get("action", "—")],
        ["Timestamp",      result.get("timestamp", "—")],
    ]
    ts = TableStyle([
        ("BACKGROUND",  (0, 0), (-1, 0),  C_BG),
        ("TEXTCOLOR",   (0, 0), (-1, 0),  C_ACCENT),
        ("FONTNAME",    (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",    (0, 0), (-1, -1), 11),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#0e1829"), colors.HexColor("#131e35")]),
        ("TEXTCOLOR",   (0, 1), (-1, -1), C_WHITE),
        ("TEXTCOLOR",   (1, 1), (1, 1),   lc),   # label value color
        ("TEXTCOLOR",   (1, 3), (1, 3),   rc),   # risk value color
        ("FONTNAME",    (1, 1), (1, 1),   "Helvetica-Bold"),
        ("FONTNAME",    (1, 3), (1, 3),   "Helvetica-Bold"),
        ("GRID",        (0, 0), (-1, -1), 0.5,   colors.HexColor("#263653")),
        ("ROUNDEDCORNERS", [6]),
        ("TOPPADDING",  (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING",(0,0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
    ])
    t = Table(summary_data, colWidths=[5*cm, 12*cm])
    t.setStyle(ts)
    story.append(Paragraph("<b>Classification Result</b>",
                           ParagraphStyle("sec", fontSize=13, textColor=C_ACCENT, spaceAfter=8)))
    story.append(t)
    story.append(Spacer(1, 16))

    # ---- Signal Hints ----
    hints = result.get("explanations", [])
    story.append(Paragraph("<b>Signal Hints</b>",
                           ParagraphStyle("sec2", fontSize=13, textColor=C_ACCENT, spaceAfter=8)))
    hint_text = " · ".join(hints) if hints else "No threshold exceeded."
    story.append(Paragraph(hint_text,
                           ParagraphStyle("hint", fontSize=11, textColor=C_WHITE, spaceAfter=12,
                                          leading=16)))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#263653")))
    story.append(Spacer(1, 10))

    # ---- Footer ----
    story.append(Paragraph(
        "Academic prototype · Synthetic demo data · No live network blocking",
        ParagraphStyle("foot", fontSize=9, textColor=C_GREY, alignment=1)
    ))

    doc.build(story)
    return buf.getvalue()


def generate_all_pdf(predictions: list) -> bytes:
    """Generate a PDF report for all predictions."""
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=1.5*cm, rightMargin=1.5*cm,
        topMargin=2*cm, bottomMargin=2*cm,
        title="SDN Botnet Detection — Full History Report"
    )
    story = []

    # Header
    story.append(Paragraph(
        '<font color="#75d6c2"><b>🛡️ SDN Guard — Full Detection History</b></font>',
        ParagraphStyle("h", fontSize=18, spaceAfter=4, textColor=C_ACCENT)
    ))
    story.append(Paragraph(
        f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}  |  Total Records: {len(predictions)}',
        ParagraphStyle("sub", fontSize=10, textColor=C_GREY, spaceAfter=12)
    ))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT))
    story.append(Spacer(1, 12))

    # Summary counts
    counts = {}
    for p in predictions:
        counts[p.get("label", "?")] = counts.get(p.get("label", "?"), 0) + 1

    count_data = [["Label", "Count", "Percentage"]]
    for label, cnt in sorted(counts.items()):
        pct = f"{cnt / len(predictions) * 100:.1f}%" if predictions else "0%"
        count_data.append([label, str(cnt), pct])

    ct = Table(count_data, colWidths=[5*cm, 4*cm, 4*cm])
    ct.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (-1, 0),  C_BG),
        ("TEXTCOLOR",    (0, 0), (-1, 0),  C_ACCENT),
        ("FONTNAME",     (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, -1), 10),
        ("ROWBACKGROUNDS",(0,1), (-1, -1), [colors.HexColor("#0e1829"), colors.HexColor("#131e35")]),
        ("TEXTCOLOR",    (0, 1), (-1, -1), C_WHITE),
        ("GRID",         (0, 0), (-1, -1), 0.5, colors.HexColor("#263653")),
        ("TOPPADDING",   (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 7),
        ("LEFTPADDING",  (0, 0), (-1, -1), 10),
    ]))
    story.append(Paragraph("<b>Summary</b>",
                           ParagraphStyle("sec", fontSize=13, textColor=C_ACCENT, spaceAfter=8)))
    story.append(ct)
    story.append(Spacer(1, 16))

    # Full table
    story.append(Paragraph("<b>All Predictions</b>",
                           ParagraphStyle("sec2", fontSize=13, textColor=C_ACCENT, spaceAfter=8)))

    headers = ["#", "Timestamp", "Label", "Confidence", "Risk", "Anomaly", "Protocol"]
    rows = [headers]
    for i, p in enumerate(predictions, 1):
        rows.append([
            str(i),
            p.get("timestamp", "")[:16],
            p.get("label", ""),
            f"{p.get('confidence', 0)}%",
            p.get("risk", ""),
            "Yes" if p.get("anomaly") else "No",
            p.get("protocol") or "—",
        ])

    dt = Table(rows, colWidths=[1*cm, 4.2*cm, 2.5*cm, 2.5*cm, 2*cm, 2*cm, 2.3*cm])
    dt.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (-1, 0),  C_BG),
        ("TEXTCOLOR",    (0, 0), (-1, 0),  C_ACCENT),
        ("FONTNAME",     (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS",(0,1), (-1, -1), [colors.HexColor("#0e1829"), colors.HexColor("#131e35")]),
        ("TEXTCOLOR",    (0, 1), (-1, -1), C_WHITE),
        ("GRID",         (0, 0), (-1, -1), 0.4, colors.HexColor("#263653")),
        ("TOPPADDING",   (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 5),
        ("LEFTPADDING",  (0, 0), (-1, -1), 6),
    ]))
    story.append(dt)
    story.append(Spacer(1, 16))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#263653")))
    story.append(Spacer(1, 8))
    story.append(Paragraph(
        "Academic prototype · Synthetic demo data · No live network blocking",
        ParagraphStyle("foot", fontSize=8, textColor=C_GREY, alignment=1)
    ))

    doc.build(story)
    return buf.getvalue()
