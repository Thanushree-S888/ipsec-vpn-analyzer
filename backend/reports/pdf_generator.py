"""Executive & Technical PDF report generator built with ReportLab."""

from __future__ import annotations

from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.schemas import AnalysisTelemetry, AnalyzeResponse


COLOR_BG_DARK = colors.HexColor("#0f172a")
COLOR_ACCENT = colors.HexColor("#0891b2")
COLOR_PASS = colors.HexColor("#059669")
COLOR_WARN = colors.HexColor("#d97706")
COLOR_FAIL = colors.HexColor("#dc2626")
COLOR_BORDER = colors.HexColor("#cbd5e1")
COLOR_ROW_ALT = colors.HexColor("#f8fafc")


def _status_color(status_or_risk: str) -> colors.Color:
    s = status_or_risk.upper()
    if s in ("PASS", "LOW"):
        return COLOR_PASS
    if s in ("WARN", "MEDIUM"):
        return COLOR_WARN
    return COLOR_FAIL


def _build_score_banner(score: int, risk_score: int, risk_level: str, ai_conf: float) -> Drawing:
    drawing = Drawing(468, 66)
    drawing.add(Rect(0, 0, 468, 64, fillColor=COLOR_BG_DARK, strokeColor=COLOR_ACCENT, strokeWidth=1.2, rx=6, ry=6))
    drawing.add(String(16, 42, f"SECURITY SCORE: {score}/100", fontName="Helvetica-Bold", fontSize=14, fillColor=colors.white))
    drawing.add(
        String(
            16,
            20,
            f"Risk Score: {risk_score}/100 ({risk_level})   |   AI Confidence: {ai_conf * 100:.1f}%",
            fontName="Helvetica",
            fontSize=10,
            fillColor=colors.HexColor("#cbd5e1"),
        )
    )
    # Horizontal progress bar on right
    bar_x, bar_y, bar_w, bar_h = 280, 26, 170, 14
    drawing.add(Rect(bar_x, bar_y, bar_w, bar_h, fillColor=colors.HexColor("#1e293b"), strokeWidth=0, rx=4, ry=4))
    fill_w = max(4, (score / 100.0) * bar_w)
    drawing.add(Rect(bar_x, bar_y, fill_w, bar_h, fillColor=_status_color(risk_level), strokeWidth=0, rx=4, ry=4))
    return drawing


def _styled_table(data: list[list[object]], col_widths: list[float]) -> Table:
    tbl = Table(data, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), COLOR_BG_DARK),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                ("ALIGN", (0, 0), (-1, 0), "LEFT"),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, COLOR_ROW_ALT]),
                ("GRID", (0, 0), (-1, -1), 0.4, COLOR_BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return tbl


def generate_pdf_report(
    analysis: AnalyzeResponse,
    telemetry: AnalysisTelemetry,
    report_type: str = "executive",
) -> bytes:
    """Render styled Executive or Technical IPsec Assessment PDF bytes."""
    buf = BytesIO()
    is_tech = report_type.lower() == "technical"
    title_label = (
        "IPsec VPN Technical Security Audit Report"
        if is_tech
        else "IPsec VPN Executive Security Posture Report"
    )

    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=title_label,
    )

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1Custom", parent=styles["Heading1"], fontSize=17, textColor=COLOR_BG_DARK, spaceAfter=6)
    h2 = ParagraphStyle("H2Custom", parent=styles["Heading2"], fontSize=12.5, textColor=COLOR_ACCENT, spaceBefore=12, spaceAfter=6)
    body = ParagraphStyle("BodyCustom", parent=styles["BodyText"], fontSize=9.2, leading=13, textColor=colors.HexColor("#1e293b"))
    cell_style = ParagraphStyle("CellCustom", parent=styles["BodyText"], fontSize=8.0, leading=10.5, textColor=colors.HexColor("#1e293b"))
    code_style = ParagraphStyle("CodeCustom", fontName="Courier", fontSize=7.5, leading=10, backColor=colors.HexColor("#f1f5f9"), textColor=COLOR_BG_DARK)

    p = analysis.protocol_identification
    s = analysis.security_assessment

    elements: list[object] = [
        Paragraph(title_label, h1),
        Paragraph(
            f"<b>Analysis ID:</b> {escape(analysis.analysis_id)} &nbsp;|&nbsp; "
            f"<b>Source:</b> {escape(telemetry.source_name)} &nbsp;|&nbsp; "
            f"<b>Generated:</b> {escape(telemetry.analyzed_at)}",
            body,
        ),
        Spacer(1, 10),
        _build_score_banner(s.security_score, s.risk_score, s.risk_level, p.ai_confidence),
        Spacer(1, 10),
        Paragraph("1. Cryptographic & Protocol Posture Summary", h2),
    ]

    summary_rows: list[list[object]] = [
        ["Attribute", "Observed Value", "Attribute", "Observed Value"],
        [
            Paragraph("<b>IPsec Detected</b>", cell_style),
            Paragraph("Yes" if p.ipsec_detected else "No", cell_style),
            Paragraph("<b>Protocols</b>", cell_style),
            Paragraph(escape(", ".join(p.protocols)), cell_style),
        ],
        [
            Paragraph("<b>IKE Version</b>", cell_style),
            Paragraph(escape(p.ike_version), cell_style),
            Paragraph("<b>Operating Mode</b>", cell_style),
            Paragraph(f"{escape(p.mode)} ({escape(p.ip_version)})", cell_style),
        ],
        [
            Paragraph("<b>Encryption</b>", cell_style),
            Paragraph(escape(p.encryption_algorithm), cell_style),
            Paragraph("<b>Authentication</b>", cell_style),
            Paragraph(escape(p.auth_algorithm), cell_style),
        ],
        [
            Paragraph("<b>Key Exchange</b>", cell_style),
            Paragraph(escape(p.key_exchange), cell_style),
            Paragraph("<b>PFS Status</b>", cell_style),
            Paragraph("Enabled" if p.pfs_enabled else "Disabled", cell_style),
        ],
    ]
    elements.append(_styled_table(summary_rows, [95, 139, 95, 139]))

    # Executive impact callout
    elements.append(Spacer(1, 8))
    if s.risk_level in ("Critical", "High"):
        impact_msg = (
            f"<b>Executive Risk Advisory:</b> This VPN configuration presents <b>{escape(s.risk_level)}</b> risk "
            f"(Score: {s.security_score}/100). Immediate remediation is advised to eliminate weak cipher suites, "
            "deprecated IKEv1/DH parameters, or active replay protection gaps."
        )
    elif s.risk_level == "Medium":
        impact_msg = (
            f"<b>Executive Risk Advisory:</b> Moderate posture (Score: {s.security_score}/100). "
            "Core confidentiality is present, but hardening is recommended to satisfy NIST SP 800-77 Rev.1."
        )
    else:
        impact_msg = (
            f"<b>Executive Risk Advisory:</b> Strong cryptographic posture (Score: {s.security_score}/100). "
            "Observed IPsec parameters meet NIST SP 800-77 / RFC 8221 / RFC 9395 best practices."
        )
    elements.append(Paragraph(impact_msg, body))

    # Traffic classification table
    elements.append(Paragraph("2. AI Encrypted Inner Traffic Analysis", h2))
    t_rows: list[list[object]] = [["Predicted Traffic Type", "Share (%)", "AI Confidence", "Metadata Exposure"]]
    for item in analysis.traffic_classification:
        t_rows.append([
            Paragraph(escape(item.traffic_type), cell_style),
            Paragraph(f"{item.percentage:.2f}%", cell_style),
            Paragraph(f"{item.confidence * 100:.1f}%", cell_style),
            Paragraph(f"<b>{escape(item.metadata_exposure)}</b>", cell_style),
        ])
    elements.append(_styled_table(t_rows, [160, 90, 108, 110]))

    if is_tech:
        elements.append(Paragraph("3. Security Association (SA) & Packet Telemetry", h2))
        elements.append(
            Paragraph(
                f"Total Packets: <b>{telemetry.total_packets}</b> ({telemetry.total_bytes:,} bytes over {telemetry.duration_sec:.2f}s) | "
                f"ESP: {telemetry.esp_packets} | IKE: {telemetry.ike_packets} | AH: {telemetry.ah_packets} | "
                f"IPv4: {telemetry.ipv4_packets} | IPv6: {telemetry.ipv6_packets}",
                body,
            )
        )
        elements.append(Spacer(1, 6))
        if p.sa_details:
            sa_rows: list[list[object]] = [["SPI", "Proto", "Packets", "Lifetime (s)", "Anti-Replay", "Dup / OOW"]]
            for sa in p.sa_details:
                sa_rows.append([
                    Paragraph(escape(sa.spi), cell_style),
                    Paragraph(escape(sa.protocol or "ESP"), cell_style),
                    Paragraph(str(sa.packet_count or 0), cell_style),
                    Paragraph(str(sa.key_lifetime_sec or "N/A"), cell_style),
                    Paragraph("PASS" if sa.replay_protection else "<b>FAIL</b>", cell_style),
                    Paragraph(f"{sa.duplicate_seq_count or 0} / {sa.out_of_window_count or 0}", cell_style),
                ])
            elements.append(_styled_table(sa_rows, [92, 68, 65, 80, 82, 81]))

    sec_num = "4" if is_tech else "3"
    elements.append(Paragraph(f"{sec_num}. NIST SP 800-77 / RFC 8221 / RFC 9395 Compliance Checks", h2))
    c_rows: list[list[object]] = [["Check", "Status", "Assessment Details"]]
    for chk in s.compliance_checks:
        c_rows.append([
            Paragraph(f"<b>{escape(chk.check)}</b>", cell_style),
            Paragraph(f"<b>{escape(chk.status)}</b>", cell_style),
            Paragraph(escape(chk.details), cell_style),
        ])
    elements.append(_styled_table(c_rows, [130, 56, 282]))

    th_num = "5" if is_tech else "4"
    elements.append(Paragraph(f"{th_num}. Threat Matrix & Remediation Controls", h2))
    th_rows: list[list[object]] = [["Threat", "Likelihood", "Impact", "Recommended Mitigation"]]
    for th in s.threat_matrix:
        th_rows.append([
            Paragraph(f"<b>{escape(th.threat)}</b>", cell_style),
            Paragraph(escape(th.likelihood), cell_style),
            Paragraph(escape(th.impact), cell_style),
            Paragraph(escape(th.mitigation), cell_style),
        ])
    elements.append(_styled_table(th_rows, [130, 62, 58, 218]))

    if is_tech:
        elements.append(Paragraph("6. Hardened strongSwan Configuration (swanctl.conf)", h2))
        elements.append(Preformatted(telemetry.remediation_config, code_style))

    doc.build(elements)
    return buf.getvalue()
