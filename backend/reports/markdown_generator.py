"""Executive & Technical Markdown report generator for IPsec VPN security assessments."""

from __future__ import annotations

from backend.schemas import AnalysisTelemetry, AnalyzeResponse


def generate_markdown_report(
    analysis: AnalyzeResponse,
    telemetry: AnalysisTelemetry,
    report_type: str = "executive",
) -> str:
    p = analysis.protocol_identification
    s = analysis.security_assessment
    is_tech = report_type.lower() == "technical"

    lines: list[str] = [
        f"# IPsec VPN Security Assessment — {'Technical' if is_tech else 'Executive'} Report",
        "",
        f"- **Analysis ID:** `{analysis.analysis_id}`",
        f"- **Trace Source:** `{telemetry.source_name}`",
        f"- **Generated At:** `{telemetry.analyzed_at}`",
        f"- **Overall Security Score:** **{s.security_score} / 100**",
        f"- **Risk Score & Level:** **{s.risk_score} / 100 ({s.risk_level})**",
        f"- **AI Prediction Confidence:** **{p.ai_confidence * 100:.1f}%**",
        "",
        "## 1. Executive Summary & VPN Posture",
        "",
        f"- **IPsec Detected:** {'Yes' if p.ipsec_detected else 'No'} (`{', '.join(p.protocols)}`)",
        f"- **IKE Version & Mode:** `{p.ike_version}` / `{p.mode}` (`{p.ip_version}`)",
        f"- **Negotiated Cipher & Integrity:** `{p.encryption_algorithm}` + `{p.auth_algorithm}`",
        f"- **Key Exchange & PFS:** `{p.key_exchange}` | PFS: `{'Enabled' if p.pfs_enabled else 'Disabled'}`",
        "",
        "### Business & Privacy Impact",
    ]

    high_exp = [t for t in analysis.traffic_classification if t.metadata_exposure == "High"]
    if s.risk_level in ("Critical", "High"):
        lines.append(
            f"> **CRITICAL/HIGH EXPOSURE:** The analyzed IPsec tunnel scored **{s.security_score}/100** "
            f"({s.risk_level} risk). Immediate cryptographic or anti-replay remediation is required to "
            "prevent session hijacking, packet replay, or offline key recovery."
        )
    elif s.risk_level == "Medium":
        lines.append(
            f"> **MODERATE EXPOSURE:** The tunnel achieved **{s.security_score}/100** (Medium risk). "
            "Core encryption is functional, though hardening gaps remain against NIST SP 800-77."
        )
    else:
        lines.append(
            f"> **STRONG POSTURE:** The IPsec configuration achieved **{s.security_score}/100** (Low risk), "
            "aligning closely with NIST SP 800-77 Rev.1, RFC 8221, and RFC 9395."
        )

    if high_exp:
        cls_names = ", ".join(f"{t.traffic_type} ({t.percentage:.1f}%)" for t in high_exp)
        lines.append(
            f"- **Metadata Fingerprinting Exposure:** High-periodicity encrypted traffic ({cls_names}) "
            "can leak application usage patterns unless Traffic Flow Confidentiality (TFC) padding is enabled."
        )
    if telemetry.cleartext_ike_ids:
        lines.append(
            f"- **Cleartext IKE Identity Leakage:** Exposed IDs `{', '.join(telemetry.cleartext_ike_ids)}`."
        )

    lines.extend(["", "## 2. Encrypted Inner Traffic Classification", ""])
    lines.append("| Traffic Class | Traffic Share | AI Confidence | Metadata Exposure |")
    lines.append("|---|---:|---:|---|")
    for item in analysis.traffic_classification:
        lines.append(
            f"| {item.traffic_type} | {item.percentage:.2f}% | {item.confidence * 100:.1f}% | {item.metadata_exposure} |"
        )

    if is_tech:
        lines.extend(
            [
                "",
                "## 3. Packet & Security Association (SA) Telemetry",
                "",
                f"- **Total Packets:** {telemetry.total_packets} ({telemetry.total_bytes:,} bytes over {telemetry.duration_sec:.2f}s)",
                f"- **Breakdown:** ESP={telemetry.esp_packets}, IKE={telemetry.ike_packets}, AH={telemetry.ah_packets}, Baseline={telemetry.baseline_packets}",
                f"- **Network Layer:** IPv4={telemetry.ipv4_packets}, IPv6={telemetry.ipv6_packets}",
                "",
                "| SPI | Protocol | Packets | Lifetime (s) | Replay Protection | Duplicate Seq | Out-of-Window |",
                "|---|---|---:|---:|---|---:|---:|",
            ]
        )
        for sa in p.sa_details:
            lines.append(
                f"| `{sa.spi}` | {sa.protocol or 'ESP'} | {sa.packet_count or 0} | "
                f"{sa.key_lifetime_sec or 'N/A'} | {'PASS' if sa.replay_protection else 'FAIL'} | "
                f"{sa.duplicate_seq_count or 0} | {sa.out_of_window_count or 0} |"
            )

    lines.extend(["", f"## {'4' if is_tech else '3'}. NIST SP 800-77 / RFC 8221 / RFC 9395 Compliance", ""])
    lines.append("| Security Check | Status | Details | Standard |")
    lines.append("|---|---|---|---|")
    for chk in s.compliance_checks:
        lines.append(f"| {chk.check} | **{chk.status}** | {chk.details} | {chk.reference or '-'} |")

    lines.extend(["", f"## {'5' if is_tech else '4'}. Threat Matrix & Remediation Roadmap", ""])
    lines.append("| Threat | Category | Likelihood | Impact | Risk | Mitigation |")
    lines.append("|---|---|---|---|---|---|")
    for th in s.threat_matrix:
        lines.append(
            f"| {th.threat} | {th.category or '-'} | {th.likelihood} | {th.impact} | "
            f"**{th.risk_level or th.impact}** | {th.mitigation} |"
        )

    if is_tech:
        lines.extend(
            [
                "",
                "## 6. Recommended Hardened strongSwan Configuration (`swanctl.conf`)",
                "",
                "```ini",
                telemetry.remediation_config,
                "```",
            ]
        )

    return "\n".join(lines) + "\n"
