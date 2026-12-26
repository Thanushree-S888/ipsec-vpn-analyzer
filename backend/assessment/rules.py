"""Compliance rules and threat knowledge base mapped to NIST SP 800-77, RFC 8221, and RFC 9395."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


Severity = Literal["Low", "Medium", "High", "Critical"]


@dataclass
class AssessmentFinding:
    check: str
    status: Literal["PASS", "WARN", "FAIL"]
    details: str
    reference: str
    penalty: int = 0
    threat_entry: dict[str, str] | None = None


def _risk_from_matrix(likelihood: Severity, impact: Severity) -> Severity:
    order = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
    score = order[likelihood] * order[impact]
    if score >= 12:
        return "Critical"
    if score >= 6:
        return "High"
    if score >= 3:
        return "Medium"
    return "Low"


def evaluate_encryption_cipher(encr: str) -> AssessmentFinding:
    u = encr.upper()
    if any(w in u for w in ("NULL", "DES-CBC", "3DES", "RC4", "BLOWFISH")):
        return AssessmentFinding(
            check="Strong Cipher Suite",
            status="FAIL",
            details=f"Legacy/broken cipher '{encr}' detected. Vulnerable to Sweet32 (64-bit block collision) or brute-force.",
            reference="RFC 8221 §5 / NIST SP 800-77 Rev.1",
            penalty=25,
            threat_entry={
                "threat": f"Deprecated Cipher Exploitation ({encr})",
                "category": "Cryptographic Weakness",
                "likelihood": "High",
                "impact": "Critical",
                "risk_level": _risk_from_matrix("High", "Critical"),
                "mitigation": "Migrate Child SA and IKE proposals to AEAD AES-256-GCM (esp_proposals = aes256gcm16-ecp256).",
            },
        )
    if "AES-256-GCM" in u or "CHACHA20" in u:
        return AssessmentFinding(
            check="Strong Cipher Suite",
            status="PASS",
            details=f"Authenticated encryption '{encr}' provides 256-bit confidentiality and built-in integrity.",
            reference="RFC 8221 §5 / RFC 9395",
            penalty=0,
        )
    if "AES-128-GCM" in u or "AES-GCM" in u:
        return AssessmentFinding(
            check="Strong Cipher Suite",
            status="PASS",
            details=f"AEAD cipher '{encr}' is compliant with RFC 8221; AES-256-GCM recommended for long-term CNSA resilience.",
            reference="RFC 8221 §5",
            penalty=2,
        )
    if "CBC" in u:
        return AssessmentFinding(
            check="Strong Cipher Suite",
            status="WARN",
            details=f"Non-AEAD CBC mode '{encr}' observed. RFC 8221 prefers AES-GCM over CBC+HMAC to prevent padding/oracle pitfalls.",
            reference="RFC 8221 §5",
            penalty=7,
            threat_entry={
                "threat": f"Legacy Non-AEAD Block Cipher ({encr})",
                "category": "Cryptographic Hardening",
                "likelihood": "Low",
                "impact": "Medium",
                "risk_level": _risk_from_matrix("Low", "Medium"),
                "mitigation": "Transition from AES-CBC to AEAD AES-256-GCM (`aes256gcm16`) for hardware-accelerated authenticated encryption.",
            },
        )
    return AssessmentFinding(
        check="Strong Cipher Suite",
        status="WARN",
        details=f"Cipher '{encr}' could not be verified as AEAD; verify gateway policy.",
        reference="NIST SP 800-77 Rev.1",
        penalty=10,
    )


def evaluate_auth_algorithm(auth: str, encr: str) -> AssessmentFinding:
    u = auth.upper()
    if "MD5" in u:
        return AssessmentFinding(
            check="Integrity & Authentication Algorithm",
            status="FAIL",
            details=f"Broken integrity transform '{auth}' (MD5) detected.",
            reference="RFC 8221 §6",
            penalty=18,
            threat_entry={
                "threat": f"Weak HMAC Integrity ({auth})",
                "category": "Integrity / Tampering",
                "likelihood": "Medium",
                "impact": "High",
                "risk_level": _risk_from_matrix("Medium", "High"),
                "mitigation": "Remove MD5/SHA1 transforms; enforce AEAD (`aes256gcm16`) or `HMAC-SHA256` / `HMAC-SHA384`.",
            },
        )
    if "SHA1" in u or "SHA-1" in u:
        return AssessmentFinding(
            check="Integrity & Authentication Algorithm",
            status="WARN",
            details=f"Deprecated integrity algorithm '{auth}' (SHA-1) detected; migrate to SHA-256+ or AEAD.",
            reference="RFC 8221 §6",
            penalty=10,
            threat_entry={
                "threat": f"Deprecated SHA-1 Integrity ({auth})",
                "category": "Cryptographic Weakness",
                "likelihood": "Low",
                "impact": "High",
                "risk_level": _risk_from_matrix("Low", "High"),
                "mitigation": "Replace `sha1` with `sha256`/`sha384` or switch to `aes256gcm16` AEAD.",
            },
        )
    if "AEAD" in u or "GCM" in encr.upper() or "SHA256" in u or "SHA384" in u or "SHA512" in u:
        return AssessmentFinding(
            check="Integrity & Authentication Algorithm",
            status="PASS",
            details=f"Strong packet integrity verification active ({auth}).",
            reference="RFC 8221 §6",
            penalty=0,
        )
    return AssessmentFinding(
        check="Integrity & Authentication Algorithm",
        status="WARN",
        details=f"Integrity algorithm '{auth}' requires manual verification against SHA-256/AEAD baseline.",
        reference="NIST SP 800-77 Rev.1",
        penalty=6,
    )


def evaluate_ike_version(ike_version: str) -> AssessmentFinding:
    u = ike_version.upper()
    if "IKEV1" in u:
        return AssessmentFinding(
            check="IKE Protocol Compliance",
            status="FAIL",
            details="Deprecated IKEv1 detected. RFC 9395 formally deprecates IKEv1 due to Aggressive Mode PSK offline cracking and DoS weaknesses.",
            reference="RFC 9395 / NIST SP 800-77 Rev.1",
            penalty=22,
            threat_entry={
                "threat": "Deprecated IKEv1 Negotiation & Offline PSK Brute-Force",
                "category": "Protocol Vulnerability",
                "likelihood": "High",
                "impact": "High",
                "risk_level": _risk_from_matrix("High", "High"),
                "mitigation": "Upgrade gateways to `version = 2` (IKEv2 RFC 7296) and disable IKEv1 listeners.",
            },
        )
    if "IKEV2" in u:
        return AssessmentFinding(
            check="IKE Protocol Compliance",
            status="PASS",
            details="IKEv2 (RFC 7296) active with anti-DoS cookie support and structured SA negotiation.",
            reference="RFC 9395 / RFC 7296",
            penalty=0,
        )
    return AssessmentFinding(
        check="IKE Protocol Compliance",
        status="WARN",
        details=f"IKE handshake state '{ike_version}' not directly observed in trace (mid-session ESP capture).",
        reference="NIST SP 800-77 Rev.1",
        penalty=5,
    )


def evaluate_dh_group(key_exchange: str) -> AssessmentFinding:
    u = key_exchange.upper()
    if any(g in u for g in ("GROUP 1 ", "GROUP 2 ", "MODP-768", "MODP-1024")):
        return AssessmentFinding(
            check="Key Exchange / Diffie-Hellman Group",
            status="FAIL",
            details=f"Weak Diffie-Hellman group '{key_exchange}' (<2048-bit MODP) is vulnerable to Logjam/precomputation attacks.",
            reference="RFC 8247 §2.4 / NIST SP 800-77 Rev.1",
            penalty=18,
            threat_entry={
                "threat": f"Weak Key Exchange Discrete-Log Attack ({key_exchange})",
                "category": "Key Exchange Weakness",
                "likelihood": "High",
                "impact": "Critical",
                "risk_level": _risk_from_matrix("High", "Critical"),
                "mitigation": "Enforce ECDH Group 19 (`ecp256`) or Group 20 (`ecp384`), minimum Group 14 (`modp2048`).",
            },
        )
    if "GROUP 5" in u or "MODP-1536" in u:
        return AssessmentFinding(
            check="Key Exchange / Diffie-Hellman Group",
            status="WARN",
            details=f"DH Group 5 (1536-bit) provides <112-bit equivalent security and is deprecated.",
            reference="RFC 8247 §2.4",
            penalty=10,
            threat_entry={
                "threat": "Sub-2048-bit Diffie-Hellman Group (Group 5)",
                "category": "Key Exchange Weakness",
                "likelihood": "Medium",
                "impact": "High",
                "risk_level": _risk_from_matrix("Medium", "High"),
                "mitigation": "Upgrade `proposals` and `esp_proposals` DH group to `ecp256` (Group 19) or `modp2048` (Group 14).",
            },
        )
    if any(g in u for g in ("GROUP 14", "GROUP 15", "GROUP 16", "GROUP 19", "GROUP 20", "GROUP 21")):
        return AssessmentFinding(
            check="Key Exchange / Diffie-Hellman Group",
            status="PASS",
            details=f"Strong key exchange group '{key_exchange}' meets NIST/RFC 8247 recommendations.",
            reference="RFC 8247 / NIST SP 800-77 Rev.1",
            penalty=0,
        )
    return AssessmentFinding(
        check="Key Exchange / Diffie-Hellman Group",
        status="WARN",
        details=f"Key exchange group '{key_exchange}' could not be parsed from ESP-only traffic.",
        reference="NIST SP 800-77 Rev.1",
        penalty=4,
    )


def evaluate_pfs(pfs_enabled: bool, ike_observed: bool) -> AssessmentFinding:
    if pfs_enabled:
        return AssessmentFinding(
            check="Perfect Forward Secrecy (PFS)",
            status="PASS",
            details="Child SA key negotiation includes independent Diffie-Hellman exchange (PFS enabled).",
            reference="NIST SP 800-77 Rev.1 §4.3",
            penalty=0,
        )
    penalty = 14 if ike_observed else 8
    return AssessmentFinding(
        check="Perfect Forward Secrecy (PFS)",
        status="FAIL" if ike_observed else "WARN",
        details=(
            "PFS is disabled in Child SA proposals; compromise of long-term IKE keys exposes past session keys."
            if ike_observed
            else "PFS could not be confirmed (no Child SA DH transform observed)."
        ),
        reference="NIST SP 800-77 Rev.1 §4.3",
        penalty=penalty,
        threat_entry={
            "threat": "Missing Perfect Forward Secrecy (Retroactive Decryption Risk)",
            "category": "Session Key Exposure",
            "likelihood": "Medium",
            "impact": "High",
            "risk_level": _risk_from_matrix("Medium", "High"),
            "mitigation": "Append DH group to `esp_proposals` (e.g., `aes256gcm16-ecp256`) so every rekey rotates DH shared secrets.",
        },
    )


def evaluate_replay_protection(
    dup_count: int,
    oow_count: int,
    zero_seq: bool,
    has_sa: bool,
) -> AssessmentFinding:
    if not has_sa:
        return AssessmentFinding(
            check="ESP Anti-Replay Protection",
            status="WARN",
            details="No ESP/AH Security Associations observed to verify sequence monotonicity.",
            reference="RFC 4303 §3.4.3",
            penalty=4,
        )
    if zero_seq:
        return AssessmentFinding(
            check="ESP Anti-Replay Protection",
            status="FAIL",
            details="ESP Sequence Number frozen at 0 across packets, indicating anti-replay window is disabled.",
            reference="RFC 4303 §3.4.3 / NIST SP 800-77",
            penalty=18,
            threat_entry={
                "threat": "Disabled Anti-Replay Window (Packet Injection / Replay)",
                "category": "Replay Attack",
                "likelihood": "High",
                "impact": "High",
                "risk_level": _risk_from_matrix("High", "High"),
                "mitigation": "Enable anti-replay sliding window (`replay_window = 64` or `128`) and ESN in Child SA configuration.",
            },
        )
    if dup_count > 0 or oow_count > 0:
        return AssessmentFinding(
            check="ESP Anti-Replay Protection",
            status="FAIL",
            details=(
                f"Active replay/ordering anomaly detected: {dup_count} duplicate ESP sequence number(s) "
                f"and {oow_count} out-of-window backward jump(s)."
            ),
            reference="RFC 4303 §3.4.3",
            penalty=30,
            threat_entry={
                "threat": "Active ESP Packet Replay / Sequence Window Violation",
                "category": "Replay Attack",
                "likelihood": "Critical",
                "impact": "High",
                "risk_level": _risk_from_matrix("Critical", "High"),
                "mitigation": "Investigate path injection/MITM source immediately, enforce `replay_window = 64`, and trigger immediate SA rekey.",
            },
        )
    return AssessmentFinding(
        check="ESP Anti-Replay Protection",
        status="PASS",
        details="ESP sequence numbers advance monotonically with zero duplicate or out-of-window packets.",
        reference="RFC 4303 §3.4.3",
        penalty=0,
    )


def evaluate_sa_lifetimes(lifetimes: list[int], rekey_observed: bool) -> AssessmentFinding:
    if not lifetimes:
        return AssessmentFinding(
            check="SA Key Lifetime & Rekeying",
            status="WARN",
            details="SA key lifetimes were not explicitly signaled in capture.",
            reference="NIST SP 800-77 Rev.1 §4.3",
            penalty=3,
        )
    max_life = max(lifetimes)
    if max_life > 28800:
        return AssessmentFinding(
            check="SA Key Lifetime & Rekeying",
            status="WARN",
            details=f"Child SA lifetime ({max_life}s) exceeds NIST recommended <= 8h (28800s) rotation window.",
            reference="NIST SP 800-77 Rev.1",
            penalty=6,
            threat_entry={
                "threat": f"Excessive SA Key Lifetime ({max_life}s)",
                "category": "Key Management",
                "likelihood": "Low",
                "impact": "Medium",
                "risk_level": _risk_from_matrix("Low", "Medium"),
                "mitigation": "Reduce Child SA `rekey_time = 3600s` and IKE `rekey_time = 28800s` in `swanctl.conf`.",
            },
        )
    extra = " Rekey exchange observed." if rekey_observed else ""
    return AssessmentFinding(
        check="SA Key Lifetime & Rekeying",
        status="PASS",
        details=f"Child SA lifetime ({max_life}s) is within NIST SP 800-77 guidelines.{extra}",
        reference="NIST SP 800-77 Rev.1",
        penalty=0,
    )


def evaluate_mode_and_metadata(
    mode: str,
    cleartext_ids: list[str],
    high_exposure_classes: list[str],
) -> list[AssessmentFinding]:
    findings: list[AssessmentFinding] = []

    if mode == "Transport":
        findings.append(
            AssessmentFinding(
                check="Encapsulation Mode Hygiene",
                status="WARN",
                details="Transport mode exposes original outer IP source/destination headers; suitable only for host-to-host links, not gateway VPNs.",
                reference="NIST SP 800-77 Rev.1 §3.2",
                penalty=4,
                threat_entry={
                    "threat": "Transport Mode Endpoint Topology Exposure",
                    "category": "Metadata Exposure",
                    "likelihood": "Medium",
                    "impact": "Medium",
                    "risk_level": _risk_from_matrix("Medium", "Medium"),
                    "mitigation": "Use `mode = tunnel` for site-to-site gateway deployments so internal IP endpoints remain concealed.",
                },
            )
        )
    elif mode == "Tunnel":
        findings.append(
            AssessmentFinding(
                check="Encapsulation Mode Hygiene",
                status="PASS",
                details="Tunnel mode encapsulates full inner IP headers, hiding internal subnet topology.",
                reference="NIST SP 800-77 Rev.1 §3.2",
                penalty=0,
            )
        )

    if cleartext_ids:
        findings.append(
            AssessmentFinding(
                check="IKE Identity Privacy",
                status="FAIL",
                details=f"Cleartext IKE identity payload(s) leaked during handshake: {', '.join(cleartext_ids[:4])}.",
                reference="RFC 7296 §3.5 / RFC 2409",
                penalty=8,
                threat_entry={
                    "threat": "Cleartext IKE Peer Identity Leakage",
                    "category": "Metadata Exposure",
                    "likelihood": "High",
                    "impact": "Medium",
                    "risk_level": _risk_from_matrix("High", "Medium"),
                    "mitigation": "Avoid IKEv1 Aggressive Mode; use IKEv2 encrypted IKE_AUTH identities or opaque gateway IP IDs.",
                },
            )
        )
    else:
        findings.append(
            AssessmentFinding(
                check="IKE Identity Privacy",
                status="PASS",
                details="No cleartext IKE peer identity strings exposed prior to encrypted channel setup.",
                reference="RFC 7296 §3.5",
                penalty=0,
            )
        )

    if high_exposure_classes:
        findings.append(
            AssessmentFinding(
                check="Traffic Pattern Fingerprinting Risk",
                status="WARN",
                details=f"High-periodicity traffic ({', '.join(high_exposure_classes)}) remains fingerprintable via packet-size and IAT side channels.",
                reference="RFC 4303 §2.7 (TFC Padding)",
                penalty=5,
                threat_entry={
                    "threat": "Encrypted Traffic Side-Channel Fingerprinting",
                    "category": "Metadata Exposure",
                    "likelihood": "Medium",
                    "impact": "Medium",
                    "risk_level": _risk_from_matrix("Medium", "Medium"),
                    "mitigation": "Enable Traffic Flow Confidentiality (`tfc_padding = mtu`) on high-sensitivity VoIP/Video tunnels.",
                },
            )
        )
    else:
        findings.append(
            AssessmentFinding(
                check="Traffic Pattern Fingerprinting Risk",
                status="PASS",
                details="Observed traffic exhibits low real-time side-channel fingerprinting exposure.",
                reference="RFC 4303 §2.7",
                penalty=0,
            )
        )

    return findings
