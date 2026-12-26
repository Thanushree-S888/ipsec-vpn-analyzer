"""PCAP / PCAPNG ingestion, validation, and preloaded demo scenario registry."""

from __future__ import annotations

from pathlib import Path

from backend.schemas import DemoScenarioInfo


ROOT_DIR = Path(__file__).resolve().parents[2]
SAMPLES_DIR = ROOT_DIR / "data" / "samples"

PCAP_MAGIC_PREFIXES = (
    b"\xd4\xc3\xb2\xa1",  # PCAP little-endian us
    b"\xa1\xb2\xc3\xd4",  # PCAP big-endian us
    b"\x4d\x3c\xb2\xa1",  # PCAP little-endian ns
    b"\xa1\xb2\x3c\x4d",  # PCAP big-endian ns
    b"\x0a\x0d\x0d\x0a",  # PCAPNG Section Header Block
)

DEMO_SCENARIOS: dict[str, DemoScenarioInfo] = {
    "enterprise_ikev2_aes256gcm": DemoScenarioInfo(
        demo_id="enterprise_ikev2_aes256gcm",
        name="Enterprise Strong IKEv2 AES-256-GCM",
        description="Compliant IKEv2 Tunnel Mode VPN over IPv4 using AES-256-GCM AEAD, DH Group 19 (ECP-256), PFS enabled, clean SA rekeying, and VoIP/Web/Email flows.",
        filename="enterprise_ikev2_aes256gcm.pcap",
        expected_profile="IKEv2 | Tunnel | IPv4 | AES-256-GCM | DH-19 | PFS On",
        severity_badge="Low",
    ),
    "legacy_ikev1_cbc_nopfs": DemoScenarioInfo(
        demo_id="legacy_ikev1_cbc_nopfs",
        name="Legacy Misconfigured IKEv1 CBC + No PFS",
        description="Insecure IKEv1 Aggressive Mode trace with 3DES-CBC + MD5, DH Group 2 (MODP-1024), PFS disabled, frozen seq=0 anti-replay, and cleartext IKE ID leakage.",
        filename="legacy_ikev1_cbc_nopfs.pcap",
        expected_profile="IKEv1 | Tunnel | IPv4 | 3DES-CBC | DH-2 | PFS Off",
        severity_badge="Critical",
    ),
    "ipv6_transport_voip_video": DemoScenarioInfo(
        demo_id="ipv6_transport_voip_video",
        name="IPv6 Transport Mode VoIP / Video",
        description="Dual-protocol IPv6 Transport Mode trace using IKEv2, AES-256-CBC + HMAC-SHA256, DH Group 20 (ECP-384), AH+ESP encapsulation, and VoIP/Video/ICMP streams.",
        filename="ipv6_transport_voip_video.pcap",
        expected_profile="IKEv2 | Transport | IPv6 | AES-256-CBC | DH-20 | AH+ESP",
        severity_badge="Low",
    ),
    "mixed_replay_anomaly": DemoScenarioInfo(
        demo_id="mixed_replay_anomaly",
        name="Mixed Encrypted Traffic with Replay Anomaly",
        description="NAT-T IKEv2 Tunnel Mode trace (AES-128-GCM, DH-14) containing duplicate & out-of-window ESP sequence numbers across all 6 inner traffic classes plus baseline traffic.",
        filename="mixed_replay_anomaly.pcap",
        expected_profile="IKEv2 NAT-T | Tunnel | IPv4 | AES-128-GCM | Replay Anomaly",
        severity_badge="High",
    ),
}


def list_demo_scenarios() -> list[DemoScenarioInfo]:
    return list(DEMO_SCENARIOS.values())


def get_demo_pcap_path(demo_id: str) -> Path:
    info = DEMO_SCENARIOS.get(demo_id)
    if info is None:
        raise KeyError(f"Unknown demo scenario '{demo_id}'.")
    path = SAMPLES_DIR / info.filename
    if not path.exists():
        raise FileNotFoundError(
            f"Demo PCAP missing at {path}. Run `python data/generate_dataset.py` first."
        )
    return path


def validate_pcap_bytes(filename: str, content: bytes) -> None:
    ext = Path(filename or "").suffix.lower()
    if ext not in (".pcap", ".pcapng", ".cap"):
        raise ValueError("Unsupported file extension. Please upload a .pcap or .pcapng file.")
    if len(content) < 24:
        raise ValueError("Uploaded file is too small to be a valid PCAP/PCAPNG capture.")
    if not any(content.startswith(magic) for magic in PCAP_MAGIC_PREFIXES):
        raise ValueError("Invalid PCAP/PCAPNG magic header.")
