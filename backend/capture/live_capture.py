"""Live network capture wrapper using Scapy with graceful non-root fallback."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from scapy.all import get_if_list, sniff, wrpcap

from backend.capture.pcap_loader import get_demo_pcap_path


def list_capture_interfaces() -> list[dict[str, Any]]:
    """Return available Linux/Scapy network interfaces and current capture privilege status."""
    has_raw_priv = os.geteuid() == 0 if hasattr(os, "geteuid") else False
    ifaces: list[str] = []
    try:
        ifaces = sorted(set(get_if_list()))
    except Exception:
        net_dir = Path("/sys/class/net")
        if net_dir.exists():
            ifaces = sorted(p.name for p in net_dir.iterdir())
        else:
            ifaces = ["lo", "eth0"]

    return [
        {
            "name": iface,
            "is_loopback": iface == "lo",
            "live_capture_permitted": has_raw_priv,
        }
        for iface in ifaces
    ]


def attempt_live_capture(
    interface: str,
    duration_sec: int,
    packet_limit: int,
    out_pcap: Path,
    fallback_demo_id: str | None = "enterprise_ikev2_aes256gcm",
) -> dict[str, Any]:
    """Attempt bounded Scapy sniff for IPsec/baseline packets; gracefully fall back if non-root."""
    out_pcap.parent.mkdir(parents=True, exist_ok=True)
    if os.environ.get("HOSTED_MODE") == "1" and fallback_demo_id:
        return {
            "status": "fallback_simulated",
            "pcap_path": get_demo_pcap_path(fallback_demo_id),
            "captured_packets": 0,
            "root_required": False,
            "message": (
                "Live capture is turned off on the hosted website. "
                f"Replayed the demo stream '{fallback_demo_id}' instead. Run the project on your own machine to capture real traffic."
            ),
        }
    bpf_filter = "udp port 500 or udp port 4500 or proto 50 or proto 51 or ip6 proto 50 or ip6 proto 51 or tcp or icmp"

    try:
        captured = sniff(
            iface=interface,
            timeout=duration_sec,
            count=packet_limit,
            filter=bpf_filter,
        )
        if len(captured) == 0:
            # Retry once without restrictive BPF if host only has non-matching traffic
            captured = sniff(iface=interface, timeout=min(duration_sec, 2), count=min(packet_limit, 50))
        if len(captured) > 0:
            wrpcap(str(out_pcap), captured)
            return {
                "status": "captured",
                "pcap_path": out_pcap,
                "captured_packets": len(captured),
                "root_required": False,
                "message": f"Captured {len(captured)} live packets on interface '{interface}'.",
            }
        # Zero packets captured cleanly during window -> offer demo replay fallback if configured
        if fallback_demo_id:
            demo_path = get_demo_pcap_path(fallback_demo_id)
            return {
                "status": "fallback_simulated",
                "pcap_path": demo_path,
                "captured_packets": 0,
                "root_required": False,
                "message": (
                    f"No traffic observed on '{interface}' during {duration_sec}s window; "
                    f"replayed demo stream '{fallback_demo_id}' for immediate inspection."
                ),
            }
        return {
            "status": "error",
            "pcap_path": None,
            "captured_packets": 0,
            "root_required": False,
            "message": f"No packets observed on interface '{interface}'.",
        }
    except Exception as exc:  # PermissionError, OSError, missing libpcap, etc.
        if fallback_demo_id:
            demo_path = get_demo_pcap_path(fallback_demo_id)
            return {
                "status": "fallback_simulated",
                "pcap_path": demo_path,
                "captured_packets": 0,
                "root_required": True,
                "message": (
                    f"Live raw socket capture on '{interface}' requires root/CAP_NET_RAW ({exc}). "
                    f"Gracefully fell back to simulated live stream '{fallback_demo_id}'."
                ),
            }
        return {
            "status": "error",
            "pcap_path": None,
            "captured_packets": 0,
            "root_required": True,
            "message": f"Insufficient privileges for raw packet capture on '{interface}': {exc}",
        }
