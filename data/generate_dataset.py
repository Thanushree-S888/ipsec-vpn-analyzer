"""Scapy-based realistic IPsec PCAP & labeled flow dataset generator.

Produces:
1. Labeled CSV dataset (`data/ipsec_traffic_dataset.csv`) with >= 3,000 rows covering
   all 6 traffic classes (VoIP, WhatsApp, E-mail, Web-browsing, ICMP, Video streaming)
   plus non-IPsec baseline flows across IKEv1/IKEv2, Tunnel/Transport, IPv4/IPv6,
   multiple ciphers, DH groups, and PFS configurations.
2. Four preloaded demo PCAP files in `data/samples/` containing authentic
   ISAKMP/IKEv1/IKEv2 negotiation payloads, ESP/AH/NAT-T packets, and baseline traffic.
"""

from __future__ import annotations

import csv
import os
from pathlib import Path
import struct
import sys
from typing import Any

import numpy as np

# Ensure repository root is importable when running as a standalone script
ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, Raw, wrpcap
from scapy.layers.ipsec import AH, ESP

from backend.parser.ike_wire import (
    IKEV1_EXCHANGE_AGGRESSIVE,
    IKEV1_EXCHANGE_QUICK,
    IKEV1_PAYLOAD_ID,
    IKEV1_PAYLOAD_KE,
    IKEV1_PAYLOAD_NONCE,
    IKEV1_PAYLOAD_SA,
    IKEV2_EXCHANGE_AUTH,
    IKEV2_EXCHANGE_CREATE_CHILD,
    IKEV2_EXCHANGE_SA_INIT,
    IKEV2_NOTIFY_NAT_DETECTION_SRC,
    IKEV2_NOTIFY_REKEY_SA,
    IKEV2_NOTIFY_USE_TRANSPORT_MODE,
    IKEV2_PAYLOAD_IDI,
    IKEV2_PAYLOAD_IDR,
    IKEV2_PAYLOAD_KE,
    IKEV2_PAYLOAD_NONCE,
    IKEV2_PAYLOAD_NOTIFY,
    IKEV2_PAYLOAD_SA,
    build_ikev1_id_body,
    build_ikev1_packet,
    build_ikev1_sa_body,
    build_ikev2_id_body,
    build_ikev2_notify_body,
    build_ikev2_packet,
    build_ikev2_proposal,
)
from ml_engine.features import (
    FEATURE_COLUMNS,
    TRAFFIC_CLASSES,
    PacketObservation,
    extract_flow_features,
)


CIPHER_SPECS: dict[str, dict[str, int | str]] = {
    "AES-256-GCM": {"family": "AES-GCM", "iv": 8, "icv": 16, "block": 4},
    "AES-128-GCM": {"family": "AES-GCM", "iv": 8, "icv": 16, "block": 4},
    "AES-256-CBC": {"family": "AES-CBC", "iv": 16, "icv": 16, "block": 16},
    "AES-128-CBC": {"family": "AES-CBC", "iv": 16, "icv": 12, "block": 16},
    "3DES-CBC": {"family": "3DES-CBC", "iv": 8, "icv": 12, "block": 8},
}


def _esp_data_len(inner_payload_len: int, cipher_name: str, mode: str, ip_version: str) -> int:
    spec = CIPHER_SPECS[cipher_name]
    inner_ip_hdr = (40 if ip_version == "IPv6" else 20) if mode == "Tunnel" else 0
    inner_total = inner_ip_hdr + inner_payload_len
    block = int(spec["block"])
    padded_body = ((inner_total + 2 + block - 1) // block) * block
    return int(spec["iv"]) + padded_body + int(spec["icv"])


def _simulate_class_stream(
    rng: np.random.Generator,
    traffic_class: str,
    n_packets: int,
    start_ts: float,
    cipher_name: str | None,
    mode: str,
    ip_version: str,
    is_natt: bool = False,
    include_ah: bool = False,
) -> tuple[list[PacketObservation], list[tuple[float, int, int]]]:
    """Generate realistic inner payload lengths, directions, and timestamps for one flow.

    Returns (PacketObservation list, raw tuples of (ts, direction, inner_transport_len)).
    """
    observations: list[PacketObservation] = []
    raw_meta: list[tuple[float, int, int]] = []

    ts = start_ts
    outer_hdr_len = 14 + (40 if ip_version == "IPv6" else 20)
    esp_hdr_overhead = (8 if is_natt else 0) + 8  # UDP-4500 + ESP(SPI+Seq)
    ah_overhead = 28 if include_ah else 0

    for idx in range(n_packets):
        if traffic_class == "VoIP":
            # G.711 / Opus RTP: steady ~20ms intervals, 160-240B inner UDP+RTP, ~1:1 symmetric
            iat = max(0.008, float(rng.normal(0.020, 0.0035)))
            direction = 1 if idx % 2 == 0 else -1
            if rng.random() < 0.06:
                direction *= -1
            inner_len = int(np.clip(rng.normal(196, 22), 140, 270))

        elif traffic_class == "WhatsApp":
            # Mix of short encrypted text payloads (85%) and media/voice notes (15%), bursty chat
            is_burst = rng.random() < 0.72
            iat = (
                max(0.004, float(rng.exponential(0.045)))
                if is_burst
                else max(0.35, float(rng.normal(1.25, 0.45)))
            )
            direction = 1 if rng.random() < 0.54 else -1
            if rng.random() < 0.18:
                inner_len = int(np.clip(rng.normal(640, 140), 380, 980))
            else:
                inner_len = int(np.clip(rng.normal(175, 58), 75, 340))

        elif traffic_class == "E-mail":
            # SMTP/IMAP command/response + larger attachment chunks, pause between transactions
            if idx % 12 == 0 and idx > 0:
                iat = max(0.25, float(rng.normal(0.85, 0.30)))
            else:
                iat = max(0.002, float(rng.exponential(0.028)))
            if rng.random() < 0.32:
                direction = 1
                inner_len = int(np.clip(rng.normal(220, 75), 90, 420))
            else:
                direction = -1
                inner_len = int(np.clip(rng.normal(1040, 230), 480, 1420))

        elif traffic_class == "Web-browsing":
            # HTTP/TLS: compact GET requests (+1) followed by burst of large downlink objects (-1)
            cycle = idx % 8
            if cycle in (0, 1):
                direction = 1
                iat = max(0.005, float(rng.normal(0.045, 0.02)))
                inner_len = int(np.clip(rng.normal(245, 85), 96, 480))
            else:
                direction = -1
                iat = max(0.001, float(rng.exponential(0.009)))
                inner_len = int(np.clip(rng.normal(1210, 210), 580, 1460))

        elif traffic_class == "ICMP":
            # Periodic echo request/reply pairs (~1000ms), symmetric 1:1, tightly clustered size
            if idx % 2 == 1:
                direction = -1
                iat = max(0.003, float(rng.normal(0.014, 0.005)))
            else:
                direction = 1
                iat = max(0.75, float(rng.normal(0.985, 0.03)))
            inner_len = int(np.clip(rng.normal(84, 12), 60, 136))

        elif traffic_class == "Video streaming":
            # Adaptive video streaming: 88% large downstream frames + 12% tiny ACKs
            if idx % 7 == 0:
                direction = 1
                iat = max(0.002, float(rng.normal(0.012, 0.004)))
                inner_len = int(np.clip(rng.normal(76, 14), 52, 118))
            else:
                direction = -1
                iat = max(0.001, float(rng.exponential(0.011)))
                inner_len = int(np.clip(rng.normal(1340, 82), 1120, 1476))
        else:
            raise ValueError(f"Unknown traffic class: {traffic_class}")

        ts += iat
        if cipher_name is not None:
            esp_body = _esp_data_len(inner_len, cipher_name, mode, ip_version)
            total_len = outer_hdr_len + ah_overhead + esp_hdr_overhead + esp_body
            encap_len = esp_hdr_overhead + esp_body
            obs = PacketObservation(
                timestamp=ts,
                length=total_len,
                direction=direction,
                is_esp=True,
                is_ah=include_ah,
                is_ike=False,
                is_natt=is_natt,
                is_ipv6=(ip_version == "IPv6"),
                encapsulated_payload_len=encap_len,
                cipher_block_payload_len=esp_body,
            )
        else:
            total_len = outer_hdr_len + inner_len
            obs = PacketObservation(
                timestamp=ts,
                length=total_len,
                direction=direction,
                is_esp=False,
                is_ah=False,
                is_ike=False,
                is_natt=False,
                is_ipv6=(ip_version == "IPv6"),
                encapsulated_payload_len=inner_len,
                cipher_block_payload_len=0,
            )

        observations.append(obs)
        raw_meta.append((ts, direction, inner_len))

    return observations, raw_meta


def generate_csv_dataset(output_csv: Path, seed: int = 42) -> int:
    """Generate >= 3,000 labeled rows across all configurations and traffic classes."""
    rng = np.random.default_rng(seed)

    configs: list[dict[str, Any]] = [
        {"proto": "IKEv2_ESP", "mode": "Tunnel", "cipher": "AES-256-GCM", "ip": "IPv4", "dh": "Group 19", "pfs": 1, "natt": False, "ah": False},
        {"proto": "IKEv2_ESP", "mode": "Tunnel", "cipher": "AES-128-GCM", "ip": "IPv4", "dh": "Group 14", "pfs": 1, "natt": True, "ah": False},
        {"proto": "IKEv2_ESP", "mode": "Transport", "cipher": "AES-256-CBC", "ip": "IPv6", "dh": "Group 20", "pfs": 1, "natt": False, "ah": True},
        {"proto": "IKEv1_ESP", "mode": "Tunnel", "cipher": "3DES-CBC", "ip": "IPv4", "dh": "Group 2", "pfs": 0, "natt": False, "ah": False},
        {"proto": "IKEv1_ESP", "mode": "Tunnel", "cipher": "AES-128-CBC", "ip": "IPv4", "dh": "Group 5", "pfs": 0, "natt": False, "ah": False},
        {"proto": "ESP_Only", "mode": "Transport", "cipher": "AES-128-GCM", "ip": "IPv4", "dh": "Group 14", "pfs": 1, "natt": False, "ah": False},
        {"proto": "ESP_Only", "mode": "Tunnel", "cipher": "AES-256-CBC", "ip": "IPv6", "dh": "Group 19", "pfs": 1, "natt": False, "ah": False},
        {"proto": "AH_ESP", "mode": "Tunnel", "cipher": "AES-256-GCM", "ip": "IPv4", "dh": "Group 19", "pfs": 1, "natt": False, "ah": True},
    ]

    rows: list[dict[str, Any]] = []
    base_ts = 1_765_000_000.0

    # 600 rows per traffic class -> 3,600 IPsec rows
    samples_per_class = 600
    for t_class in TRAFFIC_CLASSES:
        for i in range(samples_per_class):
            cfg = configs[i % len(configs)]
            n_pkts = int(rng.integers(24, 68))
            obs, _ = _simulate_class_stream(
                rng=rng,
                traffic_class=t_class,
                n_packets=n_pkts,
                start_ts=base_ts + float(rng.uniform(0, 1000)),
                cipher_name=cfg["cipher"],
                mode=cfg["mode"],
                ip_version=cfg["ip"],
                is_natt=cfg["natt"],
                include_ah=cfg["ah"],
            )
            feats = extract_flow_features(obs)
            feats["traffic_class"] = t_class
            feats["protocol_profile"] = cfg["proto"]
            feats["ipsec_mode"] = cfg["mode"]
            feats["cipher_family"] = str(CIPHER_SPECS[cfg["cipher"]]["family"])
            feats["ip_version"] = cfg["ip"]
            feats["dh_group"] = cfg["dh"]
            feats["pfs_enabled"] = cfg["pfs"]
            rows.append(feats)

    # Add 360 Non-IPsec baseline rows (60 per class) -> 3,960 total rows
    for t_class in TRAFFIC_CLASSES:
        for i in range(60):
            ip_ver = "IPv6" if i % 4 == 0 else "IPv4"
            n_pkts = int(rng.integers(22, 60))
            obs, _ = _simulate_class_stream(
                rng=rng,
                traffic_class=t_class,
                n_packets=n_pkts,
                start_ts=base_ts + float(rng.uniform(0, 1000)),
                cipher_name=None,
                mode="None",
                ip_version=ip_ver,
            )
            feats = extract_flow_features(obs)
            feats["traffic_class"] = t_class
            feats["protocol_profile"] = "Normal_NonIPsec"
            feats["ipsec_mode"] = "None"
            feats["cipher_family"] = "None"
            feats["ip_version"] = ip_ver
            feats["dh_group"] = "None"
            feats["pfs_enabled"] = 0
            rows.append(feats)

    rng.shuffle(rows)
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = FEATURE_COLUMNS + [
        "traffic_class",
        "protocol_profile",
        "ipsec_mode",
        "cipher_family",
        "ip_version",
        "dh_group",
        "pfs_enabled",
    ]
    with output_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def _rand_payload(rng: np.random.Generator, size: int) -> bytes:
    return rng.bytes(max(size, 0))


def _make_ip_pkt(
    ip_version: str,
    src: str,
    dst: str,
    layer4: Any,
    ts: float,
) -> Any:
    eth = Ether(src="02:42:ac:1c:00:10", dst="02:42:ac:1c:00:20")
    if ip_version == "IPv6":
        pkt = eth / IPv6(src=src, dst=dst) / layer4
    else:
        pkt = eth / IP(src=src, dst=dst) / layer4
    pkt.time = ts
    return pkt


def _emit_esp_flow(
    rng: np.random.Generator,
    traffic_class: str,
    n_packets: int,
    start_ts: float,
    cipher_name: str,
    mode: str,
    ip_version: str,
    gw_a: str,
    gw_b: str,
    spi_out: int,
    spi_in: int,
    is_natt: bool = False,
    include_ah: bool = False,
    freeze_seq_zero: bool = False,
    inject_replay: bool = False,
) -> list[Any]:
    _, raw_meta = _simulate_class_stream(
        rng=rng,
        traffic_class=traffic_class,
        n_packets=n_packets,
        start_ts=start_ts,
        cipher_name=cipher_name,
        mode=mode,
        ip_version=ip_version,
        is_natt=is_natt,
        include_ah=include_ah,
    )
    pkts: list[Any] = []
    seq_out = 1
    seq_in = 1
    ah_seq_out = 1
    ah_seq_in = 1

    for idx, (ts, direction, inner_len) in enumerate(raw_meta):
        src, dst = (gw_a, gw_b) if direction >= 0 else (gw_b, gw_a)
        spi = spi_out if direction >= 0 else spi_in

        if freeze_seq_zero:
            seq = 0
        else:
            if direction >= 0:
                seq = seq_out
                seq_out += 1
            else:
                seq = seq_in
                seq_in += 1

        # Inject deterministic replay anomalies if requested
        if inject_replay and direction >= 0:
            if idx in (12, 13, 14):
                seq = max(1, seq_out - 4)  # Duplicate sequence number
            elif idx == 95 and seq_out > 75:
                seq = seq_out - 72  # Out-of-window backward jump

        esp_len = _esp_data_len(inner_len, cipher_name, mode, ip_version)
        esp_bytes = _rand_payload(rng, esp_len)

        if is_natt:
            natt_bytes = struct.pack(">II", spi, seq) + esp_bytes
            l4: Any = UDP(sport=4500, dport=4500) / Raw(load=natt_bytes)
        elif include_ah:
            ah_seq = ah_seq_out if direction >= 0 else ah_seq_in
            if direction >= 0:
                ah_seq_out += 1
            else:
                ah_seq_in += 1
            l4 = AH(nh=50, payloadlen=4, spi=spi ^ 0x0000A000, seq=ah_seq, icv=_rand_payload(rng, 12)) / ESP(
                spi=spi, seq=seq, data=esp_bytes
            )
        else:
            l4 = ESP(spi=spi, seq=seq, data=esp_bytes)

        pkts.append(_make_ip_pkt(ip_version, src, dst, l4, ts))

    return pkts


def _emit_baseline_flow(
    rng: np.random.Generator,
    traffic_class: str,
    n_packets: int,
    start_ts: float,
    src_ip: str,
    dst_ip: str,
) -> list[Any]:
    _, raw_meta = _simulate_class_stream(
        rng=rng,
        traffic_class=traffic_class,
        n_packets=n_packets,
        start_ts=start_ts,
        cipher_name=None,
        mode="None",
        ip_version="IPv4",
    )
    pkts: list[Any] = []
    for ts, direction, inner_len in raw_meta:
        src, dst = (src_ip, dst_ip) if direction >= 0 else (dst_ip, src_ip)
        if traffic_class == "ICMP":
            l4: Any = ICMP(type=8 if direction >= 0 else 0) / Raw(load=_rand_payload(rng, max(inner_len - 8, 16)))
        else:
            sport, dport = (51432, 443) if direction >= 0 else (443, 51432)
            l4 = TCP(sport=sport, dport=dport, flags="PA") / Raw(load=_rand_payload(rng, max(inner_len - 20, 20)))
        pkts.append(_make_ip_pkt("IPv4", src, dst, l4, ts))
    return pkts


def generate_demo_pcaps(samples_dir: Path, seed: int = 42) -> list[Path]:
    """Build the 4 rich preloaded demo PCAP scenarios in data/samples/."""
    samples_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed + 100)
    t0 = 1_765_100_000.0
    written: list[Path] = []

    # ------------------------------------------------------------------
    # Scenario 1: Enterprise Strong IKEv2 AES-256-GCM (Tunnel, IPv4, DH-19, PFS)
    # ------------------------------------------------------------------
    gw_a, gw_b = "172.28.0.10", "172.28.0.20"
    ispi, rspi = b"\xaa\x11\x22\x33\x44\x55\x66\x77", b"\xbb\x88\x77\x66\x55\x44\x33\x22"
    p1: list[Any] = []

    # IKE_SA_INIT (AES-256-GCM, PRF-SHA384, DH-19 ECP-256)
    sa_init = build_ikev2_proposal(1, 1, b"", [(1, 20, 256), (2, 6, None), (3, 0, None), (4, 19, None)])
    p1.append(_make_ip_pkt("IPv4", gw_a, gw_b, UDP(sport=500, dport=500) / Raw(
        build_ikev2_packet(ispi, b"\x00" * 8, IKEV2_EXCHANGE_SA_INIT, 0x08, 0, [
            (IKEV2_PAYLOAD_SA, sa_init),
            (IKEV2_PAYLOAD_KE, struct.pack(">HH", 19, 0) + _rand_payload(rng, 64)),
            (IKEV2_PAYLOAD_NONCE, _rand_payload(rng, 32)),
        ])
    ), t0))
    p1.append(_make_ip_pkt("IPv4", gw_b, gw_a, UDP(sport=500, dport=500) / Raw(
        build_ikev2_packet(ispi, rspi, IKEV2_EXCHANGE_SA_INIT, 0x20, 0, [
            (IKEV2_PAYLOAD_SA, sa_init),
            (IKEV2_PAYLOAD_KE, struct.pack(">HH", 19, 0) + _rand_payload(rng, 64)),
            (IKEV2_PAYLOAD_NONCE, _rand_payload(rng, 32)),
        ])
    ), t0 + 0.018))

    # IKE_AUTH Child SA (ESP AES-256-GCM + PFS DH-19)
    esp_prop = build_ikev2_proposal(1, 3, bytes.fromhex("c0a81001"), [(1, 20, 256), (3, 0, None), (4, 19, None), (5, 1, None)])
    p1.append(_make_ip_pkt("IPv4", gw_a, gw_b, UDP(sport=500, dport=500) / Raw(
        build_ikev2_packet(ispi, rspi, IKEV2_EXCHANGE_AUTH, 0x08, 1, [
            (IKEV2_PAYLOAD_SA, esp_prop),
            (IKEV2_PAYLOAD_NOTIFY, build_ikev2_notify_body(65001, bytes.fromhex("c0a81001"), struct.pack(">I", 3600), 3)),
        ])
    ), t0 + 0.042))
    esp_prop_r = build_ikev2_proposal(1, 3, bytes.fromhex("c0a81002"), [(1, 20, 256), (3, 0, None), (4, 19, None), (5, 1, None)])
    p1.append(_make_ip_pkt("IPv4", gw_b, gw_a, UDP(sport=500, dport=500) / Raw(
        build_ikev2_packet(ispi, rspi, IKEV2_EXCHANGE_AUTH, 0x20, 1, [
            (IKEV2_PAYLOAD_SA, esp_prop_r),
            (IKEV2_PAYLOAD_NOTIFY, build_ikev2_notify_body(65001, bytes.fromhex("c0a81002"), struct.pack(">I", 3600), 3)),
        ])
    ), t0 + 0.065))

    # ESP Encrypted flows: VoIP, Web-browsing, E-mail
    p1.extend(_emit_esp_flow(rng, "VoIP", 95, t0 + 0.2, "AES-256-GCM", "Tunnel", "IPv4", gw_a, gw_b, 0xC0A81001, 0xC0A81002))
    p1.extend(_emit_esp_flow(rng, "Web-browsing", 78, t0 + 2.4, "AES-256-GCM", "Tunnel", "IPv4", gw_a, gw_b, 0xC0A82001, 0xC0A82002))
    p1.extend(_emit_esp_flow(rng, "E-mail", 52, t0 + 4.1, "AES-256-GCM", "Tunnel", "IPv4", gw_a, gw_b, 0xC0A83001, 0xC0A83002))

    # CREATE_CHILD_SA Rekey event at t0 + 6.5s
    esp_rekey = build_ikev2_proposal(1, 3, bytes.fromhex("c0a81003"), [(1, 20, 256), (3, 0, None), (4, 19, None), (5, 1, None)])
    p1.append(_make_ip_pkt("IPv4", gw_a, gw_b, UDP(sport=500, dport=500) / Raw(
        build_ikev2_packet(ispi, rspi, IKEV2_EXCHANGE_CREATE_CHILD, 0x08, 2, [
            (IKEV2_PAYLOAD_NOTIFY, build_ikev2_notify_body(IKEV2_NOTIFY_REKEY_SA, bytes.fromhex("c0a81001"), b"", 3)),
            (IKEV2_PAYLOAD_SA, esp_rekey),
            (IKEV2_PAYLOAD_KE, struct.pack(">HH", 19, 0) + _rand_payload(rng, 64)),
        ])
    ), t0 + 6.5))

    p1.sort(key=lambda p: float(p.time))
    path1 = samples_dir / "enterprise_ikev2_aes256gcm.pcap"
    wrpcap(str(path1), p1)
    written.append(path1)

    # ------------------------------------------------------------------
    # Scenario 2: Legacy Misconfigured IKEv1 (3DES/MD5, DH-2, No PFS, ID Leak, No Replay)
    # ------------------------------------------------------------------
    p2: list[Any] = []
    ck_i, ck_r = b"\x11\x22\x33\x44\x55\x66\x77\x88", b"\x99\x88\x77\x66\x55\x44\x33\x22"
    # IKEv1 Aggressive Mode with 3DES (5), MD5 (1), PSK (1), DH-2 (2), Lifetime=86400s + cleartext ID
    sa_v1_ike = build_ikev1_sa_body(1, b"", 1, [(1, 5), (2, 1), (3, 1), (4, 2), (11, 1), (12, 86400)])
    p2.append(_make_ip_pkt("IPv4", gw_a, gw_b, UDP(sport=500, dport=500) / Raw(
        build_ikev1_packet(ck_i, b"\x00" * 8, IKEV1_EXCHANGE_AGGRESSIVE, 0, [
            (IKEV1_PAYLOAD_SA, sa_v1_ike),
            (IKEV1_PAYLOAD_KE, _rand_payload(rng, 128)),
            (IKEV1_PAYLOAD_NONCE, _rand_payload(rng, 20)),
            (IKEV1_PAYLOAD_ID, build_ikev1_id_body(2, b"legacy-gw-branch01.corp.internal")),
        ])
    ), t0))
    p2.append(_make_ip_pkt("IPv4", gw_b, gw_a, UDP(sport=500, dport=500) / Raw(
        build_ikev1_packet(ck_i, ck_r, IKEV1_EXCHANGE_AGGRESSIVE, 0, [
            (IKEV1_PAYLOAD_SA, sa_v1_ike),
            (IKEV1_PAYLOAD_KE, _rand_payload(rng, 128)),
            (IKEV1_PAYLOAD_NONCE, _rand_payload(rng, 20)),
            (IKEV1_PAYLOAD_ID, build_ikev1_id_body(1, bytes([172, 28, 0, 20]))),
        ])
    ), t0 + 0.03))
    # Quick Mode (ESP 3DES transform=3, HMAC-MD5-96 auth=1, Tunnel=1, NO DH Group -> PFS disabled!)
    sa_v1_qm = build_ikev1_sa_body(3, bytes.fromhex("dead0001"), 3, [(1, 1), (2, 43200), (4, 1), (5, 1)])
    p2.append(_make_ip_pkt("IPv4", gw_a, gw_b, UDP(sport=500, dport=500) / Raw(
        build_ikev1_packet(ck_i, ck_r, IKEV1_EXCHANGE_QUICK, 0x10203040, [
            (IKEV1_PAYLOAD_SA, sa_v1_qm),
            (IKEV1_PAYLOAD_NONCE, _rand_payload(rng, 20)),
        ])
    ), t0 + 0.08))

    p2.extend(_emit_esp_flow(rng, "Web-browsing", 70, t0 + 0.3, "3DES-CBC", "Tunnel", "IPv4", gw_a, gw_b, 0xDEAD0001, 0xDEAD0002, freeze_seq_zero=True))
    p2.extend(_emit_esp_flow(rng, "WhatsApp", 58, t0 + 1.5, "3DES-CBC", "Tunnel", "IPv4", gw_a, gw_b, 0xDEAD0003, 0xDEAD0004, freeze_seq_zero=True))
    p2.extend(_emit_esp_flow(rng, "E-mail", 48, t0 + 3.0, "3DES-CBC", "Tunnel", "IPv4", gw_a, gw_b, 0xDEAD0005, 0xDEAD0006, freeze_seq_zero=True))

    p2.sort(key=lambda p: float(p.time))
    path2 = samples_dir / "legacy_ikev1_cbc_nopfs.pcap"
    wrpcap(str(path2), p2)
    written.append(path2)

    # ------------------------------------------------------------------
    # Scenario 3: IPv6 Transport Mode VoIP / Video Streaming / ICMP (AES-256-CBC + SHA256, DH-20, AH+ESP)
    # ------------------------------------------------------------------
    v6_a, v6_b = "fd00:28::10", "fd00:28::20"
    p3: list[Any] = []
    sa_v6_ike = build_ikev2_proposal(1, 1, b"", [(1, 12, 256), (2, 6, None), (3, 13, None), (4, 20, None)])
    p3.append(_make_ip_pkt("IPv6", v6_a, v6_b, UDP(sport=500, dport=500) / Raw(
        build_ikev2_packet(ispi, b"\x00" * 8, IKEV2_EXCHANGE_SA_INIT, 0x08, 0, [
            (IKEV2_PAYLOAD_SA, sa_v6_ike),
            (IKEV2_PAYLOAD_KE, struct.pack(">HH", 20, 0) + _rand_payload(rng, 96)),
            (IKEV2_PAYLOAD_NONCE, _rand_payload(rng, 32)),
        ])
    ), t0))
    esp_v6_prop = build_ikev2_proposal(1, 3, bytes.fromhex("6000a001"), [(1, 12, 256), (3, 12, None), (4, 20, None), (5, 1, None)])
    p3.append(_make_ip_pkt("IPv6", v6_a, v6_b, UDP(sport=500, dport=500) / Raw(
        build_ikev2_packet(ispi, rspi, IKEV2_EXCHANGE_AUTH, 0x08, 1, [
            (IKEV2_PAYLOAD_SA, esp_v6_prop),
            (IKEV2_PAYLOAD_NOTIFY, build_ikev2_notify_body(IKEV2_NOTIFY_USE_TRANSPORT_MODE)),
            (IKEV2_PAYLOAD_NOTIFY, build_ikev2_notify_body(65001, bytes.fromhex("6000a001"), struct.pack(">I", 3600), 3)),
        ])
    ), t0 + 0.03))

    p3.extend(_emit_esp_flow(rng, "VoIP", 88, t0 + 0.25, "AES-256-CBC", "Transport", "IPv6", v6_a, v6_b, 0x6000A001, 0x6000A002, include_ah=True))
    p3.extend(_emit_esp_flow(rng, "Video streaming", 110, t0 + 1.8, "AES-256-CBC", "Transport", "IPv6", v6_a, v6_b, 0x6000B001, 0x6000B002, include_ah=False))
    p3.extend(_emit_esp_flow(rng, "ICMP", 24, t0 + 3.5, "AES-256-CBC", "Transport", "IPv6", v6_a, v6_b, 0x6000C001, 0x6000C002, include_ah=False))

    p3.sort(key=lambda p: float(p.time))
    path3 = samples_dir / "ipv6_transport_voip_video.pcap"
    wrpcap(str(path3), p3)
    written.append(path3)

    # ------------------------------------------------------------------
    # Scenario 4: Mixed Encrypted Traffic with Replay Anomaly (NAT-T, AES-128-GCM, DH-14)
    # ------------------------------------------------------------------
    p4: list[Any] = []
    sa_mix_ike = build_ikev2_proposal(1, 1, b"", [(1, 20, 128), (2, 5, None), (3, 0, None), (4, 14, None)])
    p4.append(_make_ip_pkt("IPv4", gw_a, gw_b, UDP(sport=4500, dport=4500) / Raw(
        b"\x00\x00\x00\x00" + build_ikev2_packet(ispi, rspi, IKEV2_EXCHANGE_SA_INIT, 0x08, 0, [
            (IKEV2_PAYLOAD_SA, sa_mix_ike),
            (IKEV2_PAYLOAD_NOTIFY, build_ikev2_notify_body(IKEV2_NOTIFY_NAT_DETECTION_SRC, data=_rand_payload(rng, 20))),
            (IKEV2_PAYLOAD_NONCE, _rand_payload(rng, 32)),
        ])
    ), t0))
    esp_mix_prop = build_ikev2_proposal(1, 3, bytes.fromhex("4a110001"), [(1, 20, 128), (3, 0, None), (4, 14, None), (5, 1, None)])
    p4.append(_make_ip_pkt("IPv4", gw_a, gw_b, UDP(sport=4500, dport=4500) / Raw(
        b"\x00\x00\x00\x00" + build_ikev2_packet(ispi, rspi, IKEV2_EXCHANGE_AUTH, 0x08, 1, [
            (IKEV2_PAYLOAD_SA, esp_mix_prop),
            (IKEV2_PAYLOAD_IDI, build_ikev2_id_body(2, b"edge-gw.partner.net")),
            (IKEV2_PAYLOAD_NOTIFY, build_ikev2_notify_body(65001, bytes.fromhex("4a110001"), struct.pack(">I", 7200), 3)),
        ])
    ), t0 + 0.04))

    # Replay anomaly injected on SPI 0x4a110001 (Video streaming)
    p4.extend(_emit_esp_flow(rng, "Video streaming", 110, t0 + 0.2, "AES-128-GCM", "Tunnel", "IPv4", gw_a, gw_b, 0x4A110001, 0x4A110002, is_natt=True, inject_replay=True))
    p4.extend(_emit_esp_flow(rng, "VoIP", 64, t0 + 1.6, "AES-128-GCM", "Tunnel", "IPv4", gw_a, gw_b, 0x4A110003, 0x4A110004, is_natt=True))
    p4.extend(_emit_esp_flow(rng, "WhatsApp", 46, t0 + 3.0, "AES-128-GCM", "Tunnel", "IPv4", gw_a, gw_b, 0x4A110005, 0x4A110006, is_natt=True))
    p4.extend(_emit_esp_flow(rng, "Web-browsing", 52, t0 + 4.3, "AES-128-GCM", "Tunnel", "IPv4", gw_a, gw_b, 0x4A110007, 0x4A110008, is_natt=True))
    p4.extend(_emit_esp_flow(rng, "E-mail", 42, t0 + 5.6, "AES-128-GCM", "Tunnel", "IPv4", gw_a, gw_b, 0x4A110009, 0x4A11000A, is_natt=True))
    p4.extend(_emit_esp_flow(rng, "ICMP", 18, t0 + 6.9, "AES-128-GCM", "Tunnel", "IPv4", gw_a, gw_b, 0x4A11000B, 0x4A11000C, is_natt=True))
    # Small baseline non-IPsec segment
    p4.extend(_emit_baseline_flow(rng, "Web-browsing", 16, t0 + 8.0, "10.10.1.50", "93.184.216.34"))

    p4.sort(key=lambda p: float(p.time))
    path4 = samples_dir / "mixed_replay_anomaly.pcap"
    wrpcap(str(path4), p4)
    written.append(path4)

    return written


def main() -> None:
    data_dir = Path(__file__).resolve().parent
    csv_path = data_dir / "ipsec_traffic_dataset.csv"
    samples_dir = data_dir / "samples"

    n_rows = generate_csv_dataset(csv_path)
    pcaps = generate_demo_pcaps(samples_dir)
    print(f"[+] Generated CSV dataset: {csv_path} ({n_rows} rows)")
    for p in pcaps:
        print(f"[+] Generated demo PCAP: {p} ({p.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
