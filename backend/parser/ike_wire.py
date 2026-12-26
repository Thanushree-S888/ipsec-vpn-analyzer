"""RFC-compliant binary encoders and attribute tables for IKEv1 (RFC 2409) & IKEv2 (RFC 7296)."""

from __future__ import annotations

import struct

# RFC 7296 IKEv2 Constants
IKEV2_VERSION = 0x20
IKEV2_EXCHANGE_SA_INIT = 34
IKEV2_EXCHANGE_AUTH = 35
IKEV2_EXCHANGE_CREATE_CHILD = 36
IKEV2_EXCHANGE_INFORMATIONAL = 37

IKEV2_PAYLOAD_NONE = 0
IKEV2_PAYLOAD_SA = 33
IKEV2_PAYLOAD_KE = 34
IKEV2_PAYLOAD_IDI = 35
IKEV2_PAYLOAD_IDR = 36
IKEV2_PAYLOAD_NONCE = 40
IKEV2_PAYLOAD_NOTIFY = 41

IKEV2_NOTIFY_USE_TRANSPORT_MODE = 16391
IKEV2_NOTIFY_NAT_DETECTION_SRC = 16388
IKEV2_NOTIFY_REKEY_SA = 16393
IKEV2_NOTIFY_ESP_TFC_PADDING_NOT_SUPPORTED = 16394

# IKEv2 Transform Types
IKEV2_TRANSFORM_ENCR = 1
IKEV2_TRANSFORM_PRF = 2
IKEV2_TRANSFORM_INTEG = 3
IKEV2_TRANSFORM_DH = 4
IKEV2_TRANSFORM_ESN = 5

IKEV2_ENCR_MAP: dict[int, str] = {
    3: "3DES-CBC",
    11: "NULL",
    12: "AES-CBC",
    13: "AES-CTR",
    20: "AES-GCM",
    28: "ChaCha20-Poly1305",
}

IKEV2_PRF_MAP: dict[int, str] = {
    1: "PRF-HMAC-MD5",
    2: "PRF-HMAC-SHA1",
    5: "PRF-HMAC-SHA256",
    6: "PRF-HMAC-SHA384",
    7: "PRF-HMAC-SHA512",
}

IKEV2_INTEG_MAP: dict[int, str] = {
    0: "AEAD-GCM",
    1: "HMAC-MD5-96",
    2: "HMAC-SHA1-96",
    12: "HMAC-SHA256-128",
    13: "HMAC-SHA384-192",
    14: "HMAC-SHA512-256",
}

DH_GROUP_MAP: dict[int, str] = {
    1: "DH Group 1 (MODP-768)",
    2: "DH Group 2 (MODP-1024)",
    5: "DH Group 5 (MODP-1536)",
    14: "DH Group 14 (MODP-2048)",
    15: "DH Group 15 (MODP-3072)",
    16: "DH Group 16 (MODP-4096)",
    19: "DH Group 19 (ECP-256)",
    20: "DH Group 20 (ECP-384)",
    21: "DH Group 21 (ECP-521)",
}

# RFC 2409 / RFC 2407 IKEv1 Constants
IKEV1_VERSION = 0x10
IKEV1_EXCHANGE_MAIN = 2
IKEV1_EXCHANGE_AGGRESSIVE = 4
IKEV1_EXCHANGE_QUICK = 32

IKEV1_PAYLOAD_NONE = 0
IKEV1_PAYLOAD_SA = 1
IKEV1_PAYLOAD_PROPOSAL = 2
IKEV1_PAYLOAD_TRANSFORM = 3
IKEV1_PAYLOAD_KE = 4
IKEV1_PAYLOAD_ID = 5
IKEV1_PAYLOAD_NONCE = 10

IKEV1_ENCR_MAP: dict[int, str] = {
    1: "DES-CBC",
    5: "3DES-CBC",
    7: "AES-CBC",
    20: "AES-GCM",
}

IKEV1_HASH_MAP: dict[int, str] = {
    1: "HMAC-MD5",
    2: "HMAC-SHA1",
    4: "HMAC-SHA256",
    5: "HMAC-SHA384",
}

IKEV1_ESP_AUTH_MAP: dict[int, str] = {
    1: "HMAC-MD5-96",
    2: "HMAC-SHA1-96",
    5: "HMAC-SHA256-128",
    6: "HMAC-SHA384-192",
}


def _pack_ikev2_generic_payload(next_payload: int, body: bytes) -> bytes:
    total_len = 4 + len(body)
    return struct.pack(">BBH", next_payload, 0, total_len) + body


def build_ikev2_transform(
    transform_type: int,
    transform_id: int,
    key_length_bits: int | None = None,
    is_last: bool = False,
) -> bytes:
    attrs = b""
    if key_length_bits is not None:
        # RFC 7296 Attribute Type 14 (Key Length), TV format (AF bit 0x8000)
        attrs = struct.pack(">HH", 0x800E, key_length_bits)
    total_len = 8 + len(attrs)
    more = 0 if is_last else 3
    return struct.pack(">BBHBBH", more, 0, total_len, transform_type, 0, transform_id) + attrs


def build_ikev2_proposal(
    proposal_num: int,
    protocol_id: int,  # 1=IKE, 2=AH, 3=ESP
    spi: bytes,
    transforms: list[tuple[int, int, int | None]],
    is_last: bool = True,
) -> bytes:
    t_bytes = b"".join(
        build_ikev2_transform(t_type, t_id, klen, is_last=(idx == len(transforms) - 1))
        for idx, (t_type, t_id, klen) in enumerate(transforms)
    )
    prop_len = 8 + len(spi) + len(t_bytes)
    more = 0 if is_last else 2
    header = struct.pack(
        ">BBHBBBB",
        more,
        0,
        prop_len,
        proposal_num,
        protocol_id,
        len(spi),
        len(transforms),
    )
    return header + spi + t_bytes


def build_ikev2_packet(
    initiator_spi: bytes,
    responder_spi: bytes,
    exchange_type: int,
    flags: int,
    message_id: int,
    payloads: list[tuple[int, bytes]],
) -> bytes:
    """Assemble a complete IKEv2 wire message from (payload_type, body) pairs."""
    if not payloads:
        return struct.pack(
            ">8s8sBBBBII",
            initiator_spi,
            responder_spi,
            IKEV2_PAYLOAD_NONE,
            IKEV2_VERSION,
            exchange_type,
            flags,
            message_id,
            28,
        )

    packed_payloads = []
    for idx, (ptype, body) in enumerate(payloads):
        next_ptype = payloads[idx + 1][0] if idx + 1 < len(payloads) else IKEV2_PAYLOAD_NONE
        packed_payloads.append(_pack_ikev2_generic_payload(next_ptype, body))

    body_all = b"".join(packed_payloads)
    total_len = 28 + len(body_all)
    hdr = struct.pack(
        ">8s8sBBBBII",
        initiator_spi,
        responder_spi,
        payloads[0][0],
        IKEV2_VERSION,
        exchange_type,
        flags,
        message_id,
        total_len,
    )
    return hdr + body_all


def build_ikev2_notify_body(notify_type: int, spi: bytes = b"", data: bytes = b"", proto_id: int = 0) -> bytes:
    return struct.pack(">BBH", proto_id, len(spi), notify_type) + spi + data


def build_ikev2_id_body(id_type: int, identity: bytes) -> bytes:
    return struct.pack(">BBBB", id_type, 0, 0, 0) + identity


def _pack_ikev1_tv(attr_type: int, value: int) -> bytes:
    return struct.pack(">HH", 0x8000 | attr_type, value)


def _pack_ikev1_tlv(attr_type: int, value_bytes: bytes) -> bytes:
    return struct.pack(">HH", attr_type & 0x7FFF, len(value_bytes)) + value_bytes


def build_ikev1_packet(
    initiator_cookie: bytes,
    responder_cookie: bytes,
    exchange_type: int,
    message_id: int,
    payloads: list[tuple[int, bytes]],
) -> bytes:
    """Assemble an RFC 2409 IKEv1 ISAKMP wire packet."""
    if not payloads:
        return struct.pack(
            ">8s8sBBBBII",
            initiator_cookie,
            responder_cookie,
            IKEV1_PAYLOAD_NONE,
            IKEV1_VERSION,
            exchange_type,
            0,
            message_id,
            28,
        )
    packed = []
    for idx, (ptype, body) in enumerate(payloads):
        next_ptype = payloads[idx + 1][0] if idx + 1 < len(payloads) else IKEV1_PAYLOAD_NONE
        packed.append(_pack_ikev2_generic_payload(next_ptype, body))
    body_all = b"".join(packed)
    total_len = 28 + len(body_all)
    hdr = struct.pack(
        ">8s8sBBBBII",
        initiator_cookie,
        responder_cookie,
        payloads[0][0],
        IKEV1_VERSION,
        exchange_type,
        0,
        message_id,
        total_len,
    )
    return hdr + body_all


def build_ikev1_sa_body(
    protocol_id: int,
    spi: bytes,
    transform_id: int,
    attrs: list[tuple[int, int]],
) -> bytes:
    """Build RFC 2409 SA payload containing DOI=1 (IPsec), Proposal, and Transform."""
    attr_bytes = b""
    for atype, aval in attrs:
        if aval <= 0xFFFF:
            attr_bytes += _pack_ikev1_tv(atype, aval)
        else:
            attr_bytes += _pack_ikev1_tlv(atype, struct.pack(">I", aval))

    t_len = 8 + len(attr_bytes)
    transform_hdr = struct.pack(">BBHBBH", 0, 0, t_len, 1, transform_id, 0) + attr_bytes
    prop_len = 8 + len(spi) + len(transform_hdr)
    prop_hdr = struct.pack(">BBHBBBB", 0, 0, prop_len, 1, protocol_id, len(spi), 1) + spi + transform_hdr
    # DOI = 1 (IPsec), Situation = 1 (SIT_IDENTITY_ONLY)
    return struct.pack(">II", 1, 1) + prop_hdr


def build_ikev1_id_body(id_type: int, identity: bytes) -> bytes:
    return struct.pack(">BBH", id_type, 0, 0) + identity
