"""Minimal DER writer + TLV reader — stdlib only.

Purpose-built for minting the VOMS Attribute Certificate structures that the
`cryptography` package does not cover (RFC 5755 ACs, GFD.182 profile).
Byte-level compatibility is verified against real `voms-proxy-fake` output in
test_x509_mock.py; do not "simplify" the encodings without re-running it.
"""
from __future__ import annotations

from datetime import datetime, timezone


# ---------------------------------------------------------------------------
# writer
# ---------------------------------------------------------------------------

def tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _len(len(payload)) + payload


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def set_of(*parts: bytes) -> bytes:
    return tlv(0x31, b"".join(parts))


def ctx(n: int, payload: bytes, constructed: bool = True) -> bytes:
    """Explicitly tagged wrapper: [n] CONSTRUCTED by default."""
    return tlv(0xA0 | n if constructed else 0x80 | n, payload)


def integers(value: int) -> bytes:
    """INTEGER, minimal two's-complement encoding."""
    if value == 0:
        return tlv(0x02, b"\x00")
    nbytes = (value.bit_length() + 8) // 8
    return tlv(0x02, value.to_bytes(nbytes, "big", signed=True))


def octet_string(payload: bytes) -> bytes:
    return tlv(0x04, payload)


def bit_string(data: bytes) -> bytes:
    return tlv(0x03, b"\x00" + data)


def _decode_oid(value: bytes) -> str:
    parts = [str(value[0] // 40), str(value[0] % 40)]
    n = 0
    for byte in value[1:]:
        n = (n << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(n))
            n = 0
    return ".".join(parts)


def find_extension_value(cert_der: bytes, oid_dotted: str) -> bytes | None:
    """Inner DER of an extension's extnValue OCTET STRING, by OID."""
    _t, cert_body, _n = read_tlv(cert_der, 0)
    tbs = read_tlv(cert_body, 0)[1]
    for tag, raw in children(tbs):
        if tag == 0xA3:                       # [3] extensions
            seq_of = read_tlv(read_tlv(raw, 0)[1], 0)[1]   # SEQ OF Extension
            for _t2, ext_tlv in children(seq_of):
                f = list(children(read_tlv(ext_tlv, 0)[1]))
                if f[0][0] == 0x06 and _decode_oid(read_tlv(f[0][1], 0)[1]) == oid_dotted:
                    return read_tlv(f[-1][1], 0)[1]   # OCTET STRING content
    return None


def null() -> bytes:
    return tlv(0x05, b"")


def oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append((p & 0x7F) | 0x80)
            p >>= 7
        body += bytes(reversed(chunk))
    return tlv(0x06, body)


def generalized_time(dt: datetime) -> bytes:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return tlv(0x18, dt.astimezone(timezone.utc).strftime("%Y%m%d%H%M%SZ").encode())


def ia5(s: str) -> bytes:
    return tlv(0x16, s.encode("ascii"))


# ---------------------------------------------------------------------------
# reader (enough to locate/extract sub-DER inside an X.509 certificate)
# ---------------------------------------------------------------------------

def read_tlv(buf: bytes, off: int):
    """Return (tag, value_bytes, next_offset)."""
    tag = buf[off]
    l = buf[off + 1]
    if l & 0x80:
        n = l & 0x7F
        l = int.from_bytes(buf[off + 2:off + 2 + n], "big")
        hl = 2 + n
    else:
        hl = 2
    return tag, buf[off + hl:off + hl + l], off + hl + l


def children(value: bytes):
    """Yield (tag, raw_tlv_bytes) for each TLV inside a constructed value."""
    off = 0
    while off < len(value):
        tag, _v, nxt = read_tlv(value, off)
        yield tag, value[off:nxt]
        off = nxt

