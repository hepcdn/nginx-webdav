"""Pure-Python VOMS AC parser — the *semantic oracle* for #141.

Whatever extraction mechanism wins (vendored C module / LuaJIT FFI / sidecar),
its output must agree with `parse_proxy_chain_pem()` on the same fixtures.
Also the reference reader used by MockVO's own tests.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from typing import cast
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509 import load_der_x509_certificate

from . import der
from .mock_vo import OID_ACSEQ, OID_FQAN, OID_ISSUERCERTS, OID_TAGS, VOMS


@dataclass
class AttributeCertificate:
    acinfo_der: bytes
    signature: bytes
    fqans: list[str]
    generic: list[dict]           # {'name','value','qualifier'}
    policy_authority: str | None
    not_before: datetime
    not_after: datetime
    serial: int
    holder_serial: int = 0
    aa_certs: list[x509.Certificate] = field(default_factory=list)

    def verify_signature(self) -> None:
        """Raises cryptography.InvalidSignature unless the AA cert in
        IssuerCerts actually signed this AC."""
        if not self.aa_certs:
            raise ValueError("AC carries no IssuerCerts to verify against")
        pub = cast(rsa.RSAPublicKey, self.aa_certs[0].public_key())
        pub.verify(self.signature, self.acinfo_der,
                   padding.PKCS1v15(), hashes.SHA256())


def _dig_certs(raw: bytes, depth: int = 4) -> list:
    """voms-proxy-fake nests IssuerCerts as OCTET{SEQ{SEQ{cert}}}; unwrap
    SEQUENCE layers one at a time until something parses as a certificate."""
    try:
        return [load_der_x509_certificate(raw)]
    except ValueError:
        pass
    if depth <= 0:
        return []
    out = []
    try:
        inner = der.read_tlv(raw, 0)[1]
        for _tag, child in der.children(inner):
            out.extend(_dig_certs(child, depth - 1))
    except (ValueError, IndexError):
        pass
    return out


def _dt(raw_tlv: bytes) -> datetime:
    s = der.read_tlv(raw_tlv, 0)[1].decode("ascii")
    return datetime.strptime(s, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)


def _int(value: bytes) -> int:
    return int.from_bytes(value, "big", signed=True)


def parse_ac_der(ac_der: bytes) -> AttributeCertificate:
    # AC = SEQ { acinfo, sigAlg, sigBits }
    _t, ac_body, _n = der.read_tlv(ac_der, 0)
    kids = list(der.children(ac_body))
    acinfo_tlv = kids[0][1]
    sig_bits = der.read_tlv(kids[2][1], 0)[1]      # BIT STRING value
    signature = sig_bits[1:]                       # strip unused-bits byte

    fields = list(der.children(der.read_tlv(acinfo_tlv, 0)[1]))
    version = _int(der.read_tlv(fields[0][1], 0)[1])
    if version not in (0, 1, 2):
        raise ValueError(f"unexpected AC version {version}")

    # holder: [0]{ directoryName [4], serial } — fake-flattened, see mock
    holder_fields = list(der.children(der.read_tlv(fields[1][1], 0)[1]))
    is_fields = list(der.children(der.read_tlv(holder_fields[0][1], 0)[1]))
    holder_serial = _int(der.read_tlv(is_fields[-1][1], 0)[1])

    # attributes
    fqans: list[str] = []
    generic: list[dict] = []
    policy = None
    attrs_value = der.read_tlv(fields[6][1], 0)[1]
    for _tag, attr_tlv in der.children(attrs_value):
        a_fields = list(der.children(der.read_tlv(attr_tlv, 0)[1]))
        oid_s = _decode_oid(a_fields[0][1])
        values = list(der.children(der.read_tlv(a_fields[1][1], 0)[1]))
        if oid_s == OID_FQAN:
            ietf = der.read_tlv(values[0][1], 0)[1]
            i_fields = list(der.children(ietf))
            if i_fields and (i_fields[0][0] & 0x1F) == 0:      # [0] policyAuthority
                inner0 = der.read_tlv(i_fields[0][1], 0)[1]       # [0] value
                policy = der.read_tlv(inner0, 0)[1].decode("ascii")  # [6] raw ascii
            for _t2, raw in der.children(der.read_tlv(i_fields[-1][1], 0)[1]):
                fqans.append(der.read_tlv(raw, 0)[1].decode("ascii"))

    # extensions: IssuerCerts
    aa_certs = []
    if len(fields) > 7:
        exts_value = der.read_tlv(fields[7][1], 0)[1]
        for _tag, ext_tlv in der.children(exts_value):
            e_fields = list(der.children(der.read_tlv(ext_tlv, 0)[1]))
            e_oid = _decode_oid(e_fields[0][1])
            raw = e_fields[-1][1]
            if e_oid == OID_ISSUERCERTS:
                oct = der.read_tlv(raw, 0)[1]                   # OCTET content
                aa_certs.extend(_dig_certs(oct))

    # validity + serial
    v_fields = list(der.children(der.read_tlv(fields[5][1], 0)[1]))
    return AttributeCertificate(
        acinfo_der=acinfo_tlv,
        signature=signature, fqans=fqans, generic=generic,
        policy_authority=policy,
        not_before=_dt(v_fields[0][1]), not_after=_dt(v_fields[1][1]),
        serial=_int(der.read_tlv(fields[4][1], 0)[1]),
        holder_serial=holder_serial,
        aa_certs=aa_certs)


def _decode_oid(octets_value: bytes) -> str:
    """Decode DER OBJECT IDENTIFIER raw value bytes to dotted string."""
    v = der.read_tlv(octets_value, 0)[1]
    parts = [str(v[0] // 40), str(v[0] % 40)]
    n = 0
    for byte in v[1:]:
        n = (n << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(n))
            n = 0
    return ".".join(parts)


def parse_proxy_chain_pem(pem: bytes) -> dict:
    """Everything the authz door needs from a VOMS proxy chain:
    ee_dn (from the proxy's issuer), the AC list (leaf-first, honoring
    GFD.182 4.4 'most recent AC wins'), validity, and signature status."""
    certs = x509.load_pem_x509_certificates(pem)
    proxy = certs[0]
    acs: list[AttributeCertificate] = []
    for c in certs:                               # leaf first; 4.4 semantics
        raw = der.find_extension_value(c.public_bytes(Encoding.DER), OID_ACSEQ)
        if raw:
            outer = der.read_tlv(raw, 0)[1]       # SEQ{ SEQ{AC} }
            inner = der.read_tlv(outer, 0)[1]
            for _tag, ac_tlv in der.children(inner):
                acs.append(parse_ac_der(ac_tlv))
            if acs:
                break                             # most recent AC wins
    return {"proxy": proxy, "ee_cert": certs[1] if len(certs) > 1 else None,
            "acs": acs}
