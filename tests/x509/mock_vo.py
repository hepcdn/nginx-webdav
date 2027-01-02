"""MockVO — self-contained fake CA + fake VOMS Attribute Authority.

Everything a HEPCDN test needs to speak X.509-proxy-with-VOMS auth, with zero
external services: a throwaway root CA, user (EE) certificates, RFC 3820 proxy
certificates, and GFD.182 VOMS Attribute Certificates signed by a
site-local "voms server" certificate — all minted locally with `cryptography`
plus the tiny DER builder in `der.py`.

The byte layout is pinned against real `voms-proxy-fake` (voms-clients-cpp
2.1.3) output; see test_x509_mock.py::test_structure_matches_voms_proxy_fake.
Notable quirks replicated deliberately:

  * the acseq extension wraps each AC as SEQUENCE{SEQUENCE{AC}};
  * AC version is a plain INTEGER 1 (v2(1)), not [0]-tagged;
  * holder.baseCertificateID.issuer carries the EE *subject* (what
    voms-proxy-fake writes); `holder_issuer="ca"` selects the GFD.182
    letter-of-the-spec CA DN instead;
  * the AC carries IssuerCerts, noRevAvail and authorityKeyIdentifier
    extensions in that order.

Usage (library):

    vo = MockVO(vo="test.vo", uri="voms.example:15000")
    user = vo.create_user("test0")
    pem_chain, proxy_key_pem = vo.proxy(user, fqans=["/test.vo/Role=pilot"])
    ca_pem = vo.ca_bundle_pem()          # nginx ssl_client_ca / trust anchors

Usage (service, mirrors the mock-IdP pattern):

    python -m tests.x509.server --port 8444
    GET  /ca.pem                 -> trust bundle
    POST /ee     {"cn": ...}      -> {"name","cert","key"}
    POST /proxy  {cn, fqans[], generic[], hours, ...}
                                  -> {"chain_pem","key_pem"}
"""
from __future__ import annotations

import ipaddress
import secrets
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
from cryptography.x509.oid import NameOID

from . import der

# --- OIDs (GFD.182 / RFC 3820) ---------------------------------------------
VOMS = "1.3.6.1.4.1.8005.100.100"
OID_FQAN = VOMS + ".4"
OID_ACSEQ = VOMS + ".5"          # AC sequence, attached to the proxy cert
OID_ISSUERCERTS = VOMS + ".10"
OID_TAGS = VOMS + ".11"
OID_PROXYCERTINFO = "1.3.6.1.5.5.7.1.14"
OID_PPL_INHERIT = "1.3.6.1.5.5.7.21.1"
OID_AKI = "2.5.29.35"
OID_NOREVAVAIL = "2.5.29.56"

SHA256_RSA = der.oid("1.2.840.113549.1.1.11")
SIG_ALG_ID = der.seq(SHA256_RSA, der.null())

_NOW = lambda: datetime.now(timezone.utc)


def _ski(cert: x509.Certificate) -> bytes:
    """Subject Key Identifier: SHA-1 over the subjectPublicKey BIT STRING
    (RFC 5280 method 0). cryptography computes SKI the same way."""
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        return ext.value.digest
    except x509.ExtensionNotFound:
        return None


def _tbs_fields(cert_der: bytes):
    _t, cert_body, _n = der.read_tlv(cert_der, 0)
    tbs_value = der.read_tlv(cert_body, 0)[1]
    return [raw for _tag, raw in der.children(tbs_value)]


class MockUser:
    def __init__(self, cert: x509.Certificate, key, name: str):
        self.cert = cert
        self.key = key
        self.name = name

    def cert_pem(self) -> bytes:
        return self.cert.public_bytes(Encoding.PEM)

    def key_pem(self) -> bytes:
        return self.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())


class MockAA:
    """A fake VOMS server (Attribute Authority)."""

    def __init__(self, cert: x509.Certificate, key, uri: str):
        self.cert = cert
        self.key = key
        self.uri = uri


class MockVO:
    """Fake CA + fake VOMS AA for a single VO.

    `ca_days`/`ee_days`/`aa_days` tune lifetimes so tests can mint already-
    expired material without faking clocks.
    """

    def __init__(self, vo: str = "test.vo", uri: str = "voms.example:15000",
                 ca_cn: str = "MockVO Test CA", key_size: int = 2048):
        self.vo = vo
        self._key_size = key_size
        self._ca_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        ca_name = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MockVO"),
            x509.NameAttribute(NameOID.COMMON_NAME, ca_cn),
        ])
        now = _NOW()
        self.ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name).issuer_name(ca_name)
            .public_key(self._ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self._ca_key.public_key()), critical=False)
            .sign(self._ca_key, hashes.SHA256())
        )
        self.users: dict[str, MockUser] = {}
        self.aas: dict[str, MockAA] = {}

        self.default_aa = self.create_aa(uri.split(":")[0], uri=uri)

    # -- material creation ---------------------------------------------------

    def ca_bundle_pem(self) -> bytes:
        return self.ca_cert.public_bytes(Encoding.PEM)

    def create_aa(self, cn: str = "voms.example", uri: str | None = None) -> MockAA:
        key = rsa.generate_private_key(public_exponent=65537, key_size=self._key_size)
        name = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "IGI"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ])
        now = _NOW()
        cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(self.ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca_key.public_key()), critical=False)
            .sign(self._ca_key, hashes.SHA256())
        )
        aa = MockAA(cert, key, uri or self.uri_default())
        self.aas[aa.uri] = aa
        return aa

    def uri_default(self) -> str:
        return self.default_aa.uri if hasattr(self, "default_aa") else "voms.example:15000"

    def create_user(self, cn: str, *, days: float = 365.0,
                    o: str = "IGI", c: str = "IT") -> MockUser:
        key = rsa.generate_private_key(public_exponent=65537, key_size=self._key_size)
        name = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, c),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, o),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ])
        now = _NOW()
        cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(self.ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca_key.public_key()), critical=False)
            .sign(self._ca_key, hashes.SHA256())
        )
        user = MockUser(cert, key, cn)
        self.users[cn] = user
        return user

    def create_host(self, cn: str = "localhost", *, days: float = 365.0):
        """Server (host) certificate for the fake deployment — nginx's
        ssl_certificate in the x509 test harness."""
        from cryptography.x509.oid import NameOID as _N
        key = rsa.generate_private_key(public_exponent=65537, key_size=self._key_size)
        name = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MockVO"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ])
        now = _NOW()
        cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(self.ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName(cn), x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]), critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                         key_encipherment=True, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False,
                                         decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
                           critical=False)
            .sign(self._ca_key, hashes.SHA256())
        )
        return cert, key

    # -- proxy + AC minting ----------------------------------------------------

    def proxy(self, user: MockUser, *, fqans: list[str] | None = None,
              generic: list[dict] | None = None, hours: float = 12.0,
              pathlen: int = 1, aa: MockAA | None = None,
              ac_serial: int | None = None,
              ac_not_before: datetime | None = None,
              ac_not_after: datetime | None = None,
              proxy_not_before: datetime | None = None,
              proxy_not_after: datetime | None = None,
              holder_issuer: str = "subject",
              vo: str | None = None) -> tuple[bytes, bytes]:
        """Mint a VOMS-compliant proxy. Returns (chain_pem, proxy_key_pem)
        where chain_pem is proxy-cert followed by EE cert (leaf first, the
        order TLS clients send and voms-proxy-init writes)."""
        aa = aa or self.default_aa
        now = _NOW()
        pnb = proxy_not_before or (now - timedelta(minutes=5))
        pna = proxy_not_after or (now + timedelta(hours=hours))

        key = rsa.generate_private_key(public_exponent=65537, key_size=self._key_size)
        subject = x509.Name(
            list(user.cert.subject.rdns)
            + [x509.RelativeDistinguishedName(
                [x509.NameAttribute(NameOID.COMMON_NAME, str(secrets.randbelow(10 ** 10)))])]
        )
        acseq_der = self.acseq_der(
            user, aa, fqans or [f"/{vo or self.vo}"], generic,
            ac_not_before or (now - timedelta(minutes=5)),
            ac_not_after or (now + timedelta(hours=hours)),
            ac_serial, holder_issuer=holder_issuer, vo=vo)

        proxy_cert = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(user.cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(pnb).not_valid_after(pna)
            .add_extension(x509.UnrecognizedExtension(
                x509.ObjectIdentifier(OID_ACSEQ), acseq_der), critical=False)
            # Golden proxy BC extnValue is an EMPTY SEQUENCE (openssl renders
            # that as "CA:FALSE"); cryptography cannot build that via the
            # BasicConstraints class, so emit the exact DER. pathLen lives in
            # proxyCertInfo, not BC.
            .add_extension(x509.UnrecognizedExtension(
                x509.ObjectIdentifier("2.5.29.19"), der.seq()), critical=True)
            .add_extension(x509.UnrecognizedExtension(
                x509.ObjectIdentifier(OID_PROXYCERTINFO),
                der.seq(der.integers(pathlen), der.seq(der.oid(OID_PPL_INHERIT)))),
                critical=True)
            .sign(user.key, hashes.SHA256())
        )
        chain = proxy_cert.public_bytes(Encoding.PEM) + user.cert.public_bytes(Encoding.PEM)
        pkey = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        return chain, pkey

    def acseq_der(self, user: MockUser, aa: MockAA, fqans: list[str],
                  generic: list[dict] | None, not_before: datetime,
                  not_after: datetime, serial: int | None = None, *,
                  holder_issuer: str = "subject", vo: str | None = None) -> bytes:
        """The acseq extension value DER: SEQUENCE{ SEQUENCE{ AC } } exactly
        as voms-proxy-fake emits it (double SEQUENCE wrap is not a typo)."""
        ac = self.ac_der(user, aa, fqans, generic, not_before, not_after,
                         serial, holder_issuer=holder_issuer, vo=vo)
        return der.seq(der.seq(ac))

    def ac_der(self, user: MockUser, aa: MockAA, fqans: list[str],
               generic: list[dict] | None, not_before: datetime,
               not_after: datetime, serial: int | None = None, *,
               holder_issuer: str = "subject", vo: str | None = None) -> bytes:
        """Build + sign one GFD.182 AttributeCertificate."""
        vo = vo or self.vo
        ee_der = user.cert.public_bytes(Encoding.DER)
        ee_fields = _tbs_fields(ee_der)
        ee_issuer_der, ee_serial_raw, ee_subject_der = ee_fields[3], ee_fields[1], ee_fields[5]
        ee_serial = der.read_tlv(ee_serial_raw, 0)[1]  # INTEGER value bytes
        holder_name = {
            "subject": ee_subject_der,
            "ca": ee_issuer_der,
        }[holder_issuer]
        aa_der = aa.cert.public_bytes(Encoding.DER)
        aa_fields = _tbs_fields(aa_der)
        aa_name_der = aa_fields[5]
        aa_ski = _ski(aa.cert)

        policy_authority = f"{vo}://{aa.uri}"

        # -- attributes: one FQAN Attribute (IetfAttrSyntax) + optional tags --
        attributes = []
        if fqans:
            ietf = der.seq(
                der.ctx(0, der.tlv(0x86, policy_authority.encode("ascii"))),  # policyAuthority GeneralNames{[6] IA5}
                der.seq(*[der.octet_string(f.encode("ascii")) for f in fqans]),
            )
            attributes.append(der.seq(der.oid(OID_FQAN), der.set_of(ietf)))

        # -- extensions (order pinned by the fake's output) -------------------
        extensions = []
        # IssuerCerts extnValue: OCTET STRING{ SEQUENCE{ SEQUENCE{ cert } } }
        # — the double SEQUENCE wrap is exactly what voms-proxy-fake emits.
        issuer_certs = der.octet_string(der.seq(der.seq(aa_der)))
        extensions.append(der.seq(der.oid(OID_ISSUERCERTS), issuer_certs))
        extensions.append(der.seq(der.oid(OID_NOREVAVAIL), der.octet_string(der.null())))
        if aa_ski:
            extensions.append(der.seq(der.oid(OID_AKI), der.octet_string(
                der.seq(der.ctx(0, aa_ski, constructed=False)))))  # keyIdentifier [0] IMPLICIT OCTET

        # voms-proxy-fake flattens IssuerSerial itself: [0] carries
        # GeneralNames{[4]} and the serial directly (no IssuerSerial SEQ).
        holder = der.seq(der.ctx(0,
            der.seq(der.ctx(4, holder_name))      # GeneralNames{directoryName}
            + der.tlv(0x02, ee_serial)))          # EE serial, verbatim
        issuer_v2 = der.ctx(0, der.seq(der.ctx(4, aa_name_der)))  # V2Form{issuerName [4] DN, bare (fake quirk)}

        serial_num = serial if serial is not None else secrets.randbelow(2 ** 32) or 1
        acinfo = der.seq(
            der.integers(1),                      # version v2(1), plain INTEGER (quirk)
            holder,
            issuer_v2,
            SIG_ALG_ID,                           # signature AlgorithmIdentifier
            der.integers(serial_num),
            der.seq(der.generalized_time(not_before), der.generalized_time(not_after)),
            der.seq(*attributes),
            der.seq(*extensions),
        )
        signature = aa.key.sign(acinfo, padding.PKCS1v15(), hashes.SHA256())
        return der.seq(acinfo, SIG_ALG_ID, der.bit_string(signature))
