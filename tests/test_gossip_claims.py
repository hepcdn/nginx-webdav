"""Signed gossip claims: self-assertions each node signs with its TLS host key.

Gossip relays whole views through possibly-buggy or malicious peers, so a
plain entry says little about who actually asserted the data. With signed
claims every receiver independently verifies, per entry:

  1. the x5c certificate chains to the configured CA bundle,
  2. the certificate identity (SAN/CN) matches the peer name,
  3. the RS256 signature (with the *verified certificate's* key), `iss`
     binding, and `exp`/`iat` freshness.

Only then are the entry's self-asserted facts (load1, ips, asn, ...) stored
as authoritative, flagged ``data.signed = true`` and relayed verbatim.
Rejections are logged as warnings and leave the view otherwise untouched.

This test drives a victim node directly (token fetch pointed at a closed
port + ``gossip_delay=3600`` keep the background timer silent) and POSTs
messages that impersonate benign and malicious senders, exactly as a
relaying peer would.
"""

import base64
import datetime
import json
import os
import random
import subprocess
import tempfile
import time
from dataclasses import dataclass

import httpx
import jwt as pyjwt
import pytest
from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from tests.conftest import ServerInstance, _free_port, _preclean_container, _remove_container

CONTAINER_NAME = "nginx-claims-test-container"


@dataclass
class PKI:
    """A CA plus throwaway per-"node" certs, mirroring the production
    layout where nodes get CA-issued hostcerts."""

    ca_key: rsa.RSAPrivateKey
    ca_cert: cx509.Certificate
    dir: str

    def new_node(self, name: str, evil: bool = False):
        """Generate a key/cert pair for `name`.

        evil=True mints a self-signed cert (attacker's own CA): chain
        verification must reject it even though the signature math is fine.
        """
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.datetime.now(datetime.timezone.utc)
        builder = (
            cx509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject if evil else self.ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(random.randrange(1, 2**62))
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(cx509.SubjectAlternativeName([cx509.DNSName(name)]), critical=False)
        )
        signing_key = key if evil else self.ca_key
        cert = builder.sign(signing_key, hashes.SHA256())
        cert_dir = os.path.join(self.dir, name)
        os.makedirs(cert_dir, exist_ok=True)
        key_path = os.path.join(cert_dir, "hostkey.pem")
        cert_path = os.path.join(cert_dir, "hostcert.pem")
        with open(key_path, "wb") as f:
            f.write(key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()))
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        return PKINode(pki=self, name=name, key_pem=key_path, cert_pem=cert_path, cert=cert)

    def write_ca_bundle(self):
        path = os.path.join(self.dir, "ca-bundle.pem")
        with open(path, "wb") as f:
            f.write(self.ca_cert.public_bytes(serialization.Encoding.PEM))
        return path


@dataclass
class PKINode:
    pki: PKI
    name: str
    key_pem: str
    cert_pem: str
    cert: cx509.Certificate

    def sign_claims(self, url: str, **overrides) -> str:
        """Sign a claims JWS the way gossip_claims.lua does: RS256 with
        x5c carrying our (DER, base64) certificate."""
        now = time.time()
        payload = {
            "iss": url,
            "iat": now,
            "exp": now + 300,
            "epoch": 1,
            "ver": "0.0.1",
            "load1": 0.5,
            "ips": ["192.0.2.1"],
            "asn": 12345,
        }
        payload.update(overrides)
        with open(self.key_pem, "rb") as f:
            key_pem = f.read()
        der = self.cert.public_bytes(serialization.Encoding.DER)
        return pyjwt.encode(
            payload,
            key_pem,
            algorithm="RS256",
            headers={"x5c": [base64.b64encode(der).decode()]},
        )


def make_pki(dir: str) -> PKI:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, "Claims Test CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        cx509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(random.randrange(1, 2**62))
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(cx509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return PKI(ca_key=key, ca_cert=cert, dir=dir)


def make_message(name: str, claims: str | None = None, *, epoch=1, status="alive",
                 timestamp=None, failures=0) -> str:
    data = {
        "epoch": epoch,
        "status": status,
        "timestamp": timestamp if timestamp is not None else time.time(),
        "server_version": "0.0.1",
        "failures": failures,
    }
    entry = {"name": name, "data": data}
    if claims is not None:
        entry["claims"] = claims
    return json.dumps([entry])


def post_gossip(server: ServerInstance, headers, message: str) -> httpx.Response:
    return httpx.post(f"{server.hosturl[:-len('webdav')]}gossip",
                      headers=headers, content=message, verify=False, timeout=30)


def get_view(server: ServerInstance, headers) -> dict:
    """Return {peer name: entry} from the node's gossip view."""
    r = httpx.get(f"{server.hosturl[:-len('webdav')]}gossip",
                  headers=headers, verify=False, timeout=30)
    assert r.status_code == 200, r.text
    return {entry["name"]: entry for entry in r.json()}


def container_log(server: ServerInstance) -> str:
    return subprocess.run(["podman", "logs", server.container_id],
                          capture_output=True, text=True).stderr


@pytest.fixture()
def claims_server(build_container, oidc_mock_idp, request):
    """One victim node with claims enabled; timers kept silent.

    Indirectly parameterizable with the gossip_enforce_signatures mode
    (default "warn").
    """
    mode = getattr(request, "param", "warn")
    open_port = _free_port()

    with tempfile.TemporaryDirectory(prefix="claims-pki-") as dir:
        pki = make_pki(dir)
        victim = pki.new_node("victim")
        ca_bundle = pki.write_ca_bundle()
        config = {
            # Closed port: the timer always bails on the token fetch, so
            # nothing signs or sends in the background; the test drives the
            # node exclusively through POST/GET /gossip.
            "openidc_iss": "http://127.0.0.1:9/",
            "openidc_pubkey": oidc_mock_idp.public_key_pem,
            "openidc_client_id": "nginx1",
            "openidc_client_secret": "nginx1_secret",
            "seed_peers": "",
            "gossip_delay": 3600,
            "gossip_enforce_signatures": mode,
            "health_check_id": random.randint(0, 1024 * 1024 * 1024),
            "performance_marker_timeout": 2,
            "announce_key": "/certs/hostkey.pem",
            "announce_cert": "/certs/hostcert.pem",
            "announce_ca": "/certs/ca-bundle.pem",
            "announce_ips": "192.0.2.10,192.0.2.11",
            "announce_asn": 4321,
        }
        config_path = os.path.join(dir, "config.json")
        with open(config_path, "w") as f:
            json.dump(config, f)

        _preclean_container(CONTAINER_NAME)
        container_id = subprocess.check_output([
            "podman", "run", "-d", "-p", f"{open_port}:8080",
            "-v", f"{config_path}:/etc/nginx/lua/config.json:ro",
            "-v", f"{victim.key_pem}:/certs/hostkey.pem:ro",
            "-v", f"{victim.cert_pem}:/certs/hostcert.pem:ro",
            "-v", f"{ca_bundle}:/certs/ca-bundle.pem:ro",
            "--tmpfs", "/var/www/webdav:rw,size=100M,mode=1777",
            "-e", "DEBUG=true",
            "--name", CONTAINER_NAME, "nginx-webdav"]).decode().strip()
        try:
            started = False
            for _ in range(30):
                time.sleep(0.3)
                try:
                    r = httpx.get(f"http://localhost:{open_port}/webdav_health", timeout=5)
                    if str(config["health_check_id"]) in r.text:
                        started = True
                        break
                except httpx.HTTPError:
                    continue
            if not started:
                subprocess.run(["podman", "logs", container_id]).check_returncode()
                raise RuntimeError("Container did not start")
            yield ServerInstance(
                port=open_port,
                container_id=container_id,
                podurl=f"http://{CONTAINER_NAME}:8080/webdav",
                hosturl=f"http://localhost:{open_port}/webdav",
            ), pki, victim
        finally:
            _remove_container(container_id)


def test_self_assertions_are_signed(claims_server, hepcdn_access_header):
    """The node's own view entry carries a verifiable claims token, and
    configured self-assertions (IPS, ASN, load1) ride inside it."""
    server, _, _ = claims_server
    view = get_view(server, hepcdn_access_header)
    self_entries = [e for e in view.values() if e["data"].get("signed")]
    assert self_entries, f"no signed self entry in view: {view.keys()}"
    token = self_entries[0]["claims"]
    header = pyjwt.get_unverified_header(token)
    assert header["alg"] == "RS256" and len(header["x5c"]) == 1
    payload = pyjwt.decode(token, options={"verify_signature": False}, algorithms=["RS256"])
    assert payload["asn"] == 4321
    assert payload["ips"] == ["192.0.2.10", "192.0.2.11"]
    assert payload["load1"] >= 0


def test_valid_peer_claims_accepted(claims_server, hepcdn_access_header):
    """A correctly signed claim (CA-issued cert whose SAN matches the peer
    name) is stored as authoritative and surfaces as signed facts."""
    server, pki, _ = claims_server
    peer = pki.new_node("peer-b")
    url = "http://peer-b:8080/"
    token = peer.sign_claims(url)
    r = post_gossip(server, hepcdn_access_header,
                    make_message(url, token))
    assert r.status_code == 200, r.text
    entry = get_view(server, hepcdn_access_header)[url]
    assert entry["data"]["signed"] is True
    assert entry["data"]["status"] == "alive"
    assert entry["data"]["facts"]["load1"] == 0.5
    assert entry["data"]["facts"]["asn"] == 12345
    # the token is relayed verbatim for downstream nodes
    assert entry["claims"] == token


def test_forged_cert_rejected(claims_server, hepcdn_access_header):
    """A claim signed with a self-signed (attacker-CA) cert is rejected —
    the peer may still appear via unsigned data, but not as signed."""
    server, pki, _ = claims_server
    evil = pki.new_node("peer-c", evil=True)
    url = "http://peer-c:8080/"
    post_gossip(server, hepcdn_access_header, make_message(url, evil.sign_claims(url)))
    entry = get_view(server, hepcdn_access_header)[url]
    assert not entry["data"].get("signed")
    assert "facts" not in entry["data"]
    log = container_log(server)
    assert f"rejecting claims for {url}: certificate did not verify" in log


def test_identity_mismatch_rejected(claims_server, hepcdn_access_header):
    """A valid chain to our CA is not enough: the certificate's identity
    must match the peer entry it is attached to (a healthy node must not be
    able to speak for its neighbours)."""
    server, pki, _ = claims_server
    attacker = pki.new_node("peer-f")
    victim_url = "http://peer-g:8080/"
    # signed with peer-f's CA-issued key/cert, but attached to peer-g
    token = attacker.sign_claims("http://peer-f:8080/")
    post_gossip(server, hepcdn_access_header, make_message(victim_url, token))
    entry = get_view(server, hepcdn_access_header)[victim_url]
    assert not entry["data"].get("signed")
    log = container_log(server)
    assert f"rejecting claims for {victim_url}: certificate identity does not match" in log


def test_expired_claim_rejected(claims_server, hepcdn_access_header):
    """Even with the right key and identity, an expired claim is refused."""
    server, pki, _ = claims_server
    peer = pki.new_node("peer-h")
    url = "http://peer-h:8080/"
    now = time.time()
    token = peer.sign_claims(url, iat=now - 700, exp=now - 60)
    post_gossip(server, hepcdn_access_header, make_message(url, token))
    entry = get_view(server, hepcdn_access_header)[url]
    assert not entry["data"].get("signed")
    assert f"rejecting claims for {url}" in container_log(server)


def test_expiry_independent_of_iat_window(claims_server, hepcdn_access_header):
    """`exp` is enforced even when `iat` freshness alone would pass: a
    token with a fresh `iat` but expired `exp` is refused. (The relay
    forwards stored tokens verbatim; expiry is enforced at every ingress,
    so stale relays self-heal one hop at a time.)"""
    server, pki, _ = claims_server
    peer = pki.new_node("peer-j")
    url = "http://peer-j:8080/"
    now = time.time()
    # iat fresh (within freshness+skew) but exp beyond the skew window:
    # isolates the exp check
    token = peer.sign_claims(url, iat=now, exp=now - 120)
    post_gossip(server, hepcdn_access_header, make_message(url, token))
    entry = get_view(server, hepcdn_access_header)[url]
    assert not entry["data"].get("signed")
    assert "expired at" in container_log(server)


def test_signed_peer_is_immune_to_forged_opinions(claims_server, hepcdn_access_header):
    """Once a peer has a valid signed claim on record, third-party rows
    about it are no longer a merge input: a malicious relay cannot mark the
    peer failed (or roll it back) with unsigned hearsay, no matter the
    timestamp. The peer's own next claim still applies."""
    server, pki, _ = claims_server
    peer = pki.new_node("peer-i")
    url = "http://peer-i:8080/"
    token = peer.sign_claims(url)
    post_gossip(server, hepcdn_access_header, make_message(url, token))
    assert get_view(server, hepcdn_access_header)[url]["data"]["signed"]

    # A malicious relay marks the peer failed (unsigned data, future ts).
    # With a signed claim on record this row is simply not a merge input.
    post_gossip(server, hepcdn_access_header,
                make_message(url, None, status="failed: down hepcdn",
                             timestamp=time.time() + 5, failures=1))
    entry = get_view(server, hepcdn_access_header)[url]
    assert entry["data"]["status"] == "alive"
    assert entry["data"]["epoch"] == 1

    # The peer's next (fresher) claim still applies
    token2 = peer.sign_claims(url, epoch=2, iat=time.time() + 10)
    post_gossip(server, hepcdn_access_header, make_message(url, token2))
    entry = get_view(server, hepcdn_access_header)[url]
    assert entry["data"]["status"] == "alive"
    assert entry["data"]["epoch"] == 2


@pytest.mark.parametrize("claims_server", ["enforce"], indirect=True)
def test_enforce_mode_requires_claims(claims_server, hepcdn_access_header):
    """In gossip_enforce_signatures=enforce mode even a first-time,
    plausible-looking unsigned row never enters the view; only entries
    carrying a valid self-signed claim do."""
    server, pki, _ = claims_server
    url = "http://peer-e:8080/"
    post_gossip(server, hepcdn_access_header, make_message(url, None))
    assert url not in get_view(server, hepcdn_access_header)

    peer = pki.new_node("peer-e")
    post_gossip(server, hepcdn_access_header, make_message(url, peer.sign_claims(url)))
    entry = get_view(server, hepcdn_access_header)[url]
    assert entry["data"]["signed"] is True
    assert entry["data"]["status"] == "alive"
