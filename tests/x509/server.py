"""MockVO as an HTTP service — the x509 counterpart of the compose mock-IdP.

Zero external services: state is in-memory, material is minted on request.

    python -m tests.x509.server [--host 127.0.0.1] [--port 0]

Endpoints:
    GET  /ca.pem      trust bundle (nginx ssl_client_ca / trust-anchors dir)
    GET  /aa.pem      the default VOMS server (AA) certificate
    POST /ee          {"cn": "alice"}                    -> {"cert","key"}
    POST /proxy       {"cn"|"ee_cert", "fqans":[...], "generic":[{name,value,
                       qualifier}], "hours":12, "ac_hours":12,
                       "aa_cn": "rogue.example"}          -> {"chain_pem","key_pem"}
    GET  /state       summary for debugging

`aa_cn` mints (or reuses) an untrusted rogue AA — for fail-closed tests.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .mock_vo import MockVO

VO = None


def _json(handler: BaseHTTPRequestHandler, code: int, payload):
    body = json.dumps(payload).encode()
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _pem(handler: BaseHTTPRequestHandler, data: bytes):
    handler.send_response(200)
    handler.send_header("Content-Type", "application/x-pem-file")
    handler.send_header("Content-Length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/ca.pem"):
            return _pem(self, VO.ca_bundle_pem())
        if self.path.startswith("/aa.pem"):
            return _pem(self, VO.default_aa.cert.public_bytes(
                __import__("cryptography.hazmat.primitives.serialization",
                           fromlist=["Encoding"]).Encoding.PEM))
        if self.path.startswith("/state"):
            return _json(self, 200, {
                "vo": VO.vo,
                "aa_uri": VO.default_aa.uri,
                "users": sorted(VO.users),
                "aas": sorted(VO.aas),
            })
        _json(self, 404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        try:
            req = json.loads(self.rfile.read(n) or b"{}")
        except json.JSONDecodeError as e:
            return _json(self, 400, {"error": f"bad json: {e}"})

        if self.path.startswith("/ee"):
            cn = req.get("cn")
            if not cn:
                return _json(self, 400, {"error": "cn required"})
            u = VO.create_user(cn)
            return _json(self, 201, {"name": cn,
                                     "cert": u.cert_pem().decode(),
                                     "key": u.key_pem().decode()})

        if self.path.startswith("/proxy"):
            cn = req.get("cn")
            user = VO.users.get(cn)
            if user is None:
                if not cn:
                    return _json(self, 400, {"error": "cn required"})
                user = VO.create_user(cn)
            aa = VO.default_aa
            if req.get("aa_cn"):
                aa = VO.aas.get(req["aa_cn"]) or VO.create_aa(req["aa_cn"])
            kwargs = {}
            if req.get("ac_not_before"):
                kwargs["ac_not_before"] = datetime.fromisoformat(req["ac_not_before"])
            if req.get("ac_not_after"):
                kwargs["ac_not_after"] = datetime.fromisoformat(req["ac_not_after"])
            hours = float(req.get("hours", 12))
            chain, key = VO.proxy(
                user,
                fqans=req.get("fqans"),
                generic=req.get("generic"),
                hours=hours,
                aa=aa,
                ac_serial=req.get("ac_serial"),
                proxy_not_before=(datetime.fromisoformat(req["proxy_not_before"])
                                  if req.get("proxy_not_before") else None),
                proxy_not_after=(datetime.fromisoformat(req["proxy_not_after"])
                                 if req.get("proxy_not_after") else None),
                holder_issuer=req.get("holder_issuer", "subject"),
                **kwargs)
            return _json(self, 201, {"chain_pem": chain.decode(),
                                     "key_pem": key.decode()})

        _json(self, 404, {"error": "not found"})


def serve(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    global VO
    if VO is None:
        VO = MockVO()
    srv = ThreadingHTTPServer((host, port), Handler)
    return srv


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--vo", default="test.vo")
    args = ap.parse_args(argv)
    global VO
    VO = MockVO(vo=args.vo)
    srv = serve(args.host, args.port)
    print(f"mock-vo listening on http://{args.host}:{srv.server_address[1]}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
