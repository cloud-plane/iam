"""TLS/mTLS microbenchmark, asyncio side.
  /noop   TLS floor
  /bound  mTLS: verify ES256 token, compare cnf.x5t#S256 to peer cert hash
"""
import base64, hashlib, json, ssl, time
import uvloop
from aiohttp import web
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

KEY = ec.generate_private_key(ec.SECP256R1())
PUB = KEY.public_key()
THUMB = open("/certs/client.thumb").read().strip()


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=")


def unb64(s):
    return base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))


def make_token():
    head = b64(json.dumps({"alg": "ES256"}).encode())
    body = b64(json.dumps({"sub": "u1", "exp": int(time.time()) + 3600,
                           "cnf": {"x5t#S256": THUMB}}).encode())
    r, s = decode_dss_signature(KEY.sign(head + b"." + body,
                                         ec.ECDSA(hashes.SHA256())))
    return head + b"." + body + b"." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


TOKEN = make_token()


def verify(tok):
    head, body, sig = tok.split(b".")
    raw = unb64(sig)
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"),
                               int.from_bytes(raw[32:], "big"))
    PUB.verify(der, head + b"." + body, ec.ECDSA(hashes.SHA256()))
    claims = json.loads(unb64(body))
    if claims["exp"] < time.time():
        raise ValueError("expired")
    return claims


async def noop(request):
    return web.json_response({"ok": True})


async def bound(request):
    claims = verify(TOKEN)
    der = request.transport.get_extra_info("ssl_object").getpeercert(True)
    if b64(hashlib.sha256(der).digest()).decode() != claims["cnf"]["x5t#S256"]:
        return web.json_response({"error": "cert mismatch"}, status=401)
    return web.json_response({"sub": claims["sub"], "exp": claims["exp"]})


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain("/certs/server.crt", "/certs/server.key")
    ctx.load_verify_locations("/certs/ca.crt")
    ctx.verify_mode = ssl.CERT_REQUIRED
    app = web.Application()
    app.add_routes([web.get("/noop", noop), web.get("/bound", bound)])
    uvloop.install()
    web.run_app(app, host="0.0.0.0", port=8443, ssl_context=ctx,
                access_log=None, backlog=4096)


main()
