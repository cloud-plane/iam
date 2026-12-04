"""Hot-path microbenchmark: what does one IAM validate cost on asyncio?

Endpoints isolate the cost layers:
  /noop      framework floor (routing, JSON response)
  /verify    + ES256 JWS verify (pyca) + claims parse + JSON body
  /validate  + 2 async DB reads (user, role assignments) + token body build
"""
import base64
import json
import os
import time

import asyncpg
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

KEY = ec.generate_private_key(ec.SECP256R1())
PUB = KEY.public_key()


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=")


def unb64(s):
    return base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))


def make_token(sub):
    head = b64(json.dumps({"alg": "ES256"}).encode())
    body = b64(json.dumps({"sub": sub, "exp": int(time.time()) + 3600,
                           "scope": {"project": "p1"}}).encode())
    r, s = decode_dss_signature(KEY.sign(head + b"." + body,
                                         ec.ECDSA(hashes.SHA256())))
    sig = b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    return head + b"." + body + b"." + sig


TOKEN = make_token("u1")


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
    return JSONResponse({"ok": True})


async def verify_ep(request):
    return JSONResponse(verify(TOKEN))


async def validate_ep(request):
    claims = verify(TOKEN)
    async with request.app.state.pool.acquire() as c:
        user = await c.fetchrow(
            "SELECT id, name, enabled FROM users WHERE id=$1", claims["sub"])
        roles = await c.fetch(
            "SELECT role FROM assignments WHERE user_id=$1", claims["sub"])
    if user is None or not user["enabled"]:
        return JSONResponse({"error": "denied"}, status_code=401)
    return JSONResponse({"user": {"id": user["id"], "name": user["name"]},
                         "roles": [r["role"] for r in roles],
                         "scope": claims["scope"], "exp": claims["exp"]})


async def startup():
    app.state.pool = await asyncpg.create_pool(
        os.environ["DB_DSN"], min_size=4,
        max_size=int(os.environ.get("DB_POOL", "10")))
    async with app.state.pool.acquire() as c:
        await c.execute("""CREATE TABLE IF NOT EXISTS users
            (id text primary key, name text, enabled bool)""")
        await c.execute("""CREATE TABLE IF NOT EXISTS assignments
            (user_id text, role text)""")
        await c.execute("""INSERT INTO users VALUES ('u1','alice',true)
            ON CONFLICT DO NOTHING""")
        if not await c.fetchval("SELECT 1 FROM assignments LIMIT 1"):
            await c.execute("""INSERT INTO assignments
                VALUES ('u1','member'),('u1','reader')""")


app = Starlette(routes=[Route("/noop", noop), Route("/verify", verify_ep),
                        Route("/validate", validate_ep)],
                on_startup=[startup])
