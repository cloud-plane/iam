import asyncio, os, resource, ssl, sys
resource.setrlimit(resource.RLIMIT_NOFILE, (65536, 65536))
N = int(os.environ["N"]); HOST = os.environ["TARGET"]
ctx = ssl.create_default_context(cafile="/certs/ca.crt")
ctx.check_hostname = False
ctx.load_cert_chain("/certs/client.crt", "/certs/client.key")
ok = 0
async def one(sem):
    global ok
    async with sem:
        r, w = await asyncio.open_connection(HOST, 8443, ssl=ctx)
        w.write(b"GET /noop HTTP/1.1\r\nHost: x\r\n\r\n"); await w.drain()
        await r.readuntil(b"}")
        ok += 1
        return w
async def main():
    sem = asyncio.Semaphore(100)
    ws = await asyncio.gather(*[one(sem) for _ in range(N)])
    print("READY", ok, flush=True)
    await asyncio.sleep(3600)
asyncio.run(main())
