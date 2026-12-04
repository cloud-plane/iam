# Resolution benchmarks

Microbenchmarks behind the performance statements in the TC resolution that
proposes Rust for a new IAM service. Each test compares an asyncio Python
implementation with a Rust (axum/tokio) implementation of the same small
workload, **per CPU core**: every server pod is limited to one CPU and one
worker, so requests/s per pod is requests/s per core.

These are microbenchmarks of isolated pieces. They do not run Keystone or IAM
and they do not measure a complete service.

## What is measured

| Test      | Python                                                             | Rust                         | What it exercises                                                                                                                                                                                                     |
| --------- | ------------------------------------------------------------------ | ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `hotpath` | Starlette + uvicorn (uvloop, httptools) + asyncpg + `cryptography` | axum + tokio + sqlx + `ring` | Three endpoints: `noop` (framework floor), `verify` (ES256 token signature check and claims parse), `validate` (verify plus two database reads and building the token body)                                           |
| `tls`     | aiohttp + uvloop + `ssl`                                           | axum + tokio-rustls (ring)   | Mutual TLS 1.3 termination: `noop` (TLS floor), `bound` (verify an ES256 token and compare its `cnf.x5t#S256` with the client certificate hash, RFC 8705), with connection reuse and with a new handshake per request |
| `idle`    | same servers as `tls`                                              |                              | Server memory with a large number of idle mutual TLS connections held open                                                                                                                                            |

The Rust runtime uses one worker thread (`TOKIO_WORKER_THREADS=1`) to match the
one-core Python pod.

## Requirements

- A Kubernetes cluster with at least 16 free CPUs and 8 GiB free memory (the
  test pods are small, but the load generators reserve CPUs: the hot-path test
  uses 2 + 2 for PostgreSQL, the mTLS test 6, the idle test 4). Use a machine
  that is otherwise idle: results on a loaded host are lower and noisier (see
  "Reading the results").
- `kubectl` configured for that cluster, with permission to create namespaces.
- `podman` or `docker`, and `openssl` (with `basenc` from coreutils) on the
  machine that runs `run.sh`.
- A container registry that both this machine and the cluster nodes can reach,
  for the four benchmark images. The default is `localhost:5000`, which works
  for a single-node cluster on the same host. The cluster also pulls
  `postgres:16`, `grafana/k6` and `python:3.13-slim` from the internet.

For k3s with a plain-HTTP registry on `localhost:5000`, tell the cluster to
trust it in `/etc/rancher/k3s/registries.yaml` and restart k3s:

```yaml
mirrors:
  "localhost:5000":
    endpoint:
      - "http://localhost:5000"
```

A throwaway registry:
`podman run -d -p 5000:5000 --name registry docker.io/library/registry:2`.

## Run

```sh
./run.sh check     # tools present, cluster reachable
./run.sh build     # build the four images and push them to $REGISTRY
./run.sh hotpath   # about 4 minutes with the defaults
./run.sh tls       # about 4 minutes
./run.sh idle      # about 4 minutes
./run.sh all       # all of the above
./run.sh clean     # delete the namespaces and the generated certificates
```

Each command prints its results and also writes them to `.work/`
(`hotpath-python.txt`, `hotpath-rust.txt`, `tls.txt`, `idle.txt`). The first
build compiles the Rust crates and takes several minutes.

Settings, as environment variables:

| Variable                 | Default                 | Meaning                                                                                                                  |
| ------------------------ | ----------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `REGISTRY`               | `localhost:5000`        | Registry for the benchmark images                                                                                        |
| `CTR`                    | `podman`, else `docker` | Container tool                                                                                                           |
| `CTR_PUSH_ARGS`          | `--tls-verify=false`    | Extra `push` arguments (podman flag for a plain-HTTP registry; set to an empty string for `docker` or an HTTPS registry) |
| `KUBECTL`                | `kubectl`               | Use e.g. `"kubectl --context my-cluster"` or `k3s kubectl`                                                               |
| `HOTPATH_STEPS`          | `16,64`                 | Concurrent clients per step (the reference run used 16, 64, 256 at 60 s)                                                 |
| `HOTPATH_DUR`            | `15`                    | Seconds per step                                                                                                         |
| `TLS_VUS`                | `64`                    | Concurrent clients in the mTLS test                                                                                      |
| `TLS_DUR`                | `25`                    | Seconds per mTLS step (at least 20; the CPU is sampled between seconds 8 and `DUR`-6)                                    |
| `IDLE_N`                 | `10000`                 | Idle connections held by the idle test                                                                                   |
| `K6_CPUS`, `K6_TLS_CPUS` | `2`, `6`                | CPUs reserved for the load generators                                                                                    |

Example, a longer hot-path run against a registry on another host:

```sh
REGISTRY=registry.example.net:5000 CTR_PUSH_ARGS= HOTPATH_STEPS=16,64,256 HOTPATH_DUR=60 ./run.sh all
```

## Reading the results

`hotpath` prints a table per implementation, for example:

```
endpoint   vus   req/s    p95 ms
noop       16    23737    1.18
noop       64    24064    4.61
verify     16    10695    2.66
verify     64    10651    7.20
validate   16    6042     3.39
validate   64    6040     19.54
checks passed: 1218434 of 1218434
memory of the application pod after the run: 34 MiB
```

Compare the same endpoint and client count between the two implementations. The
ratio is what matters, not the absolute number, because the absolute number
depends on the CPU. `checks passed` must equal the total: any failure
invalidates the run.

`tls` prints one line per step: `rps`, `p95_ms`, `checks_failed` (must be 0),
the CPU the server used as a percentage of one core (about 100 means the server
is the bottleneck, which is what a per-core test needs), and the memory of the
pod.

`idle` prints the server memory before and after the connections were opened and
the resulting memory per connection.

Reference values, measured with this package on one 16-core node with the
default settings (Python / Rust):

| Test | Python | Rust |
|---|---|---|
| `verify`, req/s per core | 10.7k | 25.1-25.2k |
| `validate`, req/s per core | 6.0k | 11.1-11.7k |
| `noop`, req/s per core | 24k | 58-63k |
| mTLS, new handshake per request, req/s | 1.2k | 4.9k |
| mTLS, token verify and certificate binding, connections reused, req/s | 12.6k | 24.7k |
| mTLS, TLS floor (`noop`), req/s | 45k | 124k (server at 92% of one core: the load generator limits it) |
| Idle mTLS connection, memory per connection | 69 KiB | 34 KiB |
| Server memory before any connection | 34 MiB | 5 MiB |

Results move by 20-30 percent with host load. A run made while other pods used 6
of 16 cores gave Rust about 25 percent lower and a ratio of 1.7-1.8 instead of
2.2-2.4. Run on an idle machine and repeat at least twice.

## Layout

```
run.sh                  entry point
hotpath/k6.js           load script (steps of concurrency, requests/s table)
hotpath/python/         Starlette service, requirements.txt (pinned), Dockerfile
hotpath/rust/           axum service, Cargo.lock, Dockerfile (cargo build --locked)
tls/k6.js               mutual TLS load script
tls/python/, tls/rust/  mutual TLS terminating servers
tls/holder.py           opens N mutual TLS connections and holds them (idle test)
.work/                  generated at run time: certificates, outputs (git-ignored)
```

## Notes

- The hot-path services build an ES256 key at start and issue their own token;
  no real credentials or Keystone data are involved. The `validate` endpoint
  reads two rows from PostgreSQL (created at start) through a pool of 10
  connections.
- The mTLS test creates a throwaway CA and client/server certificates (30 days,
  ECDSA P-256) in `.work/certs`, loads them into a Kubernetes secret in the
  `rb-tls` namespace, and never uses them outside the test. Delete them with
  `./run.sh clean`. Do not commit `.work/`.
- Dependencies of the Python images are pinned in `requirements.txt` and of the
  Rust images in `Cargo.lock`. Base images (`python:3.13-slim`, `rust:1-slim`,
  `debian:stable-slim`, `postgres:16`, `grafana/k6:latest`) are not pinned by
  digest.
- Per-core numbers scale linearly only until another resource saturates (the
  shared database, the network, memory bandwidth). The tests do not claim
  anything beyond one core per pod.
