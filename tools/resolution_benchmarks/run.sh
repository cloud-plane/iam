#!/usr/bin/env bash
# Resolution benchmarks: Python (asyncio) against Rust (axum/tokio), per CPU core.
# See README.md. Usage: ./run.sh {check|build|hotpath|tls|idle|all|clean}
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$HERE/.work"

# ---- settings (override through the environment) ---------------------------
REGISTRY="${REGISTRY:-localhost:5000}"     # registry the cluster nodes can pull from
CTR="${CTR:-$(command -v podman >/dev/null && echo podman || echo docker)}"
CTR_PUSH_ARGS="${CTR_PUSH_ARGS---tls-verify=false}"  # podman flag for a plain-HTTP registry; use "" with docker
KUBECTL="${KUBECTL:-kubectl}"
K6_IMAGE="${K6_IMAGE:-grafana/k6:latest}"
PG_IMAGE="${PG_IMAGE:-postgres:16}"
HOLDER_IMAGE="${HOLDER_IMAGE:-python:3.13-slim}"
K6_CPUS="${K6_CPUS:-2}"                    # CPUs reserved for the hot-path load generator
K6_TLS_CPUS="${K6_TLS_CPUS:-6}"            # CPUs reserved for the mTLS load generator
HOTPATH_STEPS="${HOTPATH_STEPS:-16,64}"    # concurrent clients per step
HOTPATH_DUR="${HOTPATH_DUR:-15}"           # seconds per step
TLS_VUS="${TLS_VUS:-64}"
TLS_DUR="${TLS_DUR:-25}"                   # seconds per step (at least 20)
IDLE_N="${IDLE_N:-10000}"                  # idle connections held open by the idle test
NS_HOT=rb-hotpath
NS_TLS=rb-tls

k() { "$KUBECTL" "$@"; }
log() { printf '\n== %s\n' "$*"; }
need() { command -v "$1" >/dev/null || { echo "missing tool: $1" >&2; exit 1; }; }

cmd_check() {
  need "$CTR"; need "$KUBECTL"; need openssl; need basenc
  k version --request-timeout=10s >/dev/null
  k get nodes -o wide
  echo "ok: tools present, cluster reachable. Registry: $REGISTRY"
}

img() { echo "$REGISTRY/resolution-bench-$1:latest"; }

cmd_build() {
  for t in hotpath-python hotpath-rust tls-python tls-rust; do
    dir="$HERE/${t%%-*}/${t#*-}"
    log "build $t"
    "$CTR" build -t "$(img "$t")" "$dir"
    # shellcheck disable=SC2086
    "$CTR" push $CTR_PUSH_ARGS "$(img "$t")"
  done
}

# ---- hot path ---------------------------------------------------------------
hot_manifests() {
  cat <<Y
apiVersion: v1
kind: Namespace
metadata: {name: $NS_HOT}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: pg, namespace: $NS_HOT}
spec:
  replicas: 1
  selector: {matchLabels: {app: pg}}
  template:
    metadata: {labels: {app: pg}}
    spec:
      containers:
      - name: pg
        image: $PG_IMAGE
        env: [{name: POSTGRES_PASSWORD, value: bench}]
        resources: {requests: {cpu: "2"}, limits: {cpu: "2", memory: 1Gi}}
---
apiVersion: v1
kind: Service
metadata: {name: pg, namespace: $NS_HOT}
spec: {selector: {app: pg}, ports: [{port: 5432}]}
Y
  for t in python rust; do
    case $t in python) dsn="postgresql://postgres:bench@pg:5432/postgres";;
               rust)   dsn="postgres://postgres:bench@pg:5432/postgres";; esac
    cat <<Y
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: hot-$t, namespace: $NS_HOT}
spec:
  replicas: 1          # keep at 1: the test measures one core, scale by arithmetic
  selector: {matchLabels: {app: hot-$t}}
  template:
    metadata: {labels: {app: hot-$t}}
    spec:
      containers:
      - name: app
        image: $(img "hotpath-$t")
        imagePullPolicy: Always
        env:
        - {name: DB_DSN, value: "$dsn"}
        - {name: DB_POOL, value: "10"}
        resources:
          requests: {cpu: "1", memory: 512Mi}
          limits:   {cpu: "1", memory: 512Mi}
---
apiVersion: v1
kind: Service
metadata: {name: hot-$t, namespace: $NS_HOT}
spec: {selector: {app: hot-$t}, ports: [{port: 8000}]}
Y
  done
}

k6_job() { # ns name cpus configmap script extra-env-yaml extra-volumes-yaml extra-mounts-yaml
  local ns=$1 name=$2 cpus=$3 script=$4 env=$5 vols=$6 mounts=$7
  k -n "$ns" delete job "$name" --ignore-not-found >/dev/null
  k apply -f - >/dev/null <<Y
apiVersion: batch/v1
kind: Job
metadata: {name: $name, namespace: $ns}
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 3600
  template:
    spec:
      restartPolicy: Never
      containers:
      - name: k6
        image: $K6_IMAGE
        args: ["run", "/s/$script"]
        env: [$env]
        volumeMounts: [{name: s, mountPath: /s}$mounts]
        resources: {requests: {cpu: "$cpus"}, limits: {cpu: "$cpus"}}
      volumes: [{name: s, configMap: {name: k6-script}}$vols]
Y
}

cmd_hotpath() {
  log "hot path: deploy"
  hot_manifests | k apply -f - >/dev/null
  k -n "$NS_HOT" create cm k6-script --from-file=k6.js="$HERE/hotpath/k6.js" \
    --dry-run=client -o yaml | k apply -f - >/dev/null
  k -n "$NS_HOT" rollout restart deploy/hot-python deploy/hot-rust >/dev/null
  k -n "$NS_HOT" rollout status deploy/pg --timeout=300s
  k -n "$NS_HOT" rollout status deploy/hot-python --timeout=300s
  k -n "$NS_HOT" rollout status deploy/hot-rust --timeout=300s
  local total=$(( 3 * $(echo "$HOTPATH_STEPS" | tr ',' '\n' | wc -l) * (HOTPATH_DUR + 3) + 60 ))
  for t in python rust; do
    log "hot path: $t (about $((total - 60)) s)"
    k6_job "$NS_HOT" "k6-$t" "$K6_CPUS" k6.js \
      "{name: BASE, value: \"http://hot-$t:8000\"},{name: STEPS, value: \"$HOTPATH_STEPS\"},{name: DUR, value: \"$HOTPATH_DUR\"}" "" ""
    k -n "$NS_HOT" wait --for=condition=complete "job/k6-$t" --timeout="${total}s" >/dev/null
    k -n "$NS_HOT" logs "job/k6-$t" | sed -n '/^TARGET/,$p' | tee "$WORK/hotpath-$t.txt"
    pod=$(k -n "$NS_HOT" get pod -l "app=hot-$t" -o name | head -1)
    echo "memory of the application pod after the run: $(( $(k -n "$NS_HOT" exec "$pod" -- cat /sys/fs/cgroup/memory.current) / 1048576 )) MiB"
  done
  log "hot path: done. Raw output in $WORK/hotpath-*.txt"
}

# ---- mTLS -------------------------------------------------------------------
gen_certs() {
  local d="$WORK/certs"
  [ -f "$d/client.thumb" ] && return
  mkdir -p "$d"; (
    cd "$d"
    openssl ecparam -name prime256v1 -genkey -noout -out ca.key
    openssl req -x509 -new -key ca.key -sha256 -days 30 -subj "/CN=bench-ca" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt
    for n in server client; do
      openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out $n.key
      printf "subjectAltName=DNS:tls-python,DNS:tls-rust,DNS:localhost\nextendedKeyUsage=serverAuth,clientAuth\n" > $n.ext
      openssl req -new -key $n.key -subj "/CN=$n" |
        openssl x509 -req -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -sha256 -extfile $n.ext -out $n.crt 2>/dev/null
    done
    openssl x509 -in client.crt -outform DER | openssl dgst -sha256 -binary | basenc --base64url | tr -d '=' > client.thumb
  )
}

tls_deploy() {
  gen_certs
  k create ns "$NS_TLS" --dry-run=client -o yaml | k apply -f - >/dev/null
  local d="$WORK/certs"
  k -n "$NS_TLS" create secret generic certs --dry-run=client -o yaml \
    --from-file="$d/ca.crt" --from-file="$d/server.crt" --from-file="$d/server.key" \
    --from-file="$d/client.crt" --from-file="$d/client.key" --from-file="$d/client.thumb" | k apply -f - >/dev/null
  k -n "$NS_TLS" create cm k6-script --from-file=k6.js="$HERE/tls/k6.js" --dry-run=client -o yaml | k apply -f - >/dev/null
  k -n "$NS_TLS" create cm holder --from-file=holder.py="$HERE/tls/holder.py" --dry-run=client -o yaml | k apply -f - >/dev/null
  for t in python rust; do
    k apply -f - >/dev/null <<Y
apiVersion: apps/v1
kind: Deployment
metadata: {name: tls-$t, namespace: $NS_TLS}
spec:
  replicas: 1
  selector: {matchLabels: {app: tls-$t}}
  template:
    metadata: {labels: {app: tls-$t}}
    spec:
      containers:
      - name: app
        image: $(img "tls-$t")
        imagePullPolicy: Always
        volumeMounts: [{name: c, mountPath: /certs}]
        resources: {requests: {cpu: "1", memory: 1Gi}, limits: {cpu: "1", memory: 1Gi}}
      volumes: [{name: c, secret: {secretName: certs}}]
---
apiVersion: v1
kind: Service
metadata: {name: tls-$t, namespace: $NS_TLS}
spec: {selector: {app: tls-$t}, ports: [{port: 8443}]}
Y
    k -n "$NS_TLS" rollout restart "deploy/tls-$t" >/dev/null
  done
  for t in python rust; do
    k -n "$NS_TLS" rollout status "deploy/tls-$t" --timeout=300s >/dev/null
    # wait until the old pod is gone, so that only the new pod is measured
    until [ "$(k -n "$NS_TLS" get pod -l "app=tls-$t" --no-headers | wc -l)" = 1 ]; do sleep 2; done
  done
}

pod_of() { # python|rust: the running pod of a tls deployment, ignoring terminating ones
  k -n "$NS_TLS" get pod -l "app=tls-$1" --no-headers | awk '$3=="Running"{print "pod/"$1}' | head -1
}

cgroup() { # pod file
  k -n "$NS_TLS" exec "$1" -- cat "/sys/fs/cgroup/$2"
}

tls_step() { # python|rust  noop|bound  reuse(1|0)
  local t=$1 ep=$2 reuse=$3 job="k6-$1-$2-$3" pod c0 c1 t0 t1
  pod=$(pod_of "$t")
  k6_job "$NS_TLS" "$job" "$K6_TLS_CPUS" k6.js \
    "{name: TARGET, value: tls-$t},{name: EP, value: $ep},{name: VUS, value: \"$TLS_VUS\"},{name: REUSE, value: \"$reuse\"},{name: DUR, value: \"$TLS_DUR\"}" \
    ",{name: c, secret: {secretName: certs}}" ",{name: c, mountPath: /certs}"
  # Measure the server CPU over the middle of the run, away from start-up and tear-down.
  sleep 8
  c0=$(cgroup "$pod" cpu.stat | awk '/usage_usec/{print $2}'); t0=$(date +%s.%N)
  sleep $((TLS_DUR - 14))
  c1=$(cgroup "$pod" cpu.stat | awk '/usage_usec/{print $2}'); t1=$(date +%s.%N)
  local mem=$(( $(cgroup "$pod" memory.current) / 1048576 ))
  k -n "$NS_TLS" wait --for=condition=complete "job/$job" --timeout=180s >/dev/null
  printf '%-7s %-6s reuse=%s vus=%s  %s  server_cpu=%s%%  memory=%s MiB\n' "$t" "$ep" "$reuse" "$TLS_VUS" \
    "$(k -n "$NS_TLS" logs "job/$job" | grep '^RESULT' | sed 's/^RESULT //')" \
    "$(echo "$c0 $c1 $t0 $t1" | awk '{printf "%.0f", ($2-$1)/(($4-$3)*1e6)*100}')" "$mem"
}

cmd_tls() {
  log "mTLS: deploy"
  tls_deploy
  log "mTLS: $TLS_DUR s per step. rps = requests/s; server_cpu is of one core."
  {
    for t in python rust; do
      tls_step "$t" noop 1      # TLS floor, connections reused
      tls_step "$t" bound 1     # token verify + certificate binding, connections reused
      tls_step "$t" bound 0     # same, new TLS handshake for every request
    done
  } | tee "$WORK/tls.txt"
}

cmd_idle() {
  tls_deploy
  log "idle connections: $IDLE_N mutual TLS connections held open, memory of the server pod"
  for t in python rust; do
    k -n "$NS_TLS" rollout restart "deploy/tls-$t" >/dev/null
    k -n "$NS_TLS" rollout status "deploy/tls-$t" >/dev/null; sleep 5
    local pod; pod=$(pod_of "$t")
    local before after
    before=$(cgroup "$pod" memory.current)
    k -n "$NS_TLS" delete pod holder --ignore-not-found >/dev/null
    k apply -f - >/dev/null <<Y
apiVersion: v1
kind: Pod
metadata: {name: holder, namespace: $NS_TLS}
spec:
  restartPolicy: Never
  containers:
  - name: h
    image: $HOLDER_IMAGE
    command: ["python", "/h/holder.py"]
    env: [{name: "N", value: "$IDLE_N"},{name: TARGET, value: tls-$t}]
    volumeMounts: [{name: h, mountPath: /h},{name: c, mountPath: /certs}]
    resources: {requests: {cpu: "4", memory: 4Gi}, limits: {cpu: "4", memory: 6Gi}}
  volumes: [{name: h, configMap: {name: holder}},{name: c, secret: {secretName: certs}}]
Y
    for _ in $(seq 150); do k -n "$NS_TLS" logs holder 2>/dev/null | grep -q READY && break; sleep 2; done
    if ! k -n "$NS_TLS" logs holder 2>&1 | grep -q READY; then
      echo "holder did not open $IDLE_N connections; its log:" >&2
      k -n "$NS_TLS" logs holder 2>&1 | tail -15 >&2; exit 1
    fi
    sleep 5
    after=$(cgroup "$pod" memory.current)
    echo "$t: $(k -n "$NS_TLS" logs holder | grep READY)  before=$((before/1048576)) MiB  after=$((after/1048576)) MiB  per connection=$(( (after-before)/IDLE_N/1024 )) KiB"
    k -n "$NS_TLS" delete pod holder >/dev/null
  done | tee "$WORK/idle.txt"
}

cmd_clean() {
  k delete ns "$NS_HOT" "$NS_TLS" --ignore-not-found --wait=false
  rm -rf "$WORK"
}

mkdir -p "$WORK"
case "${1:-}" in
  check)   cmd_check;;
  build)   cmd_build;;
  hotpath) cmd_hotpath;;
  tls)     cmd_tls;;
  idle)    cmd_idle;;
  all)     cmd_check; cmd_build; cmd_hotpath; cmd_tls; cmd_idle;;
  clean)   cmd_clean;;
  *) sed -n '2,3p' "$0"; exit 2;;
esac
