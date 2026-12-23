# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

# `iam-dev`: a throwaway single-node IAM for client development.
#
# One `keystone` process (in-memory SQLite, in-process regorus policies,
# embedded Raft) on loopback. A private SPIRE server and agent run next to it
# only because the admin socket, which `keystone-manage bootstrap` needs,
# requires SPIFFE. Every start is a fresh deployment.
{
  lib,
  writeShellApplication,
  coreutils,
  curl,
  gawk,
  gnugrep,
  openssl,
  spire,
  keystone,
  src,
}:
writeShellApplication {
  name = "iam-dev";

  runtimeInputs = [
    coreutils
    curl
    gawk
    gnugrep
    openssl
    spire
    keystone
  ];

  text = ''
    usage() {
      cat <<'USAGE'
    Usage: iam-dev [--help]

    Run a throwaway single-node IAM in the foreground until Ctrl-C.
    All state is recreated on every start.

    Environment:
      IAM_DEV_STATE_DIR     state directory (default: $XDG_RUNTIME_DIR/iam-dev
                            or /tmp/iam-dev-$UID)
      IAM_DEV_PORT          public API port (default: 8080). osc registers
                            passkeys only against port 8080.
      IAM_DEV_METRICS_PORT  health and metrics port (default: 8099)
      IAM_DEV_RAFT_PORT     Raft port (default: 50051)
      IAM_DEV_SPIRE_PORT    SPIRE server port (default: 13081)
      IAM_DEV_PASSWORD      admin password (default: password)
      IAM_DEV_POLICY_DIR    Rego policies (default: the ones of this build)
      OS_<SECTION>__<KEY>   override any keystone.conf option
    USAGE
    }

    case "''${1:-}" in
      "") ;;
      -h | --help) usage; exit 0 ;;
      *) usage >&2; exit 2 ;;
    esac

    port="''${IAM_DEV_PORT:-8080}"
    metrics_port="''${IAM_DEV_METRICS_PORT:-8099}"
    raft_port="''${IAM_DEV_RAFT_PORT:-50051}"
    spire_port="''${IAM_DEV_SPIRE_PORT:-13081}"
    password="''${IAM_DEV_PASSWORD:-password}"
    policy_dir="''${IAM_DEV_POLICY_DIR:-${src}/policy}"
    url="http://localhost:$port"
    trust_domain=example.org

    if [ -n "''${IAM_DEV_STATE_DIR:-}" ]; then
      state="$IAM_DEV_STATE_DIR"
    elif [ -n "''${XDG_RUNTIME_DIR:-}" ]; then
      state="$XDG_RUNTIME_DIR/iam-dev"
    else
      state="/tmp/iam-dev-$(id -u)"
    fi

    die() {
      echo "iam-dev: $*" >&2
      exit 1
    }

    # The state directory is wiped on start: only ever wipe one of our own.
    umask 077
    marker="$state/.iam-dev"
    if [ -e "$state" ]; then
      [ -O "$state" ] && [ -f "$marker" ] ||
        die "$state exists and was not created by iam-dev; refusing to use it"
      if [ -f "$state/pid" ] && kill -0 "$(cat "$state/pid")" 2>/dev/null; then
        die "already running (pid $(cat "$state/pid"), state $state)"
      fi
      rm -rf "$state"
    fi
    mkdir -p "$state/fernet-keys" "$state/audit" "$state/spire" "$state/spire-agent"
    touch "$marker"
    echo "$$" >"$state/pid"

    pids=()
    cleanup() {
      trap - EXIT INT TERM
      # Keystone (started last) first, so it does not log about a gone SPIRE.
      for ((i = ''${#pids[@]} - 1; i >= 0; i--)); do
        kill "''${pids[i]}" 2>/dev/null || true
        wait "''${pids[i]}" 2>/dev/null || true
      done
      rm -f "$state/pid"
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    # wait_for <description> <pid> <command...>
    wait_for() {
      local what="$1" pid="$2"
      shift 2
      for _ in $(seq 1 300); do
        "$@" >/dev/null 2>&1 && return 0
        kill -0 "$pid" 2>/dev/null || die "$what: process exited, see $state/*.log"
        sleep 0.2
      done
      die "$what: timed out, see $state/*.log"
    }

    for p in "$port" "$metrics_port" "$raft_port" "$spire_port"; do
      if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
        die "port $p is already in use (see iam-dev --help)"
      fi
    done

    # --- SPIRE -------------------------------------------------------------
    server_sock="$state/spire.sock"
    agent_sock="$state/agent.sock"
    cat >"$state/spire-server.conf" <<EOF
    server {
        bind_address = "127.0.0.1"
        bind_port = "$spire_port"
        trust_domain = "$trust_domain"
        data_dir = "$state/spire"
        log_level = "WARN"
        socket_path = "$server_sock"
    }
    plugins {
        DataStore "sql" {
            plugin_data {
                database_type = "sqlite3"
                connection_string = "$state/spire/datastore.sqlite3"
            }
        }
        KeyManager "memory" { plugin_data {} }
        NodeAttestor "join_token" { plugin_data {} }
    }
    EOF
    cat >"$state/spire-agent.conf" <<EOF
    agent {
        data_dir = "$state/spire-agent"
        log_level = "WARN"
        server_address = "127.0.0.1"
        server_port = "$spire_port"
        socket_path = "$agent_sock"
        trust_domain = "$trust_domain"
        insecure_bootstrap = true
    }
    plugins {
        KeyManager "memory" { plugin_data {} }
        NodeAttestor "join_token" { plugin_data {} }
        WorkloadAttestor "unix" { plugin_data {} }
    }
    EOF

    echo "iam-dev: starting SPIRE (state: $state)"
    spire-server run -config "$state/spire-server.conf" >"$state/spire-server.log" 2>&1 &
    pids+=("$!")
    wait_for "SPIRE server" "$!" spire-server healthcheck -socketPath "$server_sock"

    token=$(spire-server token generate -socketPath "$server_sock" \
      -spiffeID "spiffe://$trust_domain/agent" | awk '{print $2}')
    spire-agent run -config "$state/spire-agent.conf" -joinToken "$token" \
      >"$state/spire-agent.log" 2>&1 &
    pids+=("$!")
    wait_for "SPIRE agent" "$!" spire-agent healthcheck -socketPath "$agent_sock"

    spire-server entry create -socketPath "$server_sock" \
      -parentID "spiffe://$trust_domain/agent" \
      -spiffeID "spiffe://$trust_domain/keystone" \
      -selector "unix:uid:$(id -u)" >/dev/null

    # --- Keystone ------------------------------------------------------------
    openssl rand -base64 32 | tr '+/' '-_' >"$state/fernet-keys/0"

    # Self-signed CA and leaf for the Raft storage.
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$state/ca.key" \
      -out "$state/ca.crt" -subj "/CN=iam-dev-CA" -days 30 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout "$state/tls.key" \
      -out "$state/tls.csr" -subj "/CN=127.0.0.1" \
      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
    openssl x509 -req -in "$state/tls.csr" -CA "$state/ca.crt" \
      -CAkey "$state/ca.key" -CAcreateserial -out "$state/tls.crt" -days 30 \
      -copy_extensions copyall 2>/dev/null

    conf="$state/keystone.conf"
    cat >"$conf" <<EOF
    [DEFAULT]
    use_stderr = true
    public_endpoint = $url

    [api_policy]
    engine = regorus
    regorus_policies_path = $policy_dir

    # Test loops authenticate in bursts from one address.
    [rate_limit_global_ip]
    enabled = false
    [rate_limit_user_auth]
    enabled = false

    [auth]
    methods = password,token,totp,openid,application_credential,x509,mapped,ec2credential

    [token]
    provider = fernet

    [database]
    connection = sqlite::memory:

    [fernet_tokens]
    key_repository = $state/fernet-keys
    [credential]
    key_repository = $state/fernet-keys

    [interface_public]
    tcp_address = 127.0.0.1:$port
    type = "http"

    [interface_metrics]
    tcp_address = 127.0.0.1:$metrics_port

    [interface_admin]
    socket_path = $state/keystone.sock
    trust_domains = $trust_domain
    admin_svid = spiffe://$trust_domain/keystone

    [distributed_storage]
    path = $state/raft/db
    node_cluster_addr = https://127.0.0.1:$raft_port
    node_listener_addr = 127.0.0.1:$raft_port
    node_id = 0
    tls_client_ca_file = $state/ca.crt
    tls_cert_file = $state/tls.crt
    tls_key_file = $state/tls.key
    dev_mode = true

    [webauthn]
    driver = raft
    enabled = true
    relying_party_id = localhost
    relying_party_origin = $url

    [mapping]
    cluster_salt = "$(openssl rand -hex 32)"

    [audit]
    spool_dir = $state/audit
    node_id = iam-dev
    EOF

    KEYSTONE_DEV_KEK="$(openssl rand -hex 32)"
    export KEYSTONE_DEV_KEK
    export KEYSTONE_ALLOW_ENV_KEK=1
    export SPIFFE_ENDPOINT_SOCKET="unix://$agent_sock"

    echo "iam-dev: starting keystone"
    keystone --config "$conf" >"$state/keystone.log" 2>&1 &
    keystone_pid=$!
    pids+=("$keystone_pid")
    wait_for "keystone" "$keystone_pid" curl -sf "http://127.0.0.1:$metrics_port/health"
    wait_for "keystone admin socket" "$keystone_pid" test -S "$state/keystone.sock"

    keystone-manage --config "$conf" bootstrap \
      --bootstrap-password "$password" \
      --bootstrap-public-url "$url" >"$state/bootstrap.log" 2>&1 ||
      die "bootstrap failed, see $state/bootstrap.log"

    # --- Client configuration ------------------------------------------------
    # The passkey plugin identifies the user by ID.
    auth_request=$(printf '{"auth":{"identity":{"methods":["password"],"password":{"user":{"name":"admin","domain":{"id":"default"},"password":"%s"}}}}}' \
      "$password")
    user_id=$(curl -sf -H 'Content-Type: application/json' -d "$auth_request" \
      "$url/v3/auth/tokens" | grep -o '"user":{[^}]*}[^}]*}' |
      grep -o '"id":"[0-9a-f-]*"' | tail -n 1 | cut -d'"' -f4) || user_id=""
    [ -n "$user_id" ] || die "could not determine the admin user ID"

    # No token cache: a cached token outlives the deployment it came from.
    cat >"$state/clouds.yaml" <<EOF
    cache:
      auth: false
    clouds:
      iam-dev:
        auth_type: v3password
        identity_api_version: "3"
        auth:
          auth_url: $url
          username: admin
          password: "$password"
          user_domain_id: default
          project_name: admin
          project_domain_id: default
      # Passkey registration is only served under /v4.
      iam-dev-v4:
        auth_type: v3password
        identity_api_version: "3"
        identity_endpoint_override: $url/v4/
        auth:
          auth_url: $url
          username: admin
          password: "$password"
          user_domain_id: default
          project_name: admin
          project_domain_id: default
      iam-dev-passkey:
        auth_type: v4passkey
        auth:
          auth_url: $url/v4
          user_id: $user_id
    EOF
    cat >"$state/env" <<EOF
    export OS_CLIENT_CONFIG_PATH=$state/clouds.yaml
    export OS_CLOUD=iam-dev
    EOF

    cat <<EOF

    iam-dev is ready at $url (admin / $password)

      source $state/env
      osc auth show

    Logs: $state/keystone.log
    Stop with Ctrl-C.
    EOF

    wait "$keystone_pid"
  '';

  meta = {
    description = "Throwaway single-node IAM for client development";
    license = lib.licenses.asl20;
  };
}
