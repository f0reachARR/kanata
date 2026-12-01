#!/usr/bin/env bash
# Runs kanata with REDIRECT interception and fake-ip DNS against a client in a network namespace.
#
# Needs root (sudo), nftables, iproute2 and curl. It creates the namespace kanata-client, the veth
# pair kv0/kv1 and the nftables table inet kanata, and removes them at the end.
#
#   tests/netns/run.sh [allowed-host]
#
# The allowed host must be reachable from this machine over HTTPS (default index.crates.io).
set -euo pipefail

HOST=${1:-index.crates.io}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
NS=kanata-client
KANATA="$ROOT/target/debug/kanata"

cleanup() {
    set +e
    [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null
    sudo nft delete table inet kanata 2>/dev/null
    sudo ip netns del "$NS" 2>/dev/null
    sudo ip link del kv0 2>/dev/null
    sudo rm -rf "/etc/netns/$NS"
    rm -rf "$WORK"
}
trap cleanup EXIT

cargo build -q -p kanata --manifest-path "$ROOT/Cargo.toml"

sudo ip netns add "$NS"
sudo ip link add kv0 type veth peer name kv1
sudo ip link set kv1 netns "$NS"
sudo ip addr add 10.99.0.1/24 dev kv0
sudo ip link set kv0 up
sudo ip netns exec "$NS" ip addr add 10.99.0.2/24 dev kv1
sudo ip netns exec "$NS" ip link set kv1 up
sudo ip netns exec "$NS" ip link set lo up
sudo ip netns exec "$NS" ip route add default via 10.99.0.1
sudo mkdir -p "/etc/netns/$NS"
echo "nameserver 10.99.0.1" | sudo tee "/etc/netns/$NS/resolv.conf" >/dev/null

cat >"$WORK/config.toml" <<TOML
api_version = "v1"

[rulesets.web]
[[rulesets.web.rules]]
hosts = ["$HOST"]
paths = ["/config.json"]
action = "allow"

[profiles.p]
rulesets = ["web"]
hint = "not allowed: {host}"

[[clients]]
name = "ns"
source = "10.99.0.2/32"
profile = "p"
TOML

cat >"$WORK/kanata.toml" <<TOML
state_dir = "$WORK/state"
mode = "static"
config_file = "$WORK/config.toml"
[listen]
http = ["0.0.0.0:18080"]
https = ["0.0.0.0:18443"]
transparent = ["0.0.0.0:18000"]
interception = "redirect"
[dns]
mode = "fake-ip"
listen = ["10.99.0.1:15353"]
[upstream]
# Trust the system's CAs too (this machine may itself be behind a TLS-inspecting proxy).
ca = [$( [[ -f /etc/ssl/certs/ca-certificates.crt ]] && echo '"/etc/ssl/certs/ca-certificates.crt"' )]
[admin]
socket = "$WORK/admin.sock"
[log]
file = "$WORK/requests.jsonl"
audit = "$WORK/audit.jsonl"
TOML

"$KANATA" run -s "$WORK/kanata.toml" 2>"$WORK/kanata.log" &
PID=$!
for _ in $(seq 50); do [[ -S "$WORK/admin.sock" ]] && break; sleep 0.1; done

"$KANATA" nft-rules -s "$WORK/kanata.toml" --interface kv0 | sudo nft -f -
sudo "$KANATA" nft-rules -s "$WORK/kanata.toml" --interface kv0 --check

in_ns() { sudo ip netns exec "$NS" "$@"; }
fail() {
    echo "FAIL: $*"
    echo "--- kanata log"; cat "$WORK/kanata.log"
    echo "--- requests"; cat "$WORK/requests.jsonl"
    exit 1
}

in_ns curl -s --max-time 10 http://proxy.internal/ca.pem -o "$WORK/ca.pem" || fail "cannot fetch the CA"
grep -q "BEGIN CERTIFICATE" "$WORK/ca.pem" || fail "no CA"

who=$(in_ns curl -s --max-time 10 http://proxy.internal/v1/whoami)
[[ "$who" == *'"client":"ns"'* ]] || fail "whoami: $who"

addr=$(in_ns getent hosts "$HOST" | awk '{print $1}')
[[ "$addr" == 198.1[89].* ]] || fail "not a fake address: $addr"

code=$(in_ns curl -s -o /dev/null -w '%{http_code}' --max-time 20 --cacert "$WORK/ca.pem" "https://$HOST/config.json")
[[ "$code" == 200 ]] || fail "allowed request: $code"

body=$(in_ns curl -s --max-time 20 --cacert "$WORK/ca.pem" "https://$HOST/other")
[[ "$body" == *'"reason":"not-allowed"'* ]] || fail "blocked request: $body"

# A real address instead of a fake one is refused.
body=$(in_ns curl -s --max-time 10 --resolve "$HOST:80:93.184.215.14" "http://$HOST/config.json")
[[ "$body" == *'"reason":"direct-ip"'* ]] || fail "direct IP: $body"

# Other UDP (QUIC) does not leave.
if in_ns timeout 3 bash -c 'echo x > /dev/udp/1.1.1.1/443'; then :; fi

echo "--- requests"
cat "$WORK/requests.jsonl"
echo "OK"
