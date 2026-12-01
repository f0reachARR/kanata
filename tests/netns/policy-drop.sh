#!/usr/bin/env bash
# Runs kanata in a network namespace dedicated to it, with `nft-rules --policy drop`, and a client
# in another namespace. Nothing outside the two namespaces is changed. Needs root (sudo),
# nftables, iproute2, curl and python3.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
PROXY=kanata-proxy
CLIENT=kanata-client2
KANATA="$ROOT/target/debug/kanata"

cleanup() {
    set +e
    sudo ip netns pids "$PROXY" 2>/dev/null | xargs -r sudo kill
    sudo ip netns del "$PROXY" 2>/dev/null
    sudo ip netns del "$CLIENT" 2>/dev/null
    sudo rm -rf "/etc/netns/$CLIENT"
    sudo rm -rf "$WORK"
}
trap cleanup EXIT

cargo build -q -p kanata --manifest-path "$ROOT/Cargo.toml"

sudo ip netns add "$PROXY"
sudo ip netns add "$CLIENT"
sudo ip link add kp0 netns "$PROXY" type veth peer name kc0 netns "$CLIENT"
sudo ip -n "$PROXY" addr add 10.98.0.1/24 dev kp0
sudo ip -n "$CLIENT" addr add 10.98.0.2/24 dev kc0
for ns in "$PROXY" "$CLIENT"; do
    sudo ip -n "$ns" link set lo up
done
sudo ip -n "$PROXY" link set kp0 up
sudo ip -n "$CLIENT" link set kc0 up
sudo ip -n "$CLIENT" route add default via 10.98.0.1
sudo mkdir -p "/etc/netns/$CLIENT"
echo "nameserver 10.98.0.1" | sudo tee "/etc/netns/$CLIENT/resolv.conf" >/dev/null

in_proxy() { sudo ip netns exec "$PROXY" "$@"; }
in_client() { sudo ip netns exec "$CLIENT" "$@"; }

# The upstream, inside the proxy namespace.
mkdir -p "$WORK/www"
echo hello >"$WORK/www/index.html"
in_proxy python3 -m http.server 18081 --bind 127.0.0.1 --directory "$WORK/www" >/dev/null 2>&1 &
# A service on the proxy host that clients and others must not reach.
in_proxy python3 -m http.server 9999 --bind 0.0.0.0 --directory "$WORK/www" >/dev/null 2>&1 &
for port in 18081 9999; do
    for _ in $(seq 50); do in_proxy curl -s -o /dev/null "http://127.0.0.1:$port/" && break; sleep 0.1; done
done

cat >"$WORK/config.toml" <<TOML
api_version = "v1"
[rulesets.web]
[[rulesets.web.rules]]
hosts = ["web.example"]
action = "allow"
allow_private = true
[profiles.p]
rulesets = ["web"]
[[clients]]
name = "ns"
source = "10.98.0.2"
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
listen = ["10.98.0.1:15353"]
[private]
allow = ["127.0.0.0/8"]
[upstream]
connect_to = ["web.example:80=127.0.0.1:18081"]
[admin]
socket = "$WORK/admin.sock"
[log]
file = "$WORK/requests.jsonl"
audit = "$WORK/audit.jsonl"
TOML

in_proxy "$KANATA" run -s "$WORK/kanata.toml" 2>"$WORK/kanata.log" &
for _ in $(seq 50); do sudo test -S "$WORK/admin.sock" && break; sleep 0.1; done

"$KANATA" nft-rules -s "$WORK/kanata.toml" --interface kp0 --policy drop --allow-input 22 | in_proxy nft -f -

fail() {
    echo "FAIL: $*"
    sudo cat "$WORK/requests.jsonl"
    in_proxy nft list ruleset
    exit 1
}

body=$(in_client curl -s --max-time 10 http://web.example/)
[[ "$body" == "hello" ]] || fail "allowed request: $body"
body=$(in_client curl -s --max-time 10 http://other.example/)
[[ "$body" == *'"reason":"not-allowed"'* ]] || fail "blocked request: $body"
# Other services of the proxy host are dropped for clients (even on a port kanata does not know).
in_client curl -s --max-time 3 -o /dev/null http://10.98.0.1:9999/ && fail "the client reached port 9999"
# Not even redirected TCP reaches it by address: direct IPs are refused by kanata.
body=$(in_client curl -s --max-time 10 http://10.98.0.1:9999/ || true)
# Loopback inside the proxy namespace still works.
in_proxy curl -s --max-time 3 -o /dev/null http://127.0.0.1:9999/ || fail "loopback was dropped"
echo OK
