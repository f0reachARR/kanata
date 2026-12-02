#!/usr/bin/env bash
# Checks what the generated rules let through besides the proxy, with kanata in a network
# namespace that routes between a client and another network:
#
# - replies from the client to connections the proxy host opened (input) and to connections
#   from the other network (forward, as for a published port);
# - a connection the client opened before the rules were loaded is cut;
# - an IPv6 client reaches the proxy (neighbour discovery) with `dns.range6`, reaches nothing else
#   of the router over its link-local address, and cannot become the router's default router.
#
# Every combination of `--interface`/`--source` and `--policy accept`/`drop` is run. Nothing
# outside the namespaces is changed. Needs root (sudo), nftables, iproute2, curl and python3.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
ROUTER=kanata-router
CLIENT=kanata-rclient
OTHER=kanata-rother
KANATA="$ROOT/target/debug/kanata"

cleanup() {
    set +e
    for ns in "$ROUTER" "$CLIENT" "$OTHER"; do
        sudo ip netns pids "$ns" 2>/dev/null | xargs -r sudo kill
        sudo ip netns del "$ns" 2>/dev/null
    done
    sudo rm -rf "/etc/netns/$CLIENT"
    sudo rm -rf "$WORK"
}
trap cleanup EXIT

cargo build -q -p kanata --manifest-path "$ROOT/Cargo.toml"

for ns in "$ROUTER" "$CLIENT" "$OTHER"; do
    sudo ip netns add "$ns"
    sudo ip -n "$ns" link set lo up
done
sudo ip link add kq0 netns "$ROUTER" type veth peer name kq1 netns "$CLIENT"
sudo ip link add ko0 netns "$ROUTER" type veth peer name ko1 netns "$OTHER"
sudo ip -n "$ROUTER" addr add 10.97.0.1/24 dev kq0
sudo ip -n "$ROUTER" addr add fd00:97::1/64 dev kq0 nodad
sudo ip -n "$ROUTER" addr add 10.96.0.1/24 dev ko0
sudo ip -n "$CLIENT" addr add 10.97.0.2/24 dev kq1
sudo ip -n "$CLIENT" addr add fd00:97::2/64 dev kq1 nodad
sudo ip -n "$OTHER" addr add 10.96.0.2/24 dev ko1
sudo ip -n "$ROUTER" link set kq0 up
sudo ip -n "$ROUTER" link set ko0 up
sudo ip -n "$CLIENT" link set kq1 up
sudo ip -n "$OTHER" link set ko1 up
sudo ip -n "$CLIENT" route add default via 10.97.0.1
sudo ip -n "$CLIENT" -6 route add default via fd00:97::1
sudo ip -n "$OTHER" route add default via 10.96.0.1
sudo ip netns exec "$ROUTER" sysctl -qw net.ipv4.ip_forward=1
sudo mkdir -p "/etc/netns/$CLIENT"
echo "nameserver 10.97.0.1" | sudo tee "/etc/netns/$CLIENT/resolv.conf" >/dev/null

in_router() { sudo ip netns exec "$ROUTER" "$@"; }
in_client() { sudo ip netns exec "$CLIENT" "$@"; }
in_other() { sudo ip netns exec "$OTHER" "$@"; }

# A service on the client (reached from the router and from the other network), and an echo
# service on the router (for the connection the client opens before the rules).
mkdir -p "$WORK/www"
echo hello >"$WORK/www/index.html"
in_client python3 -m http.server 8009 --bind 10.97.0.2 --directory "$WORK/www" >/dev/null 2>&1 &
cat >"$WORK/echo.py" <<'PY'
import socketserver
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(1024):
            self.request.sendall(data)
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("10.97.0.1", 9998), Echo).serve_forever()
PY
in_router python3 "$WORK/echo.py" >/dev/null 2>&1 &
# A service of the router on every address (like admin.metrics on [::]).
in_router python3 -m http.server 9997 --bind :: --directory "$WORK/www" >/dev/null 2>&1 &
cat >"$WORK/early.py" <<'PY'
# Opens a connection, waits for the rules, and tells whether the connection still works.
import os, socket, sys, time
ready, go = sys.argv[1], sys.argv[2]
s = socket.create_connection(("10.97.0.1", 9998), timeout=5)
s.sendall(b"a")
assert s.recv(1) == b"a"
open(ready, "w").close()
while not os.path.exists(go):
    time.sleep(0.1)
s.settimeout(3)
try:
    s.sendall(b"b")
    print("alive" if s.recv(1) == b"b" else "closed")
except OSError:
    print("cut")
PY
cat >"$WORK/ra.py" <<'PY'
# Sends one IPv6 router advertisement on the interface: a client trying to become the router.
import socket, struct, sys
idx = socket.if_nametoindex(sys.argv[1])
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
# Type 134, code 0, checksum (filled in by the kernel), hop limit, flags, router lifetime 1800s.
s.sendto(struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0), ("ff02::1", 0, 0, idx))
PY
for _ in $(seq 50); do in_router curl -s -o /dev/null http://10.97.0.2:8009/ && break; sleep 0.1; done
linklocal=$(in_router ip -6 -o addr show dev kq0 scope link | awk '{print $4}' | cut -d/ -f1)
for _ in $(seq 50); do
    in_client curl -s -o /dev/null "http://[$linklocal%kq1]:9997/" && break
    sleep 0.1
done
in_client curl -s -o /dev/null "http://[$linklocal%kq1]:9997/" || {
    echo "the router's link-local service is not reachable before the rules"
    exit 1
}

cat >"$WORK/config.toml" <<TOML
api_version = "v1"
[profiles.p]
rulesets = []
[[clients]]
name = "ns"
source = ["10.97.0.2", "fd00:97::2"]
profile = "p"
TOML
cat >"$WORK/kanata.toml" <<TOML
state_dir = "$WORK/state"
mode = "static"
config_file = "$WORK/config.toml"
[listen]
http = ["[::]:18080"]
https = ["[::]:18443"]
transparent = ["[::]:18000"]
interception = "redirect"
[dns]
mode = "fake-ip"
listen = ["10.97.0.1:15353"]
range6 = "fd00:197::/64"
[admin]
socket = "$WORK/admin.sock"
[log]
file = "$WORK/requests.jsonl"
audit = "$WORK/audit.jsonl"
TOML
# For --interface: settings without a configuration file, so that no client sources are known
# (as in managed mode) and only the interface tells clients apart.
sed -e 's/^mode = "static"/mode = "managed"/' -e '/^config_file = /d' "$WORK/kanata.toml" \
    >"$WORK/interface-only.toml"
in_router "$KANATA" run -s "$WORK/kanata.toml" 2>"$WORK/kanata.log" &
for _ in $(seq 50); do sudo test -S "$WORK/admin.sock" && break; sleep 0.1; done

fail() {
    echo "FAIL ($combo): $*"
    in_router nft list ruleset
    exit 1
}

for match in "--interface kq0" "--source 10.97.0.2/32 --source fd00:97::2/128"; do
    for policy in accept drop; do
        combo="$match --policy $policy"
        in_router nft delete table inet kanata 2>/dev/null || true
        rm -f "$WORK/ready" "$WORK/go"
        # shellcheck disable=SC2086
        in_client python3 "$WORK/early.py" "$WORK/ready" "$WORK/go" >"$WORK/early.out" 2>&1 &
        early=$!
        for _ in $(seq 50); do [[ -e "$WORK/ready" ]] && break; sleep 0.1; done
        [[ -e "$WORK/ready" ]] || fail "the early connection did not open: $(cat "$WORK/early.out")"
        settings="$WORK/kanata.toml"
        [[ "$match" == --interface* ]] && settings="$WORK/interface-only.toml"
        # shellcheck disable=SC2086
        "$KANATA" nft-rules -s "$settings" $match --policy "$policy" | in_router nft -f -
        # shellcheck disable=SC2086
        in_router "$KANATA" nft-rules -s "$settings" $match --policy "$policy" --check \
            || fail "--check does not find the loaded rules"
        # shellcheck disable=SC2086
        in_router "$KANATA" nft-rules -s "$settings" $match --policy "$policy" --check \
            --source 10.97.0.3/32 2>/dev/null && fail "--check accepts other sources"
        touch "$WORK/go"
        wait "$early" || true
        [[ "$(cat "$WORK/early.out")" == "cut" ]] || fail "early connection: $(cat "$WORK/early.out")"

        body=$(in_router curl -s --max-time 5 http://10.97.0.2:8009/) || true
        [[ "$body" == "hello" ]] || fail "router to client: $body"
        if [[ "$policy" == accept ]]; then
            body=$(in_other curl -s --max-time 5 http://10.97.0.2:8009/) || true
            [[ "$body" == "hello" ]] || fail "other network to client: $body"
        fi
        # The client still goes through the proxy, over IPv4 and IPv6.
        body=$(in_client curl -4 -s --max-time 10 http://proxy.internal/v1/whoami) || true
        [[ "$body" == *'"client":"ns"'* ]] || fail "IPv4 whoami: $body"
        body=$(in_client curl -6 -s --max-time 10 http://proxy.internal/v1/whoami) || true
        [[ "$body" == *'"client":"ns"'* ]] || fail "IPv6 whoami: $body"
        # A client cannot become the router's IPv6 default router. Advertisements come from
        # link-local addresses, so only --interface can tell they are from a client (with
        # --source, accept_ra must be off on the clients' interfaces).
        if [[ "$match" == --interface* ]]; then
            for _ in 1 2 3; do
                in_client python3 "$WORK/ra.py" kq1
                sleep 1
            done
            route=$(in_router ip -6 route show default)
            [[ -z "$route" ]] || fail "a client's router advertisement was accepted: $route"
        fi
        # And nothing else of the router, also over its IPv6 link-local address.
        in_client curl -s --max-time 3 -o /dev/null http://10.97.0.1:9998/ \
            && fail "the client reached the echo service"
        in_client curl -s --max-time 3 -o /dev/null "http://[$linklocal%kq1]:9997/" \
            && fail "the client reached a service over the link-local address"
        echo "ok: $combo"
    done
done
echo OK
