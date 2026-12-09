# Deployment and security

## Interception

kanata runs unprivileged and never changes or checks the firewall itself. `kanata nft-rules`
prints reference nftables rules for the settings; the operator (or the caller that creates
clients) adapts and applies them, and keeps them up to date when clients' sources change.

- **redirect** (`listen.interception = "redirect"`): `REDIRECT` in the host or network namespace
  that clients' traffic passes through. The original destination is read from the socket. Works
  for traffic forwarded through the proxy host too.
- **tproxy**: the proxy host is the clients' gateway and `TPROXY` delivers connections to
  `listen.transparent`. Also apply `kanata nft-rules --routes`. Needs `CAP_NET_ADMIN`.
- **none**: no interception. Clients reach the listeners directly, for example because the
  fake-ip range is routed to the proxy host. Only ports 80 and 443 are known. `kanata nft-rules`
  generates nothing in this mode: keep clients from the proxy host's other services yourself, and
  bind `admin.metrics` to loopback or to an interface clients cannot reach.

Listening on ports 80 and 443 directly needs `CAP_NET_BIND_SERVICE`.

`kanata nft-rules` tells clients' traffic apart by source address (`--source`, or in static mode
the clients of the configuration file) and by interface (`--interface`): everything arriving on a
client interface is intercepted and filtered as a client's, whatever its source. In managed mode
the clients are in the store and change at run time, so give `--interface` (or `--source` with
ranges that cover every client).

All TCP from clients goes to the proxy whatever the port: ports and `tunnel` rules change at run
time, so nftables does not decide them. The generated rules drop UDP other than DNS (QUIC
included), other protocols, IPv6 when `dns.range6` is not set (with `--interface`), and clients'
connections to the proxy host's other services (metrics). DNS over TLS (port 853) reaches the
proxy like any TCP and is refused unless a rule allows it; DNS over HTTPS is refused unless a rule
allows the resolver.

### Default policy

Clients' packets always go through chains that end with drop: anything from a client that the
proxy does not handle is dropped, whatever else is configured. Before those chains, the rules
accept clients' replies to connections opened by the host or forwarded from elsewhere (health
checks, SSH into a VM, published ports): only the reply direction, so a connection a client
opened itself, even before the rules were loaded, is still dropped. The host's own traffic on
the loopback interface is accepted first, also to its own address inside a client range. The client chains also
accept IPv6 neighbour discovery and ICMP errors about connections, and drop router
advertisements and redirects, so that a client cannot become the host's router. Those come from
link-local addresses, which only `--interface` recognizes as a client's. With `--source` alone:

- turn off `net.ipv6.conf.<interface>.accept_ra` on the interfaces clients arrive on;
- TCP from any IPv6 link-local address is treated as a client's (it reaches only the listeners),
  since every client has one; this also applies to the host's other neighbours, for example SSH
  over a link-local address;
- UDP and ICMPv6 from link-local addresses, and IPv6 addresses a client configures itself outside
  the listed sources, are not recognized as a client's.

Prefer `--interface` where clients arrive on interfaces of their own. `--policy` decides the
host's other traffic:

- `accept` (default): the base chains accept the host's other traffic. Use it on hosts that also
  run other services or firewalls.
- `drop`: the input and forward base chains drop everything not accepted: loopback, established
  connections, ICMP, clients' traffic to the proxy's listeners, and `--allow-input` ports (for
  example `--allow-input 22`). Use it only on a host or network namespace dedicated to the proxy:
  nftables evaluates the base chains of every table on a hook and a drop in any of them is final,
  so this policy also drops traffic other tables accept.

```sh
kanata nft-rules -s kanata.toml --policy drop --allow-input 22 | sudo nft -f -
```

`tests/netns/policy-drop.sh` runs the proxy in its own namespace with `--policy drop`, and
`tests/netns/replies.sh` checks replies, cut connections and IPv6 clients for each policy.

When interception is missing, clients' traffic leaves without the proxy and the proxy cannot
notice. Check it from each client when setting up and after changing the rules:

```sh
curl http://proxy.internal/v1/whoami
```

`tests/netns/run.sh` sets up a client in a network namespace and checks the whole path.

## Two network interfaces (AWS and similar)

On a cloud network, the proxy host can stand between clients and the outside with two network
interfaces: one where clients' traffic arrives, one that leaves. The example uses AWS; other
clouds with routes to a network interface work the same way.

```text
clients' subnet (route 0.0.0.0/0 → ENI A)        egress subnet (route 0.0.0.0/0 → NAT or IGW)
  client instances ──────────▶ ENI A (ens6) ┌────────┐ ENI B (ens5) ──────────▶ outside
                                10.0.1.10   │ kanata │  10.0.2.10
                                            └────────┘
```

- **Interfaces.** Attach ENI B, in the egress subnet, as the primary interface (device index 0):
  the host's default route, and with it every connection kanata opens (upstreams, secret
  sources), uses ENI B. Attach ENI A, in the clients' subnet, as a second interface. Turn off
  the source/destination check on ENI A only: it receives packets addressed to the outside.
  Keep the check on for the clients, so that AWS drops packets whose source is not the client's
  own address. This, with one client per address, is what makes source addresses trustworthy.
- **Routes.** The clients' subnet routes `0.0.0.0/0` to ENI A. The egress subnet routes
  `0.0.0.0/0` to a NAT gateway (or an internet gateway, with a public address on ENI B).
- **Rules.** Redirect interception with ENI A as the client interface. Every TCP connection and
  DNS query arriving on it is redirected to kanata, so the host forwards nothing and
  `net.ipv4.ip_forward` can stay off.

  ```sh
  kanata nft-rules -s /etc/kanata/kanata.toml --interface ens6 | sudo nft -f -
  ```

  The listeners must accept connections on ENI A's address (`0.0.0.0` or `10.0.1.10`).
- **DNS.** Traffic inside the VPC (addresses in the VPC's range) follows the VPC's local route
  and does not reach ENI A. That includes the Amazon-provided resolver. Point the clients at
  kanata instead, with a DHCP option set or the clients' own resolver settings, and listen on ENI
  A's address on port 53 (`dns.listen = ["10.0.1.10:53"]`, which needs `CAP_NET_BIND_SERVICE`).
  With `fake-ip`, a client that still asks the VPC resolver gets real addresses, and its
  connections to them are refused (`direct-ip`).
- **What does not go through kanata.** Anything within the VPC's range (other instances, VPC
  endpoints) and each client's own instance metadata service stay reachable from the clients.
  Limit the former with security groups and network ACLs, or put clients in a VPC of their own.
  Give client instances no instance profile.
- **Security groups.** ENI A: inbound from the clients' subnet for all TCP (every port is
  intercepted) and UDP 53. ENI B: no inbound; outbound to the upstreams, the secret sources and,
  with `log.otlp`, the OTLP collector.
  Bind `admin.listen` and `admin.metrics` to ENI B's address or loopback; the generated rules
  also drop clients' connections to them.
- **IPv6.** Set `dns.range6`, route `::/0` of the clients' subnet to ENI A too, and give the
  clients IPv6 addresses in their `source`.

## Trusting source addresses

Clients are recognized by source address only. This is safe only when the network prevents
spoofing: a veth or tap per client, source address checks on the router, security groups.
Make sure of this before deploying. PROXY protocol from a trusted L4 load balancer is not
supported yet.

## DNS

With `dns.mode = "fake-ip"` the proxy answers every query with an address from a reserved range,
per client, and never asks upstream. Route the range to the proxy (or hold it on the proxy host
for ports 80 and 443 only). Queries cannot carry data out, every connection is named (also SSH),
and connections to real addresses are refused (`direct-ip`). Tools that look at real addresses
see fake ones, and a name that does not exist only fails when connecting (502 for HTTP).

`tunnel` relays TCP by name without looking at it. Keys stay in the client, and what is sent
cannot be narrowed (for example which repositories over SSH). When keys must not reach clients,
or repositories must be narrowed, use HTTPS with token injection instead. `passthrough` and
`tunnel` cannot stop a client from reaching another site on the same CDN.

## IAM permissions

The proxy host's role needs:

- `ssm:GetParameter` on the parameters (narrow by path, e.g.
  `arn:aws:ssm:ap-northeast-1:123456789012:parameter/agents/*`), and `kms:Decrypt` for
  `SecureString` keys.
- `secretsmanager:GetSecretValue` on the secrets.
- `sts:AssumeRole` on roles named by `assume_role`.

Clients must not reach the metadata endpoint: link-local addresses are refused unless listed in
`private.allow`.

## Who may change what

kanata checks the configuration's consistency but not who asked for it. Before calling the admin
API, the caller should check:

- Who may combine which secret source and secret with which destination. Anyone who can write
  rulesets, profiles or secrets can send any value the proxy can read to a destination they
  choose. `allow_refs` narrows the refs per source.
- Who may add `allow_private` and `relay` rules (`passthrough`, `tunnel`), and `restrict` rules
  that other rulesets cannot widen.
- Who may change clients' sources (they decide who gets which permissions).
- Which warnings require confirmation (`wildcard-inject`,
  `nested-client-delete`).

## Invariants

1. Real values leave the proxy only in injected requests to upstreams (including route targets of
   inject rules with `via_routes`), to brokers in the steps of a rewrite, and to the broker of a
   broker rule (the values of its slots, and whatever was injected into the requests it gets):
   never in the admin API, logs, metrics, responses to clients, assertions, or on disk. The one
   exception is request bodies logged by `log_body`: they are what the client sent, and may
   contain real values the client obtained elsewhere (see "Not protected"); kanata writes none
   of its values into them.
2. Clients reach neither the admin API, nor the secret sources, nor the proxy host's metadata
   endpoint.
3. When the configuration cannot be used, the client is unknown, or fetching a value fails, the
   request is stopped (including the proxy's own endpoints and `forward` hosts; only `/ca.pem` is
   still served). When there is no value or no assignment, it is sent without injecting, except a
   request owned by a rewrite rule, which is refused, and except when a broker answers with a
   response instead of a value.
4. A client's placeholders and assignments are never used for another client's requests.
5. The upstream is chosen by name (SNI, Host, or the fake-ip name) or by a route in the
   configuration, never by the address the client dialed.
6. Injection happens only over decrypted TLS unless a rule says `plaintext = true`.
7. Upstream connections, including those to route targets, are not shared between clients.
   What a route target (a cache) shares between requests is outside kanata.
8. A request owned by a rewrite rule reaches the upstream only as the broker rewrote it, and the
   response of an exchange reaches the client only as the broker rewrote it.

## Not protected

- **Response bodies.** An API that echoes the injected value, or issues credentials (STS, OAuth
  token exchange), hands an equally strong value to the client, unless the endpoint has an
  `exchange` rewrite rule (responses of `sign` rules are not rewritten). This includes
  resource-host endpoints that turn a bearer token into another credential. Narrow destinations
  and the permissions of the assigned credentials.
- **What the client holds during a login.** With a public OAuth client, the authorization code
  and its PKCE verifier are in the client, which can send them out through an allowed destination
  and have them redeemed elsewhere; only a broker that adds a client secret the client does not
  have (a confidential client) prevents it. Device flows are not supported (the client would
  hold the real `device_code`), and tokens issued at the authorization endpoint (implicit or
  hybrid flows) are not seen at all.
- **Brokers.** Rewriting is as safe as the broker: it must refuse requests it does not recognize
  (kanata matches owned paths case-insensitively and percent-decoded, the broker gets them as
  sent), build what it returns from parsed fields rather than replacing placeholders in place,
  and refuse a credential endpoint as a `sign` rule. When the IdP has rotated the tokens and the
  response step cannot complete, the new tokens are lost and the client logs in again.
- **Replaced machines.** Logins stored by a broker are bound to the client's placeholders, which
  change when the client is deleted and created again. A machine replaced without that keeps the
  login, and a client that is a range shares one login among its hosts.
- **Bound tokens.** DPoP, mutual-TLS-bound tokens and `private_key_jwt` with a key held by the
  client cannot work with rewrite rules.
- **Exfiltration through allowed destinations.** What can be sent to an allowed destination can
  leave through it.
- **Where placeholders are sent.** A placeholder sent to a host where it is not injected (nor a
  host of a broker rule with `placeholders = true` for its slot) is refused
  (`placeholder-to-unbound-host`), also when percent-encoded, escaped in JSON or encoded
  in a form. Compressed bodies, bodies over the inspection limit or still streaming, and
  passthrough and tunnel connections are not looked at. This catches mistakes; it is not a
  control, and it does not need to be: placeholders are worthless outside the proxy.
- **Values in memory.** Values are wiped when dropped, but network buffers are not; this keeps
  values in memory briefly, it is not a guarantee.
- **Addresses the proxy host gains later.** The proxy reads its own addresses at start. An
  address added afterwards (a tap or veth per new VM, for example) is only private, so an
  `allow_private` rule matching it reaches the proxy host. Declare the range such addresses
  come from in `private.own`, restart the proxy after adding interfaces, or keep
  `allow_private` rules to exact hosts.
- **Files changed while they are read.** `file` sources and token files are checked against
  `secrets.file_refs` after resolving symbolic links, and then read by their path. Someone who
  can write to an allowed directory can swap a link in between, so only the proxy's user and root
  should be able to write there. The `ca`, `cert` and `key` files and `unix:` endpoints of `grpc`
  and `1password-connect` sources are not limited by `file_refs`; they come from the
  configuration, so whoever may change secret sources decides them.

## Not implemented yet

- Device flows and several logins at one token endpoint (see
  [the design](design/broker-v2.md#not-supported-yet)); decoding compressed responses of
  exchanges (they are refused).
- Per-caller permissions on the admin API (read only or changes, per certificate name), PROXY
  protocol, per-profile CAs.
- Stores shared by several proxies (the interface allows it; only SQLite exists).
