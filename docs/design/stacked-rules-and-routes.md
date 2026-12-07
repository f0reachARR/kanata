# Design: stacked rules, routes to a cache, and assertions

Status: implemented (all seven steps of the plan), with the differences listed below. The user
documentation ([configuration.md](../configuration.md), [api.md](../api.md),
[deployment.md](../deployment.md), [assertion.md](../assertion.md)) describes the behavior.
Existing configurations and the broker protocol were not kept compatible.

Differences from this design in the implementation:

- Steps ran in the order 1, 2, 3, 4, 5, 7, 6.
- Routes: a routed allow wins over allows without a route (only different routes conflict);
  unclear routes are refused also in monitor mode; a route may target a rewrite rule's host
  outside the paths it owns.
- Assertions: `htu` has no query; `scope` covers only origin credentials carried by
  `via_routes`, and `inj` names where they are; broker-sourced secrets scope per client and keys;
  `assertion = true` needs an `https://` target.
- Header changes may not touch `content-encoding` either.
- Broker rules have a `source` (the grpc broker); method, scheme, host, port and path are fixed
  (the open question was not answered); `sign` and `exchange` are unchanged; there is no scan for
  given values. The broker sees the whole request, including injected values, which the reach
  lists.

## Goal

- Rules that stack: every rule that matches a request takes effect (allow, deny, modify, route),
  instead of only the first match.
- Sending some requests elsewhere, first of all to a separately operated cache server placed in
  front of origins that need authentication (a "mirror": `registry.example.com/**` is sent to
  `https://cache.internal/registry/**`).
- Letting the cache server know, with proof, which client a request comes from and whether
  kanata injected a credential into it, so that it can enforce its own rules.
- Less strictness in kanata where strictness only prevents operator mistakes. Strictness that
  protects kanata's invariants stays.

Non-goals: verifying what a cache server or a broker does with what it receives; caching inside
kanata; routes chosen by brokers or clients.

## Principle: a clear responsibility boundary

kanata checks what protects **its own invariants** ([deployment.md](../deployment.md#invariants)):
where real values go, placeholder binding, client identity, what a broker may change. It does not
try to prevent mistakes that belong to another component (a cache's keying, a broker's behavior),
as long as the boundary with that component is stated.

Validation is split accordingly:

| Kind | Examples | Outcome |
| --- | --- | --- |
| Invariant checks | Where each secret's real value can go; placeholders only to their slot's destinations; fields a broker may not change; rewrite ownership is exclusive; connection-level decisions (`passthrough`, `tunnel`) | Errors, always run |
| Lints | Rules that never take effect, order-dependent modifications, rules covered by a union of others | Warnings, optional, added when needed |

## Responsibility boundary with the cache server

The cache server is a separate project in another repository.

| | kanata | Cache server |
| --- | --- | --- |
| Destination | TLS to the route's target, verified by the target's name; private-address checks | — |
| Assertion | Signs only facts kanata knows: the client, the route, whether kanata injected and with which assignment, the request | Verifies the assertion (signature, `aud`, `exp`, request binding) |
| kanata's real values | Sent only on routes that opt in (`via_routes`), only over TLS | Does not leak or log them |
| Credentials the client holds (`GITHUB_TOKEN`, signed URLs) | Forwarded as sent; not classified | Detecting them, checking them with the origin, remembering authorizations |
| Caching policy | — | Cache keys, separating stored responses, methods, revocation delay |
| Assertion headers sent by the client | Removed | — |

## Routes (mirror form)

A route sends the requests of an allow rule to another URL. It is written in the configuration;
brokers and clients cannot choose a destination.

```toml
[[rulesets.registry.allow]]
name = "via-cache"
hosts = ["registry.example.com"]
methods = ["GET", "HEAD"]
route = { to = "https://cache.internal/registry", allow_private = true, assertion = true }

[[rulesets.registry.inject]]
slot = "token"
hosts = ["registry.example.com"]
header = "authorization"
via_routes = true          # also inject when the request is routed (opt-in)
```

| Key | Meaning |
| --- | --- |
| (rule) `name` | Required on rules with a route: the route's id appears in assertions and must not change when rules are reordered |
| `to` | Required. `https://host[:port][/prefix]`. The request's path and query are appended to the prefix |
| `allow_private` | The target may be a private address (and ranges in `private.allow`) |
| `assertion` | Add a signed assertion (below) |

Semantics:

- The rule is matched against the request as the client sent it. The route changes only where
  it is sent: the upstream host, port and path prefix, and the `host` header.
- Upstream TLS is verified against the target's name (`upstream.ca` applies).
- Injection is decided against the **target**. An inject rule whose hosts do not cover the target
  does not inject into a routed request unless it has `via_routes = true`. Without it, a
  placeholder sent on a routed request is blocked (`placeholder-to-unbound-host`).
- `via_routes` requires an `https://` target, unless the inject rule has `plaintext = true`.
- With `%2F` in the path, every reading must be decided by the same route (or by no route);
  otherwise the request is refused (`bad-path`).
- Validation errors: a route on requests owned by a rewrite rule, or to a rewrite rule's host.
  Only allow rules have routes.
- Not in the first version: upgrades (WebSocket) through a route; the target gets a plain
  request.
- Request records carry the route's target (`routed_to`) next to the rule id (also in
  `GET /v1/logs`).

## Assertions

With `assertion = true`, kanata adds a compact JWS to every routed request.

```text
x-kanata-assertion: <JWS, alg EdDSA (Ed25519), typ "kanata-assertion+jwt">
  iss     the proxy's identifier (a new setting, `assertion.issuer`; proxies sharing a cache
          may share it)
  aud     the route's id (<ruleset>/rules/<name>)
  sub     the client's name
  origin  the URL the client sent the request to (scheme, host, port)
  scope   only when kanata injected: an opaque id of the assignment used
  htm     the method
  htu     the URL as sent to the target
  iat, exp  issued at, expiry (60 seconds)
  jti     a random id
```

- `scope` is `base64url(HMAC-SHA256(scope_key, len(route id) || route id || secret name))`.
  `scope_key` is generated in `state_dir` or read from a file in the settings; proxies that
  share a cache share it, so that their scopes agree. The scope does not change with the
  configuration: revoking access reaches the cache through its own expiry (TTL and
  revalidation), at no cost to its hit rate. It never depends on a
  real value (a hash of the value would let anyone holding it test guesses). Clients that share
  an assignment share a scope, but not necessarily the same credentials: the client writes
  everything around the placeholder (and may repeat the header). A cache that shares responses
  keys them on the scope, the origin, the full URL and the content of the `inj` locations (see
  [assertion.md](../assertion.md)).
- A request without injection carries no `scope`. Whatever credentials the client sent are the
  cache server's to judge.
- An `x-kanata-assertion` header sent by the client is removed.
- The assertion is built from types that cannot hold real values.
- Implemented differences: `htu` has no query (an injected value may be in it); `scope` covers
  only origin credentials carried by `via_routes` (not values written for the target itself),
  and `inj` names where they are; scopes of broker-sourced secrets include the client and keys;
  `assertion = true` needs an `https://` target. The specification is [assertion.md](../assertion.md).
- Keys: generated in `state_dir` like the CA, or given in the settings. The cache server is a
  route target, not a client, so it cannot reach the proxy's own host names (`internal_host` is
  served only to clients). Public keys are given as a JWKS by the admin API
  (`GET /v1/assertion-keys`) and the CLI (`kanata assertion-keys`), and can be written to a file
  for deployment; getting them to the cache server is part of its deployment. Keys rotate by
  `kid`; a new key is published for a while before it signs, and former keys stay published
  (like `ca.publish`).
- kanata ships a specification of the assertion and test vectors (a fixed key, valid and invalid
  tokens) so that the cache server can test against them. Any JWT library can verify the
  assertions.

## Brokers that receive real values

Brokers may receive real values where they need them for authentication. A broker declares which
slots it receives and what it may change:

```toml
[[rulesets.svc.broker]]
name = "hmac"
slots = ["signing_key"]
hosts = ["api.example.com"]
may_change = ["headers"]      # also "query", "body"
```

- It runs after injection and routing, on the request as it will be sent.
- Proposed (not decided): method, scheme, host, port, path and protected headers (`host`,
  hop-by-hop headers, `x-proxy-client`, `x-kanata-assertion`, the headers of inject rules) are
  fixed, as the `rewrite` rules check today. A broker that changes them makes the request fail.
- As a best effort, before sending, kanata looks for the real values it gave the broker in the
  headers, query and inspectable body; one found on its way to a destination outside the slot's
  reach is blocked. Encoded or derived values are not detected.
- The existing `sign` and `exchange` rewrite kinds become special cases. `exchange` stays
  exclusive and keeps rewriting responses (invariant 8).

Implemented as `[[rulesets.<name>.broker]]` with a `source` (the `grpc` broker), in the
conservative form chosen while the open question was unanswered: method, scheme, host, port and
path always fixed; added beside the `sign` and `exchange` rewrite kinds, which are unchanged; no
scan for given values (with the destination fixed, values can only reach the rule's hosts). The
protocol gained `KIND_TRANSFORM` and `RewriteRequest.values`.

Brokers are trusted (decided after implementation): like the cache server, a broker is run by
the operator and is responsible for what it writes. kanata keeps the destination fixed (so the
reach is computed from the configuration, and a broker bug cannot send values elsewhere) and
checks `may_change` as a guard against mistakes. It does not scrub values a broker wrote from
responses, nor keep `inj` in step with headers a broker moved.

## Secret reach

For each client, kanata computes where each secret's real value can go, from the configuration
alone:

```text
secret registry-token
  ├─ inject → registry.example.com:443        (registry/inject/0)
  └─ route  → cache.internal:443              (registry/rules/via-cache, via_routes)
secret signing-key
  └─ broker hmac → api.example.com:443
```

It is shown by `kanata reach CLIENT` and the admin API (`GET /v1/clients/{name}/reach`), and `kanata diff` reports secrets whose
reach grows. Routes forward the client's headers as sent, which may include the client's own
credentials; the output says so for every route.

## Stacked rules

Decided; it comes right after routes. No deployment runs the current format, so it is replaced
outright: there is no migration.

Rules are written in separate tables by kind, and `rules` becomes an unknown key, so that an old
configuration is refused rather than read with a different meaning:

```toml
[[rulesets.github.deny]]
name = "no-delete"
hosts = ["api.github.com"]
methods = ["DELETE"]

[[rulesets.github.restrict]]          # on this host, only GET and POST
hosts = ["api.github.com"]
methods = ["GET", "POST"]

[[rulesets.github.allow]]
hosts = ["api.github.com"]

[[rulesets.registry.allow]]
name = "via-cache"
hosts = ["registry.example.com"]
route = { to = "https://cache.internal/registry" }

[[rulesets.docker.relay]]             # decided before HTTP is read
hosts = ["*.docker.io"]
mode = "passthrough"                  # or "tunnel"
```

- **Matching**: every rule is matched against the request as the client sent it.
- **Decision**: a matching deny blocks (`path-denied`); otherwise a matching allow allows;
  nothing matching is blocked (`not-allowed`). The order of rules and rulesets does not change
  the decision.
- **Exceptions** are written inside a rule. A deny's `unless` (methods, paths) excludes requests
  from that deny only. A `restrict` names hosts and the methods and paths allowed on them; every
  other request to those hosts is denied. Nothing allowed later can widen it, which replaces the
  `derived-rule-widens` warning.
- **Derived allows** (from inject and rewrite rules) join the allows. Deny and `restrict` apply
  to them.
- **Combining allows**: internal addresses are reachable when any matching allow has
  `allow_private`; bodies that cannot be scanned are blocked when any matching allow has
  `on_unscannable = "block"`. Matching allows with different routes are refused
  (`route-conflict`); an allow without a route does not compete with a routed one, whose route
  applies. Unclear routes are refused also in monitor mode.
- **Readings** of a path with `%2F` are decided one by one and the stricter outcome wins, as
  today; they must agree on the route.
- **Relays** (`passthrough`, `tunnel`) stay outside the stacking: they must not overlap HTTP
  rules or rewrite hosts.
- **Rewrite ownership** stays exclusive; monitor mode keeps its meaning.
- **Records**: `rule` is the deny that blocked, or the allow with the route, or the first
  matching allow; `rules` lists every matching allow.
- **Order** of rulesets still ranks inject rules (the first to write a header or parameter wins)
  and rewrite rules (the first that matches owns the request).

Validation keeps the invariant checks (relay overlaps, routes and rewrite rules). The lints
become: an allow covered by a deny without `unless` (`rule-ineffective`, replacing
`rule-shadowed`); an inject rule whose derived allow is covered by a deny (`derived-rule-denied`,
replacing `derived-rule-shadowed`); a derived allow covered by a routed allow
(`derived-rule-routed`); allows with different routes that may match the same requests
(`route-conflict`). Like today, coverage is decided rule by rule, not for unions.

Modifications are attributes of allow rules (`headers`, `respond`), applied in rule order with a
closed vocabulary (set or remove a header to a constant, a fixed response), in fixed phases
(match and decide, modify, route, inject, brokers, send), and only when their rule matches every
reading of the path. Matching the request as sent, with a closed vocabulary,
keeps the invariant checks static; placeholder binding is still checked at runtime on the final
request.

Lints beyond these need exact path set operations (intersection, inclusion, witnesses), which
today's helpers in `path.rs` only approximate (see Verification techniques).

## Invariants

Changes to [deployment.md](../deployment.md#invariants):

1. Real values leave the proxy only in injected requests to upstreams, to route targets of inject
   rules with `via_routes`, and to brokers declared for their slot; never in the admin API,
   logs, metrics, responses to clients, assertions, or on disk.
5. The upstream is chosen by name (SNI, Host, or the fake-ip name) or by a route in the
   configuration; never by the address the client dialed, and never by a broker.
6. Injection happens only over decrypted TLS unless a rule says `plaintext = true`. A routed
   request carries real values only over TLS to the target.
7. Upstream connections, including connections to route targets, are not shared between
   clients. What a route target shares is outside kanata.

## Plan

1. `route` without real values (done).
2. Stacked rules, replacing `rules`, with the checks above.
3. Secret reach: computation, `kanata reach`, the admin API (`openapi.rs`), `diff`.
4. `via_routes`, with TLS enforced.
5. Assertions: signing, keys, JWKS through the admin API and CLI, removal of client-sent
   headers, the specification and test vectors. The cache server can start here.
6. Declared brokers, replacing the `sign` and `exchange` rewrite kinds and the broker messages
   as needed.
7. Modifications (headers, `respond`).

Each step updates the schema, `docs/configuration.md` and `docs/deployment.md` with the behavior.

## Verification techniques

The mandatory checks (secret reach, placeholder binding, fields a broker may not change) are set
operations on hosts and ports, which today's helpers in `host.rs` decide exactly. They need no
solver.

Where other techniques help:

| Technique | Target | Value | Cost |
| --- | --- | --- | --- |
| Differential tests (property-based) | The analysis agrees with the evaluator: secret reach and lints against `Effective::check` and `plan` on generated requests | High; a prerequisite for anything below | Small |
| Bounded model checking of Rust code (for example Kani) | Pure functions in `path.rs` and `host.rs`: no reading keeps a `..` segment, normalizing twice changes nothing, combining the `%2F` readings is monotonic | Medium; covers the detailed path handling | Medium (supported language features not checked) |
| SMT (for example Z3) | Optional lints and semantic diffs: which concrete URLs a change newly allows a client, rules covered by a union of others, witnesses for warnings | Medium; explains changes to operators | Medium to large |
| Model checking of designs (for example TLA+) | Exclusive exchanges and cache drops, configuration swaps, key rotation | Only if problems appear | Large; models drift from code |

The workspace has none of these today (no property-based tests, fuzzing or Kani).

SMT would replace the exact path set operations that lints need (intersection and inclusion of
path globs, which `path.rs` only approximates), in the way policy analyzers such as AWS Zelkova
work. Its main risk is fidelity: a solver proves facts about an encoding, not about the
evaluator. The encoding has to reproduce percent-decoding, case-insensitive matching, collapsing
`//`, the two `%2F` readings, and `*` inside a segment and `**`. Every model the solver returns is
therefore replayed as a concrete request through `Effective::check`, and a disagreement is a bug.

A solver does not run when a configuration is applied (it would need a time bound and a meaning
for "unknown"). It runs offline (`kanata analyze`, or a separate optional crate), so that a native
solver library does not become a build dependency of `kanata-policy`.

Order:

1. Differential tests between the evaluator and the secret reach computation, with plan step 3.
2. Bounded model checking harnesses for `path.rs` and `host.rs`.
3. When lints or semantic diffs are wanted, an offline SMT analysis instead of hand-written path
   set operations, replaying every witness through the evaluator.

## Alternatives

- **Full pipeline where later rules see earlier modifications.** More expressive, but almost
  every analysis would depend on order. Not chosen.
- **First match kept, with stacking only for modifications.** Keeps today's analyses, but an
  allow written early can still undo a deny written later in another ruleset. Not chosen.
- **Destinations chosen by brokers.** Would make destinations unknowable from the configuration
  and break secret reach. Rejected.
- **A client name header only (`x-proxy-client`, as `[[forward]]` does).** It can be forged by
  anything that reaches the cache. Kept only for `[[forward]]`.
- **Mutual TLS between kanata and the cache.** It authenticates kanata but does not bind a client
  to a request. It may be added as transport protection.
- **Credential classes in kanata (injected, client-held, none).** Classifying client-held
  credentials is the cache server's job. Dropped.

## Open questions

- Brokers: whether the path stays fixed, or may change with the decision checked again on the
  request the broker returns. No use case found so far: signing schemes (HMAC, SigV4, OAuth 1.0a,
  presigned URLs) change headers or the query only, and APIs with credentials in the path
  (webhook URLs, bot tokens) would be better served by inject rules writing into the path, which
  is not planned for now.
- Whether routes need a path mapping beyond appending to a prefix (stripping a prefix). The
  first version only appends.
- Whether lints and semantic diffs are wanted at all, which decides whether the SMT analysis
  is built.
