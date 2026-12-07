# Design: broker protocol v2 and rewrite rules

Status: implemented, with the differences listed below. Statements about the code cite it with
line numbers as of commit `fac2d86`, before the implementation; the user documentation
([configuration.md](../configuration.md), [api.md](../api.md),
[deployment.md](../deployment.md)) describes the behavior.

Differences from this design in the implementation:

- Compressed upstream responses of exchanges are refused with 502 (`rewrite-failed`) rather than
  decoded; `accept-encoding: identity` is sent, so only servers that ignore it are affected.
- Request records carry the rewrite rule's id in `rule`.
- Unusual spellings of an owned path are refused (`rewrite-required`, after the traffic rules)
  before the broker: a path with `%2F` whose readings are owned by different rules, or by an
  exchange rule in one reading only (a sign rule owning one reading signs it), and a path a rule owns only when read loosely (encoded
  white space, `?` or `#`, trailing dots; `path::loose_reading`), which would otherwise not be
  owned and could be sent as it is. Correct clients do not send them.
- An exchange is admitted by the rewrite limits once, before the request step, and keeps its
  concurrency slot until it ends: the response step is never refused by the limits. A refused
  exchange drops nothing from the cache.
- Slots with `fields` may be assigned secrets from `grpc` sources only (`slot-fields-source`).
- Not covered by tests yet: shutdown during an exchange, HTTP/2 and WebSocket through a sign
  rule, and a deleted and re-created client (the broker side of the binding is the broker's).

## Goal

A client runs an OAuth flow by itself (authorization code with PKCE, refresh, revocation), as any
OAuth client would, and still never holds a real access or refresh token. It sees only its
placeholders; the real tokens live in an external broker and are injected by kanata on the way to
the resource hosts.

Today the token endpoint's response goes back to the client unchanged, so an API that issues
credentials hands the client real tokens ([deployment.md](../deployment.md#not-protected),
"Response bodies"). Docker's sandbox credential capability (`com.docker.sandbox/credential@1`,
`oauth`) covers a similar need with fixed sentinels, but assumes the real token is already on the
host; this design also covers the client's own login.

The mechanism is general: a **rewrite rule** hands a request to the broker, which may change it
within limits, and, for credential endpoints, hands it the response too. OAuth is the first use;
request signing (the `sign` extension named in deployment.md, "Not implemented yet") is the
second.

## Prerequisite: explicit clients only

`default_profile` is removed first, in its own change. Every client is then declared, with a name
that the operator creates and deletes.

A default client (`~<address>`) is identified by its address alone, and its state lives until it
has been idle for 24 hours (`release_idle_defaults`). A login
stored for such a client would pass to the next machine that gets the address within that time.
Static secrets do not care, because every default client shares them; values that belong to one
client do. Deleting a declared client already drops its placeholders (`purged_clients`,
called from `App::drop_client_state`), which is the signal the
broker binding below relies on.

The cost is a configuration change per machine created or destroyed (a generation and an audit
record each); history keeps a bounded number of generations.

## Overview

kanata still sends the request to the identity provider (IdP) itself, under its rules, logs and
upstream settings. The broker only rewrites: it puts the real tokens into the request and replaces
the tokens in the response with the client's placeholders.

```text
client                    kanata                          broker              IdP
  │ POST /oauth/token       │                                 │                  │
  │ (refresh placeholder)   │ Rewrite(target, request) ─────▶ │                  │
  │ ──────────────────────▶ │ ◀── request with the real       │                  │
  │                         │     refresh token, state        │                  │
  │                         │ ──────────────────────────────────────────────────▶│
  │                         │ ◀──────────────────────────────── real tokens ─────│
  │                         │ Rewrite(target, state,          │                  │
  │                         │         response) ────────────▶ │ stores tokens    │
  │ ◀── placeholders ────── │ ◀── response with placeholders  │                  │
  │                         │ drops its cached values         │                  │
  │                         │                                 │                  │
  │ GET api (Bearer <ph>)   │ Resolve → real access token, injected              │
  │ ──────────────────────▶ │ ─────────────────────────────────────────────▶ resource host
```

1. **Login.** The client sends `grant_type=authorization_code` to the token endpoint. The broker
   passes the grant on (adding a client secret the client does not have, for a confidential
   client); in the response it stores the tokens for this client and replaces them with the
   client's placeholders.
2. **API calls.** The client sends its access-token placeholder; an inject rule replaces it with
   the real token, as today (field `access_token` of the slot).
3. **Expiry.** When the access token has expired, `Resolve` answers with a 401 for the client
   instead of a value; the client refreshes, as it would against the real API.
4. **Refresh.** The client sends `grant_type=refresh_token` with its refresh-token placeholder.
   The broker puts in the real refresh token, and stores the rotated tokens from the response.
5. **Logout.** The revocation endpoint has an exchange rule too; the broker puts in the real token
   and forgets it.

The broker owns everything specific to OAuth: grant types, field names, rotation, persistence.
kanata keeps no login state: after an exchange it drops its cached values of the target, and the
next request resolves again.

## Broker protocol v2

The protocol is replaced, not extended: `kanata.broker.v1` is removed (see
[Migration](#migration)).

```proto
syntax = "proto3";

package kanata.broker.v2;

import "google/protobuf/duration.proto";
import "google/protobuf/timestamp.proto";

service Broker {
  // The value of a reference for a client.
  rpc Resolve(Target) returns (Resolution);
  // Rewrite a request before it is sent upstream, or its response before it is returned.
  rpc Rewrite(RewriteRequest) returns (RewriteResponse);
}

message Target {
  string ref = 1;                         // the secret's `ref`
  string client = 2;
  map<string, string> keys = 3;           // keys the inject rule took out (empty in Rewrite)
  map<string, string> placeholders = 4;   // field -> this client's placeholder for the slot
}

message Resolution {
  Value value = 1;                   // absent: no value
  string reason = 2;                 // why there is no value; logged, never sent to the client
  google.protobuf.Duration ttl = 3;  // absent: the default; zero: do not cache
  HttpResponse response = 4;         // only without a value: answer the client with this
}

message Value {
  map<string, bytes> fields = 1;              // "value" for slots without fields
  google.protobuf.Timestamp expires_at = 2;
}

enum Kind {
  KIND_UNSPECIFIED = 0;
  KIND_EXCHANGE = 1;  // credential endpoints: the response is rewritten too
  KIND_SIGN = 2;      // the request only; the response goes to the client as it is
}

message RewriteRequest {
  Target target = 1;
  string rule = 2;              // the rewrite rule's `name`
  Kind kind = 3;
  bytes state = 4;              // empty for a request; for a response, what the request step returned
  oneof message {
    HttpRequest request = 5;    // as the client sent it
    HttpResponse response = 6;  // as the upstream answered (exchange only)
  }
}

message RewriteResponse {
  bytes state = 1;              // kept by kanata and sent back with the response step
  oneof message {
    HttpRequest request = 2;    // send this upstream
    HttpResponse response = 3;  // return this to the client (from the request step: without
                                // sending anything upstream)
  }
}

message HttpRequest {
  string method = 1;
  string url = 2;               // https://host/path?query; see below
  repeated Header headers = 3;
  bytes body = 4;
}

message HttpResponse {
  uint32 status = 1;
  repeated Header headers = 2;
  bytes body = 3;
}

message Header {
  string name = 1;
  bytes value = 2;
}
```

The standard gRPC health service is still used for health. A message with neither member of a
`oneof` set is an error in every place.

### Changes from v1

| v1 | v2 | Why |
| --- | --- | --- |
| `secret`, `profile`, `ruleset`, `slot` | Removed | They are names in kanata's configuration and say nothing the broker needs: `ref` says what, `client` says whose. A broker that authorized by profile loses that input. Renaming a ruleset or slot still ends logins, because placeholders are issued per `<ruleset>.<slot>` (below) |
| — | `Target.placeholders` | Binds a value to one generation of the client (below) |
| `oneof { Value, NoValue }` | `value` absent means no value; `reason` explains | One message and one oneof fewer |
| `CachePolicy { oneof { ttl, no_store } }` | `ttl`: absent or zero | `Duration` is a message, so absence and zero differ |
| Reserved numbers (8–10, 3) | None | Slot fields are `fields` and `Target.placeholders`, deny is `Resolution.response`, signing and request context are sign rules ([Request context](#request-context)) |
| — | `Resolution.response`, `Rewrite` | New |

### Binding values to placeholders

Every `Target` carries the client's current placeholders for the slot, keyed by field name
(`value` for a slot without fields). They change when the client is deleted, created again, or
loses an address range (`purged_clients`), when its `expires_at` passes (`App::expire_clients`), when
the slot's ruleset or the slot is renamed, or when an operator registers values (`POST
/v1/placeholders`). Widening a client's range does not change them: the new addresses share the
client's logins.

A broker that stores values per client MUST store, with them, the placeholders it was given (or
returned) when they were stored, and answer `Resolve` and `Rewrite` from them only when each
stored field's placeholder equals the current one. It looks values up by (ref, client) and
compares; it never looks up by placeholder. Matching per field means that adding a field to a
slot does not end every login. Otherwise it treats the client as not logged in.

kanata does not check this; it is part of the broker contract. Since kanata never tells the
broker that placeholders changed, a broker cleans up stored values by its own policy (refresh
token lifetime, time unused). A `Release` notification can be added later as an RPC without
breaking anything.

### Resolve

- Unchanged in meaning: it may be cached, coalesced and retried; its timeout is the source's
  `timeout` (default 2s). A `Value` with no fields is an error. A field that an inject rule names
  and the value lacks is `secret-unavailable`, as a missing value is today
  (`handler::values::field_refs`).
- A broker returns only the fields inject rules use. For OAuth that is the access token, never the
  refresh token, so that the refresh token never sits in kanata's cache.
- **No value** (`value` and `response` absent): the request is sent without injecting, as today.
- **A response instead of a value** (`response` set): the request is not sent upstream; the client
  gets this response. Its status must be 400–599 (a broker cannot fake a success); `value` and
  `response` together are an invalid answer. When several inject rules of a request resolve,
  all are awaited, and if any answers with a response, the first in rule order is returned and
  nothing is sent. It does not trigger
  `refresh_on_status`, which is about upstream statuses, and it is never served stale (only values
  are, `cache::Inner::get` in kanata-secrets). The request is recorded with the decision
  `answered`. Header rules are those of rewrite answers (below).
- This is how an expired access token is reported: `401` with `WWW-Authenticate: Bearer
  error="invalid_token"`, so the client refreshes. Today an expired value is a fetch failure and
  the request is refused as `secret-unavailable` (`Inner::fetch_and_store`, `handler::values::fetch_values`), which an
  OAuth client cannot recover from. kanata caches a value only until `expiry_margin` (60s) before
  its `expires_at` (`Inner::fetch_and_store`), so in that last minute every request resolves again. The
  margin is therefore part of the contract: a broker answers 401 (or refreshes on its own) from
  60 seconds before expiry rather than keep returning the old value, which would run every
  request of that minute into the fetch rate limit.
- `ttl` can only shorten caching (`Inner::fetch_and_store`). Absent means the source's `cache_ttl` for a
  value, and `min(10s, max(cache_ttl, 1s))` for no value or a response; zero means
  not cached.
- Errors are gRPC statuses, as in v1: `NOT_FOUND` and `PERMISSION_DENIED` are cached like no
  value, others are failures. Status messages are logged, so they must not contain secret
  material.

### Rewrite

A rewrite rule has a `kind`, passed to the broker:

| | `exchange` | `sign` |
| --- | --- | --- |
| For | Credential endpoints: token, revocation | Request signing, request context |
| Steps | Request, then response | Request only |
| Upstream response | Read whole, rewritten by the broker | Streamed to the client as it is |
| Serialized per target | Yes | No |
| Drops cached values | Yes | No |
| Upgrades | Refused | Allowed |

**Request step.** kanata sends the request as the client sent it, with the rule's name and kind,
and no `state`. The broker answers with either

- a `request`, sent upstream. Its `method`, and the scheme, host and path of its `url`, must be
  byte-equal to those kanata sent; the query may differ (for signatures in the query). Headers and
  body are the broker's. Its `state` is kept for the response step; or
- a `response`, returned to the client without sending anything upstream: to refuse a request the
  broker does not recognize, to answer a second refresh from tokens just stored, or a revocation
  when there is nothing to revoke. There is no response step.

**Response step** (exchange only). kanata sends the upstream's response with the `state` of the
request step. The broker must answer with a `response`.

**The broker refuses what it does not recognize.** kanata decides ownership on a normalized path
(lower-cased, percent-decoded, `//` collapsed, either `%2F` reading:
`kanata_policy::path`), and the broker gets the path as the client sent it. A
broker therefore MUST answer the request step with an error response (400) for any rule name,
kind, path, method, grant type or content type it does not expect, rather than pass the request
through: `/v1/oauth/%74oken` and `/v1/oauth/token/` are owned by a rule for `/v1/oauth/token`, and
an unchanged request would reach the IdP, which may read either as the token endpoint. It MUST
build the upstream request and the client's response from parsed, allowed fields, never by
replacing placeholders in an otherwise untouched message: a client could otherwise put the real
refresh token into any parameter the IdP echoes (error descriptions, token exchange,
introspection).

**Kinds are part of the contract.** A broker MUST refuse a request for a credential endpoint whose
kind is `sign`: the upstream's answer would reach the client unrewritten. In a sign rule it MUST
NOT insert a value that is dangerous when echoed or exchanged by the upstream (a bearer token, a
refresh token); signatures and request-scoped values are fine. Revocation is an exchange, even
when its response carries no token: it changes stored values.

**Order and lifetime.**

- Never retried, never coalesced, never cached: an authorization code is single-use and a refresh
  may rotate tokens.
- Exchanges are serialized per target: at most one (request step, upstream exchange and response
  step) runs at a time per (source, ref, client), so two refreshes cannot race over a rotating
  refresh token. The lock is taken after the client's body has been read; at most 8 wait, further
  requests get 503 (`rewrite-busy`), and a waiter gets 503 after `upstream_timeout`. Locks and
  limits are per client, so a client only slows itself. Sign rewrites are not serialized.
- Each step's RPC has the source's `rewrite_timeout` (default 10s), separate from `timeout`, which
  stays short for `Resolve`.
- An exchange completes without the client: from the request step to the end of the response step
  it runs in its own task, started once the client's body has been read, so it finishes even if
  the client disconnects, and graceful shutdown waits for it (up to the shutdown deadline).
- The broker is not told when a response step will not come (upstream failure, timeout,
  refusal). Anything it needs between steps is in `state`, which kanata keeps in memory only,
  never logs, wipes when dropped, and limits to 64 KiB.
- Rewrites have their own limits per client and kind, separate from secret fetches
  (`concurrency_per_client` and `rate_per_client` of `cache::Limits`); like those, they are code
  defaults. Exchanges: 4 at a time, 10 per second, burst 20, counted once per exchange. Sign
  rewrites, which carry API traffic: 32 at a time, 100 per second, burst 200. Requests waiting for an exchange's lock do not
  hold a concurrency slot; they are bounded by the waiter limit (8).

**Fail closed.** Every failure after the request was accepted for rewriting (an error status,
`UNIMPLEMENTED` from a broker without `Rewrite`, a timeout, an invalid answer, an upstream
response that cannot be read) is answered with 502, or 504 for a timeout, with the reason
`rewrite-failed`; the broker's message is logged, not sent to the client. A request is never sent
upstream unrewritten, and an exchange's upstream response is never returned unrewritten. The
statuses and reasons are listed in [Outcomes](#outcomes).

**Dropping cached values.** Once an exchange's request-step RPC has been sent, kanata drops its
cached values of (source, ref, client), including fetches in flight, on every exit of the
exchange (the response step completed or failed, the request step answered directly or failed,
the upstream failed, the task was cancelled), before the lock is released: a drop guard, not a
call on the success path. So no `Resolve` between the broker changing stored tokens and the drop
can cache old ones. A request refused before reaching the broker drops nothing; requests that
reach it are bounded by the rewrite rate limit.

### Broker rules (`KIND_TRANSFORM`)

Added later (see [stacked-rules-and-routes.md](stacked-rules-and-routes.md)): for a broker rule,
`Rewrite` is called with `kind = KIND_TRANSFORM`, `rule` set to the broker rule's name, an empty
`target.ref`, the request as it will be sent (values injected, routes applied) in `request`, and
`values`: slot name to the client's value of each of the rule's slots. The broker answers with the
request to send, in which only what the rule's `may_change` allows may differ, or with a response
for the client. There is no response step. A broker rule with `body = "if-read"` gets a body that
kanata did not read (over `limits.body_scan`, or still streaming) as `HttpRequest.body_omitted`
with an empty body; it must return an empty body, and the body goes to the upstream as the client
sent it, with the client's `content-length` and `content-encoding`.

### Outcomes

| Condition | Status | Reason | Decision |
| --- | --- | --- | --- |
| Owned request over plain HTTP, on a port other than 443, in monitor mode, with `TRACE`, with an upgrade (exchange), or without an assignment while another rule allows it | 403 | `rewrite-required` | `blocked` |
| Owned request whose body is too large, still streaming, or (exchange) has `content-encoding` | 403 | `rewrite-required` | `blocked` |
| Rewrite rate or concurrency limit exceeded | 503 | `rate-limited` | `blocked` |
| Too many waiters for an exchange's lock, or a waiter's timeout | 503 | `rewrite-busy` | `blocked` |
| Broker error, invalid answer, unreadable upstream response, 101 from an exchange's upstream | 502 | `rewrite-failed` | `blocked` |
| Broker or upstream timeout | 504 | `rewrite-failed` | `blocked` |
| Request step answered directly | broker's | — | `rewritten` |
| Rewritten and sent upstream | upstream's (or broker's, exchange) | — | `rewritten` |
| `Resolution.response` | broker's | — | `answered` |

Request records describe the client's request (its path and query keys, `RequestRecord`), not the
broker's rewritten one, which may carry signature parameters.

### Request context

The v1 proto reserved numbers for "request context": letting the broker see the request to choose
a value or refuse it. v2 has no separate extension for it; two existing ways cover it:

- **Keys** (cheap, cached): an inject rule takes chosen values out of the request (query, header,
  host, JSON body) and the broker gets them as `Target.keys`, as today. Answers are cached per
  keys.
- **A sign rule** (everything, never cached): the whole request goes to the broker, which can add
  a signature or another request-scoped value to it (headers, query) or refuse it with a response.
  Sign rules are not serialized and stream responses, so they can carry API traffic, at the cost
  of one broker call per request and a request body that must fit `limits.body_scan`.

A broker that decides per request (for example, refusing pushes to every repository but one)
uses the second; one that only needs to pick a secret uses the first. A sign rule never inserts a
bearer token ([Kinds are part of the contract](#rewrite)), and inject rules do not apply to owned
requests, so a long-lived token cannot be both gated by a sign rule and injected.

### What kanata sends and accepts

- `HttpRequest.url` is `https://<host><path>[?<query>]`: the host as decided (lower case, without
  a trailing dot), the path and query as the client sent them. Rewriting happens only on port 443
  (below), so there is no port. A broker takes the IdP's URL from its own configuration for `ref`,
  not from this field.
- Request bodies (except a broker rule's omitted ones, above) are complete and transfer-decoded, at most `limits.body_scan`, and not still
  streaming after `limits.body_idle`; otherwise the request is refused (`rewrite-required`). For
  exchange rules a body with `content-encoding` is refused too; sign rules get it as sent. Today
  such bodies are forwarded uninspected (`handler::handle`, `Effective::plan`), so this is new behavior
  for owned requests.
- Exchange responses are read whole, with `upstream_timeout` as the deadline for the body too;
  `gzip`, `deflate` and `br` are decoded (`accept-encoding: identity` is sent, but not every server
  honors it); a body larger than `limits.body_scan` is answered with 502.
- Headers sent to the broker exclude hop-by-hop headers and `host`. From every broker answer,
  kanata drops hop-by-hop headers, `host`, `transfer-encoding`, `content-encoding`,
  `content-length`, `trailer` and `upgrade`, sets `host` to the decided name (as it does for every
  request, `handler::headers::forwarded_headers`) and `content-length` itself. For sign rules it then restores the
  client's `content-encoding` (the broker must not change an encoded body; a changed one is an
  invalid answer) and, for a WebSocket upgrade, the `connection` and `upgrade` headers, as it does
  today (`forwarded_headers`). A header that is not valid HTTP is an
  invalid answer, not skipped. Order and duplicates are kept. Trailers are not carried in either
  direction.
- `HttpResponse.status` must be 200–599 (no 1xx, no protocol switch); 400–599 for
  `Resolution.response`. The body of a response to `HEAD`, or with status 204 or 304, is dropped.
- The gRPC message limit is set from `limits.body_scan` plus room for headers and `state`, in both
  directions, so a body kanata accepts always fits (grpc.rs sets no limit today).
- kanata does not check what the broker returns for leaked tokens: it cannot tell which strings
  are tokens. The broker is trusted, like the secret sources.

## Rules

Rewrite rules are a new part of a ruleset, next to `rules` and `inject`.

```toml
[rulesets.claude.slots.session]
fields = { access_token = "sk-ant-oat01-{id}", refresh_token = "sk-ant-ort01-{id}" }

[[rulesets.claude.rewrite]]
name = "oauth-token"
kind = "exchange"
slot = "session"
hosts = ["platform.claude.com"]
paths = ["/v1/oauth/token"]

[[rulesets.claude.rewrite]]
name = "oauth-revoke"
kind = "exchange"
slot = "session"
hosts = ["platform.claude.com"]
paths = ["/v1/oauth/revoke"]

[[rulesets.claude.inject]]
slot = "session"
field = "access_token"
hosts = ["api.anthropic.com"]
paths = ["/v1/**"]
header = "authorization"

[profiles.team-a.secrets]
"claude.session" = "claude-oauth"      # a secret of a grpc source

[secrets.claude-oauth]
source = "oauth-broker"
ref = "claude"
```

### Slots with fields

A slot declares either `placeholder` (as today) or `fields`, a map of field name to placeholder
pattern; `Slot.placeholder` becomes optional. The field
names are a contract with the broker: they are the keys of `Target.placeholders` and of
`Value.fields`. `value` is reserved for slots without fields.

Placeholders are already stored per field (`PlaceholderKey.field`
in kanata-store), but everything above the store works per slot today:
`Placeholder` has no field, issuance writes an empty
field (`Placeholders::get`), `plan` takes the slot's first placeholder, boundness is per
slot and host, and the handler injects `Value::primary()`.
With fields:

- An inject rule names its `field` (required for slots with fields) and replaces only that
  field's placeholder with that field's value.
- A field's placeholder is bound to the hosts of the inject rules that name it, and to the
  requests whose winning owner is one of the slot's rewrite rules (host and path, not host alone). The refresh-token
  placeholder sent to another path of the IdP's host, or to an inject host, is
  `placeholder-to-unbound-host`.
- The placeholders API lists one entry per field (below).

### Where a slot's placeholders go

kanata issues a placeholder per field when the slot is active for the client, on its first
request or its first `GET /v1/placeholders`, as it does for slots today. They are stored under
(client, `<ruleset>.<slot>`, field):

```text
(ws-12, claude.session, access_token)  → sk-ant-oat01-7fK2...
(ws-12, claude.session, refresh_token) → sk-ant-ort01-Qm9x...
```

They reach three places.

**The client, in the token response.** With OAuth the client does not need to fetch anything
first. When the broker rewrites a login or refresh response, it puts this client's placeholders
where the real tokens were; the client stores them in its own credential file as it would real
tokens. kanata does not write files into clients (unlike `credentialFile` in Docker's design).

The client can also read them from the internal endpoint (`GET /v1/placeholders` on the internal
host, `internal::handle`), one entry per field:

```json
{"placeholders": [
  {"slot": "claude.session", "ruleset": "claude", "name": "session", "field": "access_token",
   "placeholder": "sk-ant-oat01-7fK2...", "hints": {}},
  {"slot": "claude.session", "ruleset": "claude", "name": "session", "field": "refresh_token",
   "placeholder": "sk-ant-ort01-Qm9x...", "hints": {}}
]}
```

This is needed only when the broker already holds tokens for the client (seeded rather than
obtained by a login); writing them where the client's tools expect them is then the client
side's job. Slots without fields keep their current entry, with no `field`. In the admin API,
`GET /v1/placeholders` lists fields the same way and `POST /v1/placeholders` takes a `field` for
slots with fields.

**The broker, in every `Target`.** Each `Resolve` and `Rewrite` carries the slot's placeholders
by field name, next to the assigned secret's `ref` and the client:

```text
Target {
  ref:          "claude"
  client:       "ws-12"
  keys:         {}
  placeholders: { access_token: "sk-ant-oat01-7fK2...", refresh_token: "sk-ant-ort01-Qm9x..." }
}
```

The broker uses them to replace the refresh-token placeholder in a request, to put placeholders
into a response, and to bind stored tokens to this generation of the client
([Binding values to placeholders](#binding-values-to-placeholders)). It knows the `ref`, the
field names and the rule names, never the slot's name.

**Inject rules, inside kanata.** An inject rule with `field = "access_token"` replaces only
`sk-ant-oat01-7fK2...`, with `Value.fields["access_token"]` from `Resolve`.

### Rewrite rule keys

| Key | Meaning |
| --- | --- |
| `name` | Required; passed to the broker as `RewriteRequest.rule`. The id is `<ruleset>/rewrite/<name>` |
| `kind` | Required. `exchange` or `sign` |
| `slot` | Required. A slot of the same ruleset |
| `hosts` | Required. As in traffic rules |
| `paths` | Optional (all paths when omitted). Globs as in traffic rules |
| `allow_private` | Copied to the derived rule |

There are no `methods`, `ports`, `query`, `plaintext` or `keys`: a rewrite rule owns its hosts and
paths whole (below), and a slot with rewrite rules has one secret per client. `Target.keys` is
empty in `Rewrite`, and the lock and drop ignore keys.

### What a rewrite rule owns

A request is **owned** by a rewrite rule when its host and path match the rule, whatever its
method or port, and whether or not it is over TLS. An owned request is rewritten or refused,
never forwarded as it is:

- **Over TLS on port 443**, it is rewritten. The derived allow rule opens port 443 only; an owned
  request on another port reaches kanata only where another rule opens that port, and is refused.
- **Over plain HTTP**, it is refused. A `passthrough` or `tunnel` rule that overlaps a rewrite
  rule in a profile's effective rules is a validation error (the existing
  `connection-rule-overlap` check in `check_effective` is the model).
- **Paths with an encoded `/` (`%2F`)**: the rule owns the request when either reading matches.
  Inject rules need both readings (`Effective::plan`); here missing the rule would forward the
  request. As implemented, readings owned by different rules, or by an exchange rule in one
  reading only, are refused, and so are spellings owned only when read loosely (see Status).
- **No assignment.** When the client has no secret for the slot (or `[]`), the rule does not
  disappear the way inject rules and their derived rules do (`build_effective`): it still owns its
  requests and refuses them. Its derived allow rule exists only with an assignment, so without one
  the refusal is `not-allowed` unless another rule allows the request, and `rewrite-required`
  when one does.
- **Monitor mode.** Owned requests are refused for clients in `monitor` mode. Rewriting without
  injecting would log the client in and then fail every API call (`plan` injects nothing in
  monitor mode); forwarding would hand it real tokens. Validation warns
  (`rewrite-in-monitor`) when a monitor profile's effective rules contain rewrite rules.
- **`TRACE`** would echo the rewritten request: refused for both kinds. **Upgrades** (an `upgrade`
  header, or HTTP/2 extended CONNECT with `:protocol`) would bypass the response step: refused
  for exchange rules, and a 101 from the upstream of an exchange is answered with 502.
- **Traffic rules decide first.** A deny that matches blocks the request. A rewrite rule with an
  assignment produces a derived allow rule (`<rewrite id>/allow`, port 443, all methods) for its
  hosts and paths, placed like derived inject rules.
- **Inject rules are not applied** to owned requests; the broker handles the whole request.
- **Two rewrite rules** owning one request: a sign rule and an exchange rule that may both own a
  request (hosts overlap and paths may intersect) in a client's effective rules are a validation
  error (`rewrite-kind-overlap`), since the sign rule would let an exchange's response through.
  Between rules of the same kind the first in the effective order wins, and validation warns
  (`rewrite-shadowed`) when a later rule is entirely covered by an earlier one; the request is
  owned either way.

Refused owned requests get the reason `rewrite-required` (with `x-kanata-reason`); see
[Outcomes](#outcomes).

### Validation

- A slot with rewrite rules, when assigned, is assigned one secret without `when` conditions, from
  a `grpc` source, in every effective assignment (profile and client overrides). This is checked
  on the effective rules, like other per-client checks.
- The (source, ref) of a slot with rewrite rules must not be assigned to any other slot in one
  client's effective rules: the broker stores values by (ref, client) and binds them to one slot's
  placeholders, so another slot would end the login or, with a careless broker, receive its
  tokens.
- A sign rule and an exchange rule must not overlap (above).
- `rewrite-in-monitor` warns about rewrite rules in monitor profiles (above).

Related behavior, not validation: a slot is active (gets placeholders) when it has an assigned
inject rule or rewrite rule, where today only inject rules make it active
(`build_effective`, `Placeholders::get`); an active slot makes `needs_body()` true, so owned requests of a client with an assigned rewrite rule have their body
read. Rewrite rules without an assignment still own requests but need no body: they are
refused.

## Proxy behavior

- Ownership is decided after the traffic rules and before any upstream connection is made (in
  `handler.rs`, where `plan` is computed).
- Request records get the decisions `rewritten` and `answered`, and the rewrite rule's id; `POST
  /v1/evaluate` (`kanata eval`) shows them. Request records hold no header values or bodies today,
  and rewrite does not add any.

## Cache

These changes are in the common layer (`kanata_secrets::Secrets`), not in providers. The
`Provider` trait gains `rewrite`, which by default answers that it is not supported; only the
grpc provider implements it. kanata's internal `ResolveRequest`
keeps the secret's name, profile, ruleset and slot for the
cache key and logs, and gains the placeholders; only the `Target` fields go on the wire.
The cache key (`CacheKey::Request`) is built from that request without the placeholders. They
change on a purge of the client, which drops its entries (`drop_client`), or with a rename of the
slot or its ruleset, which changes the key anyway; registration (`POST /v1/placeholders`) cannot
replace an issued placeholder (`Error::Exists`, `Store::placeholder_register`).

- **Key.** Entries stay keyed by kanata's whole request (`CacheKey`), including the secret's
  name and slot, so that dropping a secret by name (`POST /v1/secrets/{name}/refresh`,
  `refresh_on_status`) keeps working. Entries also record their ref, so an exchange can drop every
  entry of (source, ref, client).
- **Races.** The epoch is one counter for the whole cache and is compared before the cache lock
  is taken (`Inner::fetch_and_store`), so an older fetch can overwrite a drop; no drop removes fetches in
  flight (`Inner::inflight`). Every drop (`refresh`, `drop_client`, `drop_source`, the exchange drop)
  removes the in-flight entries it covers, and a fetch stores its answer only if no drop covering
  its key happened since it started, checked under the cache lock. The race exists today for the
  existing drops; this design depends on fixing it.
- **`refresh_on_status`** drops every client's entry of the secret and is throttled per secret
  (`Secrets::refresh_on_status`). For per-request sources it becomes per (secret, client), so one client's 401
  neither drops other clients' values nor hides another client's 401.
- **Several proxies.** Drops after an exchange and the per-target lock are local. Only the SQLite
  store exists today, so there is one proxy; a shared store would need both to go through it,
  like `Event::RefreshSecret` (`App::watch_store`).

## Invariants and documentation

Changes to [deployment.md](../deployment.md):

- Invariant 1 ("real values leave the proxy only in injected requests to upstreams"): real values
  also travel between kanata and the broker in rewrite steps (in upstream responses and in
  `state`); they still never reach logs, metrics, the admin API, clients or disk.
- Invariant 3: no value or no assignment means "sent without injecting", except for requests owned
  by a rewrite rule, which are refused, and except when the broker answers with a response.
- Invariant 4 also covers `Target.placeholders`: a target carries only its own client's
  placeholders.
- New invariant: a request owned by a rewrite rule reaches the upstream only as rewritten by the
  broker, and the response of an exchange reaches the client only as rewritten by the broker.
- "Not protected / Response bodies": responses of exchange rules are covered; responses of sign
  rules, and of endpoints that issue credentials without an exchange rule, are not. This includes
  resource-host endpoints that turn a bearer token into another credential (an API key, a
  session).
- New "Not protected" items:
  - **What the client holds during a login.** With a public client, the authorization code and
    its PKCE verifier are in the client, which can send them out through any allowed destination
    and have them redeemed elsewhere. This is only protected when the broker adds a client secret
    the client does not have (a confidential client). Tokens issued at the authorization endpoint
    (implicit or hybrid flows) pass through the browser and are not seen at all.
  - **Brokers that pass requests through, or misuse kinds.** The protection depends on the broker
    refusing what it does not recognize, building messages from parsed fields, and refusing
    credential endpoints as sign rules ([Rewrite](#rewrite)).
  - **Tokens lost after rotation.** When the IdP has rotated the tokens and the response step
    cannot complete (the broker fails, the response is too large or undecodable, the proxy stops
    past its deadline), the new tokens are lost and the client has to log in again.
  - **Replaced machines.** A client whose machine is replaced without the client being deleted
    and created again keeps its login. A client that is a range (`source = "10.0.0.0/30"`), or
    whose range is widened, is one client: its hosts share one login.
  - **Bound tokens.** DPoP, mutual-TLS-bound tokens and `private_key_jwt` with a key held by the
    client cannot work: the proof is made by the client for the real token it does not have.
- "Not implemented yet": slots with fields, signing, request context and deny move out; the items
  under [Not supported yet](#not-supported-yet) move in.

[configuration.md](../configuration.md) documents slots with fields, `field` on inject rules,
rewrite rules, `rewrite_timeout`, the changed `ttl` and expiry behavior, and the invariant wording;
the broker protocol is documented next to the `grpc` source (`docs/configuration.md:117` and the
keys text at `:229`), and the `grpc.rs` module documentation follows. README.md links the new
proto (`README.md:122`).

## Admin API and CLI

- The placeholders API gains a field dimension (`docs/api.md`, `crates/kanata/src/openapi.rs`,
  `docs/openapi.json`, `crates/kanata/src/internal.rs`).
- The decisions `rewritten` and `answered`, their metrics labels, the reasons `rewrite-required`,
  `rewrite-failed` and `rewrite-busy`, and the validation codes (`rewrite-shadowed`,
  `rewrite-in-monitor`, and errors for the checks above) are added to the tables in `docs/api.md`
  and `docs/configuration.md`.
- `GET /v1/secrets` keeps reporting per secret. Whether a client is logged in is the broker's to
  answer; kanata's cache is not login state (it expires and is evicted).
- The JSON Schema (`docs/schema/config.schema.json`) and the OpenAPI description are regenerated.

## Tests

The tests planned; Status lists those not written yet.

- kanata-policy: ownership on raw-path variants (`%74`, upper case, `//`, a trailing `/`) and
  either `%2F` reading; every method; another port; plain HTTP refused; no assignment (with and
  without another allow); monitor mode refused and warned; `TRACE` refused; upgrades refused for
  exchange and allowed for sign; overlap with passthrough or tunnel; shadowed rewrite rules; a sign rule overlapping an exchange rule (error); a slot sharing the
  (source, ref) of a rewrite slot; per-field placeholders and path-aware boundness (the refresh
  placeholder to an inject host or another IdP path); a rewrite-only slot is active; the body is
  read for owned requests; assignment checks on effective rules; renaming a slot issues new
  placeholders.
- kanata-secrets: every drop racing a fetch in flight; per-client `refresh_on_status`; refresh by
  secret name; `Resolution.response` cached, not served stale, the first in rule order winning, not triggering `refresh_on_status`,
  and dropped by an exchange; a response with a 2xx status or together with a value (invalid); a
  field missing from the value.
- End to end (`crates/kanata/tests`) with a fake broker and fake IdP: login, expiry answered with
  401, refresh with rotation, two concurrent refreshes, waiter limits, revocation, the request
  step answering directly, the broker refusing an unknown path, the broker returning a changed
  method or path (refused), a `host` header (replaced), a changed query (sent), an invalid header
  (refused), an empty oneof, `state` over the limit, broker `UNIMPLEMENTED` and timeout (502/504,
  upstream never contacted), compressed and oversized upstream responses, a request with
  `content-encoding` or over `body_scan` on an exchange path, the client disconnecting during the
  request step or after the request was sent (cache dropped either way), an upstream failure after
  the request step (cache dropped), shutdown during an exchange, a 101 from the upstream, a sign rule (not
  serialized, no drop, response streamed), HTTP/2, and a deleted and re-created client not getting
  the old tokens.

## Migration

`kanata.broker.v2` replaces v1 in one release: kanata speaks only v2, and the proto moves to
`proto/kanata/broker/v2/broker.proto` (`crates/kanata-secrets/build.rs` follows). The packages
differ, so a broker can serve both services on one endpoint while kanata is upgraded, and keep
serving v1 if kanata is rolled back. The changes for a v1 broker are mechanical: rename the
service, take `Target` instead of `ResolveRequest`, return `Resolution`, and stop relying on
`secret`, `profile`, `ruleset` and `slot`. A broker that no rewrite rule points at answers
`UNIMPLEMENTED` to `Rewrite`.

## Not supported yet

### Device flow

The device authorization grant needs the client to hold only a placeholder `device_code`, so that
it cannot have the real one redeemed elsewhere. Who mints that placeholder (a slot field, fixed
per client, or the broker per authorization) and who keeps the real `device_code` across the
separate polling requests (`state` lives for one exchange only) are not designed. Until then, a
device flow through an exchange rule is not protected: the client holds the real `device_code`.

### Several logins at one endpoint

A client has one login per slot, and an endpoint is owned by one rewrite rule with one slot, so a
second login at the same token endpoint replaces the first. The likely case is not two accounts
but two OAuth applications: `gh` and another tool logging in to
`github.com/login/oauth/access_token`, each with its own `client_id`.

This can be added later without changing the protocol (a `Target` is still per slot) and without
breaking configurations, by letting a rewrite rule choose its slot from the request:

```toml
[[rulesets.github.rewrite]]
name = "oauth-token"
kind = "exchange"
hosts = ["github.com"]
paths = ["/login/oauth/access_token"]
slot = { by = "body_form.client_id", "Iv1.aaa" = "gh", "Iv1.bbb" = "other-tool" }
```

- Ownership is still by host and path; the slot is chosen afterwards, and a request that matches
  no slot is refused, so choosing cannot open a hole. A selector key that appears twice is
  refused.
- The broker MUST check that the request's `client_id` (from the body or from Basic
  authorization, however the IdP reads it) is the one configured for its `ref`, and send that one:
  otherwise one application's login could be stored under another's ref.
- `client_id` is not guaranteed in refresh and revocation requests (RFC 6749 §6 and RFC 7009 do
  not require it, and confidential clients send it in Basic authorization), so the selector must
  allow `header.authorization` too, and a request with no selector value is refused.
- Two accounts of one application (same `client_id`) still cannot be told apart at the
  authorization-code step, where the request carries only a code.
- It needs a `body_form` key source next to `body_json` (`InjectRule.keys`).
- Only the chosen slot's placeholders are bound to the endpoint; another listed slot's
  placeholder sent there is `placeholder-to-unbound-host`.

## Future work: not caching values of exchange slots

kanata could keep no value of a slot with exchange rules at all: every request would call
`Resolve`, and the broker would always answer with its current state. That would remove the
drop after an exchange and everything around it (dropping fetches in flight, the timing of the
drop, a cached 401 outliving a refresh, the last minute before expiry, propagating drops between
proxies), and real access tokens would stay in kanata's memory only while a request uses them.

It is not done now because:

- **Every API call costs a broker call.** Over a Unix socket that is well under a millisecond, and
  negligible next to LLM APIs, but other APIs are fast and chatty, and a broker over `https://`
  adds a network round trip per request.
- **Availability couples per request.** Without a cache there is no `max_stale`: a broker restart
  stops every API call of every logged-in client at once, where today cached values carry them
  through.
- **The existing limits do not fit.** `rate_per_client` limits fetches per client, which would then
  limit API calls; uncached slots would need their own limits, with numbers that depend on the API.
- **Coalescing has to go too.** Joining a fetch in flight is what lets a `Resolve` that started
  before a refresh hand its old answer to requests after it; without a cache, coalescing would be
  the last place that race lives, so it would be dropped, and bursts would each reach the broker.
- **The cache fixes are needed anyway.** The races between drops and fetches in flight exist today
  for `refresh`, `drop_client` and `drop_source`; fixing them for the exchange drop costs little
  more.

What makes it hard later: the choice would have to be per slot (signing and static secrets still
want caching), brokers would have to be sized for API traffic rather than for logins, and a
broker that answers slowly would show up as API latency, which needs its own metrics.

## Alternatives

- **The broker answers the token endpoint itself** (it calls the IdP). The broker would need its
  own egress, outside kanata's rules and logs, and would have to reproduce the client's HTTP.
  The request step's direct `response` is meant for short answers (refusals, deduplicated
  refreshes), not for this.
- **One RPC for `Resolve` and `Rewrite`.** Saves one RPC, but mixes an idempotent, cached call
  with a non-idempotent one on untrusted input, needs runtime checks for invalid combinations,
  and loses per-method gRPC configuration.
- **A boolean `response` instead of `kind`.** One flag ended up deciding response rewriting,
  serialization, cache drops and streaming; a request-only revocation or refresh then raced,
  left stale values, or let tokens through, and the broker could not tell. A kind names the
  purpose, and the broker sees it.
- **The broker decides whether to see the response** (by returning `state`). Compact, but a broker
  that forgets would let real tokens through; the rule's kind decides instead.
- **Only headers and body in the broker's request.** Smaller, but a query could never change,
  which signing in the query needs.
- **A check of the broker's response for leaked tokens.** kanata cannot tell which strings are
  tokens, and checking known values gave false positives on short non-secret fields.
- **Telling the broker when placeholders change.** Lossy when the broker is down and needed only
  for cleanup; binding by placeholders already keeps old values from being used.
- **Keeping `default_profile` with an explicit release API.** Safe only when every caller
  remembers to release; explicit clients make deletion the signal.
- **Fixed sentinels (Docker's design).** Per-client random placeholders keep one client's
  placeholders useless to another and are already how kanata works.

## Open questions

None at the moment; see [Not supported yet](#not-supported-yet) and [Future
work](#future-work-not-caching-values-of-exchange-slots).
