# Admin API

The admin API listens on a Unix socket (`admin.socket`, mode 600) and, optionally, over TCP with
mutual TLS (`admin.listen`): every caller must present a certificate signed by `admin.client_ca`.
The generated nftables rules keep clients from both, and from `admin.metrics` (with `--source`
alone, see [the limits](deployment.md#default-policy) for IPv6); with
`listen.interception = "none"` there are no generated rules, so bind `admin.metrics` to loopback
or to an address of an interface clients cannot reach (kanata warns when it listens on every
interface). Every caller
may read and change everything for now; per-caller permissions are not implemented.
Authentication and authorization of people (who may change which ruleset) belong to the caller
in front of the API; kanata records the caller of every change in the audit log
(`unix:uid=...` or `cert:<name>`).

```sh
curl --unix-socket /run/kanata/admin.sock http://kanata/v1/config
kanata --admin-url https://10.0.0.1:9443 --admin-ca ca.pem --admin-cert ops.pem --admin-key ops.key history
```

The API is described in OpenAPI 3.1: [docs/openapi.json](openapi.json), `GET /v1/openapi.json`
or `kanata openapi`.

## Versions

Every response about the configuration carries `ETag: "<generation>"`. Changes accept
`If-Match: "<generation>"`; a stale one is refused with 412. Without `If-Match`, a change is made
against the configuration the proxy currently has. The generation is assigned by the store and
also appears in logs and metrics.

When the stored configuration cannot be used (it no longer validates with the settings, for
example), the proxy refuses clients (`store-unavailable`) and the API reads and changes the
stored configuration, not the last one that was in effect: `GET` returns it with its generation, and a change to one resource, a
whole replacement or a rollback is made against it. If it cannot even be read as a
configuration, only a whole replacement or a rollback works (409 otherwise); it drops the
placeholders and fake-ip addresses of every client it does not keep at the same addresses, as
far as the old clients can still be read from the stored text.

Every change is validated first; nothing changes when validation fails (422 with `errors` and
`warnings`). `?dry_run=true` returns the result of validation and the affected clients without
applying; a stale `If-Match` fails with 412 as it would without it. In `static` mode changes are refused with 409 (dry runs still work).

## Configuration

| Request | |
| --- | --- |
| `GET /v1/config` | The whole configuration |
| `PUT /v1/config` | Replace it |
| `GET /v1/{kind}` | `secret_sources`, `rulesets`, `profiles` or `clients` (`GET /v1/secrets` is the secrets' state; the secret resources are in `GET /v1/config`) |
| `GET`, `PUT`, `DELETE /v1/{kind}/{name}` | One resource |
| `GET /v1/history?limit=` | Past generations (who, when, what) |
| `GET /v1/history/{generation}` | A past configuration, while kept (the last 50) |
| `POST /v1/rollback` | `{"generation": n}`: apply a past configuration as a new generation |
| `GET /v1/nodes` | The generation each proxy sharing the store applied |
| `GET /v1/capabilities` | API versions and features |
| `GET /v1/assertion-keys` | The public keys route targets verify assertions with (a JWKS; `kanata assertion-keys`) |
| `GET /v1/schema` | The JSON Schema of the configuration |
| `GET /v1/openapi.json` | The OpenAPI description of this API |

A successful change returns:

```json
{ "generation": 13, "report": { "errors": [], "warnings": [] }, "affected_clients": ["ws-12"],
  "reach_growth": [], "dry_run": false }
```

`reach_growth` lists, per client and secret, the destinations a secret's real value gains with
the change (see the reach below), including destinations a removed deny no longer covers. A
destination includes where an inject rule writes the value (`target`, such as
`header authorization`), so writing a secret into another header of a host it already reaches
is growth too.
Callers may require confirmation when it is not empty.

## Checking before changing

`POST /v1/validate` validates a whole configuration (`{"config": {...}}`) or one change
(`{"kind": "rulesets", "name": "guard", "resource": {...}}`, `"resource": null` to delete) and
returns `errors`, `warnings`, `affected_clients` and `reach_growth`. Warnings carry the rule, the related rule
and the affected clients and profiles as data.

`POST /v1/evaluate` tells what would happen to a request, without fetching any secret:

```json
{ "client": "ws-12", "host": "api.github.com", "port": 443, "method": "DELETE",
  "path": "/repos/o/r", "headers": ["authorization"] }
```

`source` may be given instead of `client`, `headers` may be an object of names and values, and
`config` evaluates against a configuration that is not applied. A request log line is accepted as
is. The answer has the decision, the reason, the rule that decided (with its origin), the route's
target for a routed request (`route`), the inject rules whose conditions fit (`candidates`, for
the target of a routed request), the header changes that apply (`changes`), a fixed response
(`respond`, with the decision `responded`) and the planned injections with the chosen secrets.

`GET /v1/clients/{name}/effective` returns the rules in effect for a client (their order does not
change decisions), with their origin (`ruleset`, `index`, `derived_from`) and `ineffective` for
allows that a deny always overrides. Empty `ports` (deny and restrict rules written without ports)
means every port. The evaluation lists every matching allow in `matched`.

`GET /v1/clients/{name}/reach` (`kanata reach CLIENT`) tells where each of the client's secrets
may be written, from the configuration alone: for each secret, the inject rules (`via: inject`)
and rewrite rules (`via: rewrite`, through the broker) with their hosts, ports, methods and paths,
whether plain HTTP is included, the assignment conditions (`when`) under which it is the secret
chosen, and `denied` when a deny covers every such request and no route targets the destination
(denies apply to the host the client names, so a route reaches past them). It is an upper bound: other denies
and restrict rules may block more. It also lists the client's routes (`routes`), whose targets
get the client's headers as sent, including credentials the client holds itself. Names only: the
values never appear.

## Secrets and placeholders

| Request | |
| --- | --- |
| `GET /v1/secrets` | Each secret's state (last success, last error, cache expiry, use counts, where it is assigned) and each source's health. Never values |
| `POST /v1/secrets/{name}/refresh` | Drop the cached value (on every proxy sharing the store) |
| `GET /v1/placeholders?client=` | Issued placeholders with the slots' hints (issuing missing ones for the client); one per field for slots with fields, with `field` (absent for slots without fields) |
| `POST /v1/placeholders` | `{"client", "slot", "field", "placeholder"}`: register an already issued value, for a client that exists and has not expired (see below); `field` only for slots with fields |

To take over values issued elsewhere, create the client, register its values, and only then let
it send requests: the proxy issues a placeholder for every assigned slot on the client's first
request (or `GET /v1/placeholders?client=`), and a slot that already has one refuses
registration with 409.

## Logs and health

`GET /v1/logs?client=&decision=&limit=&follow=true` returns recent records as JSON Lines and,
with `follow`, keeps streaming. Bodies logged by `log_body` are left out (only their `bytes`,
`truncated` and `skipped`): they are in the request log file only. `GET /healthz`, `/readyz` and `/metrics` are served here and on
`admin.metrics`. The proxy is ready when its configuration is usable and its listeners are up; a
secret source being down does not make it unready.

## Denials

`GET /v1/denials?after=&limit=&wait=` returns refused requests and connections (the records
`GET /v1/logs` shows with `decision=blocked`, without bodies) kept in the store, numbered in
order:

```json
{ "store": "5f0c...", "oldest": 118, "next": 120,
  "records": [ { "seq": 119, "at_ms": 1765330000000, "client": "ws-12",
                 "record": { "event": "request", "decision": "blocked", "reason": "not-allowed", "...": "..." } },
               { "seq": 120, "at_ms": 1765330000500, "client": null,
                 "record": { "event": "dropped", "count": 3 } } ] }
```

Unlike the request log and `GET /v1/logs`, nothing is dropped silently:

- Numbers survive restarts, are never reused and are consecutive as assigned. A caller keeps
  `next` and asks with `after` for the rest. `store` changes when the store is replaced (numbers
  start again): a caller that sees another `store` starts from `after=0`.
- `log.denials` and `log.denials_per_client` bound what is kept; the oldest go first (per
  client first, so from the middle of the sequence). A gap between `after` and the first record,
  or between two records, is that many records dropped by the limits. `oldest` is the first
  number still kept.
- Records are written in batches off the request path. When the queue is full or the store
  fails, a `dropped` record with the number of records lost takes their place (it has no client
  and counts against the limits like traffic from no client). Records still queued when the
  proxy stops are lost without one.
- Strings longer than 1024 bytes are cut (ending with `…`) and lists keep their first 32 items,
  so the limits bound the store's size too. The `seq` inside `record` is the request log's
  number, which starts again when the proxy restarts; the denial's own number is the outer
  `seq`.
- With `wait`, the call waits up to that many seconds (at most 60) for a record after `after`.

## Refusal codes

Blocked requests are answered with this JSON and the header `x-kanata-reason`:

```json
{ "error": "blocked by kanata", "reason": "not-allowed", "host": "example.com", "hint": "..." }
```

| Code | Status | Why |
| --- | --- | --- |
| `not-allowed`, `path-denied`, `bad-path`, `route-conflict` | 403 | Traffic rules |
| `no-sni`, `sni-host-mismatch` | 403 | No SNI (the proxy closes such connections, see below), or SNI and Host disagree |
| `placeholder-to-unbound-host` | 403 | A placeholder sent where it is not injected |
| `client-unknown`, `client-expired` | 403 | The source matches no client, or it expired |
| `private-address` | 403 | The name resolves to an internal address |
| `dns-host-mismatch`, `direct-ip` | 403 | The fake-ip name and SNI/Host disagree, or an address that was not given out |
| `unscannable-body` | 403 | `on_unscannable = "block"` |
| `secret-unavailable` | 503 | Fetching a value failed |
| `rate-limited` | 503 | Per-client limits of broker queries or rewrites |
| `store-unavailable` | 503 | The configuration cannot be used |
| `rewrite-required` | 403 | A request owned by a rewrite rule that cannot be rewritten (not TLS on 443, monitor mode, no assignment, `TRACE`, an upgrade of an exchange, a body too large or, for an exchange, compressed), or an unusual spelling of an owned path (`%2F` readings owned differently, encoded white space, `?` or `#`, trailing dots) |
| `rewrite-failed` | 502, 504 | The broker failed or answered wrongly, or the upstream of a rewritten request failed (504: a timeout) |
| `rewrite-busy` | 503 | Too many exchanges of the same client and secret waiting |

Besides `allowed`, `monitored` and `blocked`, request records have the decisions `rewritten`
(owned by a rewrite rule and handled by the broker), `answered` (a broker answered instead of
giving a value) and `responded` (an allow rule's fixed response).

Connections refused without an answer over HTTP are logged as connection records with the kind
`blocked`: ports other than 80 and 443 have no HTTP to answer on. TLS connections are closed
after the ClientHello on every port when they send no SNI (`no-sni`, or the reason the
connection was already refused for) or when the SNI names another host than the fake-ip name
(`dns-host-mismatch`, with the fake-ip name as `host` and the SNI as `sni`).
