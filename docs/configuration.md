# Configuration

kanata reads two kinds of configuration.

- **Settings** (`kanata.toml`): proxy-wide settings read at startup — listeners, interception,
  DNS, the CA, the state directory. The admin API never changes them; restart to apply changes.
- **The configuration** (resources): secret sources, secrets, rulesets, profiles and clients.
  It changes while the proxy runs, through the admin API (`managed` mode) or a file (`static`
  mode). Files are TOML (or JSON, by a `.json` extension), the API speaks JSON, and all follow the
  same schema ([docs/schema/config.schema.json](schema/config.schema.json), also `kanata schema`).

Unknown keys and unknown `api_version`s are refused everywhere, so an older proxy never reads a
newer configuration loosely.

## Settings

```toml
state_dir = "/var/lib/kanata"          # the store (SQLite) and the generated CA
mode = "managed"                        # or "static"
config_file = "/etc/kanata/config.toml" # static: the source of truth; managed: seeds an empty store
internal_host = "proxy.internal"
internal_host_aliases = ["ca.chloe.internal"]

[listen]
http = ["0.0.0.0:8080"]        # clients' port 80
https = ["0.0.0.0:8443"]       # clients' port 443
transparent = ["0.0.0.0:8000"] # any port (needs interception)
interception = "redirect"      # "redirect", "tproxy" or "none"

[admin]
socket = "/run/kanata/admin.sock"  # mode 600
metrics = "127.0.0.1:9090"         # /healthz, /readyz, /metrics
# The admin API over TCP with mutual TLS (optional): every caller needs a certificate signed
# by client_ca; changes are audited with the certificate's name.
# listen = "10.0.0.1:9443"
# tls_cert = "/etc/kanata/admin.pem"
# tls_key = "/etc/kanata/admin.key"
# client_ca = "/etc/kanata/admin-clients.pem"

[dns]
mode = "fake-ip"            # "fake-ip", "resolve" or "off" (default)
listen = ["10.250.0.1:53"]
range = "198.18.0.0/15"     # fake-ip addresses for IPv4 (/30 or larger)
# range6 = "fd00:198::/64"  # AAAA is answered only with an IPv6 range (/126 or larger)
ttl = 60
max_per_client = 4096       # addresses per client and family; the least recently used is reused (0: no limit)
rate_per_client = 100.0     # queries per second, over all DNS listeners
# upstream = "1.1.1.1:53"   # resolve
# answer = "10.250.0.1"     # resolve: the address for names the client cannot reach

[ca]
# cert = "/etc/kanata/ca.pem"  # generated in state_dir when omitted
# key = "/etc/kanata/ca.key"
# publish = ["/etc/kanata/old-ca.pem"]  # also served by /ca.pem while moving to a new CA

[assertion]
# issuer = "proxy.internal"                     # `iss` of assertions (default: internal_host)
# key = "/etc/kanata/assertion.key"            # Ed25519, PKCS#8 PEM; generated in state_dir when omitted
# scope_key = "/etc/kanata/assertion-scope.key" # base64, 32 bytes or more; generated when omitted
# publish = ["/etc/kanata/old-assertion.jwk"]  # public keys still published while rotating

[upstream]
# proxy = "http://proxy.corp:3128"     # names are still resolved and checked by kanata
# ca = ["/etc/ssl/corp-ca.pem"]        # extra CAs trusted for upstream TLS
# connect_to = ["example.com:443=127.0.0.1:8443"]  # development and tests

[private]
# Internal ranges reachable by `allow_private` rules even though they are loopback, link-local
# or the proxy's own addresses (private ranges need only `allow_private`).
allow = []
# Ranges that are the proxy host's own besides its interfaces' addresses at start, for example
# the host side of links created per VM later: refused like the proxy's own addresses.
own = []

[secrets]
file_refs = ["/etc/kanata/secrets/"]   # directories `file` sources and token files may read (symbolic links are resolved)
env_refs = ["KANATA_SECRET_"]          # what `env` sources may read

[log]
file = "/var/log/kanata/requests.jsonl"  # standard output when omitted; reopened on SIGHUP
audit = "/var/log/kanata/audit.jsonl"
memory = 1000                            # recent records per client for GET /v1/logs
body_max = 16384                         # bytes of a body logged by `log_body` (at most limits.body_scan)
denials = 50000                          # refusals kept in the store for GET /v1/denials (0: none)
denials_per_client = 5000                # of which at most this many per client

# Every record (requests, connections, DNS, audit) is also sent to an OpenTelemetry collector.
# [log.otlp]
# endpoint = "https://otel-collector.internal:4317"   # http:// or https://; no path for gRPC, no user info
# protocol = "grpc"                                    # or "http/protobuf" (/v1/logs appended)
# headers = { authorization = { env = "KANATA_OTLP_AUTH" } }   # or { file = "/etc/kanata/otlp-token" }
# ca = "/etc/kanata/otel-ca.pem"                       # extra CA for https://
# service_name = "kanata"
# resource = { "deployment.environment" = "prod" }
# queue = 2048                                         # records waiting to be sent

[limits]
body_scan = 1048576        # bodies up to this size are inspected
body_idle = "500ms"        # a body of unknown length pausing this long is forwarded uninspected (streaming)
handshake_timeout = "10s"  # first bytes and the TLS handshake
idle_timeout = "5m"        # waiting for (or reading) a request head, or for more of a body being inspected; closes connections (HTTP/1 and HTTP/2) with no request in flight
upstream_timeout = "300s"  # from the end of the request body until the response head
connect_timeout = "10s"
# Per client, beyond them: rate-limited. sign_* applies to sign rewrites and, counted
# separately, to broker rules; exchange_* to exchange rewrites.
sign_rate = 100.0          # per second
sign_burst = 200
sign_concurrency = 32      # at a time
exchange_rate = 10.0
exchange_burst = 20
exchange_concurrency = 4

# Requests to these internal names are forwarded with the client's name in x-proxy-client.
[[forward]]
host = "ask.chloe.internal"
to = "unix:/run/chloe/ask.sock"
```

With `log.otlp`, every record written to the request or audit log is also an OTLP log record:
the event (`request`, `connection`, `dns`, `config`, `secret`) is the body, each field an
attribute named `kanata.<field>`, and for request, connection and DNS records `method`, `host`,
`port`, `status` and `source` also go as `http.request.method`, `server.address`, `server.port`,
`http.response.status_code` and `client.address`. Records that are blocked or carry an `error`
(a failed secret fetch, an upstream that failed, a client that went away) are `WARN`, the rest
`INFO`. Records are the same as in the log files (bodies logged by `log_body` included), so they
hold no values, header values or query values either. A record's time is the line's `ts`; its
observed time is when it was converted.

The request path only queues the line: conversion and sending happen in the background, so the
proxy never waits for the collector. Records wait up to a second to be sent with others, longer
while an export is in progress (connecting and sending take 10 seconds at most). A batch holds at most 512 records
and 3 MiB. When `queue` records or 64 MiB are waiting, records are dropped for OTLP only (the log
files still have them). A batch that fails, or records the collector rejects, are counted, not
sent again; `/metrics` counts records in `kanata_otlp_exported_total`,
`kanata_otlp_failed_total` and `kanata_otlp_dropped_total`, and failures are logged at most once
a minute with the collector's reason (cut to 200 characters). Records still queued when the proxy stops are lost.

Header values are read at start, from the environment or a file, so that they stay out of the
settings. Both protocols trust the webpki roots and `ca` (with the ring provider; a `ca` file
without a certificate stops the proxy at start, and one given with an `http://` endpoint is
reported as unused), and reach the collector directly from the proxy host (not through
`upstream.proxy` nor `HTTP(S)_PROXY`).

`SIGHUP` reopens the log files and, in `static` mode, reloads the configuration file (which is
also reloaded when it changes). A file that does not validate is reported and the running
configuration is kept; at startup it stops the proxy.

`SIGTERM` and `SIGINT` stop the proxy, waiting up to 10 seconds for token exchanges in progress.
If one of the proxy's own long-running parts stops (a listener fails, or watching the store or
the configuration file panics), the proxy shuts down the same way and exits with an error, so that
a supervisor restarts it rather than it serving stale state.

## Resources

Resource names use lower-case letters, digits, `-` and `_`, up to 63 characters. Durations, here
and in the settings, are written like `500ms`, `30s`, `5m`, `1h30m` or `2d`, up to `3650d`.

### Secret sources

```toml
[secret_sources.prod-ssm]
type = "aws-ssm"           # aws-ssm, aws-secretsmanager, 1password-connect, grpc, file, env
region = "ap-northeast-1"
assume_role = "arn:aws:iam::123456789012:role/kanata-read"   # optional
cache_ttl = "5m"           # default 5m; "0s" disables the cache
max_stale = "10m"          # use an expired value this long when fetching fails (default: never)
timeout = "5s"             # default 2s for grpc, 5s otherwise
allow_refs = ["/agents/"]  # refs secrets of this source may use
```

| Type | `ref` | Other keys |
| --- | --- | --- |
| `aws-ssm` | parameter name, optionally `:<version>` or `:<label>` | `region`, `assume_role` |
| `aws-secretsmanager` | name or ARN, optionally `#<stage>`; a secret's `field` picks a JSON key | `region`, `assume_role` |
| `1password-connect` | `op://<vault>/<item>/[<section>/]<field>` | `url` (`https://`, or `http://` to localhost), `token_env` or `token_file` (limited by `secrets.env_refs` and `secrets.file_refs`), `ca` |
| `grpc` | passed to the broker | `endpoint` (`unix:<path>` or `https://host:port`), `ca`, `cert`, `key`, `rewrite_timeout` (one step of a rewrite, default 10s) |
| `file` | path (limited by `secrets.file_refs`) | |
| `env` | variable name (limited by `secrets.env_refs`) | |

Values are kept in memory only and never written to disk or logs. Not-found and denied answers
are cached for 10 seconds. Values with an expiry (from brokers) are cached until a minute before
it and refreshed in the background.

A `grpc` source asks an external broker
([`proto/kanata/broker/v2/broker.proto`](../proto/kanata/broker/v2/broker.proto)). The broker gets
the secret's `ref`, the client's name, the keys the inject rule took out of the request and the
client's placeholders for the slot, and nothing else. It answers with a value (with an optional
expiry), with no value (the request is sent without injecting), or with a response (status
400-599) that kanata returns to the client instead of sending the request, recorded with the
decision `answered`: a broker reports an expired token with a 401, for example. An answer's `ttl`
can only shorten caching; zero means not cached. A broker that stores a value for one client binds
it to the placeholders it was given, so that a client deleted and created again (with new
placeholders) does not get the old one.

### Secrets

```toml
[secrets.anthropic-team-a]
source = "prod-ssm"
ref = "/agents/team-a/anthropic_api_key"
# field = "token"   # aws-secretsmanager: a key of a JSON secret
```

A secret is a reference; it never holds the value.

### Rulesets

A ruleset bundles traffic rules, inject rules and slots. Any part may be omitted.

```toml
[rulesets.github]
description = "GitHub over HTTPS with a token"

[rulesets.github.slots.token]
placeholder = "ghp_{id}"                 # {id} becomes random characters
hints = { env = ["GH_TOKEN"] }           # returned to callers as is

[[rulesets.github.deny]]
name = "no-delete"
hosts = ["api.github.com"]
methods = ["DELETE"]

[[rulesets.github.inject]]
slot = "token"
hosts = ["api.github.com"]
header = "authorization"                 # "Bearer <placeholder>" works: the placeholder is replaced
```

A slot has either one `placeholder`, or `fields`: named parts of one value, each with its own
placeholder, for example an access and a refresh token. Field names are lowercase letters, digits,
`-` or `_`, and not `value` (the name a slot without fields uses). Inject rules of such a slot
name the `field` they write, and a field's placeholder may only go where an inject rule of that
field goes. With a `grpc` source, the field names are those of the broker's value.

```toml
[rulesets.claude.slots.session]
fields = { access_token = "sk-ant-oat01-{id}", refresh_token = "sk-ant-ort01-{id}" }

[[rulesets.claude.inject]]
slot = "session"
field = "access_token"
hosts = ["api.anthropic.com"]
header = "authorization"
```

#### Traffic rules (`allow`, `deny`, `restrict`, `relay`)

Traffic rules are written in four tables. Every rule that matches a request applies; the order
of rules and rulesets does not change the decision:

1. a matching `deny` blocks (`path-denied`), and so does a `restrict` on the request's host and
   port that does not name its method and path;
2. otherwise a matching `allow` (or an inject or rewrite rule's derived allow) allows;
3. nothing matching is blocked (`not-allowed`).

```toml
[[rulesets.github.deny]]
name = "no-admin-writes"
hosts = ["api.github.com"]
paths = ["/admin/**"]
unless = { methods = ["GET"] }        # reads of these paths stay allowed

[[rulesets.github.restrict]]          # on this host, nothing but GET and POST
hosts = ["api.github.com"]
methods = ["GET", "POST"]

[[rulesets.github.allow]]
hosts = ["api.github.com"]

[[rulesets.docker.relay]]
hosts = ["*.docker.io"]
mode = "passthrough"
```

| Key | Tables | Meaning |
| --- | --- | --- |
| `name` | all | Optional (required with `route`); the id is `<ruleset>/<table>/<name or index>` |
| `hosts` | all | Required. `example.com` or `*.example.com` (subdomains only, never the apex) |
| `ports` | all | Default 80 and 443 for allow and relay rules; a deny or restrict rule without `ports` applies on every port |
| `methods`, `paths` | allow, deny, restrict | Optional (a restrict rule needs one of them or `headers`: they are what it lets through). Paths are globs: `*` within a segment, `**` for any segments; matched after percent-decoding and collapsing `//`, case-insensitively. The path is forwarded as sent, so paths that upstreams may read differently are refused with `bad-path`: `.` or `..` segments, and `\`, `;` or control characters (also percent-encoded). A path with an encoded `/` (`%2F`) is decided both with it inside its segment and as a separator: a deny in either applies, an allow must hold in both, and inject rules apply only when both fit. Write such paths with `*` or `**`, for example `/api/v4/projects/**/issues` for `/api/v4/projects/group%2Fproject/issues` |
| `unless` | deny | `{ methods, paths }`: requests that fit both (an empty list fits all) are left alone by this deny |
| `allow_private` | allow, relay | Allow private addresses (and ranges in `private.allow`). With several matching allows, one is enough (every reading of a `%2F` path must have one) |
| `on_unscannable` | allow | `allow` (default) or `block`: bodies that cannot be inspected (compressed or too large) from clients holding placeholders. With several matching allows, one `block` is enough |
| `route` | allow | Send the requests to another URL (below) |
| `headers` | allow | `{ set = { name = "value" }, remove = ["name"] }`: change the request's headers (below) |
| `headers` | restrict | `["name", "prefix-*"]`: the only headers of the client's that go to the hosts (below) |
| `respond` | allow | `{ status, headers, body }`: answer with this response instead of sending the request (below) |
| `log_body` | allow | `true`: write the body the client sent into the request log (below). With several matching allows, one is enough |
| `mode` | relay | Required. `passthrough` (relay TLS without decrypting) or `tunnel` (relay any TCP by name; needs `fake-ip`) |

Relay rules are decided before HTTP is read and must not overlap other rules (a deny or restrict
without `ports` overlaps every relay on its hosts). The order of
rulesets still ranks inject rules (the first to write a header or parameter wins) and rewrite
rules (the first that matches owns the request). Request records
name the deciding rule in `rule` (the deny that blocked, or the allow with a route, or the first
matching allow) and every matching allow in `rules`.

#### Header lists (`headers` on restrict rules)

A restrict rule with `headers` removes every header the client sent that the list does not name,
before the request goes to its hosts. It is a guard: it does not allow the hosts, and other
rulesets cannot widen it for requests that name its hosts (a route from another host is not
filtered, see below).

```toml
[[rulesets.openai-guard.restrict]]
hosts = ["api.openai.com"]
headers = ["authorization", "content-type", "accept", "user-agent", "openai-*"]
```

- Entries are header names or prefixes ending in `*`, case-insensitive. An empty list removes
  every header the client sent (warning `header-allowlist-empty`).
- With several restrict rules with `headers` on the request's host and port, a header stays only
  if every list keeps it. A list applies to every path of its hosts: a restrict rule blocks what
  it does not name, so restrict rules with different `paths` on one host cannot give per-path
  lists. With only `headers`, a restrict rule blocks nothing.
- Always kept, and refused in a list (`forbidden-header`): `host`, `content-length`,
  `transfer-encoding`, `trailer`, `content-encoding`, hop-by-hop headers and `sec-websocket-*`.
  What the client's inject rules for the request's host (or its route's target) read is kept too:
  the header they write (so that a placeholder in it can be replaced), the headers their `keys`
  come from, and `content-type` when they take `body_json` keys or write into the body. Listing
  them is allowed. These are matched by host only: on every path, port and method of the host,
  whatever value the client sends in them passes.
- Lists filter what the client sent, before header changes, injection and broker rules: what
  rules set, injected values and what a broker writes are never removed. They apply in monitor
  mode too, like header changes.
- Only what inject rules read is kept implicitly. On a host where a broker rule or a rewrite rule
  reads headers (a SigV4 broker reads `authorization` and `x-amz-*`, for example), the list must
  name them: requests are filtered before brokers get them.
- Lists apply to the host the client names, like deny and restrict rules: a route from another
  host to a guarded one is not filtered by the guarded host's lists. Request trailers are not
  filtered.
- Removal comes before the placeholder check: a placeholder in a removed header never leaves, so
  it is removed rather than refused with `placeholder-to-unbound-host`.
- Request records name the headers removed in `stripped_headers` (names only), `kanata eval`
  shows them, and `kanata effective` shows each restrict rule's list as `keep_headers`.

#### Logging bodies (`log_body`)

```toml
[[rulesets.anthropic.allow]]
hosts = ["api.anthropic.com"]
methods = ["POST"]
paths = ["/v1/messages"]
log_body = true
```

The first record of a request that a `log_body` allow matches has `body` (unless the body is
empty, a `respond` rule answers, or the request is refused before its body is read): the body **as the
client sent it** (before injection, header changes or brokers), up to `log.body_max` bytes, with
each of the client's placeholders replaced by `<placeholder:<ruleset>.<slot>[.<field>]>` where it
appears as it is spelled (percent-encoded or JSON-escaped forms are not masked).

```json
"body": { "text": "{\"model\":...", "bytes": 16384, "truncated": true }
```

- UTF-8 is logged as `text`, anything else as `base64`. A body the client sent with a
  `content-encoding` other than `identity` is not logged (`"skipped": "compressed"`). Requests refused after the body was read (a placeholder sent
  where it is not bound, say) are logged with it too.
- When the body is inspected anyway (the client holds placeholders), the start of what was read is
  logged. Otherwise it is read only up to `log.body_max`, and not inspected; the rest goes on as it
  comes. Logging never changes what is injected or refused, but reading does change forwarding
  as inspection does: a body of unknown length is held until `log.body_max` bytes arrive or it
  pauses for `limits.body_idle` (a streaming upload starts late by up to that), a small one is
  sent with a length, and a body that stops arriving is answered by kanata (408) rather than
  forwarded.
- Bodies are written to the request log (and exported with `log.otlp`) only: records kept in
  memory for `GET /v1/logs` and
  streamed to followers keep `bytes` and `truncated` without the bytes.
- Requests a rewrite rule owns (credential endpoints) are never logged, and a `log_body` allow
  that may match them is refused (`log-body-rewrite`).
- Responses are not logged.

kanata writes none of its values into what it logs, but the body is the client's data: prompts,
files, the client's own credentials, and real values the client obtained elsewhere (an API that
echoes a value, an endpoint that issues credentials). Treat access to the request log (and
to the OTLP collector, which gets the same records) accordingly.

#### Header changes and fixed responses

```toml
[[rulesets.api.allow]]
hosts = ["api.example.com"]
headers = { set = { "user-agent" = "kanata" }, remove = ["cookie"] }

[[rulesets.moved.allow]]
hosts = ["old.example.com"]
respond = { status = 301, headers = { location = "https://api.example.com/" } }
```

Changes and responses are constants. They apply when their rule matches the request as the client
sent it in every reading of its path (with `%2F`); a response rule that matches only some readings
refuses the request (`bad-path`) rather than sending it. Rules never match the changed request. Changes
apply in rule order (rulesets in profile order, then rules), before placeholders are checked and
values injected: removals first, then each value set replaces every header of that name. They may
not touch `host`, hop-by-hop and framing headers, `content-encoding` (it decides whether kanata
can read the body it checks), `forwarded`, `via`, `x-proxy-client`, `x-kanata-assertion`, or a
header an inject rule of the client writes (`forbidden-header`).

A response answers the request without reading its body or sending anything (recorded with the
decision `responded`); status 200 to 599. A rule with `respond` has neither `route` nor `headers`,
and may not match requests that a route sends elsewhere or that a rewrite rule owns
(`respond-conflict`); when such rules meet anyway, the request is refused (`route-conflict`).

#### Routes

An allow rule with a `route` sends the requests it matches to another URL, for example a cache
in front of an origin:

```toml
[[rulesets.registry.allow]]
name = "via-cache"                 # required with a route
hosts = ["registry.example.com"]
methods = ["GET", "HEAD"]
route = { to = "https://cache.internal/registry", allow_private = true }
```

| Key | Meaning |
| --- | --- |
| `to` | `https://host[:port][/prefix]` or `http://...`: a name or an IPv4 address, and a prefix of letters, digits, `-`, `_`, `.` and `~` segments. The request's path and query are appended to the prefix |
| `allow_private` | The target may be a private address (and ranges in `private.allow`). The rule's own `allow_private` is refused: the address checked is the target's |
| `assertion` | Add a signed assertion (`x-kanata-assertion`) naming the client, the route and what was injected, for the target to verify ([assertion.md](assertion.md)). Needs an `https://` target |

The rule is matched against the request as the client sent it. A routed request goes to the
target with the target's name in `host` and, over `https://`, a certificate verified for that
name. Injection and placeholders are decided for the target: an inject rule applies when its
hosts, ports and paths fit the target and the path sent (prefix included), and a placeholder whose
inject rules do not name the target is blocked (`placeholder-to-unbound-host`). An inject rule with
`via_routes = true` also applies when it fits the request as the client sent it (its host, port
and path), so that the origin's credentials reach the target, for example a cache that fetches
from the origin with them; only over TLS to the target, unless the rule has `plaintext = true`.
Keys taken from `host` are the target's. An inject rule
naming the target also allows clients to reach the target directly, unless it has `allow = false`.
A path that does not start with `/` is refused (`bad-path`). WebSocket upgrades are not forwarded
through a route: the target gets a plain request. Request records name the target in `routed_to`.

Allows without a route do not compete with a routed allow: the route applies. Matching allows
with different routes are refused (`route-conflict`), and so is a path with an encoded `/` whose
two readings are sent to different places (`bad-path`), also in monitor mode.

A route may neither match requests owned by a rewrite rule nor send requests to paths a rewrite
rule owns on its target (`route-rewrite-overlap`). Validation warns with `derived-rule-routed` when a routed allow
covers an inject rule's derived rule: those requests go to the target, where the inject rule does
not apply, and with `route-conflict` when allows with different routes may match the same
requests.

#### Inject rules (`inject`)

| Key | Meaning |
| --- | --- |
| `slot` | Required. A slot of the same ruleset |
| `field` | For slots with fields (required there): the field to write |
| `hosts`, `ports`, `methods`, `paths` | Where to inject. Ports default to 443 (TLS only) |
| `query` | Conditions on query values (`{ service = "git-upload-pack" }`, `*` allowed) |
| `in` | `header` (default), `query` or `body` |
| `header` | For `in = "header"` |
| `param` | For `in = "query"` or `"body"` (form or top-level JSON key) |
| `format` | `replace` (default) or `basic-password` (the password of Basic credentials) |
| `username` | With `basic-password`: the user name to send |
| `mode` | `replace` (default) or `set` (add the header whatever the client sent) |
| `keys` | Named keys taken out of the request to choose the secret (below) |
| `allow` | `false` stops the derived allow rule |
| `plaintext` | `true` also injects over plain HTTP |
| `via_routes` | `true` also injects into routed requests that fit the rule as the client sent them: the value goes to the route's target (below) |
| `allow_private` | Copied to the derived rule |
| `refresh_on_status` | Drop the cached value when the upstream answers these statuses (at most every 30s; for `grpc` sources only the client's value, and the interval is per client) |

Every inject rule whose slot has a secret produces a **derived allow rule** with the same hosts,
ports, methods and paths (id `<inject id>/allow`). Identical derived rules are merged. Like any
allow, it does not reach past a deny or a `restrict`. Injection does not depend on which allow
lets the request through. Validation warns when a deny covers a derived rule
(`derived-rule-denied`: the injection only happens through routes to its hosts).

A placeholder is only replaced on the destinations of its slot's inject rules; a request carrying
it to another host (in headers, the URL or the body) is blocked with
`placeholder-to-unbound-host`.

#### Keyed assignments

The same header may need different values per request (one kintone token per app). The inject
rule takes named keys out of the request, and the profile chooses the secret by them:

```toml
[[rulesets.kintone.inject]]
slot = "token"
hosts = ["*.cybozu.com"]
header = "x-cybozu-api-token"
paths = ["/k/v1/**"]
keys = { app = ["query.app", "body_json.app"] }

[profiles.team-a.secrets]
"kintone.token" = [
    { when = { app = "12" }, secret = "kintone-app-12" },
    { when = { app = "34" }, secret = "kintone-app-34" },
    { secret = "kintone-default" },   # no conditions: the default
]
```

Sources are tried in order: `query.<name>`, `header.<name>`, `host`, and `body_json.<name>`
(a top-level key of a JSON body, read only when needed; duplicate keys make it missing). Entries
are tried in order and the first whose `when` matches wins; when none matches, nothing is
injected. With a `grpc` source, the keys are passed to the broker.

`body_json` keys need the whole body. A body that is larger than `limits.body_scan`, compressed,
or of unknown length and pausing for `limits.body_idle` (a client that streams its upload) is not
read: those keys are then missing and the entries without them decide (usually the default),
and `in = "body"` injection is skipped. Keys choose between secrets; they do not keep a client
from the other secrets of its profile.

#### Rewrite rules (`rewrite`)

A rewrite rule hands requests to the broker of its slot's secret (a `grpc` source), which
rewrites them. It is how a client logs in to an OAuth provider by itself while holding only
placeholders: the broker puts the real tokens into the token request and replaces the tokens in
the response with the client's placeholders. See [the design](design/broker-v2.md) for the broker's
side.

```toml
[rulesets.claude.slots.session]
fields = { access_token = "sk-ant-oat01-{id}", refresh_token = "sk-ant-ort01-{id}" }

[[rulesets.claude.rewrite]]
name = "oauth-token"          # passed to the broker
kind = "exchange"
slot = "session"
hosts = ["platform.claude.com"]
paths = ["/v1/oauth/token", "/v1/oauth/revoke"]

[[rulesets.claude.inject]]
slot = "session"
field = "access_token"
hosts = ["api.anthropic.com"]
header = "authorization"
```

| Key | Meaning |
| --- | --- |
| `name` | Required; the id is `<ruleset>/rewrite/<name>` |
| `kind` | Required. `exchange` (credential endpoints: the request and the response are rewritten, one exchange of a client and secret at a time) or `sign` (the request only; the response is streamed as it is) |
| `slot` | Required. A slot of the same ruleset, assigned one secret without `when` from a `grpc` source |
| `hosts`, `paths` | The requests the rule owns. No paths: every path |
| `allow_private` | Copied to the derived allow rule |

A rewrite rule **owns** every request to its hosts and paths, whatever the method or port. An
owned request is rewritten by the broker or refused (`rewrite-required`); it is never sent as the
client sent it, and inject rules do not apply to it. Unusual spellings of an owned path are
refused rather than owned or let through: a path with an encoded `/` (`%2F`) whose two readings
are owned by different rules, or by an exchange rule in one reading only (a sign rule owning one
reading signs the request, so `/projects/*/issues` takes `/projects/group%2Fproject/issues`), and
spellings that some servers read as an owned path (encoded white space, `?` or `#`, trailing
dots) when another rule or none owns them as sent.
It is refused over plain HTTP, on a port other than 443, in `monitor` mode, without an
assignment, with `TRACE`, as an upgrade (exchange), and with a body over `limits.body_scan`, still
streaming or, for an exchange, compressed. An exchange's upstream response is read whole (up to
`limits.body_scan`; a compressed one is refused with 502) and goes back to the client only as the
broker rewrote it. An exchange finishes even if the client goes away (it is still recorded), and
afterwards the client's cached values of the secret are dropped, so the next request gets the new
token. Rewrites have limits per client, set by `limits.exchange_*` and `limits.sign_*`: by
default exchanges 4 at a time, 10 per second (burst 20), counted once per exchange; sign rewrites
32 at a time, 100 per second (burst 200). Beyond them requests are refused with `rate-limited`; at most 8 requests wait for an exchange of the same client and
secret (`rewrite-busy` beyond).

With an assignment, a rewrite rule allows its requests (a derived rule for port 443 and every
method) and makes its slot active; the slot's placeholders may go to the requests it owns.
Validation refuses a sign rule that may own an exchange's requests, a slot with `fields` assigned
a secret from a source other than `grpc`, a `passthrough` or `tunnel`
rule on a rewrite host, and another slot assigned the same source and `ref`; it warns about rewrite
rules that never own a request (`rewrite-shadowed`), rewrite rules that may own some of the
same requests (`rewrite-overlap`) and rewrite rules in monitor profiles.

#### Broker rules (`broker`)

A broker rule hands requests to an external broker (a `grpc` source) together with the real
values of some slots, for authentication the broker computes itself, such as a request
signature. It runs last: after header changes, routes and injection, on the request as it will
be sent.

```toml
[rulesets.svc.slots.signing_key]
placeholder = "sk-{id}"

[[rulesets.svc.broker]]
name = "hmac"                 # passed to the broker; the id is `<ruleset>/broker/<name>`
source = "signer"             # a grpc source
slots = ["signing_key"]       # each assigned one secret without `when`
hosts = ["api.example.com"]
paths = ["/v1/**"]
may_change = ["headers"]      # also "query", "body"
```

| Key | Meaning |
| --- | --- |
| `name`, `source`, `slots`, `hosts` | Required |
| `ports`, `paths` | Where the request is sent (a route's target for a routed request); ports default to 443, TLS only |
| `may_change` | What the broker may change: `headers` (default), `query`, `body`. Method, scheme, host, port and path never change |
| `body` | `required` (default): the broker gets the whole body, and a body over `limits.body_scan` or still streaming is refused (`rewrite-required`). `if-read`: such a body is not given to the broker (it is told so, `body_omitted`) and goes to the upstream as the client sent it, with the client's `content-length` and `content-encoding`; `may_change` may then not contain `body`. An allow with `on_unscannable = "block"` still refuses such a body from a client holding placeholders (with `placeholders = true` it always does) before the broker is reached |
| `placeholders` | `true`: the slots issue placeholders (with their `hints`), which may go to the rule's hosts, like an inject rule's (any port, path or method of those hosts; elsewhere `placeholder-to-unbound-host`) |

The broker gets the request as it will be sent (method, URL, headers without hop-by-hop,
framing, `x-proxy-client` and `x-kanata-assertion`, body), so **every value inject rules wrote
into it and every credential the client sent reach the broker too**, and the client's value of
each slot (a slot without a value is left out; fetches are audited like injections). It returns
the request to send, which goes with its length, or a response for the client (recorded as
`answered`; a source's response for a slot answers the same way). A request that changes more than `may_change` allows, a changed encoded body, or a body returned for an
omitted one fails with `rewrite-failed` (502). A request goes to one broker at most: broker rules may not overlap each
other or rewrite rules (`broker-overlap`). A broker whose slots are not each assigned one secret
without `when` is disabled (`broker-assignment`). Monitor mode calls no broker. Request records
name the rule in `broker`, and the reach lists with `via: broker` the slots' secrets and the
secrets of inject rules whose requests may reach the broker (directly or through a route). Broker
rules make their slots issue placeholders only with `placeholders = true`; the existing `sign`
and `exchange` rewrite kinds are unchanged. Broker rules use the per-client limits of `sign`
rewrites (`limits.sign_*`; beyond them `rate-limited`), counted separately from sign rewrites.

A broker is trusted: the operator runs it, and it gets real values. kanata keeps the request's
destination fixed, so that where values go stays known from the configuration, and checks
`may_change` against mistakes, not against a hostile broker. What the broker writes is its own
responsibility: kanata does not look for the values it was given in the request, nor take them
out of responses (an upstream that echoes a query with a real value in `Location` returns it to
the client; a broker that writes values as they are, rather than signatures, keeps them out of
such places). An assertion's `inj` says where kanata wrote carried values before the broker
ran. A request that cannot be built from what the broker returned is the broker's failure
(`rewrite-failed`); the upstream's failures stay the upstream's.

#### AWS SigV4 through a broker rule

kanata does not sign AWS requests itself; a broker does
([examples/rulesets/aws.toml](../examples/rulesets/aws.toml)). The client's AWS SDK signs with
its placeholder access key (`AWS_ACCESS_KEY_ID` from the slot's hints, any secret key), and the
broker rule hands the request with the slot's real value to the broker, which signs it again:

```toml
[secrets.aws-team-a]
source = "prod-ssm"            # any source; the value is JSON with the credentials
ref = "/agents/team-a/aws"

[rulesets.aws.slots.creds]
placeholder = "AKIA{id}"
hints = { env = ["AWS_ACCESS_KEY_ID"] }

[[rulesets.aws.allow]]
hosts = ["bedrock-runtime.us-east-1.amazonaws.com", "s3.us-east-1.amazonaws.com", "*.s3.us-east-1.amazonaws.com"]

[[rulesets.aws.broker]]
name = "sigv4"
source = "aws-signer"          # the grpc broker that signs
slots = ["creds"]
hosts = ["bedrock-runtime.us-east-1.amazonaws.com", "s3.us-east-1.amazonaws.com", "*.s3.us-east-1.amazonaws.com"]
may_change = ["headers", "query"]
body = "if-read"
placeholders = true
```

Bodies within `limits.body_scan` reach the broker, which signs their hash (services other than
S3 need it). A larger or streaming body is omitted: the broker signs with the client's
`x-amz-content-sha256` (`UNSIGNED-PAYLOAD`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER` for
`aws-chunked` uploads, or a hash the SDK computed) and the body goes on as it came. Uploads whose
chunks the client signs (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`) cannot be signed again; such
clients must turn chunked signing off. A request to an AWS host the broker rule does not list is
refused by kanata (`placeholder-to-unbound-host`: the client's `authorization` holds the
placeholder); one to a listed host outside the rule's ports or paths goes out with the client's
signature, which AWS refuses. `TRACE` is refused on the hosts of broker rules, so that an
upstream cannot echo what a broker added.

With `if-read`, the client decides whether the broker sees the body: sending it large or slowly
keeps it from the broker. So `if-read` suits only brokers that do not decide on the body's
content. A SigV4 broker signs from the client's `x-amz-content-sha256` when there is one, rather
than hashing the body it got, so that the signature matches what is sent.

The broker is responsible for: signing only for the regions and services it is configured for
(the client's credential scope names them), taking the date from its own clock, dropping the
client's `authorization`, `x-amz-date` and `x-amz-security-token`, adding
`x-amz-security-token` for session credentials, and not signing hop-by-hop headers or
`x-kanata-assertion`.

### Profiles

```toml
[profiles.team-a]
rulesets = ["guard", "anthropic", "github"]   # the order only ranks inject and rewrite rules
secrets = { "anthropic.api_key" = "anthropic-team-a", "github.token" = "gh-team-a" }
mode = "enforce"                               # or "monitor"
hint = "ask for access to {host} in #infra"    # added to not-allowed responses
```

Inject rules whose slot has no secret (or an empty list) are disabled, and their placeholders
are not issued.
`monitor` lets requests the rules would block through (logged as `monitored`) and injects
nothing; it relaxes only the traffic rules.

### Clients

```toml
[[clients]]
name = "ws-12"
source = "10.250.0.4/30"
profile = "team-a"
rulesets = ["ws-12-extra"]                     # appended after the profile's
secrets = { "github.token" = "gh-ws-12" }      # replaces the profile's assignment of that slot ([] removes it)
expires_at = "2026-12-31T00:00:00Z"
```

`source` is an IP address or a CIDR range, or a list of them. The longest matching range wins;
two clients cannot have the same range. Sources matching no client are refused: every machine
is declared, so that its placeholders and other state belong to a name that the operator
creates and deletes. Deleting a client (or removing a range from it) drops its placeholders and
fake-ip addresses; a client created again gets new ones.

A machine with both IPv4 and IPv6 addresses is one client with both
(`source = ["10.250.0.4", "fd00:250::4"]`). With `dns.range6`, a client may ask for an AAAA
record over IPv4 and connect over IPv6; the fake address is only valid for the client that asked,
so two separate clients for the two addresses are refused with `direct-ip`.

An expired client keeps its ranges and every request from it is refused (`client-expired`); its
placeholders and fake-ip addresses are dropped. Removing a client or removing one of its ranges
drops its placeholders and closes its connections; adding a range keeps them.

## Validation

Errors stop a change. Warnings have stable codes; kanata never refuses a change for a warning.

| Warning | Meaning |
| --- | --- |
| `rule-ineffective` | An allow that a deny without `unless` always overrides |
| `derived-rule-denied` | A deny covers a derived rule: its injection only happens through routes to its hosts |
| `derived-rule-routed` | A routed allow covers a derived rule: its injection never happens |
| `route-conflict` | Allows with different routes may match the same requests (they are refused) |
| `unused-ruleset` | No profile or client uses the ruleset |
| `unassigned-slot` | An inject rule's slot has no secret |
| `wildcard-inject` | An inject rule uses a wildcard host |
| `inject-overlap` | Two inject rules of a client or profile may write the same header (case ignored) or parameter of the same request and the result depends on their order: one of them is a `set` header rule, or both are for the same slot and field. The first in the order of rulesets writes |
| `rewrite-overlap` | Two rewrite rules of the same kind may own the same requests without one covering the other: the first in the order of rulesets owns them |
| `header-allowlist-empty` | A restrict rule's `headers` is empty: every header the client sent is removed |
| `assignment-shadowed` | An assignment entry never matches |
| `nested-client-delete` | Addresses a client loses (removed, or a range removed) fall to an outer client |
| `secret-unreadable`, `source-unavailable` | A reference cannot be read now (applied anyway) |
