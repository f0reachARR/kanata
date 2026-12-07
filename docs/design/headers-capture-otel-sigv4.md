# Design: header allowlists, body capture, OpenTelemetry export, SigV4 through a broker

Status: implemented: SigV4 through a broker rule (option B), settings for the per-client
rewrite limits, the header allowlist, body capture and OpenTelemetry export, with the
differences listed below. Decisions taken: invariant 1 is relaxed only for body capture, and
header allowlists are per host (no per-path lists for now).

Differences from this design in the OpenTelemetry implementation:

- Header values are `{ env = "..." }` or `{ file = "..." }`; a file's trailing white space is
  dropped.
- Built on the `opentelemetry-proto` types (with `tonic` for gRPC, `reqwest` for HTTP) rather than
  the SDK, so that batching, the bounded queue and dropping stay in kanata.
- Besides `kanata_otlp_dropped_total`, `/metrics` has `kanata_otlp_exported_total` and
  `kanata_otlp_failed_total`; records carry `event_name` = `kanata.<event>`.
- The queue holds log lines as written (converted in the background) and is bounded by bytes
  (64 MiB) as well as records; semantic-convention names are given only on request, connection
  and DNS records; any record with an `error` is `WARN`; records a collector rejects (partial
  success) count as failed.
- Records keep the line's `ts` as their time (`observed_time_unix_nano` is the conversion);
  the endpoint may not carry user info, nor a path for gRPC; one export (connecting included)
  is limited to 10 seconds.

Differences from this design in the body capture implementation:

- The record has `text` or `base64`, not `text` with an `encoding` key.
- `log.body_max` above `limits.body_scan` is not refused; the smaller of the two applies.
- A body whose length is over the inspection limit is still read up to `log.body_max` to be
  logged (it used to be passed on without reading any of it).
- Records streamed to followers of `GET /v1/logs` leave the bytes out too.

Differences from this design in the header allowlist implementation:

- `sec-websocket-*` is always kept, not only on an allowed WebSocket upgrade (on other requests
  the headers mean nothing to the upstream).
- What is kept for inject rules comes from the client's inject rules whose hosts match the
  request's host or its route's target, whatever their ports, paths and methods: the header they
  write, the headers their keys come from, and `content-type` for body keys or body injection.
- Lists apply to the host the client names (a route to a guarded host is not filtered), and
  request trailers are not filtered.

Differences from this design in the SigV4 implementation:

- Placeholders of a broker rule's slots are bound to the rule's hosts only (any port, path and
  method), like an inject rule's, rather than to its hosts, ports and paths.
- The broker is not asked to check that the client's credential scope names the client's
  placeholder: broker rules get no `Target.placeholders`, and the check would add nothing, since
  the broker signs with the requesting client's own value whatever key the client named.
- The tests sign the client's requests with `aws-sigv4` (the signer AWS's Rust SDK uses) rather
  than driving an SDK client; SDK defaults remain assumptions.

Four features taken from a comparison with iron-proxy (paradigmxyz/iron-proxy at `c33848a`),
fitted to kanata's model: stacked, order-independent rules; real values only where the
configuration says; brokers trusted ([stacked-rules-and-routes.md](stacked-rules-and-routes.md)).

| Feature | Where | iron-proxy's counterpart |
| --- | --- | --- |
| Header allowlist | `headers` on `restrict` rules | `header_allowlist` transform |
| Body capture | `log_body` on `allow` rules, `log.body_max` | `body_capture` transform |
| OpenTelemetry export | `[log.otlp]` settings | `OTEL_EXPORTER_OTLP_*` |
| AWS SigV4 | An external broker through a broker rule (`body = "if-read"`, `placeholders = true`) | Built-in `aws_auth` transform |

Not taken: MCP tool policy, LLM judge, Postgres and SSH listeners, explicit proxy (CONNECT,
SOCKS5), injection into paths. A built-in secret source plugin beyond `grpc` is not needed: the
`grpc` source already is one.

## Goal

- Keep request headers that clients add by habit or by attack (cookies, tracking and correlation
  headers, `x-forwarded-*`, their own credentials) from reaching chosen upstreams.
- Let operators see what clients send to chosen destinations (prompts sent to LLM APIs, for
  example), without kanata writing its own real values into the log.
- Ship every record kanata logs to an OpenTelemetry collector.
- Sign AWS requests with credentials the client never holds, without building SigV4 into kanata.

Non-goals: capturing response bodies; traces or spans; signing schemes inside kanata.

## Header allowlist

### Configuration

A `restrict` rule gains `headers`: the client's request headers that may go to its hosts and
ports. Every other header the client sent is removed before the request is sent.

```toml
[[rulesets.openai-guard.restrict]]
hosts = ["api.openai.com"]
headers = ["authorization", "content-type", "accept", "user-agent", "openai-*"]
```

- Entries are header names, lower case, or a prefix ending in `*` (`x-trace-*`). No regular
  expressions: names and prefixes cover the cases seen, and stay comparable in `effective` and
  `diff`.
- A restrict rule needs at least one of `methods`, `paths`, `headers`. With only `headers` it
  blocks nothing; it only removes headers. With `methods` or `paths` too, it does both: requests
  outside them are blocked, the others lose their unlisted headers.
- Why `restrict` and not `allow`: an allowlist is a guard, and guards must not widen access. A
  `guard` ruleset that keeps headers off `api.openai.com` should not also allow the host, which a
  key on `allow` rules would. `restrict` already means "on this host, nothing but".
- **Limitation: one list per host and port, not per path.** A restrict blocks what it does not
  name, so two restricts with different `paths` on one host would block each other's requests.
  Header lists therefore apply to every path of their hosts (a restrict with only `headers` has no
  paths). A per-path list would need a table of its own (see [Alternatives](#alternatives)).

### Semantics

- **Stacking.** Every matching restrict with `headers` applies: a header goes out only if every
  one of them keeps it (intersection). The order of rules and rulesets does not matter. Lists
  apply by host and port only (a restrict rule applies to its hosts and ports whatever the
  path), so path readings play no part.
- **What is always kept.** The allowlist filters only what the client sent, and never:
  - `host`, framing headers (`content-length`, `transfer-encoding`) and `content-encoding` (it
    decides how kanata and the upstream read the body);
  - hop-by-hop headers, which kanata already handles (`te: trailers`, and `connection`,
    `upgrade` and `sec-websocket-*` of an allowed WebSocket upgrade);
  - a header written by an inject rule of the client that applies to the request. The client's
    `authorization: Bearer <placeholder>` must survive for the placeholder to be replaced. This
    mirrors `forbidden-header` for header changes.
- **Order in the request pipeline.** Filter the client's headers, then header changes
  (`remove`, `set`), then placeholders are checked and values injected, then the broker rule. So
  headers set by rules, injected values, `x-proxy-client`, `x-kanata-assertion` and what a broker
  writes are never removed by an allowlist.
- **Monitor mode.** Removal applies, as header changes (`remove`, `set`) apply in monitor mode
  today (`handler.rs` calls `apply_changes` whatever the mode). Monitor relaxes only what blocks:
  the restrict's `methods` and `paths`.
- **Relayed connections.** `passthrough` and `tunnel` are not read. A restrict with `headers` on a
  relay host is refused, as a restrict on a relay host is today (it overlaps).

### Records and tools

- Request records gain `stripped_headers`: the names removed, lower case, sorted, without
  duplicates. Names only, never values.
- `kanata eval` shows the names that would be removed; `kanata effective` shows each restrict's
  list as `keep_headers`.
- Reach and assertions do not change: the allowlist only removes what the client sent.

### Validation

- Errors: a name that is not a valid header name; `*` other than at the end; an entry that names
  one of the fixed always-kept headers (`host`, framing, `content-encoding`, hop-by-hop: it reads
  as if it could be removed); `headers` on a relay host. Naming a header an inject rule writes is
  not an error (it is redundant), so that a guard ruleset can list `authorization` whether or not
  the profile also injects it.
- Warning `header-allowlist-empty`: an empty list, which removes every header the client sent
  except those always kept. Valid, but rarely intended.

## Body capture

### Configuration

```toml
# settings (kanata.toml)
[log]
body_max = 16384           # bytes captured per request (default 16 KiB, at most limits.body_scan)

# configuration
[[rulesets.anthropic.allow]]
hosts = ["api.anthropic.com"]
methods = ["POST"]
paths = ["/v1/messages"]
log_body = true
```

`log_body` goes on `allow` rules. Any matching allow with `log_body` captures (stacking: one is
enough). Inject rules' derived allows do not capture; write an allow for that.

### What is captured

- **The body as the client sent it**: before injection into bodies (`in = "body"`), before a
  broker or rewrite rule changes it. kanata writes no value into what it captures, so it needs
  no scan for its own values. That is not the same as "no real value is ever captured": a client
  can hold real values that kanata did not give it, from response bodies kanata does not protect
  (an API that echoes a value, STS or other endpoints that issue credentials, see
  [Not protected](../deployment.md#not-protected)), and send them again in a captured body.
- **Not on requests a rewrite rule owns.** Token requests to `exchange` endpoints carry
  authorization codes and PKCE verifiers, and `sign` requests may carry what the broker needs to
  see. `log_body` on an allow that may match requests a rewrite rule owns is refused
  (`log-body-rewrite`), and such requests are never captured.
- **Placeholders are masked**: each of the client's placeholders found in the captured bytes is
  replaced by `<placeholder:<ruleset>.<slot>[.<field>]>`. Placeholders are worthless outside the
  proxy, but the marker is more useful in a log than random characters, and it keeps them out of
  log systems. Only the raw spelling is masked (not percent-encoded or JSON-escaped forms).
- **Reading.** When the body is inspected anyway (the client holds placeholders, or a broker
  rule needs it), capture takes a prefix of what was read. Otherwise a matching `log_body` reads
  only up to `log.body_max` (with `limits.body_idle`) and forwards the prefix and the rest as they
  come, so capture never buffers more than it keeps. Such a capture-only read is not given to
  planning as a complete body: `plan()` still sees `Skipped`, so capture does not change what is
  injected or blocked. A streaming body is captured up to what arrived before it paused.
- **Encoding.** UTF-8 text is stored as a string; anything else as base64 with
  `"encoding": "base64"`. A body with `content-encoding` is not captured (the record says
  `"skipped": "compressed"`), since kanata does not decode request bodies.
- **Which requests.** Requests sent upstream or to a broker. Blocked requests are not read, so
  nothing is captured for them. `respond` rules answer without reading the body.
- **Responses** are not captured: they would have to be buffered, which stalls streams (SSE).

### Records

The first record of the request (`started`, or `blocked` when refused after reading) gets:

```json
"body": { "text": "{\"model\":...", "bytes": 5321, "truncated": false }
```

Captured bodies are written to the request log file and to OTLP, but **not kept in memory** for
`GET /v1/logs`: `log.memory` records per client times `body_max` could reach tens of megabytes
per client. The in-memory record keeps `bytes` and `truncated` only.

### What this changes

Bodies are the client's data: prompts, file contents, the client's own credentials. Capture is
opt-in per rule, and log access must be treated accordingly. Statements that change with it:

- Invariant 1 in [deployment.md](../deployment.md#invariants) ("never in ... logs") is relaxed
  **only for body capture** (decided): it keeps holding for every value kanata writes and for
  every other log field, and gains one exception, worded along the lines of "except in request
  bodies captured by `log_body`, which are what the client sent and may contain real values the
  client obtained elsewhere". Nothing else in the invariant changes.
- The header of `log.rs` ("Bodies, header values and query values are never logged") and the
  same statement wherever the log format is documented: bodies are logged only by `log_body`.
- The AGENTS.md convention ("Real secret values must never reach clients, logs, ...") stays true
  for kanata's values; the deployment.md wording is where the distinction is made.

## OpenTelemetry export

### Configuration (settings)

```toml
[log.otlp]
endpoint = "https://otel-collector.internal:4317"
protocol = "grpc"                         # or "http/protobuf"
headers = { authorization = { env = "KANATA_OTLP_AUTH" } }   # or { file = "..." }
ca = "/etc/kanata/otel-ca.pem"            # optional
service_name = "kanata"                   # default
resource = { "deployment.environment" = "prod" }
queue = 2048                              # records waiting to be sent
```

Settings, not configuration: like the log file, it is part of how the proxy runs, and the admin
API never changes it. Header values come from an environment variable or a file so that they stay
out of the settings file; they are kanata's own credentials, not clients' secrets, so
`secrets.env_refs` and `secrets.file_refs` do not apply.

### Records

- Every record kanata writes as a JSON line is also an OTLP log record: request, connection and
  DNS records, and audit events. The log file (or standard output) stays; OTLP is in addition.
- The record's event (`request`, `connection`, `dns`, `config`, `secret`) is the log body; its
  fields are attributes under the same names as in JSON, prefixed `kanata.`. A few are also given
  their semantic-convention names for querying: `http.request.method`, `server.address`,
  `server.port`, `http.response.status_code`, `client.address`.
- Severity: `WARN` for blocked requests and connections, failed secret fetches; `INFO` otherwise.
- Nothing is added that the JSON record does not have, so what holds for logs (no values, no
  query values, no header values) holds for OTLP. Captured bodies are included, as in the file.

### Delivery

- Batched in the background through a bounded queue. The request path never waits for the
  collector: when the queue is full, records are dropped for OTLP only (the file still has them)
  and counted in `kanata_otlp_dropped_total`. Export failures are logged at most once a minute.
- The collector is reached directly from the proxy host, like secret sources: not through
  clients' rules, and not through `upstream.proxy`.
- `SIGHUP` does not reconnect; settings need a restart, as now.

### Implementation notes

The `opentelemetry`, `opentelemetry_sdk` and `opentelemetry-otlp` crates (with `tonic`, already a
dependency, for gRPC, and `reqwest` or `hyper` for HTTP). Records are converted from the existing
`Record` and `Audit` types in `log.rs`, at the same place they are written, so that the two cannot
drift apart.

## AWS SigV4 through a broker

kanata keeps signing out of the proxy. The client's AWS SDK signs with a placeholder access key
(and any secret key); a broker drops that signature and signs again with real credentials. Two
existing mechanisms can carry it; **B was chosen**.

### Option A: a `sign` rewrite rule

What [Not implemented yet](../deployment.md#not-implemented-yet) already suggests.

```toml
[secret_sources.aws-signer]
type = "grpc"
endpoint = "unix:/run/kanata-sigv4/broker.sock"

[secrets.aws-team-a]
source = "aws-signer"
ref = "team-a"                  # the broker knows the credentials for this ref

[rulesets.aws.slots.creds]
placeholder = "AKIA{id}"
hints = { env = ["AWS_ACCESS_KEY_ID"] }

[[rulesets.aws.rewrite]]
name = "sigv4"
kind = "sign"
slot = "creds"
hosts = ["bedrock-runtime.us-east-1.amazonaws.com", "s3.us-east-1.amazonaws.com",
         "*.s3.us-east-1.amazonaws.com"]

[profiles.team-a]
rulesets = ["aws"]
secrets = { "aws.creds" = "aws-team-a" }
```

- Already there: the slot issues placeholders, the rule derives its allow, and it **owns** the
  requests, so an AWS request is never sent unsigned or as the client signed it.
- The broker holds or fetches the credentials itself (it gets `ref`, not a value): kanata's
  sources, cache and audit are not used for them.
- Gap: bodies over `limits.body_scan` or still streaming are refused (`rewrite-required`).

### Option B: a broker rule

```toml
[secrets.aws-team-a]
source = "prod-ssm"             # any source: a JSON value {access_key_id, secret_access_key, ...}
ref = "/agents/team-a/aws"

[rulesets.aws.slots.creds]
placeholder = "AKIA{id}"        # a slot without fields, so any source may fill it
hints = { env = ["AWS_ACCESS_KEY_ID"] }

[[rulesets.aws.broker]]
name = "sigv4"
source = "aws-signer"           # the grpc broker that signs
slots = ["creds"]
hosts = ["bedrock-runtime.us-east-1.amazonaws.com", "s3.us-east-1.amazonaws.com",
         "*.s3.us-east-1.amazonaws.com"]
may_change = ["headers", "query"]
body = "if-read"                # new (gap 1)
placeholders = true             # new (gap 2)

[[rulesets.aws.allow]]
hosts = ["bedrock-runtime.us-east-1.amazonaws.com", "s3.us-east-1.amazonaws.com",
         "*.s3.us-east-1.amazonaws.com"]

[profiles.team-a]
rulesets = ["aws"]
secrets = { "aws.creds" = "aws-team-a" }
```

- kanata fetches the credentials from any source (SSM, Secrets Manager, 1Password Connect, ...)
  with its cache, `max_stale` and audit, and the broker is a stateless signer. The reach lists
  the secret with `via: broker`.
- Runs last, after header changes, routes and injection, on the request as it will be sent.
- Does not own: a request to another host carries the placeholder and is refused by kanata
  (`placeholder-to-unbound-host`); one to a listed host outside the rule's ports or paths goes
  out with the client's placeholder signature, which AWS refuses. Nothing leaks.
- Gaps: unread bodies (gap 1) and placeholders (gap 2).

Decision: **B**, for credentials from kanata's existing sources and a broker without state. A
would be preferred if owning (never unsigned) mattered more than where credentials come from.

### Gap 1: bodies that are not read (`body = "if-read"`)

S3 uploads are larger than `limits.body_scan`. SigV4 does not always need the body. These are
assumptions about AWS and SDK defaults, to be checked against real SDKs in the tests:

- S3 accepts `x-amz-content-sha256: UNSIGNED-PAYLOAD` over HTTPS, a hash the SDK computed, or
  `STREAMING-UNSIGNED-PAYLOAD-TRAILER` (`content-encoding: aws-chunked` with an unsigned trailing
  checksum, which recent SDKs appear to use by default). The signature then covers headers only.
- Other services (Bedrock, STS, DynamoDB) sign the hash of the body; their bodies are small JSON
  and are read whole.
- `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` signs each chunk with the previous signature, so the client's
  key signs the chunks and the broker never sees them. It cannot work; clients whose SDK uses it
  must turn chunked signing off, and the broker answers such requests with an error that says so.

The rule gains `body`:

| Value | Meaning |
| --- | --- |
| `required` (default, today's behavior) | The broker gets the whole body; a body that cannot be read is refused (`rewrite-required`) |
| `if-read` | The broker gets the whole body when it was read. Otherwise it gets the request with `body_omitted = true` and an empty body, and the body goes to the upstream as the client sent it. `may_change` may not contain `body` |

What kanata does with an omitted body (`handler/broker.rs` today always sends the body the broker
returned, with its length):

- The body is streamed as it came (`ReadBody::TooLarge` prefix and rest, or `Unread`), not
  replaced.
- Framing stays the client's: `content-length` or `transfer-encoding`, and `content-encoding`
  (restored after the broker, as now). `aws-chunked` needs `content-length` and
  `x-amz-decoded-content-length` as the client sent them; the latter is an ordinary header the
  broker sees and keeps.
- An encoded body (`aws-chunked`) is allowed because the broker does not change it, as today for
  bodies it leaves alone.

Protocol: `HttpRequest` gains `bool body_omitted = 5;`. A broker that ignores it signs an empty
body; the upstream refuses the request and nothing leaks. No version negotiation: the broker
protocol is not kept compatible.

### Gap 2: placeholders for a broker rule's slots (`placeholders = true`, option B)

Broker rules do not make their slots issue placeholders today. With `placeholders = true`, the
rule's slots issue placeholders (and their `hints`), and such a placeholder may go to the requests
the broker rule's hosts (any port, path or method, as implemented), like an inject rule's.
Elsewhere it is blocked with `placeholder-to-unbound-host`, as today. The secret key needs no
placeholder: the signature made with it is thrown away, so the client may use any value (a fixed
hint such as `AWS_SECRET_ACCESS_KEY=unused` could be documented).

Assumption to check: AWS SDKs accept an access key id of `AKIA` and 24 letters and digits (the
placeholder alphabet) without validating its length.

### Limits

Broker rules use the per-client limits of sign rewrites, counted separately from them: by
default 32 at a time, 100 per second, burst 200. Busy S3 clients may exceed them (`rate-limited`), so they are
settings (decided and implemented): `limits.sign_rate`, `limits.sign_burst`,
`limits.sign_concurrency`, and likewise `limits.exchange_*` for exchanges.

### The broker itself

Not in this repository, like the cache server: it is the operator's code, and trusted
([brokers are trusted](../configuration.md#broker-rules-broker)). The tests use a small SigV4
broker in `crates/kanata/tests/sigv4.rs` (on the `aws-sigv4` crate). Client requests are signed
with `aws-sigv4` as an SDK would, and the upstream's echo is verified against the real
credentials: a small JSON body signed with its hash, a large body with `UNSIGNED-PAYLOAD`, an
`aws-chunked` upload with `STREAMING-UNSIGNED-PAYLOAD-TRAILER`, and refusals of an unread body
without a hash and of `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`. Driving a real SDK client
(`aws-sdk-s3`) is still open: it would confirm the SDK defaults assumed above.

The broker's responsibilities (documented with broker rules):

- Re-sign only for regions and services it is configured for; refuse others with a response.
- Not sign hop-by-hop headers (kanata drops them on the way out) nor `x-kanata-assertion`.
- Take the date from its own clock, not from the client's `x-amz-date`.
- Add `x-amz-security-token` when its credentials are session credentials.

## Plan

Each step is shippable on its own, with docs, schema, OpenAPI and tests in the same change.

1. Header allowlist: config and validation (`kanata-policy`), the filter before header changes,
   `stripped_headers`, `eval` and `effective` output.
2. Body capture: `log_body`, `log.body_max`, reading for capture, masking, the record field,
   memory exclusion.
3. OTLP export: settings, exporter, conversion from records, drop counter.
4. SigV4 (done): `body = "if-read"` with `body_omitted`,
   `placeholders = true`, the test broker (signing checked with `aws-sigv4`), a SigV4 example in
   `examples/rulesets/`, the broker's responsibilities in [configuration.md](../configuration.md),
   and the "Not implemented yet" entry in deployment.md replaced.

## Alternatives

- **Header allowlist on `allow` rules** (`headers.keep`): would make a guard ruleset allow the
  hosts it guards. Rejected.
- **A profile-wide header allowlist**: too coarse; the headers an API needs differ by host.
- **A table of its own for header allowlists** (`[[rulesets.x.keep_headers]]` with hosts, ports,
  methods, paths; not allowing, intersected): allows per-path lists, at the cost of one more rule
  kind. Not needed for now (decided): lists per host are enough, and `restrict` already says
  "nothing but". Can be added later without changing restrict.
- **Union of matching allowlists**: a ruleset could undo another's guard by listing more
  headers. Rejected in favor of intersection.
- **Capturing the body as sent** (after injection): needs scanning for real values, which is
  incomplete. Rejected; capture what the client sent.
- **Built-in SigV4**: iron-proxy does this. kanata prefers the broker, which keeps AWS-specific
  policy (regions, services, session credentials) out of the proxy.
- **Standard `OTEL_*` environment variables**: kanata refuses unknown settings and keeps settings
  in one file. The endpoint and protocol go in settings; only header values come from the
  environment or a file.

## Open questions

- Whether `GET /v1/logs` should be able to return captured bodies (from the log file, say), or
  whether the log file and OTLP are enough.
- Whether placeholder masking in captured bodies should cover percent-encoded and JSON-escaped
  forms too (the same forms the placeholder check already finds).
- Whether OTLP attributes should follow semantic conventions more fully than the few names above.
- Whether the test SigV4 broker should become a published example broker (a separate repository).
