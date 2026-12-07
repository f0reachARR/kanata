# Assertions

A route with `assertion = true` makes kanata add a signed statement to every request it sends
to the route's target: which client sent it, through which route, and whether kanata carried
credentials for the origin in it. A target such as a cache verifies the statement and enforces its own rules
with it. This page is the contract between kanata and such a target.

## Responsibility boundary

| | kanata | The target |
| --- | --- | --- |
| Destination | TLS to the target, verified by the target's name; private-address checks | — |
| Assertion | Signs only what it knows: the client, the route, whether it injected and what, the request | Verifies it (below) |
| kanata's real values | Sent only by inject rules naming the target or with `via_routes`, only over TLS | Does not leak or log them |
| Credentials the client holds (its own tokens, signed URLs) | Forwarded as sent; not classified | Detecting them, checking them with the origin, remembering authorizations |
| Caching | — | Keys, separating stored responses, methods, how long revoked access lasts |
| Assertions sent by clients | Removed from every request kanata reads (relayed connections are not read) | — |

## Format

The header `x-kanata-assertion` holds a compact JWS (`header.payload.signature`, base64url
without padding) signed with Ed25519:

```json
{ "alg": "EdDSA", "typ": "kanata-assertion+jwt", "kid": "_oEsEvOrTOasXbaa" }
```

| Claim | Meaning |
| --- | --- |
| `iss` | The proxy (`assertion.issuer`, default `internal_host`) |
| `aud` | The route's rule id, `<ruleset>/allow/<name>` (routed rules always have a name) |
| `sub` | The client's name |
| `origin` | Where the client sent the request: `scheme://host[:port]` |
| `scope` | Present only when kanata carried credentials for the origin through the route (inject rules with `via_routes`): an opaque id of what it carried (below) |
| `inj` | Where those credentials are: `header:<name>`, `query:<name>` or `body:<name>`. Credentials anywhere else are the client's own |
| `htm` | The method |
| `htu` | The URL sent to the target, `https://target[:port]/prefix/path`, **without the query** (an injected value may be in it) |
| `iat`, `exp` | Issued at, expiry: 60 seconds later |
| `jti` | A random id |

`scope` is `base64url(HMAC-SHA256(scope_key, route id, secret names))` over length-prefixed
fields. For secrets from broker sources (`grpc`), whose values differ per client and per keys,
the client's name and the keys are part of the input. So clients share a scope exactly when
kanata carried the same origin secrets for them. Values kanata writes for the target itself (an
inject rule naming the target, such as the cache's own access key) are between kanata and the
target: they are neither in `scope` nor in `inj`. The scope never depends on a value. It does not
change with the configuration: revoked access reaches a cache through its own expiry and
revalidation.

The same `scope` does not mean the same credentials. kanata replaces a placeholder where the
client put it, and the client writes the rest: text around the placeholder, the user name of
Basic credentials, or a second header or parameter of the same name. Nor does it say which host
the client named: one route may serve several hosts, and `htu` leaves out the query. A target
that shares responses between clients must therefore key them on all of:

- `aud`, `scope` and `origin`;
- the full URL sent, query included;
- the complete content of every `inj` location as received: each value of the header or
  parameter, in order (hash it, it holds the real credential).

A target may instead refuse requests where an `inj` location occurs more than once.

## What a target checks

1. The signature, with the key named by `kid` in kanata's JWKS (`kanata assertion-keys`, or
   `GET /v1/assertion-keys` of the admin API). Unknown keys are refused.
2. `exp` is in the future and `iat` not in the future (allow a few seconds of skew).
3. `aud` is a route the target serves.
4. `htm` and `htu` are the request's method and URL without its query.
5. Optionally, `jti` was not seen before within the lifetime.

Then, for example: fetch from the origin with the credentials at the places `inj` names and keep
the responses under the key above; treat any other credential in the request as the client's own
(fetch or revalidate with it, never share across clients); serve requests without credentials
only from what was fetched without credentials.

The reference implementation is `kanata::assertion::verify`.
[assertion-vectors.json](assertion-vectors.json) has a fixed key, tokens and the decision for
each (valid, tampered signature, unknown key, expired, another route, method or URL); a test
keeps it current (`KANATA_UPDATE_VECTORS=1 cargo test -p kanata assertion` rewrites it).

## Keys

The signing key (`assertion.key`, PKCS#8 PEM) and the scope key (`assertion.scope_key`, at least
32 bytes in base64) are generated in the state directory unless the settings name them; proxies
sharing a target share both (or at least the scope key and published public keys). The target is
not a client of the proxy, so it does not reach `internal_host`: give it the JWKS when deploying
it, and again when keys change.

To rotate: add the new public key to the target first (publish it with `assertion.publish` on
the proxies still signing with the old one), then switch `assertion.key`, keeping the old public
key in `assertion.publish` for at least the lifetime of an assertion.
