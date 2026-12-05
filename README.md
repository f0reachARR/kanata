# kanata

kanata is a transparent egress proxy. It takes the outbound HTTP(S) of many clients (VMs,
containers, hosts), allows only the destinations their rules allow, and replaces placeholders with
real secrets on the way out, so that clients never hold the real values.

- **Per-client rules.** Clients are recognized by source address. Each gets a profile: reusable
  rulesets, whose rules stack (a deny wins over every allow), plus the secrets assigned to their
  slots.
- **Secrets stay outside.** Values are read from AWS SSM Parameter Store, Secrets Manager,
  1Password Connect, an external gRPC broker, files or environment variables, cached in memory
  only, and written only into requests to the destinations the rules name.
- **Changed while running.** Through an admin API (validated, versioned, applied atomically) or a
  configuration file reloaded on change.
- **Names, not addresses.** The upstream is chosen from SNI or Host, never from the address the
  client dialed. A built-in DNS (`fake-ip`) lets the proxy name every connection, including SSH.

```text
clients (VMs, containers)               callers (CLI, control planes, GitOps)
        │ all TCP + DNS (nftables)               │ admin API (Unix socket)
        ▼                                        ▼
┌──────────────────────────────────────────────────────────┐
│ kanata                                                   │
│  source IP → client → profile → rulesets                 │
│  decrypt / relay, decide, inject     DNS (fake-ip)       │
│                                      secret value cache  │
└───────────────┬──────────────────────┬───────────────────┘
                ▼                      ▼
        allowed destinations    secret sources (SSM, Secrets Manager,
                                1Password Connect, gRPC broker)
```

## Quick look

```toml
api_version = "v1"

[secret_sources.prod-ssm]
type = "aws-ssm"
region = "ap-northeast-1"
cache_ttl = "5m"

[secrets.anthropic-team-a]
source = "prod-ssm"
ref = "/agents/team-a/anthropic_api_key"

[rulesets.anthropic.slots.api_key]
placeholder = "sk-ant-api03-{id}"
hints = { env = ["ANTHROPIC_API_KEY"] }

# Writing an inject rule also allows its destination (a "derived" rule).
[[rulesets.anthropic.inject]]
slot = "api_key"
hosts = ["api.anthropic.com"]
header = "x-api-key"

[rulesets.guard]
# A deny wins over every allow, whatever the order of rules and rulesets.
[[rulesets.guard.deny]]
name = "github-no-delete"
hosts = ["api.github.com"]
methods = ["DELETE"]

[profiles.team-a]
rulesets = ["guard", "anthropic"]
secrets = { "anthropic.api_key" = "anthropic-team-a" }

[[clients]]
name = "ws-12"
source = "10.250.0.4/30"
profile = "team-a"
```

A client asks the proxy for its placeholders and uses them like real keys:

```sh
curl http://proxy.internal/v1/placeholders
export ANTHROPIC_API_KEY=sk-ant-api03-...   # the placeholder
curl https://api.anthropic.com/v1/messages -H "x-api-key: $ANTHROPIC_API_KEY" ...
```

The proxy replaces the placeholder with the real key only for `api.anthropic.com` over TLS, and
refuses requests that carry the placeholder anywhere else.

## Building and running

```sh
cargo build --release
target/release/kanata run --settings examples/kanata.toml
```

The proxy runs unprivileged. Send clients' traffic to it with nftables, for example with the
reference rules kanata prints:

```sh
kanata nft-rules --settings /etc/kanata/kanata.toml | sudo nft -f -
```

Clients must trust the proxy's CA (`http://proxy.internal/ca.pem`).

## Command line

| Command | What it does |
| --- | --- |
| `kanata run` | Run the proxy |
| `kanata validate FILE` | Validate a configuration (through the running proxy, or `--offline`) |
| `kanata diff FILE` | Show which resources change and the clients affected |
| `kanata apply FILE` | Apply a configuration (managed mode), `--dry-run` to only check |
| `kanata eval --client C URL` | Evaluate a request without sending it |
| `kanata effective CLIENT` | Show a client's rules, with their origins and allows that never take effect |
| `kanata reach CLIENT` | Show where each of a client's secrets may be written, and its routes |
| `kanata assertion-keys` | Print the public keys route targets verify assertions with |
| `kanata logs [-f]` | Show recent requests (`--client`, `--decision`) |
| `kanata secrets [refresh NAME]` | Show the state of secrets, or drop a cached value |
| `kanata placeholders`, `history`, `rollback` | Placeholders, configuration history, rollback |
| `kanata nft-rules` | Print reference nftables rules (`--routes` for TPROXY) |
| `kanata schema`, `kanata openapi` | Print the JSON Schema of the configuration, the OpenAPI description of the admin API |

## Documentation

- [Configuration](docs/configuration.md): the settings file and the resources.
- [Admin API](docs/api.md).
- [Deployment and security](docs/deployment.md): interception, what must hold for source addresses
  to be trusted, IAM permissions, and what kanata does not protect.
- [Broker interface](proto/kanata/broker/v2/broker.proto) for `grpc` secret sources.
- [Examples](examples/): settings, a configuration, and rulesets for common services.

## Layout

| Crate | Role |
| --- | --- |
| `crates/kanata-policy` | The decision library: schema, validation, effective rules, evaluation. No HTTP. |
| `crates/kanata-store` | State (configuration history, placeholders, fake-ip): the interface and SQLite |
| `crates/kanata-secrets` | Secret sources and the cache in front of them |
| `crates/kanata` | The proxy, DNS, admin API and CLI |

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
sudo -v && tests/netns/run.sh   # real interception in a network namespace (needs root)
tests/netns/policy-drop.sh && tests/netns/replies.sh   # the generated nftables rules (needs root)
```
