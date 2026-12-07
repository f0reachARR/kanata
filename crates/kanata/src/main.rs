//! kanata: a transparent egress proxy with allowlists and secret injection.

use kanata::{cli, server, source};
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use kanata::settings::{self, Settings};

#[derive(Parser)]
#[command(
    name = "kanata",
    version,
    about = "A transparent egress proxy with allowlists and secret injection"
)]
struct Cli {
    /// The admin API socket.
    #[arg(
        long,
        global = true,
        env = "KANATA_SOCKET",
        default_value = settings::DEFAULT_ADMIN_SOCKET
    )]
    socket: PathBuf,
    /// The admin API over mutual TLS (`https://host:port`) instead of the socket.
    #[arg(long, global = true, env = "KANATA_ADMIN_URL")]
    admin_url: Option<String>,
    /// With --admin-url: the CA of the server certificate, and the client certificate and key.
    #[arg(long, global = true, env = "KANATA_ADMIN_CA")]
    admin_ca: Option<PathBuf>,
    #[arg(long, global = true, env = "KANATA_ADMIN_CERT")]
    admin_cert: Option<PathBuf>,
    #[arg(long, global = true, env = "KANATA_ADMIN_KEY")]
    admin_key: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the proxy.
    Run {
        /// The proxy settings file.
        #[arg(
            long,
            short,
            env = "KANATA_SETTINGS",
            default_value = settings::DEFAULT_SETTINGS
        )]
        settings: PathBuf,
    },
    /// Validate a configuration file (through the running proxy, or --offline).
    Validate {
        file: PathBuf,
        /// Validate locally without a running proxy.
        #[arg(long)]
        offline: bool,
        /// The settings file used by --offline for proxy-wide settings.
        #[arg(long)]
        settings: Option<PathBuf>,
    },
    /// Show what differs between the running configuration and a file, and its effect.
    Diff { file: PathBuf },
    /// Apply a configuration file (managed mode).
    Apply {
        file: PathBuf,
        #[arg(long)]
        dry_run: bool,
    },
    /// Evaluate a request without sending it: `kanata eval --client ws-1 https://api.github.com/user`.
    Eval {
        url: String,
        #[arg(long)]
        client: Option<String>,
        #[arg(long)]
        source: Option<String>,
        #[arg(short = 'X', long, default_value = "GET")]
        method: String,
        /// `name` or `name: value` (values may contain placeholders).
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        #[arg(long)]
        body: Option<String>,
        /// Evaluate against this configuration file instead of the running one.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Show the rules in effect for a client (their order does not change decisions).
    Effective { client: String },
    /// Show where each of a client's secrets may be written, and its routes.
    Reach { client: String },
    /// Print the public keys route targets verify assertions with (a JWKS).
    AssertionKeys,
    /// Show recent requests.
    Logs {
        #[arg(long)]
        client: Option<String>,
        #[arg(long)]
        decision: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(short, long)]
        follow: bool,
    },
    /// Show the state of secrets, or drop a cached value.
    Secrets {
        #[command(subcommand)]
        action: Option<SecretsAction>,
    },
    /// List placeholders.
    Placeholders {
        #[arg(long)]
        client: Option<String>,
    },
    /// Show the configuration history.
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Apply a past configuration again as a new generation.
    Rollback { generation: u64 },
    /// Print the JSON Schema of the configuration.
    Schema,
    /// Print the OpenAPI description of the admin API.
    Openapi,
    /// Print the nftables rules that send clients' traffic to the proxy.
    NftRules {
        #[arg(
            long,
            short,
            env = "KANATA_SETTINGS",
            default_value = settings::DEFAULT_SETTINGS
        )]
        settings: PathBuf,
        /// Client source ranges (default in static mode: the clients of the configuration file).
        #[arg(long)]
        source: Vec<ipnet::IpNet>,
        /// Interfaces clients arrive on.
        #[arg(long)]
        interface: Vec<String>,
        /// Print the routing commands TPROXY needs instead.
        #[arg(long)]
        routes: bool,
        /// The policy for the host's other traffic: `drop` only on a host or namespace dedicated
        /// to the proxy (clients' traffic is dropped unless handled either way).
        #[arg(long, value_enum, default_value = "accept")]
        policy: kanata::nft::Policy,
        /// With --policy drop: TCP ports of the host's own services to keep open (for example 22).
        #[arg(long)]
        allow_input: Vec<u16>,
    },
}

#[derive(Subcommand)]
enum SecretsAction {
    /// Drop the cached value of a secret.
    Refresh { name: String },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let runtime = tokio::runtime::Runtime::new()?;
    // Made only by the commands that talk to the admin API: `run` or `schema` must not fail on
    // admin settings in the environment.
    let (socket, admin_url, admin_ca, admin_cert, admin_key) = (
        cli.socket,
        cli.admin_url,
        cli.admin_ca,
        cli.admin_cert,
        cli.admin_key,
    );
    let admin = || match (&admin_url, &admin_ca, &admin_cert, &admin_key) {
        (None, ..) => Ok(cli::AdminClient::new(socket.clone())),
        (Some(url), Some(ca), Some(cert), Some(key)) => cli::AdminClient::tls(url, ca, cert, key),
        (Some(_), ..) => {
            anyhow::bail!("--admin-url needs --admin-ca, --admin-cert and --admin-key")
        }
    };
    // A path segment of the admin API.
    let segment = kanata_policy::path::encode_component;
    let ok = runtime.block_on(async {
        match cli.command {
            Command::Run { settings } => run(settings).await.map(|_| true),
            Command::Validate {
                file,
                offline: true,
                settings,
            } => cli::validate_offline(&file, settings.as_deref()),
            Command::Validate { file, .. } => cli::validate(&admin()?, &file).await,
            Command::Diff { file } => cli::diff(&admin()?, &file).await,
            Command::Apply { file, dry_run } => cli::apply(&admin()?, &file, dry_run).await,
            Command::Eval {
                url,
                client: c,
                source,
                method,
                headers,
                body,
                config,
            } => cli::eval(
                &admin()?,
                (c, source),
                &method,
                &url,
                &headers,
                body,
                config.as_deref(),
            )
            .await
            .map(|_| true),
            Command::Effective { client: c } => {
                cli::show(&admin()?, &format!("/v1/clients/{}/effective", segment(&c)))
                    .await
                    .map(|_| true)
            }
            Command::Reach { client: c } => {
                cli::show(&admin()?, &format!("/v1/clients/{}/reach", segment(&c)))
                    .await
                    .map(|_| true)
            }
            Command::AssertionKeys => cli::show(&admin()?, "/v1/assertion-keys")
                .await
                .map(|_| true),
            Command::Logs {
                client: c,
                decision,
                limit,
                follow,
            } => {
                let q = cli::query(&[
                    ("client", c),
                    ("decision", decision),
                    ("limit", Some(limit.to_string())),
                    ("follow", follow.then(|| "true".to_string())),
                ]);
                admin()?.stream(&format!("/v1/logs{q}")).await.map(|_| true)
            }
            Command::Secrets { action: None } => {
                cli::show(&admin()?, "/v1/secrets").await.map(|_| true)
            }
            Command::Secrets {
                action: Some(SecretsAction::Refresh { name }),
            } => cli::post(
                &admin()?,
                &format!("/v1/secrets/{}/refresh", segment(&name)),
                serde_json::json!({}),
            )
            .await
            .map(|_| true),
            Command::Placeholders { client: c } => cli::show(
                &admin()?,
                &format!("/v1/placeholders{}", cli::query(&[("client", c)])),
            )
            .await
            .map(|_| true),
            Command::History { limit } => {
                cli::show(&admin()?, &format!("/v1/history?limit={limit}"))
                    .await
                    .map(|_| true)
            }
            Command::Openapi => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&kanata::openapi::document())?
                );
                Ok(true)
            }
            Command::Schema => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&kanata_policy::config::schema())?
                );
                Ok(true)
            }
            Command::NftRules {
                settings,
                source,
                interface,
                routes,
                policy,
                allow_input,
            } => nft_rules(&settings, source, interface, routes, policy, allow_input),
            Command::Rollback { generation } => cli::post(
                &admin()?,
                "/v1/rollback",
                serde_json::json!({ "generation": generation }),
            )
            .await
            .map(|_| true),
        }
    })?;
    if !ok {
        std::process::exit(1);
    }
    Ok(())
}

fn nft_rules(
    path: &std::path::Path,
    mut sources: Vec<ipnet::IpNet>,
    interfaces: Vec<String>,
    routes: bool,
    policy: kanata::nft::Policy,
    allow_input: Vec<u16>,
) -> Result<bool> {
    let settings = Settings::load(path)?;
    if routes {
        print!("{}", kanata::nft::routes(&settings));
        return Ok(true);
    }
    // In managed mode the configuration file only seeds an empty store: clients created through
    // the API are not in it, so sources must be given.
    if sources.is_empty()
        && settings.mode == kanata::settings::ConfigMode::Static
        && let Some(file) = &settings.config_file
    {
        sources = cli::read_config(file)?
            .clients
            .iter()
            .flat_map(|c| c.source.iter().copied().collect::<Vec<_>>())
            .collect();
    }
    let script = kanata::nft::generate(&kanata::nft::Input {
        settings: &settings,
        sources,
        interfaces,
        policy,
        allow_input,
    })?;
    print!("{script}");
    Ok(true)
}

async fn run(path: PathBuf) -> Result<()> {
    let settings = Settings::load(&path)?;
    let server::Running { app, mut tasks, .. } = server::start(settings).await?;

    // SIGHUP reopens the logs and, in static mode, reloads the configuration file. The streams
    // are made once, so that a signal arriving during a reload is kept for the next turn.
    use tokio::signal::unix::{SignalKind, signal};
    let mut hup = signal(SignalKind::hangup())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    // A task that should run as long as the proxy ended: exit with an error rather than serve
    // stale state (or nothing) while looking ready.
    let mut failed = None;
    loop {
        tokio::select! {
            _ = hup.recv() => {
                tracing::info!("SIGHUP: reopening logs and reloading");
                app.logger.reopen();
                source::reload(&app).await;
            }
            _ = term.recv() => break,
            _ = int.recv() => break,
            error = tasks.stopped() => {
                tracing::error!("{error}; shutting down");
                failed = Some(error);
                break;
            }
        }
    }
    tracing::info!("shutting down");
    // Exchanges in progress carry tokens the broker has to store.
    app.rewrites.close();
    if tokio::time::timeout(std::time::Duration::from_secs(10), app.rewrites.wait())
        .await
        .is_err()
    {
        tracing::warn!("exchanges still running at shutdown");
    }
    match failed {
        Some(error) => Err(error),
        None => Ok(()),
    }
}
