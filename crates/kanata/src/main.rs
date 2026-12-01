//! kanata: a transparent egress proxy with allowlists and secret injection.

use kanata::{server, source};
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use kanata::settings::Settings;

#[derive(Parser)]
#[command(
    name = "kanata",
    version,
    about = "A transparent egress proxy with allowlists and secret injection"
)]
struct Cli {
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
            default_value = "/etc/kanata/kanata.toml"
        )]
        settings: PathBuf,
    },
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
    match cli.command {
        Command::Run { settings } => runtime.block_on(run(settings)),
    }
}

async fn run(path: PathBuf) -> Result<()> {
    let settings = Settings::load(&path)?;
    let running = server::start(settings).await?;
    let app = running.app;

    // SIGHUP reopens the logs and, in static mode, reloads the configuration file.
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            _ = hup.recv() => {
                tracing::info!("SIGHUP: reopening logs and reloading");
                app.logger.reopen();
                source::reload(&app).await;
            }
            _ = term.recv() => break,
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    tracing::info!("shutting down");
    Ok(())
}
