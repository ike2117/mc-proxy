#![forbid(unsafe_code)]
#![deny(warnings)]
#![deny(clippy::all)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use anyhow::{ensure, Result};
use clap::{Parser, Subcommand};
use mc_proxy::{
    admin::{self, Request},
    blocklist::nftables::NftablesBlocklist,
    config, human, tui, App,
};
use std::{path::PathBuf, sync::Arc};
use tokio::signal::unix::{signal, SignalKind};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(version)]
struct Args {
    #[arg(long, default_value = "config.toml", global = true)]
    config: PathBuf,
    #[arg(long, global = true)]
    admin_socket: Option<PathBuf>,
    /// Let admin commands print text to read, not JSON. For people only, as it may change
    #[arg(long, global = true)]
    human: bool,
    #[command(subcommand)]
    command: Option<Command>,
}
#[derive(Subcommand)]
enum Command {
    /// Check the config, its databases and its local blocklists without starting the proxy
    Check,
    /// Show events and players on a screen, and ban or kick from there
    Attach {
        /// Show the faces of Java players. Sends the name of each one you select to Mojang
        #[arg(long)]
        faces: bool,
        /// Show times in this zone, such as Europe/Berlin, instead of the one in TZ
        #[arg(long, value_name = "NAME")]
        timezone: Option<String>,
    },
    #[command(flatten)]
    Admin(Request),
}
fn log_filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())
}
/// Fails with the same errors as a start.
async fn check(path: PathBuf) -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .without_time()
        .with_env_filter(log_filter())
        .init();
    mc_proxy::check(path.clone()).await?;
    println!("config {} is valid", path.display());
    Ok(())
}
fn socket(args: &Args) -> PathBuf {
    let configured = || Some(config::Config::read(&args.config).ok()?.admin_socket);
    let path = args.admin_socket.clone().or_else(configured);
    path.unwrap_or_else(config::socket)
}
async fn admin(args: &Args, cmd: Request) -> Result<()> {
    let path = socket(args);
    if args.human {
        let zone = std::env::var("TZ").ok();
        println!("{}", human::run(&path, cmd, zone.as_deref()).await?);
        return Ok(());
    }
    let reply = admin::client(&path, cmd).await?;
    println!("{reply}");
    ensure!(reply["ok"] == true, "admin command failed");
    Ok(())
}
fn main() -> Result<()> {
    let args = Args::parse();
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(run(args));
    // Dropping the runtime would wait for blocking calls such as a stalled DNS
    // lookup. Every cleanup step has already finished inside run().
    runtime.shutdown_background();
    result
}
async fn run(mut args: Args) -> Result<()> {
    match args.command.take() {
        Some(Command::Check) => return check(args.config).await,
        Some(Command::Attach { faces, timezone }) => {
            let timezone = timezone.or_else(|| std::env::var("TZ").ok());
            return tui::attach(socket(&args), faces, timezone).await;
        }
        Some(Command::Admin(cmd)) => return admin(&args, cmd).await,
        None => {}
    }
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(log_filter())
        .init();
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let mut hup = signal(SignalKind::hangup())?;
    let app = tokio::select! {
        _ = term.recv() => return Ok(()),
        _ = int.recv() => return Ok(()),
        result = App::start(args.config, Arc::new(NftablesBlocklist::default())) => result?,
    };
    let server = app.clone().serve();
    tokio::pin!(server);
    let mut reloads = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            result = &mut server => return result,
            _ = term.recv() => break,
            _ = int.recv() => break,
            Some(job) = reloads.join_next() => {
                if let Err(e) = job {
                    tracing::error!(%e, "reload task failed");
                }
            }
            _ = hup.recv(), if reloads.is_empty() => {
                let shared = app.clone();
                reloads.spawn(async move {
                    if let Err(e) = shared.reload().await {
                        tracing::error!(e = %format!("{e:#}"), "reload failed");
                    }
                });
            }
        }
    }
    reloads.shutdown().await;
    app.stop.cancel();
    server.await
}
