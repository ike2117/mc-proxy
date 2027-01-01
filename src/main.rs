#![forbid(unsafe_code)]
#![deny(warnings)]
#![deny(clippy::all)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use anyhow::{ensure, Result};
use clap::Parser;
use mc_proxy::{
    admin::{self, Request},
    blocklist::nftables::NftablesBlocklist,
    config, App,
};
use std::{path::PathBuf, sync::Arc};
use tokio::signal::unix::{signal, SignalKind};

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "config.toml", global = true)]
    config: PathBuf,
    #[arg(long, global = true)]
    admin_socket: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Request>,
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
async fn run(args: Args) -> Result<()> {
    if let Some(cmd) = args.command {
        let path = args
            .admin_socket
            .or_else(|| {
                config::Config::read(&args.config)
                    .ok()
                    .map(|c| c.admin_socket)
            })
            .unwrap_or_else(config::socket);
        let reply = admin::client(&path, cmd).await?;
        println!("{reply}");
        ensure!(reply["ok"] == true, "admin command failed");
        return Ok(());
    }
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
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
