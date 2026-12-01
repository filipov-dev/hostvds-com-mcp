//! Бинарник `hostvds-com-mcp`: MCP-сервер облака hostvds.com (OpenStack) и CLI.
//!
//! Логи и диагностика — только в stderr: stdout занят протоколом MCP.

mod cli;
mod profiles;
mod tui;
mod ui;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "hostvds-com-mcp",
    version,
    about = "MCP server and CLI for the hostvds.com cloud (OpenStack)",
    long_about = "MCP server and CLI for the hostvds.com cloud. The server manages the cloud \
                  over MCP: servers and their lifecycle, volumes and snapshots, networks, \
                  routers and floating IPs, security groups, images and the console. \
                  Credentials live only in the system keychain; profiles, credentials and \
                  the access level are managed with `hostvds-com-mcp ui`."
)]
struct Cli {
    #[command(subcommand)]
    command: cli::Commands,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .init();

    match Cli::parse().command {
        cli::Commands::Serve(args) => cli::serve::run(args).await,
        cli::Commands::Ui(args) => cli::ui::run(args).await,
    }
}
