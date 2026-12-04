//! Бинарник `hostvds-com-mcp`: CLI и транспорт MCP-сервера облака hostvds.com (OpenStack).
//!
//! `main` только разбирает аргументы и вызывает модуль подкоманды из [`cli`]. Прежние флаги
//! `serve` (до версии 0.3) разбирает [`mcp_kit::removed`]: он объясняет, где теперь эти
//! настройки.

mod cli;
mod clients;
mod profiles;
mod ui;

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use mcp_kit::removed::{self, Parsed};

/// MCP server and CLI for the hostvds.com cloud (OpenStack).
#[derive(Debug, Parser)]
#[command(
    name = "hostvds-com-mcp",
    version,
    about,
    long_about = "MCP server and CLI for the hostvds.com cloud (OpenStack): servers and their \
                  lifecycle, volumes and snapshots, networks, routers and floating IPs, \
                  security groups, images, key pairs, the console and metrics. Credentials \
                  live only in the system keychain (`auth login`); the server settings live in \
                  the profile and are changed with `ui`."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the MCP server over stdio with the settings of the profile (read-only by default).
    Serve(cli::serve::ServeArgs),
    /// Manage the stored cloud credentials of profiles.
    #[command(subcommand)]
    Auth(cli::auth::AuthCommand),
    /// Register the server in an MCP client (Claude Code or Codex) for a profile.
    ///
    /// Asks for the cloud credentials of the profile if it has none (checked by signing in),
    /// then adds `hostvds-com-mcp serve --profile <profile>` to the client config after
    /// confirmation. The credentials never go to the client config.
    Connect(cli::connect::ConnectArgs),
    /// Call a tool of the server from the console, with the settings of the profile;
    /// without a tool, list the tools.
    Call(cli::call::CallCommand),
    /// Change the settings of the profiles (access, toolsets, limits) in an interactive view;
    /// it also shows registrations in MCP clients, the cloud account and the tools.
    Ui(cli::tui::UiArgs),
    /// Internal: run one `jq` filter for `serve` (JSON on stdin and stdout).
    #[command(name = "jq-worker", hide = true)]
    JqWorker,
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    let cli = match removed::parse::<Cli>(clients::EXE_STEM) {
        Parsed::Cli(cli) => cli,
        Parsed::Removed(removed) => return Ok(removed.report().await),
    };
    match cli.command {
        Command::Serve(args) => cli::serve::run(args).await.map(|()| ExitCode::SUCCESS),
        Command::Auth(command) => cli::auth::run(command).await.map(|()| ExitCode::SUCCESS),
        Command::Connect(args) => cli::connect::run(args).await.map(|()| ExitCode::SUCCESS),
        // Код завершения `call` — 1, если инструмент вернул ошибку.
        Command::Call(args) => cli::call::run(args).await,
        Command::Ui(args) => cli::tui::run(args).await.map(|()| ExitCode::SUCCESS),
        Command::JqWorker => cli::jq_worker::run().map(|()| ExitCode::SUCCESS),
    }
}
