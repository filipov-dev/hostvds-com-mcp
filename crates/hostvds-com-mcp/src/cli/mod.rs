//! Подкоманды CLI `hostvds-com-mcp`.

pub mod serve;
pub mod ui;

use clap::Subcommand;

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the MCP server over stdio.
    Serve(serve::ServeArgs),
    /// Manage profiles, credentials and the access level interactively.
    Ui(ui::UiArgs),
}
