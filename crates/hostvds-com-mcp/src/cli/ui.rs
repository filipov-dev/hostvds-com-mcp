//! `hostvds-com-mcp ui` — TUI профилей: единственное место, где создаются профили, вводятся
//! учётные данные облака и меняется уровень доступа. Проверка терминала и сборка
//! зависимостей платформы; сами сценарии — в [`crate::tui`].

use std::io::IsTerminal as _;
use std::sync::Arc;

use anyhow::bail;
use clap::Args;

use hostvds_com_api::credentials::KeyringStore;
use hostvds_com_api::spec::Api;

use crate::cli::serve::BIN_NAME;
use crate::tui::{self, Env};
use crate::ui::TerminalUi;

const UI_HELP: &str = "\
Interactive management of the profiles: the hostvds.com cabinet login and password (stored only \
in the system keychain, never in profiles.toml), the access level the agent gets (read, \
write or destructive), the toolsets and the connection check. On macOS, saving more access \
than was approved before asks for Touch ID or the macOS password; without the approval the \
agent runs read-only.

It needs an interactive terminal.";

#[derive(Debug, Clone, Args)]
#[command(after_help = UI_HELP)]
pub struct UiArgs {}

pub async fn run(_args: UiArgs) -> anyhow::Result<()> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        bail!(
            "`hostvds-com-mcp ui` needs an interactive terminal: run it in a terminal window, \
             not from a script or an agent"
        );
    }
    // Одобрения и подтверждение владельца есть только на macOS; на Linux и Windows
    // `platform_store` и `platform_presence` возвращают `None` и уровень сохраняется
    // как записан.
    let approvals = mcp_kit::approval::platform_store(BIN_NAME);
    let presence = mcp_kit::approval::platform_presence();
    // Проверочные вызовы идут в службу identity из снимка спецификации.
    let identity_base = hostvds_com_api::spec::load_catalog()
        .base_of(Api::Identity)
        .to_owned();
    let env = Env {
        store: Arc::new(KeyringStore) as Arc<dyn hostvds_com_api::credentials::CredentialStore>,
        approvals: approvals.as_deref(),
        presence: presence.as_deref(),
        base_url: identity_base,
    };
    let mut ui = TerminalUi;
    tui::run(&mut ui, &env).await
}
