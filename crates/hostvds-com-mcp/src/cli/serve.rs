//! `hostvds-com-mcp serve` — MCP-сервер по stdio.
//!
//! Модель прав соседних серверов: у `serve` нет флагов доступа вовсе. Права берутся
//! из профиля (`profiles.toml`) и урезаются до одобренных на macOS (mcp-kit); флагов,
//! расширяющих или сужающих доступ, нет — уровень меняется только в `hostvds-com-mcp ui`.
//!
//! Учётные данные при старте не проверяются: вход происходит при первом вызове
//! инструмента. Вызов без учётных данных возвращает `isError` с подсказкой про
//! `hostvds-com-mcp ui`. Клиент один — облако OpenStack; адреса служб берутся
//! из снимка спецификации.

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::Context;
use clap::Args;
use hostvds_com_api::client::{DEFAULT_MAX_RESPONSE_BYTES, OpenStackClient, token_cache_path};
use hostvds_com_api::credentials::{CredentialStore, KeyringStore};
use hostvds_com_api::spec::AccessLevel;
use hostvds_com_mcp_core::instructions::SERVER_INSTRUCTIONS;
use hostvds_com_mcp_core::registry::{ToolClients, build_tools, run_operation};
use mcp_kit::approval::{self, ApprovalState};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::RequestContext;
use rmcp::transport::stdio;
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use serde_json::Value;

use crate::profiles;

/// Имя бинарника: из него mcp-kit строит сервис хранилища одобрений (`*.access`).
pub(crate) const BIN_NAME: &str = "hostvds-com-mcp";

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Profile with the credentials and access [default: default].
    #[arg(long, default_value = profiles::DEFAULT_PROFILE)]
    pub profile: String,
}

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    profiles::validate_profile_name(&args.profile)?;
    let stored = profiles::Profiles::load()?;
    let settings = stored.settings(&args.profile);

    // Права профиля, урезанные до одобренных (macOS). Запроса флагов нет: сервер
    // работает ровно с правами профиля.
    let approvals = approval::platform_store(BIN_NAME);
    let resolved = approval::resolve_with(
        approvals.as_deref(),
        &args.profile,
        &settings.access,
        &mcp_kit::AccessRequest::default(),
    )
    .map_err(|err| {
        anyhow::anyhow!(
            "{err}. The access of profile `{}` is changed with `hostvds-com-mcp ui`",
            args.profile
        )
    })?;
    if !resolved.verified.is_effective()
        && !matches!(resolved.verified.state, ApprovalState::ReadOnly)
    {
        eprintln!(
            "hostvds-com-mcp: the access of profile `{}` is not fully approved on this Mac: \
             running with the approved subset only; approve it in `hostvds-com-mcp ui`",
            args.profile
        );
    }
    let level = api_level(resolved.access.level);
    let toolsets = settings.toolsets_for_registry();

    let mut client = OpenStackClient::from_catalog(
        Arc::new(KeyringStore) as Arc<dyn CredentialStore>,
        args.profile.clone(),
        DEFAULT_MAX_RESPONSE_BYTES,
    )
    .context("cloud client")?;
    // Дисковый кэш токена: файл 0600 в каталоге кэша, сброс при 401 и по сроку.
    if let Some(cache) = token_cache_path(&args.profile) {
        client = client.with_token_cache(cache);
    }
    tracing::info!(
        profile = %args.profile,
        access = ?level,
        toolsets = ?toolsets,
        "starting the MCP server"
    );

    let server = HostvdsServer::new(ToolClients::new(Arc::new(client)), level, toolsets);
    let running = server
        .serve(stdio())
        .await
        .context("MCP initialization over stdio failed")?;
    running.waiting().await.context("MCP server task failed")?;
    Ok(())
}

/// Уровень ядра из уровня mcp-kit (в снимке есть ещё `internal`, в профиле — нет).
pub fn api_level(level: mcp_kit::AccessLevel) -> AccessLevel {
    match level {
        mcp_kit::AccessLevel::Read => AccessLevel::Read,
        mcp_kit::AccessLevel::Write => AccessLevel::Write,
        mcp_kit::AccessLevel::Destructive => AccessLevel::Destructive,
    }
}

/// MCP-сервер: инструменты из снимка с учётом прав, вызовы через клиент облака.
pub struct HostvdsServer {
    clients: Arc<ToolClients>,
    /// Зарегистрированные инструменты: уровень и наборы применены при сборке.
    tools: Vec<Tool>,
    tool_names: HashSet<String>,
    /// Текст инструкций агенту из ядра.
    instructions: &'static str,
}

impl HostvdsServer {
    pub fn new(clients: ToolClients, level: AccessLevel, toolsets: Option<Vec<String>>) -> Self {
        let tools = build_tools(level, toolsets.as_deref());
        let tool_names = tools.iter().map(|tool| tool.name.to_string()).collect();
        Self {
            clients: Arc::new(clients),
            tools,
            tool_names,
            instructions: SERVER_INSTRUCTIONS,
        }
    }
}

impl ServerHandler for HostvdsServer {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder().enable_tools().build();
        ServerConfig::new(capabilities)
            .with_server_info(
                Implementation::new(BIN_NAME, env!("CARGO_PKG_VERSION")).with_title("hostvds.com"),
            )
            .with_instructions(self.instructions)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(self.tools.clone()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        if !self.tool_names.contains(request.name.as_ref()) {
            return Err(ErrorData::invalid_params(
                format!(
                    "unknown tool `{}`: it is not registered on this server",
                    request.name
                ),
                None,
            ));
        }
        let args = request.arguments.unwrap_or_default();
        let result = match run_operation(&self.clients, &request.name, &args).await {
            Ok(value) => CallToolResult::success(vec![ContentBlock::text(value_to_text(&value))]),
            Err(message) => {
                // Нет учётных данных — отдельная подсказка про TUI.
                if message.contains("no credentials are stored") {
                    CallToolResult::error(vec![ContentBlock::text(format!(
                        "{message}: run `hostvds-com-mcp ui` to enter the cloud login, \
                         password and project"
                    ))])
                } else {
                    CallToolResult::error(vec![ContentBlock::text(message)])
                }
            }
        };
        Ok(result.into())
    }

    fn get_tool(&self, _name: &str) -> Option<Tool> {
        // Аргументы проверяет `run_operation` с понятными агенту сообщениями;
        // проверку схемы на стороне rmcp не включаем.
        None
    }
}

/// JSON ответа одной строкой: агенту уходит компактный текст.
fn value_to_text(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hostvds_com_api::credentials::InMemoryStore;
    use hostvds_com_api::spec::Api;
    use mcp_kit::AccessLevel as KitAccessLevel;

    fn server_with(level: AccessLevel) -> HostvdsServer {
        let client = OpenStackClient::new(
            [(Api::Compute, "https://example.org".to_owned())]
                .into_iter()
                .collect(),
            Arc::new(InMemoryStore::new())
                as Arc<dyn hostvds_com_api::credentials::CredentialStore>,
            "default".to_owned(),
            DEFAULT_MAX_RESPONSE_BYTES,
        )
        .unwrap();
        HostvdsServer::new(ToolClients::new(Arc::new(client)), level, None)
    }

    #[tokio::test]
    async fn handshake_lists_read_tools() {
        let server = server_with(AccessLevel::Read);
        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let handle = tokio::spawn(async move {
            let running = server.serve(server_io).await.unwrap();
            let _ = running.waiting().await;
        });
        let client = ().serve(client_io).await.unwrap();
        let tools = client.list_all_tools().await.unwrap();
        let names: Vec<String> = tools.iter().map(|tool| tool.name.to_string()).collect();
        assert!(
            names.contains(&"servers-list".to_owned()),
            "tools: {names:?}"
        );
        assert!(
            names.contains(&"volumes-list".to_owned()),
            "tools: {names:?}"
        );
        assert!(
            names.contains(&"images-list".to_owned()),
            "tools: {names:?}"
        );
        assert!(
            !names.contains(&"servers-create".to_owned()),
            "tools: {names:?}"
        );
        drop(client);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn call_without_credentials_suggests_ui() {
        let server = server_with(AccessLevel::Read);
        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let handle = tokio::spawn(async move {
            let running = server.serve(server_io).await.unwrap();
            let _ = running.waiting().await;
        });
        let client = ().serve(client_io).await.unwrap();
        let result = client
            .call_tool(CallToolRequestParams::new("servers-list"))
            .await
            .unwrap();
        assert_eq!(result.is_error, Some(true), "{result:?}");
        let text = result.content[0].as_text().unwrap().text.clone();
        assert!(text.contains("hostvds-com-mcp ui"), "text: {text}");
        drop(client);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn destructive_requires_confirm_at_level() {
        let server = server_with(api_level(KitAccessLevel::Destructive));
        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let handle = tokio::spawn(async move {
            let running = server.serve(server_io).await.unwrap();
            let _ = running.waiting().await;
        });
        let client = ().serve(client_io).await.unwrap();
        let result = client
            .call_tool(
                CallToolRequestParams::new("servers-delete").with_arguments(
                    serde_json::json!({ "server_id": "1" })
                        .as_object()
                        .cloned()
                        .unwrap(),
                ),
            )
            .await
            .unwrap();
        assert_eq!(result.is_error, Some(true), "{result:?}");
        let text = result.content[0].as_text().unwrap().text.clone();
        assert!(text.contains("confirm"), "text: {text}");
        assert!(text.contains("nothing was executed"), "text: {text}");
        drop(client);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn unknown_tool_is_protocol_error() {
        let server = server_with(AccessLevel::Read);
        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let handle = tokio::spawn(async move {
            let running = server.serve(server_io).await.unwrap();
            let _ = running.waiting().await;
        });
        let client = ().serve(client_io).await.unwrap();
        let error = client
            .call_tool(CallToolRequestParams::new("no-such"))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("unknown tool"), "error: {error}");
        drop(client);
        handle.await.unwrap();
    }
}
