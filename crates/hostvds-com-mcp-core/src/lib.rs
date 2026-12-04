//! Ядро MCP-сервера облака hostvds.com (OpenStack): регистрация инструментов, уровни доступа,
//! обработка ответов и инструкции для агентов. Не зависит от транспорта.
//!
//! - [`server`] — обработчик `rmcp` ([`HostvdsServer`]) и инструкции для агента;
//! - [`registry`] — какие инструменты регистрируются при заданных [`ServerOptions`];
//! - [`request`] — сборка запроса к облаку из аргументов инструмента;
//! - [`api_request`] — инструмент запроса к произвольному пути любой службы облака;
//! - [`api_search`] — поиск по всем операциям, в том числе выключенным;
//! - [`response`] — представление ответа (со следующей страницей) в результате инструмента;
//! - [`error`] — ошибки вызова с текстом для агента;
//! - [`redact`] — вырезание учётных данных из ответов;
//! - [`files`] — политика доступа к локальным файлам;
//! - [`jq`] — фильтр ответа в стиле jq (аргумент `jq`);
//! - [`toolsets`] — наборы инструментов;
//! - [`dynamic_toolsets`] — `list_toolsets`, `enable_toolset`, `disable_toolset`.
//!
//! Транспорт (stdio) подключается в бинарнике `hostvds-com-mcp`.

pub mod api_request;
pub mod api_search;
pub mod dynamic_toolsets;
pub mod error;
pub mod files;
pub mod jq;
pub mod redact;
pub mod registry;
pub mod request;
pub mod response;
pub mod server;
pub mod toolsets;

pub use error::ToolError;
pub use files::{FilePolicy, FilePolicyError};
pub use hostvds_com_api;
pub use jq::JqRunner;
pub use registry::{RegisteredTool, ToolKind, ToolRegistry, access_name};
pub use server::{HostvdsServer, SERVER_NAME};
pub use toolsets::{
    ALL_TOOLSETS, Toolset, available_toolsets, effective_toolsets, normalize_toolsets,
};

use hostvds_com_api::AccessLevel;

/// Настройки MCP-сервера.
#[derive(Debug, Clone)]
pub struct ServerOptions {
    /// Максимальный разрешённый уровень доступа. Инструменты выше него не регистрируются.
    pub max_access: AccessLevel,
    /// Включённые наборы инструментов (slug). `None` или пустой список — все наборы. При
    /// `dynamic_toolsets` — наборы, включённые при запуске (`None` — ни одного).
    pub toolsets: Option<Vec<String>>,
    /// Динамические наборы: при запуске регистрируются только `api_search`, `api_request`,
    /// инструменты управления наборами и наборы из `toolsets`; остальные агент включает
    /// `enable_toolset` (см. [`dynamic_toolsets`]). Уровень доступа действует как обычно.
    pub dynamic_toolsets: bool,
    /// Как выполняются фильтры `jq` (см. [`jq`]). По умолчанию — в потоке этого процесса;
    /// `serve` выполняет их в отдельном процессе.
    pub jq: JqRunner,
    /// Профиль, с которым запущен сервер; подставляется в подсказки инструкций
    /// (`hostvds-com-mcp auth login --profile …`).
    pub profile: Option<String>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            max_access: AccessLevel::Read,
            toolsets: None,
            dynamic_toolsets: false,
            jq: JqRunner::default(),
            profile: None,
        }
    }
}
