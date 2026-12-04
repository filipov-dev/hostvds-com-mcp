//! Реестр MCP-инструментов сервера.
//!
//! Строится при запуске из `hostvds_com_api::spec::operations()` с учётом [`ServerOptions`]:
//! инструменты выше `max_access` и вне включённых наборов не регистрируются, поэтому не видны
//! в `tools/list` и не вызываются. Для незарегистрированных, но известных инструментов
//! [`ToolRegistry::unavailable_reason`] объясняет, что их включает; для прежних имён
//! (`servers-list`, до версии 0.3) — называет новое имя.
//!
//! Схема аргументов инструмента — `input_schema` операции и необязательный фильтр ответа
//! `jq` ([`crate::jq`]); у `create_keypair` ещё файловые аргументы
//! ([`crate::request::KEYPAIR_FILE_ARGS`]).
//!
//! Кроме операций, всегда (независимо от наборов) регистрируются `api_search` (поиск по всем
//! операциям, только чтение) и `api_request` (запрос к любому пути облака в пределах уровня
//! доступа сервера; аннотации — по максимальному уровню).
//!
//! В режиме динамических наборов ([`ServerOptions::dynamic_toolsets`]) реестр — снимок для
//! текущего списка включённых наборов: сервер пересобирает его через
//! [`ToolRegistry::with_toolsets`] при `enable_toolset`/`disable_toolset`. Пустой список в этом
//! режиме означает «ни одного набора», а не все наборы.

use std::collections::HashMap;
use std::sync::Arc;

use hostvds_com_api::spec::{AccessLevel, HttpMethod, OperationDef, find, find_legacy, operations};
use rmcp::model::{JsonObject, Tool, ToolAnnotations};
use serde_json::Value;

use crate::ServerOptions;
use crate::api_request::{API_REQUEST_TOOL, api_request_tool};
use crate::api_search::{API_SEARCH_TOOL, api_search_tool};
use crate::dynamic_toolsets::{
    DISABLE_TOOLSET_TOOL, ENABLE_TOOLSET_TOOL, LIST_TOOLSETS_TOOL, disable_toolset_tool,
    enable_toolset_tool, list_toolsets_tool,
};
use crate::jq::{JQ_ARG, add_jq_argument};
use crate::request::{KEYPAIR_TOOL, add_keypair_file_args};
use crate::toolsets::{effective_toolsets, normalize_toolsets};

/// Имя бинарника для подсказок агенту.
pub const BIN: &str = "hostvds-com-mcp";

/// Что выполняет инструмент.
#[derive(Debug, Clone, Copy)]
pub enum ToolKind {
    /// Операция облака из снимка спецификации.
    Operation(&'static OperationDef),
    /// `api_request`: запрос к произвольному пути облака.
    ApiRequest,
    /// `api_search`: поиск по таблице операций, без обращения к облаку.
    ApiSearch,
    /// `list_toolsets`: наборы инструментов и какие из них включены (динамический режим).
    ListToolsets,
    /// `enable_toolset`: включить набор (динамический режим).
    EnableToolset,
    /// `disable_toolset`: выключить набор (динамический режим).
    DisableToolset,
}

/// Зарегистрированный инструмент: описание для `tools/list` и обработчик.
#[derive(Debug, Clone)]
pub struct RegisteredTool {
    pub tool: Tool,
    pub kind: ToolKind,
    /// Уровень доступа инструмента; у `api_request` — максимальный уровень сервера.
    pub access: AccessLevel,
}

/// Набор инструментов, доступных при заданных [`ServerOptions`].
#[derive(Debug, Clone)]
pub struct ToolRegistry {
    tools: Vec<RegisteredTool>,
    index: HashMap<String, usize>,
    /// Включённые наборы (slug).
    toolsets: Vec<String>,
    max_access: AccessLevel,
    /// Режим динамических наборов ([`ServerOptions::dynamic_toolsets`]).
    dynamic: bool,
}

impl ToolRegistry {
    /// Строит реестр. Ошибка — неизвестный набор инструментов или некорректная схема
    /// в сгенерированной таблице (последнее — ошибка генератора).
    pub fn new(options: &ServerOptions) -> Result<Self, String> {
        let selected = match &options.toolsets {
            Some(names) => Some(normalize_toolsets(names)?),
            None => None,
        };
        let toolsets = if options.dynamic_toolsets {
            selected.unwrap_or_default()
        } else {
            effective_toolsets(selected.as_deref())
        };
        Self {
            tools: Vec::new(),
            index: HashMap::new(),
            toolsets,
            max_access: options.max_access,
            dynamic: options.dynamic_toolsets,
        }
        .populate()
    }

    /// Тот же реестр с другим списком включённых наборов (динамический режим).
    /// Ошибка — неизвестный набор.
    pub fn with_toolsets(&self, toolsets: &[String]) -> Result<Self, String> {
        let toolsets = normalize_toolsets(toolsets)?;
        Self {
            tools: Vec::new(),
            index: HashMap::new(),
            toolsets: if self.dynamic {
                toolsets
            } else {
                effective_toolsets(Some(&toolsets))
            },
            max_access: self.max_access,
            dynamic: self.dynamic,
        }
        .populate()
    }

    /// Заполняет пустой реестр инструментами по его настройкам.
    fn populate(self) -> Result<Self, String> {
        let mut registry = self;
        let max_access = registry.max_access;
        for op in operations() {
            if registry.operation_enabled(op) {
                let tool = operation_tool(op)?;
                registry.push(RegisteredTool {
                    tool,
                    kind: ToolKind::Operation(op),
                    access: op.access,
                });
            }
        }
        for name in [
            API_REQUEST_TOOL,
            API_SEARCH_TOOL,
            LIST_TOOLSETS_TOOL,
            ENABLE_TOOLSET_TOOL,
            DISABLE_TOOLSET_TOOL,
        ] {
            if find(name).is_some() {
                return Err(format!(
                    "operation `{name}` clashes with the built-in tool of the same name"
                ));
            }
        }
        registry.push(RegisteredTool {
            tool: api_request_tool(max_access),
            kind: ToolKind::ApiRequest,
            access: max_access,
        });
        registry.push(RegisteredTool {
            tool: api_search_tool(),
            kind: ToolKind::ApiSearch,
            access: AccessLevel::Read,
        });
        if registry.dynamic {
            // Управление наборами меняет только список инструментов этого сервера,
            // облака не касается — уровень чтения.
            for (tool, kind) in [
                (list_toolsets_tool(), ToolKind::ListToolsets),
                (enable_toolset_tool(), ToolKind::EnableToolset),
                (disable_toolset_tool(), ToolKind::DisableToolset),
            ] {
                registry.push(RegisteredTool {
                    tool,
                    kind,
                    access: AccessLevel::Read,
                });
            }
        }
        Ok(registry)
    }

    fn operation_enabled(&self, op: &OperationDef) -> bool {
        self.max_access.allows(op.access) && self.toolset_enabled(op.toolset)
    }

    /// Включён ли набор `slug`.
    pub fn toolset_enabled(&self, slug: &str) -> bool {
        self.toolsets.iter().any(|name| name == slug)
    }

    /// Включённые наборы (slug).
    pub fn enabled_toolsets(&self) -> &[String] {
        &self.toolsets
    }

    /// Максимальный уровень доступа сервера.
    pub fn max_access(&self) -> AccessLevel {
        self.max_access
    }

    /// Режим динамических наборов: наборы включаются инструментом `enable_toolset`.
    pub fn is_dynamic(&self) -> bool {
        self.dynamic
    }

    fn push(&mut self, tool: RegisteredTool) {
        self.index
            .insert(tool.tool.name.to_string(), self.tools.len());
        self.tools.push(tool);
    }

    /// Зарегистрированные инструменты в порядке регистрации: операции по имени, затем
    /// `api_request`, `api_search` и инструменты динамических наборов.
    pub fn iter(&self) -> impl Iterator<Item = &RegisteredTool> {
        self.tools.iter()
    }

    /// Описания инструментов для `tools/list`.
    pub fn tools(&self) -> Vec<Tool> {
        self.tools.iter().map(|t| t.tool.clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&RegisteredTool> {
        self.index.get(name).and_then(|&i| self.tools.get(i))
    }

    /// Почему известный инструмент не зарегистрирован; `None` — инструмент неизвестен или
    /// зарегистрирован.
    pub fn unavailable_reason(&self, name: &str) -> Option<String> {
        if self.get(name).is_some() {
            return None;
        }
        if find(name).is_none()
            && let Some(op) = find_legacy(name)
        {
            // Прежнее имя (до версии 0.3): агент мог запомнить его из старой сессии.
            let mut reason = format!(
                "tool `{name}` was renamed to `{}` (tool names are snake_case since version \
                 0.3); call `{}` instead",
                op.tool_name, op.tool_name
            );
            if let Some(more) = self.unavailable_reason(op.tool_name) {
                reason.push_str(". Note: ");
                reason.push_str(&more);
            }
            return Some(reason);
        }
        let op = find(name)?;
        if !self.max_access.allows(op.access) {
            return Some(format!(
                "tool `{name}` is disabled: it {} resources in the cloud and the server runs \
                 with {} access. Ask the user to {} if this change is intended",
                access_verb(op.access),
                access_name(self.max_access),
                access_hint(op.access),
            ));
        }
        if !self.toolset_enabled(op.toolset) {
            if self.dynamic {
                return Some(format!(
                    "tool `{name}` belongs to toolset `{slug}`, which is not enabled: call \
                     `{ENABLE_TOOLSET_TOOL}` with `toolset: \"{slug}\"` first, or call the same \
                     operation with `api_request` ({} {})",
                    op.method.as_str(),
                    op.service_path(),
                    slug = op.toolset,
                ));
            }
            return Some(format!(
                "tool `{name}` belongs to toolset `{}`, which is not enabled (enabled: {}): call \
                 the same operation with `api_request` ({} {}), or ask the user to enable the \
                 toolset {}",
                op.toolset,
                self.toolsets.join(", "),
                op.method.as_str(),
                op.service_path(),
                settings_change(),
            ));
        }
        None
    }
}

/// Описание MCP-инструмента для операции.
///
/// Схема — `input_schema` операции плюс `jq` (у `create_keypair` — и файловые аргументы),
/// описание — `summary`, `description`, путь в облаке и уровень доступа.
pub fn operation_tool(op: &'static OperationDef) -> Result<Tool, String> {
    let mut schema: JsonObject = serde_json::from_str(op.input_schema)
        .map_err(|err| format!("{}: invalid input schema: {err}", op.tool_name))?;
    if schema
        .get("properties")
        .and_then(|properties| properties.get(JQ_ARG))
        .is_some()
    {
        return Err(format!(
            "{}: parameter `{JQ_ARG}` clashes with the response filter argument",
            op.tool_name
        ));
    }
    if op.tool_name == KEYPAIR_TOOL {
        add_keypair_file_args(&mut schema);
    }
    add_jq_argument(&mut schema);

    let summary = op.summary.trim();
    let mut description = summary.to_owned();
    let details = op.description.trim();
    if !details.is_empty() && details != summary {
        if !description.is_empty() {
            description.push_str("\n\n");
        }
        description.push_str(details);
    }
    description.push_str(&format!(
        "\n\nCloud request: {} {}.",
        op.method.as_str(),
        op.service_path()
    ));
    description.push_str("\n\nAccess: ");
    description.push_str(match op.access {
        AccessLevel::Read => "read-only.",
        AccessLevel::Write => "write (creates or changes cloud resources).",
        AccessLevel::Destructive => {
            "destructive (deletes cloud resources or makes irreversible changes)."
        }
    });
    if op.confirm {
        description.push_str(" Requires `confirm: true`: without it nothing is executed.");
    }

    let mut tool = Tool::new(op.tool_name, description, Arc::new(schema));
    if !summary.is_empty() {
        tool.title = Some(summary.to_owned());
    }
    tool.annotations = Some(annotations(op));
    Ok(tool)
}

/// Аннотации по уровню доступа. `idempotentHint` имеет смысл только для изменяющих
/// инструментов: `PUT` и `DELETE` идемпотентны, `POST` и `PATCH` — нет.
fn annotations(op: &OperationDef) -> ToolAnnotations {
    let summary = op.summary.trim();
    let base = if summary.is_empty() {
        ToolAnnotations::new()
    } else {
        ToolAnnotations::with_title(summary)
    }
    .open_world(true);
    let idempotent = matches!(op.method, HttpMethod::Put | HttpMethod::Delete);
    match op.access {
        AccessLevel::Read => base.read_only(true),
        AccessLevel::Write => base
            .read_only(false)
            .destructive(false)
            .idempotent(idempotent),
        AccessLevel::Destructive => base
            .read_only(false)
            .destructive(true)
            .idempotent(idempotent),
    }
}

/// Схема инструмента как JSON (для `api_search` с `tool_name`): та же, что в `tools/list`.
pub fn tool_schema(op: &'static OperationDef) -> Value {
    operation_tool(op)
        .map(|tool| Value::Object((*tool.input_schema).clone()))
        .unwrap_or(Value::Null)
}

pub(crate) fn access_verb(access: AccessLevel) -> &'static str {
    match access {
        AccessLevel::Read => "reads",
        AccessLevel::Write => "creates or changes",
        AccessLevel::Destructive => "deletes or irreversibly changes",
    }
}

/// Название уровня доступа для сообщений и инструкций.
pub fn access_name(access: AccessLevel) -> &'static str {
    match access {
        AccessLevel::Read => "read-only",
        AccessLevel::Write => "write",
        AccessLevel::Destructive => "destructive",
    }
}

/// Где настройки сервера: в профиле, его меняет `hostvds-com-mcp ui`.
pub fn settings_place() -> String {
    format!("for the server's profile (`{BIN} ui`)")
}

/// Где пользователь меняет настройку и что перезапускает; фраза продолжает «allow …».
pub fn settings_change() -> String {
    format!("{} and restart the MCP client", settings_place())
}

/// Что пользователь делает, чтобы включить уровень `access`; фраза продолжает «Ask the user
/// to …».
pub fn access_hint(access: AccessLevel) -> String {
    match access {
        AccessLevel::Read => "keep the read-only access".to_owned(),
        level => format!(
            "allow `{}` access {}",
            access_name(level),
            settings_change()
        ),
    }
}

#[cfg(test)]
mod tests {
    use hostvds_com_api::spec::toolsets;

    use super::*;

    fn options(max_access: AccessLevel, toolsets: Option<&[&str]>) -> ServerOptions {
        ServerOptions {
            max_access,
            toolsets: toolsets.map(|t| t.iter().map(|s| s.to_string()).collect()),
            ..ServerOptions::default()
        }
    }

    /// Число инструментов: операции уровня и наборов плюс `api_request` и `api_search`.
    fn count(access: AccessLevel, toolsets: &[&str]) -> usize {
        operations()
            .iter()
            .filter(|op| access.allows(op.access) && toolsets.contains(&op.toolset))
            .count()
            + BUILT_IN
    }

    const BUILT_IN: usize = 2;

    fn all_slugs() -> Vec<&'static str> {
        toolsets().iter().map(|t| t.slug).collect()
    }

    #[test]
    fn schemas_match_operations() {
        assert!(!operations().is_empty());
        for op in operations() {
            let tool = operation_tool(op).unwrap();
            assert_eq!(tool.name, op.tool_name);
            let expected: Value = serde_json::from_str(op.input_schema).unwrap();
            let mut actual = Value::Object((*tool.input_schema).clone());
            assert_eq!(actual["type"], "object", "{}", op.tool_name);
            let props = actual["properties"].as_object_mut().unwrap();
            assert!(props.remove(JQ_ARG).is_some(), "{}", op.tool_name);
            if op.tool_name == KEYPAIR_TOOL {
                for name in crate::request::KEYPAIR_FILE_ARGS {
                    assert!(props.remove(*name).is_some(), "{name}");
                }
            }
            assert_eq!(actual, expected, "{}", op.tool_name);
            assert_eq!(actual["additionalProperties"], false, "{}", op.tool_name);

            let description = tool.description.as_deref().unwrap();
            assert!(description.contains("Access: "), "{}", op.tool_name);
            assert!(description.contains(&op.service_path()), "{}", op.tool_name);
            assert_eq!(
                description.contains("`confirm: true`"),
                op.confirm,
                "{}",
                op.tool_name
            );
            assert_eq!(
                tool.title.as_deref(),
                Some(op.summary.trim()),
                "{}",
                op.tool_name
            );
        }
    }

    #[test]
    fn annotations_follow_access_level() {
        for op in operations() {
            let tool = operation_tool(op).unwrap();
            let a = tool.annotations.as_ref().unwrap();
            assert_eq!(a.open_world_hint, Some(true));
            match op.access {
                AccessLevel::Read => {
                    assert_eq!(a.read_only_hint, Some(true), "{}", op.tool_name);
                    assert_eq!(a.destructive_hint, None, "{}", op.tool_name);
                }
                AccessLevel::Write | AccessLevel::Destructive => {
                    assert_eq!(a.read_only_hint, Some(false), "{}", op.tool_name);
                    assert_eq!(
                        a.destructive_hint,
                        Some(op.access == AccessLevel::Destructive),
                        "{}",
                        op.tool_name
                    );
                }
            }
        }
    }

    #[test]
    fn access_filtering() {
        let slugs = all_slugs();
        let read = ToolRegistry::new(&options(AccessLevel::Read, None)).unwrap();
        assert_eq!(read.len(), count(AccessLevel::Read, &slugs));
        assert!(read.iter().all(|t| t.access == AccessLevel::Read));
        assert!(read.get("list_servers").is_some());
        assert!(read.get("get_server_console").is_some());
        assert!(read.get("start_server").is_none());
        assert!(read.get("delete_server").is_none());

        let write = ToolRegistry::new(&options(AccessLevel::Write, None)).unwrap();
        assert_eq!(write.len(), count(AccessLevel::Write, &slugs));
        assert!(write.get("start_server").is_some());
        assert!(write.get("delete_server").is_none());

        let destructive = ToolRegistry::new(&options(AccessLevel::Destructive, None)).unwrap();
        assert_eq!(destructive.len(), operations().len() + BUILT_IN);
        assert!(read.len() < write.len() && write.len() < destructive.len());
    }

    #[test]
    fn toolset_filtering() {
        // Без выбора — все наборы, как до версии 0.3.
        let default = ToolRegistry::new(&options(AccessLevel::Destructive, None)).unwrap();
        assert_eq!(default.enabled_toolsets().len(), toolsets().len());
        let empty = ToolRegistry::new(&options(AccessLevel::Destructive, Some(&[]))).unwrap();
        assert_eq!(empty.len(), default.len());

        let chosen =
            ToolRegistry::new(&options(AccessLevel::Read, Some(&["volumes", " images "]))).unwrap();
        assert!(chosen.iter().all(|t| match t.kind {
            ToolKind::Operation(op) => op.toolset == "volumes" || op.toolset == "images",
            ToolKind::ApiRequest | ToolKind::ApiSearch => true,
            ToolKind::ListToolsets | ToolKind::EnableToolset | ToolKind::DisableToolset => false,
        }));
        assert!(chosen.get("list_servers").is_none());
        assert!(chosen.get("list_volumes").is_some());
        assert!(chosen.get("api_request").is_some());
        assert!(chosen.get("api_search").is_some());

        let err = ToolRegistry::new(&options(AccessLevel::Read, Some(&["Серверы"]))).unwrap_err();
        assert!(err.contains("unknown toolset `Серверы`"), "{err}");
    }

    #[test]
    fn built_in_tools_follow_server_access() {
        for (access, read_only, destructive) in [
            (AccessLevel::Read, Some(true), None),
            (AccessLevel::Write, Some(false), Some(false)),
            (AccessLevel::Destructive, Some(false), Some(true)),
        ] {
            let registry = ToolRegistry::new(&options(access, None)).unwrap();
            let request = registry.get("api_request").unwrap();
            assert!(matches!(request.kind, ToolKind::ApiRequest));
            assert_eq!(request.access, access);
            let a = request.tool.annotations.as_ref().unwrap();
            assert_eq!(
                (a.read_only_hint, a.destructive_hint),
                (read_only, destructive),
                "{access:?}"
            );
            let search = registry.get("api_search").unwrap();
            assert_eq!(search.access, AccessLevel::Read);
        }
    }

    #[test]
    fn unavailable_reasons() {
        let read = ToolRegistry::new(&options(AccessLevel::Read, None)).unwrap();
        let reason = read.unavailable_reason("start_server").unwrap();
        assert!(reason.contains("`write` access"), "{reason}");
        assert!(reason.contains("hostvds-com-mcp ui"), "{reason}");
        let reason = read.unavailable_reason("delete_server").unwrap();
        assert!(reason.contains("`destructive` access"), "{reason}");
        assert!(read.unavailable_reason("list_servers").is_none());
        assert!(read.unavailable_reason("no_such_tool").is_none());

        // Прежние имена называют новое.
        let reason = read.unavailable_reason("servers-list").unwrap();
        assert!(reason.contains("renamed to `list_servers`"), "{reason}");
        let reason = read.unavailable_reason("servers-delete").unwrap();
        assert!(
            reason.contains("`delete_server`") && reason.contains("`destructive` access"),
            "{reason}"
        );

        let volumes = ToolRegistry::new(&options(AccessLevel::Read, Some(&["volumes"]))).unwrap();
        let reason = volumes.unavailable_reason("list_servers").unwrap();
        assert!(reason.contains("toolset `servers`"), "{reason}");
        assert!(
            reason.contains("`api_request` (GET /compute/v2.1/servers/detail)"),
            "{reason}"
        );
    }
}
