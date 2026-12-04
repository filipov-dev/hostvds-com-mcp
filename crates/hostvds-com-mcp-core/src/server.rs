//! Обработчик MCP-сервера `rmcp` без привязки к транспорту.
//!
//! Набор инструментов динамический (строится из таблицы операций), поэтому `ServerHandler`
//! реализован вручную, без макросов `#[tool]`. Транспорт подключает бинарник:
//! `HostvdsServer::new(...)?.serve(stdio())`.
//!
//! Состояние сессии — текущий реестр инструментов: в режиме динамических наборов
//! (`ServerOptions::dynamic_toolsets`) `enable_toolset`/`disable_toolset` подменяют его снимок,
//! и клиент получает `notifications/tools/list_changed`: в сессии с `initialize` — сразу после
//! вызова, в протоколе 2026-07-28 — через подписку `subscriptions/listen`. Клоны сервера делят
//! сессию.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use hostvds_com_api::OpenStackClient;
use hostvds_com_api::spec::{AccessLevel, Api, HttpMethod, OperationDef};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, JsonObject,
    ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig,
    SubscriptionFilter, Tool,
};
use rmcp::service::{RequestContext, SubscriptionContext};
use rmcp::{ErrorData, RoleServer, ServerHandler};
use serde_json::Value;

use crate::ServerOptions;
use crate::api_request::{self, API_REQUEST_TOOL, SAVE_TO_ARG};
use crate::api_search;
use crate::dynamic_toolsets;
use crate::error::ToolError;
use crate::files::{FilePolicy, read_file, write_new_file};
use crate::jq::{FILTER_INPUT_LIMIT, JqFilter, take_jq};
use crate::redact::{Redactions, hide_field, redact_json, redact_message, redact_text};
use crate::registry::{BIN, ToolKind, ToolRegistry, access_name, settings_change};
use crate::request::{KEYPAIR_TOOL, PRIVATE_KEY_SAVE_TO_ARG, PUBLIC_KEY_FILE_ARG, build_call};
use crate::response::{MARKER_ARG, QUERY_MARKER_ARG, failure, pagination, saved, success, wrap};

/// Имя сервера в `initialize`.
pub const SERVER_NAME: &str = "hostvds-com-mcp";

/// Предел тела ответа, который сохраняется в файл (`save_to`): файл не идёт в контекст
/// агента, поэтому предел больше лимита ответа.
pub const SAVE_TO_LIMIT: usize = 64 * 1024 * 1024;

/// Таймаут скачивания в файл (`save_to`): не короче таймаута профиля, но достаточно,
/// чтобы ответ до [`SAVE_TO_LIMIT`] успел прийти по медленному каналу.
pub const SAVE_TO_TIMEOUT: Duration = Duration::from_secs(600);

/// Предел файла с открытым ключом.
const PUBLIC_KEY_FILE_LIMIT: u64 = 64 * 1024;

/// MCP-сервер облака hostvds.com. Дёшево клонируется; клоны делят сессию.
#[derive(Clone)]
pub struct HostvdsServer {
    inner: Arc<Inner>,
    session: Arc<Session>,
}

impl std::fmt::Debug for HostvdsServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostvdsServer")
            .field("options", &self.inner.options)
            .finish_non_exhaustive()
    }
}

struct Inner {
    client: Arc<OpenStackClient>,
    options: ServerOptions,
    files: FilePolicy,
    /// Реестр при запуске; с него начинается каждая сессия.
    initial: Arc<ToolRegistry>,
    instructions: String,
}

/// Изменяемое состояние одной MCP-сессии.
struct Session {
    registry: RwLock<Arc<ToolRegistry>>,
    /// Счётчик изменений списка инструментов: по нему подписки `subscriptions/listen` узнают,
    /// что пора отправить `notifications/tools/list_changed`.
    changes: tokio::sync::watch::Sender<u64>,
}

impl Session {
    fn new(registry: Arc<ToolRegistry>) -> Self {
        Self {
            registry: RwLock::new(registry),
            changes: tokio::sync::watch::Sender::new(0),
        }
    }

    fn registry(&self) -> Arc<ToolRegistry> {
        // Отравленная блокировка не мешает: внутри только `Arc`, его замена атомарна.
        self.registry
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn generation(&self) -> u64 {
        *self.changes.borrow()
    }
}

/// Запрос к облаку с параметрами обработки ответа.
struct Exec {
    api: Api,
    method: HttpMethod,
    path: String,
    query: Vec<(String, String)>,
    body: Option<Value>,
    jq: Option<JqFilter>,
    /// Сохранить тело ответа в файл (`api_request`).
    save_to: Option<String>,
    /// Сохранить закрытый ключ из ответа `create_keypair` в файл.
    private_key_to: Option<String>,
    /// Куда агенту передать маркер следующей страницы (`pagination.pass_as`).
    marker_arg: &'static str,
}

impl HostvdsServer {
    /// Создаёт сервер. Ошибка — неизвестный набор инструментов в `options.toolsets`.
    pub fn new(
        client: Arc<OpenStackClient>,
        options: ServerOptions,
        files: FilePolicy,
    ) -> Result<Self, String> {
        let registry = Arc::new(ToolRegistry::new(&options)?);
        let instructions = server_instructions(&options, &registry, &files);
        Ok(Self {
            session: Arc::new(Session::new(registry.clone())),
            inner: Arc::new(Inner {
                client,
                options,
                files,
                initial: registry,
                instructions,
            }),
        })
    }

    /// Тот же сервер с новой сессией: наборы инструментов — как при запуске.
    pub fn new_session(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            session: Arc::new(Session::new(self.inner.initial.clone())),
        }
    }

    /// Текущий реестр инструментов сессии (снимок).
    pub fn registry(&self) -> Arc<ToolRegistry> {
        self.session.registry()
    }

    pub fn instructions(&self) -> &str {
        &self.inner.instructions
    }

    pub fn options(&self) -> &ServerOptions {
        &self.inner.options
    }

    /// Вызов инструмента без транспорта. Ошибки возвращаются как `isError: true`;
    /// `Err` — только для неизвестного инструмента (ошибка протокола).
    pub async fn call(&self, name: &str, args: JsonObject) -> Result<CallToolResult, ErrorData> {
        let registry = self.registry();
        let Some(tool) = registry.get(name) else {
            // Известный, но выключенный (или переименованный) инструмент: агенту объясняем,
            // что делать.
            return match registry.unavailable_reason(name) {
                Some(reason) => Ok(failure(&ToolError::new(reason))),
                None => Err(ErrorData::invalid_params(
                    format!("unknown tool `{name}`"),
                    None,
                )),
            };
        };
        let result = match tool.kind {
            ToolKind::ApiSearch => api_search::search(&args, &registry),
            ToolKind::ListToolsets => dynamic_toolsets::list(&args, &registry),
            ToolKind::EnableToolset => self.toggle_toolsets(&args, true),
            ToolKind::DisableToolset => self.toggle_toolsets(&args, false),
            ToolKind::Operation(op) => self.call_operation(op, args).await,
            ToolKind::ApiRequest => self.call_api_request(args).await,
        };
        // Защита в глубину: пароль, секрет и токен профиля не попадают в ответ агенту, даже
        // если облако их отразило.
        let client = &self.inner.client;
        Ok(match result {
            Ok(text) => success(client.scrub(text)),
            Err(err) => {
                let err = ToolError::new(redact_message(&client.scrub(err.message().to_owned())));
                tracing::debug!(tool = name, error = %err, "инструмент завершился ошибкой");
                failure(&err)
            }
        })
    }

    /// `enable_toolset`/`disable_toolset`: пересобирает реестр сессии под блокировкой записи.
    fn toggle_toolsets(&self, args: &JsonObject, enable: bool) -> Result<String, ToolError> {
        let mut guard = self
            .session
            .registry
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let toggled = dynamic_toolsets::toggle(&guard, args, enable)?;
        if let Some(next) = toggled.registry {
            tracing::info!(
                toolsets = ?next.enabled_toolsets(),
                tools = next.len(),
                "наборы инструментов изменены"
            );
            *guard = Arc::new(next);
            drop(guard);
            self.session
                .changes
                .send_modify(|generation| *generation += 1);
        }
        Ok(toggled.text)
    }

    async fn call_operation(
        &self,
        op: &'static OperationDef,
        mut args: JsonObject,
    ) -> Result<String, ToolError> {
        // Фильтр проверяется до запроса: ошибка в нём не должна появиться после записи.
        let jq = take_jq(&mut args)?;
        let private_key_to = if op.tool_name == KEYPAIR_TOOL {
            self.keypair_files(&mut args)?
        } else {
            None
        };
        let call = build_call(op, &args)?;
        tracing::debug!(tool = op.tool_name, path = %call.path, "вызов операции облака");
        self.execute(Exec {
            api: op.api,
            method: call.method,
            path: call.path,
            query: call.query,
            body: call.body,
            jq,
            save_to: None,
            private_key_to,
            marker_arg: MARKER_ARG,
        })
        .await
    }

    /// Файловые аргументы `create_keypair`: открытый ключ из файла подставляется в
    /// `public_key`; путь для закрытого ключа проверяется до запроса.
    fn keypair_files(&self, args: &mut JsonObject) -> Result<Option<String>, ToolError> {
        let files = &self.inner.files;
        if let Some(value) = args.remove(PUBLIC_KEY_FILE_ARG).filter(|v| !v.is_null()) {
            let Value::String(path) = value else {
                return Err(ToolError::new(format!(
                    "argument `{PUBLIC_KEY_FILE_ARG}` must be a string"
                )));
            };
            if args.get("public_key").is_some_and(|v| !v.is_null()) {
                return Err(ToolError::new(format!(
                    "pass either `public_key` or `{PUBLIC_KEY_FILE_ARG}`, not both"
                )));
            }
            let data = read_file(files, &path, PUBLIC_KEY_FILE_LIMIT).map_err(|err| {
                ToolError::new(format!("argument `{PUBLIC_KEY_FILE_ARG}`: {err}"))
            })?;
            let key = String::from_utf8(data).map_err(|_| {
                ToolError::new(format!(
                    "argument `{PUBLIC_KEY_FILE_ARG}`: the file is not UTF-8 text"
                ))
            })?;
            if key.contains("PRIVATE KEY") {
                return Err(ToolError::new(format!(
                    "argument `{PUBLIC_KEY_FILE_ARG}`: the file holds a private key; pass the \
                     public key file (`.pub`)"
                )));
            }
            args.insert(
                "public_key".to_owned(),
                Value::String(key.trim().to_owned()),
            );
        }
        match args
            .remove(PRIVATE_KEY_SAVE_TO_ARG)
            .filter(|v| !v.is_null())
        {
            None => Ok(None),
            Some(Value::String(path)) => {
                if args.get("public_key").is_some_and(|v| !v.is_null()) {
                    return Err(ToolError::new(format!(
                        "`{PRIVATE_KEY_SAVE_TO_ARG}` is only for keypairs generated by the \
                         cloud; with a public key the cloud returns no private key"
                    )));
                }
                files.check_write(&path).map_err(|err| {
                    ToolError::new(format!("argument `{PRIVATE_KEY_SAVE_TO_ARG}`: {err}"))
                })?;
                Ok(Some(path))
            }
            Some(_) => Err(ToolError::new(format!(
                "argument `{PRIVATE_KEY_SAVE_TO_ARG}` must be a string"
            ))),
        }
    }

    /// `api_request`: уровень доступа и файлы проверяет [`api_request::prepare`], дальше —
    /// тот же путь, что у инструментов операций.
    async fn call_api_request(&self, mut args: JsonObject) -> Result<String, ToolError> {
        let jq = take_jq(&mut args)?;
        let prepared =
            api_request::prepare(&args, self.inner.options.max_access, &self.inner.files)?;
        if jq.is_some() && prepared.save_to.is_some() {
            return Err(ToolError::new(format!(
                "`jq` cannot be combined with `{SAVE_TO_ARG}`: a saved response is not filtered"
            )));
        }
        tracing::debug!(
            tool = API_REQUEST_TOOL,
            method = prepared.method.as_str(),
            service = prepared.api.base_key(),
            path = %prepared.path,
            operation = prepared.operation.map(|op| op.tool_name),
            "произвольный запрос к облаку"
        );
        self.execute(Exec {
            api: prepared.api,
            method: prepared.method,
            path: prepared.path,
            query: prepared.query,
            body: prepared.body,
            jq,
            save_to: prepared.save_to,
            private_key_to: None,
            marker_arg: QUERY_MARKER_ARG,
        })
        .await
    }

    /// Выполняет запрос и превращает ответ в текст для агента.
    ///
    /// Единая точка постобработки ответа. Порядок: закрытый ключ — в файл (если просили) →
    /// вырезание учётных данных → данные следующей страницы → фильтр `jq` → лимит размера →
    /// текст с пометкой о замене. Фильтр получает только очищенный ответ, поэтому не может
    /// раскрыть вырезанные значения, в том числе преобразованием (`@base64`).
    ///
    /// С фильтром ответ читается до [`FILTER_INPUT_LIMIT`], с `save_to` — до
    /// [`SAVE_TO_LIMIT`]; лимит ответа сервера применяется к тексту для агента.
    async fn execute(&self, exec: Exec) -> Result<String, ToolError> {
        let client = &self.inner.client;
        let max = client.max_response_bytes();
        let read_limit = if exec.save_to.is_some() {
            SAVE_TO_LIMIT.max(max)
        } else if exec.jq.is_some() {
            FILTER_INPUT_LIMIT.max(max)
        } else {
            max
        };
        // Скачивание в файл ждёт дольше обычного запроса: до `SAVE_TO_LIMIT` байт.
        let timeout = exec.save_to.is_some().then_some(SAVE_TO_TIMEOUT);
        let response = client
            .send_with_timeout(
                exec.api,
                exec.method,
                &exec.path,
                &exec.query,
                exec.body.as_ref(),
                read_limit,
                timeout,
            )
            .await
            .map_err(ToolError::from)?;
        let status = response.status;
        // Ответ уже получен: изменение (если это запись) выполнено, и агент должен это знать,
        // чтобы не повторять запрос.
        let after_request = |problem: String| {
            ToolError::new(format!(
                "the cloud request succeeded (HTTP {status}), but {problem}. Repeating a request \
                 that changes resources would apply the change again"
            ))
        };
        let parsed: Option<Value> = if response.body.iter().all(u8::is_ascii_whitespace) {
            Some(Value::Object(serde_json::Map::new()))
        } else {
            serde_json::from_slice(&response.body).ok()
        };

        if let Some(target) = &exec.save_to {
            // JSON сохраняется очищенным: файл агент может прочитать.
            let (data, redactions) = match parsed {
                Some(mut value) => {
                    let redactions = redact_json(&mut value);
                    let text = serde_json::to_vec_pretty(&value).unwrap_or_default();
                    (text, redactions)
                }
                None => (response.body.clone(), Redactions::default()),
            };
            let path = write_new_file(&self.inner.files, target, &data, false)
                .map_err(|err| after_request(format!("the file was not saved: {err}")))?;
            let mut text = saved(&path, data.len(), response.content_type.as_deref(), status);
            append_note(&mut text, &redactions);
            return Ok(text);
        }

        let Some(mut value) = parsed else {
            let raw = String::from_utf8_lossy(&response.body);
            let (mut text, redactions) = redact_text(&raw);
            if text.len() > max {
                return Err(after_request(format!(
                    "the response is not JSON and is larger than {max} bytes, so it was not \
                     returned; save it to a file with `api_request` and `{SAVE_TO_ARG}`"
                )));
            }
            if exec.jq.is_some() {
                text.push_str("\n\n[The `jq` filter was not applied: the response is not JSON.]");
            }
            append_note(&mut text, &redactions);
            return Ok(text);
        };

        let mut saved_key = None;
        if let Some(target) = &exec.private_key_to {
            saved_key = Some(
                self.save_private_key(&mut value, target)
                    .map_err(after_request)?,
            );
        }
        let redactions = redact_json(&mut value);
        let next_page = pagination(&value, exec.marker_arg);
        let mut text = match &exec.jq {
            None => {
                let text = wrap(&value.to_string(), next_page.as_ref());
                if text.len() > max {
                    return Err(after_request(format!(
                        "the response is larger than the server's limit of {max} bytes, so it \
                         was not returned. Narrow the request (filters, a smaller `limit` with \
                         `marker` for the next page), select less with `jq`, or save it to a \
                         file with `api_request` and `{SAVE_TO_ARG}`"
                    )));
                }
                text
            }
            Some(filter) => {
                scrub_json(client, &mut value);
                let output = self
                    .inner
                    .options
                    .jq
                    .run(filter, value, max)
                    .await
                    .map_err(|err| {
                        after_request(format!("the `jq` filter failed: {err}. Fix the filter"))
                    })?;
                if output.truncated {
                    return Err(after_request(format!(
                        "the filtered result is larger than {max} bytes; select fewer fields or \
                         items with the filter, or narrow the request"
                    )));
                }
                wrap(&output.text, next_page.as_ref())
            }
        };
        if let Some(path) = saved_key {
            text.push_str(&format!(
                "\n\n[The private key was saved to {path} (mode 0600) and is not shown here.]"
            ));
        }
        append_note(&mut text, &redactions);
        Ok(text)
    }

    /// Сохраняет закрытый ключ из ответа `create_keypair` в новый файл (0600) и убирает его
    /// из ответа. Ошибка — текст для [`after_request`](Self::execute).
    fn save_private_key(&self, value: &mut Value, target: &str) -> Result<String, String> {
        let Some(keypair) = value.get_mut("keypair").and_then(Value::as_object_mut) else {
            return Err("the response has no `keypair` object, so no private key was saved".into());
        };
        let Some(Value::String(key)) = keypair.get("private_key") else {
            return Err(
                "the cloud returned no private key (it is returned only for generated keypairs)"
                    .into(),
            );
        };
        let path = write_new_file(&self.inner.files, target, key.as_bytes(), true)
            .map_err(|err| format!("the private key was not saved: {err}. It is lost: delete the keypair and create it again"))?;
        let mut ignored = Redactions::default();
        hide_field(keypair, "private_key", &mut ignored);
        let path = path.display().to_string();
        keypair.insert("private_key_saved_to".into(), Value::String(path.clone()));
        Ok(path)
    }
}

fn append_note(text: &mut String, redactions: &Redactions) {
    if let Some(note) = redactions.note() {
        text.push_str("\n\n");
        text.push_str(&note);
    }
}

/// Убирает секреты профиля из всех строк и ключей JSON до фильтра `jq`: итоговая
/// [`OpenStackClient::scrub`] ищет их только в исходном виде, а фильтр мог бы их преобразовать.
fn scrub_json(client: &OpenStackClient, value: &mut Value) {
    match value {
        Value::String(text) => {
            let scrubbed = client.scrub(std::mem::take(text));
            *text = scrubbed;
        }
        Value::Array(items) => items.iter_mut().for_each(|item| scrub_json(client, item)),
        Value::Object(map) => {
            let entries = std::mem::take(map);
            for (key, mut item) in entries {
                scrub_json(client, &mut item);
                map.insert(client.scrub(key), item);
            }
        }
        _ => {}
    }
}

impl ServerHandler for HostvdsServer {
    fn get_info(&self) -> ServerConfig {
        let capabilities = if self.inner.options.dynamic_toolsets {
            ServerCapabilities::builder()
                .enable_tools()
                .enable_tool_list_changed()
                .build()
        } else {
            ServerCapabilities::builder().enable_tools().build()
        };
        ServerConfig::new(capabilities)
            .with_server_info(
                Implementation::new(SERVER_NAME, env!("CARGO_PKG_VERSION"))
                    .with_title("hostvds.com cloud"),
            )
            .with_instructions(self.inner.instructions.clone())
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(self.registry().tools()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let args = request.arguments.unwrap_or_default();
        let before = self.session.generation();
        let result = self.call(&request.name, args).await;
        // В сессии с `initialize` уведомление уходит сразу; в протоколе 2026-07-28 клиент
        // получает его через подписку (`listen`), а незапрошенные уведомления отклоняет.
        if self.session.generation() != before
            && uses_legacy_session(&context)
            && let Err(err) = context.peer.notify_tool_list_changed().await
        {
            tracing::warn!(error = %err, "не удалось отправить tools/list_changed");
        }
        result.map(Into::into)
    }

    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        // Подписка нужна только для смены списка инструментов в динамическом режиме.
        self.inner
            .options
            .dynamic_toolsets
            .then(|| requested.supported_by(&self.get_info().capabilities))
    }

    async fn listen(&self, context: SubscriptionContext) -> Result<(), ErrorData> {
        if context.accepted().tools_list_changed != Some(true) {
            context.cancelled().await;
            return Ok(());
        }
        let mut changes = self.session.changes.subscribe();
        changes.mark_unchanged();
        loop {
            tokio::select! {
                () = context.cancelled() => return Ok(()),
                changed = changes.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    changes.mark_unchanged();
                    if let Err(err) = context.sink().notify_tool_list_changed().await {
                        tracing::debug!(error = %err, "подписка на tools/list_changed закрыта");
                        return Ok(());
                    }
                }
            }
        }
    }

    fn get_tool(&self, _name: &str) -> Option<Tool> {
        // Аргументы проверяет `build_call` с понятными агенту сообщениями;
        // проверку схемы на стороне rmcp не включаем.
        None
    }
}

/// Сессия с `initialize` (протокол до 2026-07-28): уведомления отправляются без подписки.
fn uses_legacy_session(context: &RequestContext<RoleServer>) -> bool {
    // Версии `YYYY-MM-DD` сравниваются лексикографически так же, как по времени.
    context
        .protocol_version()
        .is_none_or(|version| version.as_str() < ProtocolVersion::V_2026_07_28.as_str())
}

/// Инструкции сервера для агента (поле `instructions` в `initialize`).
pub fn server_instructions(
    options: &ServerOptions,
    registry: &ToolRegistry,
    files: &FilePolicy,
) -> String {
    let change = settings_change();
    let profile = options.profile.as_deref().unwrap_or("<profile>");
    let access = match options.max_access {
        AccessLevel::Read => format!(
            "This server is read-only: only tools that read data are available. Tools that \
             create or change resources (starting, stopping and rebooting servers, creating \
             volumes, networks, keys) need `write` access, and tools that delete resources or \
             make irreversible changes (deleting servers and volumes, rebuilding) need \
             `destructive` access: only the user can allow it {change}. If a task needs them, \
             ask the user instead of looking for workarounds."
        ),
        AccessLevel::Write => format!(
            "This server can read, create and change resources, but not delete them: deleting \
             and other irreversible tools need `destructive` access, which only the user can \
             allow {change}. Changes cost money and affect running services: confirm them with \
             the user when they were not explicitly requested."
        ),
        AccessLevel::Destructive => "This server can read, change and delete resources. \
             Deleting servers, volumes and snapshots and rebuilding servers is irreversible and \
             destroys data: such tools require `confirm: true`; confirm with the user before \
             calling them unless they explicitly asked for it."
            .to_owned(),
    };
    let enabled = registry.enabled_toolsets();
    let toolsets = if registry.is_dynamic() {
        format!(
            "Toolsets are loaded on demand; enabled at start: {}. Tools of other toolsets are \
             not registered until you enable them, and tools above the access level are never \
             registered; calling them explains what to do.",
            if enabled.is_empty() {
                "none".to_owned()
            } else {
                enabled.join(", ")
            }
        )
    } else {
        format!(
            "Enabled toolsets: {}; tools of other toolsets (and above the access level) are not \
             registered, and calling them explains what enables them.",
            enabled.join(", ")
        )
    };
    let dynamic = if registry.is_dynamic() {
        "- Toolsets: tools are loaded on demand, by toolset. Call `list_toolsets` to see the \
         toolsets, then `enable_toolset` to load the tools you need (`disable_toolset` unloads \
         them); `api_search` shows the toolset of an operation. The client is notified that the \
         tool list changed; if the enabled tools do not appear in your tool list, call the same \
         operations with `api_request`.\n"
    } else {
        ""
    };
    format!(
        "hostvds.com cloud MCP server ({level} access). The cloud is OpenStack: Nova (servers, \
         flavors, SSH keys, consoles), Cinder (volumes, snapshots), Neutron (networks, subnets, \
         ports, routers, floating IPs, security groups), Glance (images), Gnocchi (metrics) and \
         Keystone (identity). Every tool calls one cloud API operation and returns its JSON \
         response. This server works with one cloud project and one region: the profile \
         `{profile}`. {toolsets}\n\
         \n\
         - Access: {access}\n\
         - Finding operations: `api_search` searches all operations by words in English or \
         Russian (names, summaries, paths), including tools not enabled here, and tells what \
         enables them. Use it when no listed tool fits. `api_request` calls any path of any \
         service within the server's access level: the first path segment is the service key \
         (`compute`, `volume`, `network`, `image`, `metric`, `identity`), then the service path \
         with its version, as in the OpenStack API reference (`/compute/v2.1/servers/detail`, \
         `/network/v2.0/ports`); toolsets do not limit it. Prefer the dedicated tool when it is \
         registered: it validates arguments and documents the schema.\n\
         {dynamic}\
         - Arguments: tools take plain arguments (`server_id`, `flavor_id`, `limit`, ...); \
         unknown arguments are rejected. Use IDs from list tools (`list_servers`, \
         `list_flavors`, `list_images`, `list_networks`). Server state changes (start, stop, \
         reboot, resize, rebuild) are asynchronous: check the result with `get_server`.\n\
         - Pagination: when there is a next page, the response is wrapped as \
         `{{\"result\": <response>, \"pagination\": {{\"next_marker\": ..., \"pass_as\": \
         \"marker\"}}}}`. Call the same tool again with the same arguments and `marker` set to \
         `next_marker`; repeat until `pagination` is missing. Use `limit` for the page size. \
         For `api_request` `pass_as` is `query.marker`: repeat the request with `marker` added \
         to `query`.\n\
         - Filtering: operation tools and `api_request` accept an optional `jq` argument, a jq \
         filter (jaq dialect) applied to the JSON response body, for example `[.servers[] | \
         {{id, name, status}}]` or `[.ports[] | select(.device_id == \"<server id>\") | \
         .fixed_ips]`. Use it to keep large responses small. Pagination stays outside the \
         filter: a paginated result is still wrapped as `{{\"result\": <filter output>, \
         \"pagination\": {{...}}}}`. Credentials are redacted before the filter runs; the size \
         limit applies to the filtered result. Several outputs are returned as a JSON array, no \
         output as `[]`. Filters cannot read the environment, files or other inputs. A broken \
         filter is reported before the request is sent; a filter that fails at runtime (after \
         the request succeeded) returns an error that says so: do not repeat a request that \
         changed resources just to fix the filter.\n\
         - Large responses are rejected with an error; narrow the request (filters, a smaller \
         `limit`) or select less with `jq`.\n\
         - Local files: file arguments (`public_key_file` and `private_key_save_to` of \
         `create_keypair`, `save_to` of `api_request`) take a path (absolute, or relative to the \
         server's working directory) inside the allowed directories: {roots}. Other paths are \
         rejected; the user can allow more directories {change}. Files are never overwritten.\n\
         - Secrets: the cloud credentials (login and password or an application credential) \
         come from the server's profile and are never passed in tool arguments; the server \
         logs in itself and never shows its token. If the cloud rejects them, ask the user to \
         run `{BIN} auth login --profile {profile}`. Never ask the user to paste passwords, \
         tokens or keys into the conversation. Values that look like credentials are replaced \
         with \"[redacted]\" in every response, including errors, and a note says when that \
         happened: the admin password of a new server (`adminPass`), private keys of generated \
         keypairs (save them with `private_key_save_to` instead), secrets of application \
         credentials and EC2/S3 keys, Keystone tokens, `X-Auth-Token` and `Authorization` \
         values and passwords in URLs. Do not try to recover hidden values. Console URLs from \
         `get_server_console` are returned as is: they grant access to the server's console, \
         so pass them only to the user.\n\
         - Money: creating servers, volumes, snapshots and floating IPs is billed by the cloud \
         provider. Do not create resources the user did not ask for, and tell the user what \
         you created.",
        level = access_name(options.max_access),
        roots = files.describe_roots(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instructions(options: &ServerOptions, files: &FilePolicy) -> String {
        let registry = ToolRegistry::new(options).unwrap();
        server_instructions(options, &registry, files)
    }

    #[test]
    fn instructions_depend_on_access() {
        let files = FilePolicy::new(&[]).unwrap();
        let read = instructions(&ServerOptions::default(), &files);
        assert!(read.contains("(read-only access)"), "{read}");
        assert!(read.contains("`write` access") && read.contains("`destructive` access"));
        assert!(read.contains("hostvds-com-mcp ui"), "{read}");
        assert!(read.contains("allowed directories: none"), "{read}");
        assert!(read.contains("Enabled toolsets: servers,"), "{read}");
        assert!(read.contains("auth login --profile <profile>"), "{read}");
        assert!(read.contains("next_marker"), "{read}");
        assert!(read.contains("[redacted]"), "{read}");
        assert!(read.contains("/compute/v2.1/servers/detail"), "{read}");

        let write = instructions(
            &ServerOptions {
                max_access: AccessLevel::Write,
                toolsets: Some(vec!["volumes".into()]),
                profile: Some("codex".into()),
                ..ServerOptions::default()
            },
            &files,
        );
        assert!(write.contains("(write access)"), "{write}");
        assert!(write.contains("Enabled toolsets: volumes;"), "{write}");
        assert!(write.contains("auth login --profile codex"), "{write}");

        let all = instructions(
            &ServerOptions {
                max_access: AccessLevel::Destructive,
                dynamic_toolsets: true,
                ..ServerOptions::default()
            },
            &files,
        );
        assert!(all.contains("(destructive access)"), "{all}");
        assert!(all.contains("`confirm: true`"), "{all}");
        assert!(all.contains("enabled at start: none"), "{all}");
        assert!(all.contains("`list_toolsets`"), "{all}");
    }
}
