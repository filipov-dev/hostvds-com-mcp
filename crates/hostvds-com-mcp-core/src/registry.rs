//! Реестр MCP-инструментов сервера.
//!
//! Строится из операций снимка ([`hostvds_com_api::generated::operations`]) с учётом уровня
//! доступа профиля и включённых наборов: инструменты выше уровня и вне наборов не
//! регистрируются, поэтому не видны в `tools/list` и не вызываются.
//!
//! Операции исполняются одним клиентом облака ([`OpenStackClient`]): аутентификация
//! Keystone и повтор входа при устаревшем токене — внутри клиента.
//!
//! Имя инструмента — имя операции с точкой, заменённой на дефис ([`tool_name`]):
//! точки в именах MCP-инструментов не допускаются. При вызове принимаются оба
//! написания.
//!
//! Граница безопасности `run_operation`: обязательные параметры и `confirm`
//! проверяются до запроса; у destructive-операций с `confirm` запрос не отправляется,
//! пока в аргументах нет `confirm: true` — это проверяется здесь, а не в облаке.

use std::collections::BTreeSet;
use std::sync::Arc;

use hostvds_com_api::client::{HttpMethod, OpenStackClient};
use hostvds_com_api::generated::operations;
use hostvds_com_api::spec::{AccessLevel, Api, FuncDef, OperationSpec, ParamKind, ParamLocation};
use rmcp::model::{JsonObject, Tool, ToolAnnotations};
use serde_json::{Map, Value, json};

/// Имя инструмента для операции облака: точка заменяется на дефис.
pub fn tool_name(func: &str) -> String {
    func.replace('.', "-")
}

/// Набор инструментов, доступных при заданном уровне и списках наборов.
///
/// `toolsets = None` — все наборы; пустой список — ни одного.
pub fn build_tools(level: AccessLevel, toolsets: Option<&[String]>) -> Vec<Tool> {
    let allowed: Option<BTreeSet<&str>> =
        toolsets.map(|names| names.iter().map(String::as_str).collect());
    operations()
        .into_iter()
        .filter(|(operation, _)| level.allows(operation.access))
        .filter(|(operation, _)| {
            allowed
                .as_ref()
                .is_none_or(|allowed| operation_included(operation, allowed))
        })
        .map(|(operation, func)| operation_tool(&operation, &func))
        .collect()
}

fn operation_included(operation: &OperationSpec, allowed: &BTreeSet<&str>) -> bool {
    operation
        .toolset
        .as_deref()
        .is_some_and(|toolset| allowed.contains(toolset))
}

/// Инструмент операции: схема из параметров функции плюс `confirm` для опасных,
/// описание для агента с уровнем доступа.
fn operation_tool(operation: &OperationSpec, func: &FuncDef) -> Tool {
    let mut properties = JsonObject::new();
    let mut required = Vec::new();
    for param in &func.params {
        let kind = match param.kind {
            Some(ParamKind::Integer) => "integer",
            Some(ParamKind::Boolean) => "boolean",
            Some(ParamKind::String) | None => "string",
        };
        properties.insert(
            param.name.clone(),
            json!({
                "type": kind,
                "description": param.description,
            }),
        );
        if param.required {
            required.push(Value::String(param.name.clone()));
        }
    }
    if operation.confirm {
        properties.insert(
            "confirm".to_owned(),
            json!({
                "type": "boolean",
                "description": "Set to true to confirm this irreversible operation. \
                                Without it nothing is executed.",
            }),
        );
        required.push(Value::String("confirm".to_owned()));
    }
    let mut schema = JsonObject::new();
    schema.insert("type".to_owned(), json!("object"));
    schema.insert("properties".to_owned(), Value::Object(properties));
    schema.insert("required".to_owned(), Value::Array(required));

    let mut description = String::new();
    if !operation.summary.is_empty() {
        description.push_str(operation.summary.trim());
        description.push_str("\n\n");
    }
    if !func.description.is_empty() {
        description.push_str(func.description.trim());
        description.push_str("\n\n");
    }
    description.push_str("Access: ");
    description.push_str(match operation.access {
        AccessLevel::Read => "read-only.",
        AccessLevel::Write => "write (creates or changes data).",
        // В операциях, попавших в инструменты, Internal не встречается: генератор
        // исключает его, а вызов идёт по таблице операций.
        AccessLevel::Destructive | AccessLevel::Internal => {
            "destructive (makes irreversible changes)."
        }
    });
    if operation.confirm {
        description.push_str(" Requires `confirm: true` in the arguments.");
    }

    let summary = operation.summary.trim();
    let mut tool = Tool::new(tool_name(&func.name), description, Arc::new(schema));
    if !summary.is_empty() {
        tool.title = Some(summary.to_owned());
    }
    tool.annotations = Some(annotations(summary, operation.access));
    tool
}

/// Аннотации по уровню доступа: как у соседних серверов — чтение только для чтения,
/// запись меняет данные, destructive меняет необратимо.
fn annotations(summary: &str, access: AccessLevel) -> ToolAnnotations {
    let mut annotations = if summary.is_empty() {
        ToolAnnotations::new()
    } else {
        ToolAnnotations::with_title(summary)
    };
    annotations.read_only_hint = Some(access == AccessLevel::Read);
    annotations.destructive_hint = Some(access == AccessLevel::Destructive);
    annotations
}

/// Находит операцию с функцией по имени инструмента или имени функции.
fn find(func_or_tool: &str) -> Option<(OperationSpec, Arc<FuncDef>)> {
    operations()
        .into_iter()
        .find(|(_, func)| func.name == func_or_tool || tool_name(&func.name) == func_or_tool)
}

/// Подготовленный вызов: в какую службу облака и с какими параметрами.
#[derive(Debug, Clone)]
pub struct PreparedCall {
    /// Имя операции каталога.
    pub func: String,
    /// Служба облака.
    pub api: Api,
    /// Метод запроса.
    pub method: HttpMethod,
    /// Путь с подставленными `path`-параметрами.
    pub path: String,
    /// Параметры строки запроса.
    pub query: Vec<(String, String)>,
    /// JSON-тело: шаблон функции, заполненный аргументами.
    pub body: Option<Value>,
}

/// Значение аргумента, приведённое к типу параметра тела.
fn typed_value(
    param_name: &str,
    param: &hostvds_com_api::spec::ParamDef,
    value: &Value,
    func: &FuncDef,
) -> Result<Value, String> {
    match param.kind {
        Some(ParamKind::Integer) => match value {
            Value::Number(_) => Ok(value.clone()),
            Value::String(text) => text
                .parse::<i64>()
                .map(|parsed| json!(parsed))
                .map_err(|_| {
                    format!(
                        "parameter `{param_name}` of `{}` must be an integer, got `{text}`",
                        tool_name(&func.name)
                    )
                }),
            _ => Err(format!(
                "parameter `{param_name}` of `{}` must be an integer",
                tool_name(&func.name)
            )),
        },
        Some(ParamKind::Boolean) => match value {
            Value::Bool(_) => Ok(value.clone()),
            Value::String(text) => match text.as_str() {
                "true" => Ok(json!(true)),
                "false" => Ok(json!(false)),
                _ => Err(format!(
                    "parameter `{param_name}` of `{}` must be `true` or `false`, got `{text}`",
                    tool_name(&func.name)
                )),
            },
            _ => Err(format!(
                "parameter `{param_name}` of `{}` must be a boolean",
                tool_name(&func.name)
            )),
        },
        Some(ParamKind::String) | None => Ok(Value::String(value_to_param(value))),
    }
}

/// Заполняет шаблон тела аргументами. Возвращает `None` для листа-ссылки на не
/// переданный параметр: такой узел удаляется. `null` шаблона — константа, она
/// остаётся `null` в теле. `{"const": ...}` копирует константу как есть.
fn apply_template(template: &Value, args: &Map<String, Value>) -> Option<Value> {
    match template {
        Value::String(leaf) => args.get(leaf).cloned(),
        Value::Array(items) => Some(Value::Array(
            items
                .iter()
                .filter_map(|item| apply_template(item, args))
                .collect(),
        )),
        Value::Object(map) => {
            // Константа: {"const": значение} — само значение.
            if map.len() == 1
                && let Some(constant) = map.get("const")
            {
                return Some(constant.clone());
            }
            let mut filled = Map::new();
            for (key, value) in map {
                if let Some(filled_value) = apply_template(value, args) {
                    filled.insert(key.clone(), filled_value);
                }
            }
            Some(Value::Object(filled))
        }
        // null и остальные значения шаблона — константы.
        other => Some(other.clone()),
    }
}

/// Собирает вызов из аргументов инструмента.
///
/// Обязательные параметры отсутствуют → понятная ошибка агенту; `confirm` в запрос
/// облака не уходит — он проверяется отдельно.
pub fn build_call(func_or_tool: &str, args: &Map<String, Value>) -> Result<PreparedCall, String> {
    let (operation, func) =
        find(func_or_tool).ok_or_else(|| format!("unknown tool `{func_or_tool}`"))?;

    if operation.confirm {
        let confirmed = args.get("confirm").and_then(Value::as_bool);
        if confirmed != Some(true) {
            return Err(format!(
                "operation `{}` requires `confirm: true` in the arguments: nothing was executed",
                tool_name(&func.name)
            ));
        }
    }

    let method = http_method(&func.method, func_or_tool)?;
    let mut path = func.path.clone();
    let mut query = Vec::new();
    let mut body_args = Map::new();
    for param in &func.params {
        let value = match args.get(&param.name) {
            Some(Value::Null) | None => {
                if param.required {
                    return Err(format!(
                        "parameter `{}` is required for `{}`",
                        param.name,
                        tool_name(&func.name)
                    ));
                }
                continue;
            }
            Some(value) => value,
        };
        match param.location {
            ParamLocation::Path => {
                let value = value_to_param(value);
                if value.contains(['/', '?', '#']) {
                    return Err(format!(
                        "parameter `{}` goes into the request path and must not contain `/`, `?` or `#`",
                        param.name
                    ));
                }
                path = path.replace(&format!("{{{}}}", param.name), &value);
            }
            ParamLocation::Query => {
                query.push((param.name.clone(), value_to_param(value)));
            }
            ParamLocation::Body => {
                let typed = typed_value(&param.name, param, value, &func)?;
                body_args.insert(param.name.clone(), typed);
            }
        }
    }
    if path.contains('{') {
        return Err(format!(
            "missing a required path parameter for `{}`",
            tool_name(&func.name)
        ));
    }

    // Тело: шаблон функции, заполненный аргументами; без шаблона — плоское тело
    // из аргументов (у операций снимка шаблоны есть у всех операций с телом).
    let body = match &func.body_template {
        Some(template) => apply_template(template, &body_args),
        None => (!body_args.is_empty()).then_some(Value::Object(body_args)),
    };

    Ok(PreparedCall {
        func: func.name.clone(),
        api: func.api,
        method,
        path,
        query,
        body,
    })
}

fn http_method(method: &str, func: &str) -> Result<HttpMethod, String> {
    match method {
        "GET" => Ok(HttpMethod::Get),
        "POST" => Ok(HttpMethod::Post),
        "PUT" => Ok(HttpMethod::Put),
        "DELETE" => Ok(HttpMethod::Delete),
        other => Err(format!("function `{func}`: unsupported method {other}")),
    }
}

fn value_to_param(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(true) => "true".to_owned(),
        Value::Bool(false) => "false".to_owned(),
        // Остальные типы агенту передавать нечего: схемы инструментов описаны
        // строками, но на всякий случай сериализуем явно.
        other => other.to_string(),
    }
}

/// Клиент облака: один аккаунт, один токен.
pub struct ToolClients {
    pub openstack: Arc<OpenStackClient>,
}

impl ToolClients {
    pub fn new(openstack: Arc<OpenStackClient>) -> Self {
        Self { openstack }
    }
}

/// Выполняет инструмент: подтверждение и обязательные параметры — до запроса,
/// затем вызов облака. Ошибки возвращаются текстом без секретов.
pub async fn run_operation(
    clients: &ToolClients,
    func_or_tool: &str,
    args: &Map<String, Value>,
) -> Result<Value, String> {
    let prepared = build_call(func_or_tool, args)?;
    clients
        .openstack
        .call(
            prepared.api,
            prepared.method,
            &prepared.path,
            &prepared.query,
            prepared.body.as_ref(),
        )
        .await
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hostvds_com_api::credentials::{CredentialStore, InMemoryStore, OpenStackCredentials};
    use std::sync::Arc;

    fn names(level: AccessLevel, toolsets: Option<&[String]>) -> Vec<String> {
        build_tools(level, toolsets)
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect()
    }

    #[test]
    fn read_level_registers_only_read_tools() {
        let tools = names(AccessLevel::Read, None);
        assert!(
            tools.contains(&"servers-list".to_owned()),
            "tools: {tools:?}"
        );
        assert!(
            tools.contains(&"servers-get".to_owned()),
            "tools: {tools:?}"
        );
        assert!(
            tools.contains(&"volumes-list".to_owned()),
            "tools: {tools:?}"
        );
        assert!(
            tools.contains(&"images-list".to_owned()),
            "tools: {tools:?}"
        );
        assert!(
            tools.contains(&"servers-console".to_owned()),
            "tools: {tools:?}"
        );
        assert!(
            !tools.contains(&"servers-create".to_owned()),
            "tools: {tools:?}"
        );
        assert!(
            !tools.contains(&"servers-delete".to_owned()),
            "tools: {tools:?}"
        );
        // Аутентификация — internal, в инструменты не попадает.
        assert!(
            !tools.contains(&"identity-token".to_owned()),
            "tools: {tools:?}"
        );
    }

    #[test]
    fn write_level_opens_create_and_power() {
        let tools = names(AccessLevel::Write, None);
        assert!(
            tools.contains(&"servers-create".to_owned()),
            "tools: {tools:?}"
        );
        assert!(
            tools.contains(&"servers-start".to_owned()),
            "tools: {tools:?}"
        );
        assert!(
            tools.contains(&"volumes-attach".to_owned()),
            "tools: {tools:?}"
        );
        assert!(
            tools.contains(&"floatingips-create".to_owned()),
            "tools: {tools:?}"
        );
        assert!(
            !tools.contains(&"servers-rebuild".to_owned()),
            "tools: {tools:?}"
        );
        assert!(
            !tools.contains(&"servers-delete".to_owned()),
            "tools: {tools:?}"
        );
    }

    #[test]
    fn destructive_level_opens_confirm_tools() {
        let tools = build_tools(AccessLevel::Destructive, None);
        let names: Vec<String> = tools.iter().map(|tool| tool.name.to_string()).collect();
        assert!(
            names.contains(&"servers-delete".to_owned()),
            "tools: {names:?}"
        );
        assert!(
            names.contains(&"servers-rebuild".to_owned()),
            "tools: {names:?}"
        );
        for tool in &tools {
            let annotations = tool.annotations.as_ref().expect("annotations");
            if tool.name == "servers-delete" || tool.name == "servers-rebuild" {
                assert_eq!(annotations.read_only_hint, Some(false));
                assert_eq!(annotations.destructive_hint, Some(true));
                let required = tool
                    .input_schema
                    .get("required")
                    .and_then(Value::as_array)
                    .expect("required");
                assert!(
                    required.iter().any(|value| value == "confirm"),
                    "confirm not required for {}: {:?}",
                    tool.name,
                    tool.input_schema
                );
            }
        }
    }

    #[test]
    fn toolsets_filter() {
        let tools = names(AccessLevel::Read, Some(&["volumes".to_owned()]));
        assert!(
            tools.contains(&"volumes-list".to_owned()),
            "tools: {tools:?}"
        );
        assert!(
            !tools.contains(&"servers-list".to_owned()),
            "tools: {tools:?}"
        );
        assert!(
            !tools.contains(&"routers-list".to_owned()),
            "tools: {tools:?}"
        );
    }

    #[test]
    fn missing_required_param_is_reported() {
        // servers.delete требует server_id; confirm при этом тоже обязателен — но
        // проверка confirm идёт первой.
        let error = build_call("servers-delete", &Map::new()).unwrap_err();
        assert!(error.contains("confirm"), "error: {error}");
        assert!(error.contains("nothing was executed"), "error: {error}");

        let mut args = Map::new();
        args.insert("confirm".to_owned(), Value::Bool(true));
        let error = build_call("servers-delete", &args).unwrap_err();
        assert!(error.contains("server_id"), "error: {error}");
    }

    #[test]
    fn unknown_tool_is_reported() {
        assert!(build_call("no-such-tool", &Map::new()).is_err());
    }

    #[test]
    fn build_call_substitutes_path_and_template() {
        // servers.create: шаблон тела с сервером, необязательный key_name удалён.
        let mut args = Map::new();
        args.insert("name".to_owned(), Value::String("web".to_owned()));
        args.insert("image_id".to_owned(), Value::String("IMG1".to_owned()));
        args.insert("flavor_id".to_owned(), Value::String("FL1".to_owned()));
        let prepared = build_call("servers-create", &args).unwrap();
        assert_eq!(prepared.path, "/v2.1/servers");
        assert!(matches!(prepared.method, HttpMethod::Post));
        let body = prepared.body.expect("тело create");
        assert_eq!(body["server"]["name"], json!("web"));
        assert_eq!(body["server"]["imageRef"], json!("IMG1"));
        assert_eq!(body["server"]["flavorRef"], json!("FL1"));
        assert!(
            body["server"].get("key_name").is_none(),
            "необязательный key_name должен быть удалён: {body}"
        );

        // С key_name лист появляется.
        args.insert("key_name".to_owned(), Value::String("mykey".to_owned()));
        let prepared = build_call("servers-create", &args).unwrap();
        let body = prepared.body.expect("тело create");
        assert_eq!(body["server"]["key_name"], json!("mykey"));
    }

    #[test]
    fn build_call_handles_actions_and_typed_values() {
        // servers.start: тело {"start": null}.
        let mut args = Map::new();
        args.insert("server_id".to_owned(), Value::String("SRV1".to_owned()));
        let prepared = build_call("servers-start", &args).unwrap();
        assert_eq!(prepared.path, "/v2.1/servers/SRV1/action");
        let body = prepared.body.expect("тело start");
        assert_eq!(body, json!({"start": null}));

        // volumes.create: размер — целое число в JSON.
        let mut args = Map::new();
        args.insert("size".to_owned(), Value::String("10".to_owned()));
        let prepared = build_call("volumes-create", &args).unwrap();
        let body = prepared.body.expect("тело volumes.create");
        assert_eq!(body["volume"]["size"], json!(10));

        // Размер не-числом — понятная ошибка.
        let mut args = Map::new();
        args.insert("size".to_owned(), Value::String("ten".to_owned()));
        let error = build_call("volumes-create", &args).unwrap_err();
        assert!(error.contains("integer"), "error: {error}");

        // path-параметр со слэшем отклоняется.
        let mut args = Map::new();
        args.insert("server_id".to_owned(), Value::String("a/b".to_owned()));
        args.insert("confirm".to_owned(), Value::Bool(true));
        let error = build_call("servers-delete", &args).unwrap_err();
        assert!(error.contains("path"), "error: {error}");
    }

    #[test]
    fn build_call_sends_query_params() {
        let mut args = Map::new();
        args.insert("status".to_owned(), Value::String("ACTIVE".to_owned()));
        args.insert("limit".to_owned(), Value::String("5".to_owned()));
        let prepared = build_call("servers-list", &args).unwrap();
        assert!(
            prepared
                .query
                .iter()
                .any(|(name, value)| name == "status" && value == "ACTIVE"),
            "query: {:?}",
            prepared.query
        );
        assert!(
            prepared
                .query
                .iter()
                .any(|(name, value)| name == "limit" && value == "5"),
            "query: {:?}",
            prepared.query
        );
        assert!(prepared.body.is_none(), "у list тела нет");
    }

    /// Полная цепочка вызова: вход Keystone, затем вызов службы с токеном; на 401 —
    /// повторный вход и повтор.
    #[tokio::test]
    async fn run_operation_authenticates_and_calls_the_service() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        // Вход выполняется дважды: перед первым вызовом и после 401.
        Mock::given(method("POST"))
            .and(path("/v3/auth/tokens"))
            .respond_with(ResponseTemplate::new(201).append_header("X-Subject-Token", "TOKEN1"))
            .expect(2)
            .mount(&server)
            .await;
        // Первый вызов без свежего токена получает 401, вход повторяется.
        Mock::given(method("GET"))
            .and(path("/v2.1/servers/detail"))
            .respond_with(ResponseTemplate::new(401))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v2.1/servers/detail"))
            .and(header("x-auth-token", "TOKEN1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"servers": [{"id": "1"}]})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let store: Arc<dyn CredentialStore> = Arc::new(InMemoryStore::new());
        store
            .save(
                "default",
                &OpenStackCredentials::new("hostvds-user", "pw", "", "", ""),
            )
            .unwrap();
        let bases: std::collections::BTreeMap<Api, String> = [
            Api::Identity,
            Api::Compute,
            Api::Volume,
            Api::Network,
            Api::Image,
        ]
        .into_iter()
        .map(|api| (api, server.uri()))
        .collect();
        let client =
            OpenStackClient::new(bases, Arc::clone(&store), "default".to_owned(), 1024 * 1024)
                .unwrap();
        let clients = ToolClients::new(Arc::new(client));

        let value = run_operation(&clients, "servers-list", &Map::new())
            .await
            .unwrap();
        assert_eq!(value["servers"].as_array().unwrap().len(), 1, "{value}");
    }

    #[tokio::test]
    async fn confirm_refuses_without_running_client() {
        let client = OpenStackClient::new(
            [(Api::Compute, "https://example.org".to_owned())]
                .into_iter()
                .collect(),
            Arc::new(InMemoryStore::new()),
            "default".to_owned(),
            1024 * 1024,
        )
        .unwrap();
        let clients = ToolClients::new(Arc::new(client));
        let mut args = Map::new();
        args.insert("server_id".to_owned(), Value::String("1".to_owned()));
        let error = run_operation(&clients, "servers-delete", &args)
            .await
            .unwrap_err();
        assert!(error.contains("confirm"), "error: {error}");
    }
}
