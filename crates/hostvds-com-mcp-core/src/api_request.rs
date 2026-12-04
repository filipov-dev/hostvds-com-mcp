//! Инструмент `api_request`: запрос к произвольному пути любой службы облака.
//!
//! У облака несколько API (служб OpenStack), поэтому первый сегмент пути — ключ службы, а
//! дальше — путь службы с версией, как в справочнике OpenStack:
//! `/compute/v2.1/servers/detail`, `/network/v2.0/ports`, `/volume/v3/types`,
//! `/image/v2/images`, `/metric/v1/resource/generic/<id>/metric`, `/identity/v3/projects`.
//! Адрес службы (регион профиля) подставляет клиент облака.
//!
//! Границы безопасности те же, что у остальных инструментов:
//!
//! - путь только относительный; строка запроса — отдельно (`query`), заголовки задать нельзя,
//!   поэтому токен не переопределяется, а запрос не уходит на другой хост. Пути входа
//!   Keystone (`/identity/v3/auth/...`) закрыты: токены выдаёт и хранит только сервер;
//! - уровень доступа определяется сопоставлением с операциями каталога ([`required_access`]),
//!   а без совпадения — по методу; выше `max_access` запрос отклоняется до отправки;
//! - запросу уровня `destructive` нужен `confirm: true`, как необратимым инструментам;
//! - `save_to` пишет тело ответа в новый файл внутри разрешённых каталогов ([`FilePolicy`]);
//!   JSON-ответ перед записью проходит то же вырезание учётных данных, что и ответ агенту.

use std::sync::Arc;

use hostvds_com_api::client::has_suspicious_escape;
use hostvds_com_api::spec::{AccessLevel, Api, HttpMethod, OperationDef, operations};
use rmcp::model::{JsonObject, Tool, ToolAnnotations};
use serde_json::{Value, json};

use crate::error::ToolError;
use crate::files::FilePolicy;
use crate::jq::add_jq_argument;
use crate::registry::{access_hint, access_name};
use crate::request::CONFIRM_ARG;

/// Имя инструмента.
pub const API_REQUEST_TOOL: &str = "api_request";

/// Аргумент «сохранить ответ в файл».
pub const SAVE_TO_ARG: &str = "save_to";

const ARGUMENTS: &[&str] = &["method", "path", "query", "body", SAVE_TO_ARG, CONFIRM_ARG];

/// Ключи служб для текстов.
fn service_keys() -> String {
    Api::ALL
        .iter()
        .map(|api| format!("`{}`", api.base_key()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Подготовленный запрос.
#[derive(Debug, Clone)]
pub struct PreparedRequest {
    pub api: Api,
    pub method: HttpMethod,
    /// Путь службы (без ключа службы), например `/v2.1/servers/detail`.
    pub path: String,
    pub query: Vec<(String, String)>,
    pub body: Option<Value>,
    /// Куда сохранить тело ответа: путь из аргумента, уже проверенный политикой файлов
    /// (при записи файл проверяется ещё раз).
    pub save_to: Option<String>,
    /// Самая строгая совпавшая операция каталога.
    pub operation: Option<&'static OperationDef>,
    /// Уровень доступа, который нужен запросу.
    pub access: AccessLevel,
}

/// Описание инструмента; аннотации соответствуют максимальному уровню доступа сервера.
pub fn api_request_tool(max_access: AccessLevel) -> Tool {
    let schema = json!({
        "type": "object",
        "properties": {
            "method": {
                "type": "string",
                "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"],
                "description": "HTTP method."
            },
            "path": {
                "type": "string",
                "description": format!(
                    "Service key, then the service path with its API version, as in the \
                     OpenStack API reference: `/compute/v2.1/servers/detail`, \
                     `/network/v2.0/ports`, `/volume/v3/types`, `/image/v2/images`, \
                     `/metric/v1/metric`, `/identity/v3/projects`. Service keys: {}. Full URLs, \
                     `?` and `#` are rejected: pass query parameters in `query`. \
                     Percent-encode special characters inside a segment.",
                    service_keys()
                )
            },
            "query": {
                "type": "object",
                "description": "Query parameters. Values may be strings, numbers, booleans or \
                    arrays of them; an array repeats the key (`key=a&key=b`).",
                "additionalProperties": {
                    "anyOf": [
                        {"type": ["string", "number", "boolean"]},
                        {"type": "array", "items": {"type": ["string", "number", "boolean"]}}
                    ]
                }
            },
            "body": {
                "description": "JSON request body (any JSON value), sent as application/json. \
                    Not allowed with GET. Server actions go to `/compute/v2.1/servers/<id>/action` \
                    with a body such as `{\"reboot\": {\"type\": \"SOFT\"}}`."
            },
            SAVE_TO_ARG: {
                "type": "string",
                "description": "Path of a new local file to save the response body to \
                    (absolute, or relative to the server's working directory) inside the \
                    directories allowed by the server; existing files are never overwritten. \
                    The result then reports the path and size instead of the body. JSON bodies \
                    are saved with credentials redacted. Cannot be combined with `jq`."
            },
            CONFIRM_ARG: {
                "type": "boolean",
                "description": "Set to true to confirm a destructive request (deleting \
                    resources, rebuilding servers and other irreversible changes). Without it \
                    such requests are refused and nothing is executed."
            }
        },
        "required": ["method", "path"],
        "additionalProperties": false
    });
    let mut schema = match schema {
        Value::Object(map) => map,
        _ => JsonObject::new(),
    };
    add_jq_argument(&mut schema);

    let allowed = match max_access {
        AccessLevel::Read => "This server is read-only, so only requests that read data are \
             allowed; others are refused with what the user would need to allow."
            .to_owned(),
        AccessLevel::Write => format!(
            "This server allows reading and changing resources; deleting (and other destructive \
             operations) needs `destructive` access: ask the user to {}.",
            access_hint(AccessLevel::Destructive)
        ),
        AccessLevel::Destructive => "This server allows reading, changing and deleting \
             resources; destructive requests also need `confirm: true`: confirm them with the \
             user first."
            .to_owned(),
    };
    let description = format!(
        "Send a request to any hostvds.com cloud (OpenStack) API path. Use it only when no \
         dedicated tool covers the operation (or its toolset is not enabled): dedicated tools \
         validate arguments and document the schema. Use `api_search` first to find the \
         operation and its dedicated tool.\n\n\
         The first path segment selects the service ({keys}); the rest is the service path with \
         its API version. Headers cannot be set: the token and the region's endpoint are added \
         by the server. Keystone login paths (`/identity/v3/auth/...`) are not available.\n\n\
         Access: a request that matches a known operation needs that operation's access level \
         (for `.../action` requests — the level of the action named by the body's key; unknown \
         actions are destructive); otherwise GET is read, POST/PUT/PATCH are write, DELETE and \
         any change in `identity` are destructive. {allowed} Toolsets do not restrict this \
         tool.\n\n\
         The response is returned like other tools' responses (next page in `pagination`, \
         credentials redacted); pass `jq` to filter the JSON body or `save_to` to save it to a \
         file.",
        keys = service_keys(),
    );

    let title = "Custom cloud API request";
    let base = ToolAnnotations::with_title(title).open_world(true);
    let annotations = match max_access {
        AccessLevel::Read => base.read_only(true),
        AccessLevel::Write => base.read_only(false).destructive(false),
        AccessLevel::Destructive => base.read_only(false).destructive(true),
    };
    let mut tool = Tool::new(API_REQUEST_TOOL, description, Arc::new(schema));
    tool.title = Some(title.to_owned());
    tool.annotations = Some(annotations);
    tool
}

/// Проверяет аргументы (без `jq`), уровень доступа и файлы и собирает запрос.
pub fn prepare(
    args: &JsonObject,
    max_access: AccessLevel,
    files: &FilePolicy,
) -> Result<PreparedRequest, ToolError> {
    reject_unknown(args)?;
    let present = |name: &str| args.get(name).is_some_and(|value| !value.is_null());
    let method = parse_method(args.get("method"))?;
    let (api, path) = parse_path(args.get("path"))?;
    if method == HttpMethod::Get && present("body") {
        return Err(ToolError::new(
            "GET requests cannot have a body; pass parameters in `query`",
        ));
    }
    let body = args.get("body").filter(|value| !value.is_null()).cloned();

    // Уровень доступа проверяется раньше остального: в отказе не раскрываются подробности
    // о локальных файлах.
    let (access, operation) = required_access(api, method, &path, body.as_ref());
    check_access(api, method, &path, access, operation, max_access)?;
    if access == AccessLevel::Destructive
        && args.get(CONFIRM_ARG).and_then(Value::as_bool) != Some(true)
    {
        return Err(ToolError::new(format!(
            "{} /{}{path} is destructive{} and requires `{CONFIRM_ARG}: true`; nothing was \
             executed. Confirm with the user before repeating the call with `{CONFIRM_ARG}: \
             true`",
            method.as_str(),
            api.base_key(),
            operation
                .map(|op| format!(" (it matches `{}`)", op.tool_name))
                .unwrap_or_default(),
        )));
    }
    let query = parse_query(args.get("query"))?;
    let save_to = match args.get(SAVE_TO_ARG).filter(|value| !value.is_null()) {
        Some(Value::String(target)) => {
            files
                .check_write(target)
                .map_err(|err| ToolError::new(format!("argument `{SAVE_TO_ARG}`: {err}")))?;
            Some(target.clone())
        }
        Some(_) => {
            return Err(ToolError::new(format!(
                "argument `{SAVE_TO_ARG}` must be a string"
            )));
        }
        None => None,
    };
    Ok(PreparedRequest {
        api,
        method,
        path,
        query,
        body,
        save_to,
        operation,
        access,
    })
}

/// Уровень доступа запроса и самая строгая совпавшая операция каталога.
///
/// Совпадение — та же служба, тот же метод и путь по шаблону операции (`{name}` совпадает с
/// любым непустым сегментом). У запросов `.../action` (действия Nova и Cinder) операция
/// выбирается по ключу тела (`{"reboot": ...}` → `reboot_server`); неизвестное действие —
/// `destructive`. Без совпадения: GET — чтение, POST/PUT/PATCH — запись, DELETE —
/// `destructive`; любое изменение в `identity` (пользователи, проекты, роли, учётные
/// данные) — `destructive`.
pub fn required_access(
    api: Api,
    method: HttpMethod,
    path: &str,
    body: Option<&Value>,
) -> (AccessLevel, Option<&'static OperationDef>) {
    let action = path.trim_end_matches('/').ends_with("/action");
    let body_key = body
        .and_then(Value::as_object)
        .filter(|map| map.len() == 1)
        .and_then(|map| map.keys().next().cloned());
    let matches: Vec<&'static OperationDef> = operations()
        .iter()
        .filter(|op| op.api == api && op.method == method && path_matches(op.path, path))
        .filter(|op| {
            if !action {
                return true;
            }
            let template_key = op
                .body_template
                .and_then(|template| serde_json::from_str::<Value>(template).ok())
                .and_then(|template| {
                    template
                        .as_object()
                        .and_then(|map| map.keys().next().cloned())
                });
            template_key.is_some() && template_key == body_key
        })
        .collect();
    if let Some(strictest) = matches.iter().copied().max_by_key(|op| op.access) {
        return (strictest.access, Some(strictest));
    }
    let access = if action {
        AccessLevel::Destructive
    } else {
        default_access(api, method)
    };
    (access, None)
}

/// Уровень запроса, который не совпал ни с одной операцией.
pub fn default_access(api: Api, method: HttpMethod) -> AccessLevel {
    match method {
        HttpMethod::Get => AccessLevel::Read,
        _ if api == Api::Identity => AccessLevel::Destructive,
        HttpMethod::Post | HttpMethod::Put | HttpMethod::Patch => AccessLevel::Write,
        HttpMethod::Delete => AccessLevel::Destructive,
    }
}

/// Совпадает ли путь с шаблоном операции.
fn path_matches(template: &str, path: &str) -> bool {
    let template: Vec<&str> = template.trim_end_matches('/').split('/').collect();
    let path: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    template.len() == path.len()
        && template.iter().zip(&path).all(|(expected, actual)| {
            if expected.starts_with('{') && expected.ends_with('}') {
                !actual.is_empty()
            } else {
                expected == actual
            }
        })
}

fn check_access(
    api: Api,
    method: HttpMethod,
    path: &str,
    required: AccessLevel,
    operation: Option<&'static OperationDef>,
    max_access: AccessLevel,
) -> Result<(), ToolError> {
    if max_access.allows(required) {
        return Ok(());
    }
    let reason = match operation {
        Some(op) => format!(
            "it matches the `{}` operation ({})",
            op.tool_name,
            op.summary.trim()
        ),
        None if path.trim_end_matches('/').ends_with("/action") => {
            "it is a server or volume action that matches no known operation".to_owned()
        }
        None => format!(
            "{} requests to paths that match no known operation default to {} access",
            method.as_str(),
            access_name(default_access(api, method))
        ),
    };
    Err(ToolError::new(format!(
        "{} /{}{path} needs {} access ({reason}), but the server runs with {} access. Ask the \
         user to {} if this change is intended",
        method.as_str(),
        api.base_key(),
        access_name(required),
        access_name(max_access),
        access_hint(required),
    )))
}

fn reject_unknown(args: &JsonObject) -> Result<(), ToolError> {
    let unknown: Vec<String> = args
        .keys()
        .filter(|key| !ARGUMENTS.contains(&key.as_str()))
        .map(|key| format!("`{key}`"))
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    let allowed: Vec<String> = ARGUMENTS
        .iter()
        .chain(&["jq"])
        .map(|name| format!("`{name}`"))
        .collect();
    Err(ToolError::new(format!(
        "unknown argument(s) {}; allowed arguments: {} (headers cannot be set: the token is \
         added by the server)",
        unknown.join(", "),
        allowed.join(", ")
    )))
}

fn parse_method(value: Option<&Value>) -> Result<HttpMethod, ToolError> {
    match value {
        None | Some(Value::Null) => Err(ToolError::new("missing required argument(s): `method`")),
        Some(Value::String(text)) => HttpMethod::parse(text.trim()).ok_or_else(|| {
            ToolError::new(format!(
                "argument `method` must be one of GET, POST, PUT, PATCH, DELETE; got `{text}`"
            ))
        }),
        Some(_) => Err(ToolError::new("argument `method` must be a string")),
    }
}

/// Служба и путь службы из аргумента `path`.
fn parse_path(value: Option<&Value>) -> Result<(Api, String), ToolError> {
    let path = match value {
        None | Some(Value::Null) => {
            return Err(ToolError::new("missing required argument(s): `path`"));
        }
        Some(Value::String(text)) => text.trim(),
        Some(_) => return Err(ToolError::new("argument `path` must be a string")),
    };
    if path.contains("://") || path.starts_with("//") {
        return Err(ToolError::new(
            "argument `path` must be a service path such as `/compute/v2.1/servers/detail`; \
             full URLs are not accepted",
        ));
    }
    if path.contains(['?', '#']) {
        return Err(ToolError::new(
            "argument `path` must not contain `?` or `#`; pass query parameters in `query`",
        ));
    }
    // Облако раскодирует путь, а уровень доступа и запрет `auth` проверяются по сегментам
    // как есть: `actio%6E` и `aut%68` обошли бы эти проверки.
    if has_suspicious_escape(path) {
        return Err(ToolError::new(
            "argument `path` must not percent-encode letters, digits, `-`, `.`, `_` or `~` \
             (and `%` must start a valid escape): write them as is",
        ));
    }
    let rest = path.strip_prefix('/').unwrap_or(path);
    let (key, service_path) = rest.split_once('/').unwrap_or((rest, ""));
    let Some(api) = Api::from_key(key) else {
        return Err(ToolError::new(format!(
            "argument `path` must start with a service key ({}), e.g. \
             `/compute/v2.1/servers/detail`; got `{path}`",
            service_keys()
        )));
    };
    let service_path = format!("/{service_path}");
    let has_resource = service_path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .count()
        >= 2;
    if !has_resource {
        return Err(ToolError::new(format!(
            "argument `path` must name a resource after the service key and the API version, \
             e.g. `/{key}/{}`",
            example_path(api)
        )));
    }
    if api == Api::Identity
        && service_path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .nth(1)
            .is_some_and(|segment| segment.eq_ignore_ascii_case("auth"))
    {
        return Err(ToolError::new(
            "Keystone authentication paths (`/identity/v3/auth/...`) are not available: the \
             server logs in with the profile's credentials itself and never shows tokens",
        ));
    }
    Ok((api, service_path))
}

fn example_path(api: Api) -> &'static str {
    match api {
        Api::Identity => "v3/projects",
        Api::Compute => "v2.1/servers/detail",
        Api::Volume => "v3/volumes/detail",
        Api::Network => "v2.0/networks",
        Api::Image => "v2/images",
        Api::Metric => "v1/metric",
    }
}

fn parse_query(value: Option<&Value>) -> Result<Vec<(String, String)>, ToolError> {
    let map = match value {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(ToolError::new(
                "argument `query` must be an object of query parameters",
            ));
        }
    };
    let mut query = Vec::new();
    for (key, value) in map {
        let scalar = |value: &Value| match value {
            Value::String(text) => Ok(text.clone()),
            Value::Number(number) => Ok(number.to_string()),
            Value::Bool(flag) => Ok(flag.to_string()),
            _ => Err(ToolError::new(format!(
                "query parameter `{key}` must be a string, number, boolean or an array of them"
            ))),
        };
        match value {
            Value::Null => {}
            Value::Array(items) => {
                for item in items {
                    query.push((key.clone(), scalar(item)?));
                }
            }
            other => query.push((key.clone(), scalar(other)?)),
        }
    }
    Ok(query)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(value: Value) -> JsonObject {
        match value {
            Value::Object(map) => map,
            _ => JsonObject::new(),
        }
    }

    fn files() -> FilePolicy {
        FilePolicy::new(&[]).unwrap()
    }

    fn prepare_at(value: Value, access: AccessLevel) -> Result<PreparedRequest, ToolError> {
        prepare(&args(value), access, &files())
    }

    #[test]
    fn parses_service_paths() {
        let request = prepare_at(
            json!({"method": "get", "path": "/compute/v2.1/servers/detail", "query": {"limit": 2, "status": ["ACTIVE", "SHUTOFF"]}}),
            AccessLevel::Read,
        )
        .unwrap();
        assert_eq!(request.api, Api::Compute);
        assert_eq!(request.path, "/v2.1/servers/detail");
        assert_eq!(request.access, AccessLevel::Read);
        assert_eq!(
            request.operation.map(|op| op.tool_name),
            Some("list_servers")
        );
        assert_eq!(
            request.query,
            [
                ("limit".to_owned(), "2".to_owned()),
                ("status".to_owned(), "ACTIVE".to_owned()),
                ("status".to_owned(), "SHUTOFF".to_owned())
            ]
        );

        for (path, expected) in [
            ("https://evil.example/x", "full URLs"),
            ("/compute/v2.1/servers?x=1", "`?`"),
            ("/billing/v1/invoices", "service key"),
            ("/compute/v2.1", "name a resource"),
            ("/identity/v3/auth/tokens", "not available"),
        ] {
            let err =
                prepare_at(json!({"method": "GET", "path": path}), AccessLevel::Read).unwrap_err();
            assert!(err.message().contains(expected), "{path}: {err}");
        }
        let err = prepare_at(
            json!({"method": "GET", "path": "/compute/v2.1/servers", "headers": {}}),
            AccessLevel::Read,
        )
        .unwrap_err();
        assert!(err.message().contains("unknown argument"), "{err}");
    }

    /// Облако раскодирует путь: закодированные буквы обошли бы проверку `/action` и запрет
    /// `auth`, поэтому такие пути отклоняются до любых проверок уровня.
    #[test]
    fn percent_encoded_letters_are_rejected() {
        for (path, body) in [
            (
                "/compute/v2.1/servers/abc/actio%6E",
                json!({"rebuild": {"imageRef": "i"}}),
            ),
            (
                "/compute/v2.1/servers/abc/%61ction",
                json!({"forceDelete": null}),
            ),
            (
                "/compute/v2.1/servers/abc/ACTIO%6e",
                json!({"forceDelete": null}),
            ),
            ("/identity/v3/aut%68/tokens", json!({})),
            ("/identity/v3/%61uth/tokens", json!({})),
            ("/compute/v2.1/servers/abc%2", json!({})),
            ("/compute/v2.1/servers/abc%zz", json!({})),
        ] {
            let err = prepare_at(
                json!({"method": "POST", "path": path, "body": body, "confirm": true}),
                AccessLevel::Destructive,
            )
            .unwrap_err();
            assert!(err.message().contains("percent-encode"), "{path}: {err}");
        }
        // Зарезервированные и прочие символы кодировать можно: пробел в имени ключа.
        let request = prepare_at(
            json!({"method": "GET", "path": "/compute/v2.1/os-keypairs/my%20key"}),
            AccessLevel::Read,
        )
        .unwrap();
        assert_eq!(
            request.operation.map(|op| op.tool_name),
            Some("get_keypair")
        );
    }

    #[test]
    fn access_follows_operations_and_actions() {
        let level = |method: HttpMethod, api: Api, path: &str, body: Option<Value>| {
            required_access(api, method, path, body.as_ref()).0
        };
        use AccessLevel::*;
        use HttpMethod::*;
        assert_eq!(level(Get, Api::Network, "/v2.0/ports", None), Read);
        assert_eq!(
            level(
                Post,
                Api::Compute,
                "/v2.1/servers/s1/action",
                Some(json!({"reboot": {"type": "SOFT"}}))
            ),
            Write
        );
        assert_eq!(
            level(
                Post,
                Api::Compute,
                "/v2.1/servers/s1/action",
                Some(json!({"os-getVNCConsole": {"type": "novnc"}}))
            ),
            Read
        );
        assert_eq!(
            level(
                Post,
                Api::Compute,
                "/v2.1/servers/s1/action",
                Some(json!({"rebuild": {}}))
            ),
            Destructive
        );
        assert_eq!(
            level(
                Post,
                Api::Compute,
                "/v2.1/servers/s1/action",
                Some(json!({"forceDelete": null}))
            ),
            Destructive,
            "неизвестное действие"
        );
        assert_eq!(
            level(Delete, Api::Compute, "/v2.1/servers/s1", None),
            Destructive
        );
        assert_eq!(level(Post, Api::Network, "/v2.0/trunks", None), Write);
        assert_eq!(
            level(Delete, Api::Network, "/v2.0/trunks/t1", None),
            Destructive
        );
        assert_eq!(
            level(
                Post,
                Api::Identity,
                "/v3/users/u/application_credentials",
                None
            ),
            Destructive
        );
    }

    #[test]
    fn refuses_above_access_and_without_confirm() {
        let err = prepare_at(
            json!({"method": "POST", "path": "/compute/v2.1/servers/s1/action", "body": {"reboot": {"type": "SOFT"}}}),
            AccessLevel::Read,
        )
        .unwrap_err();
        assert!(err.message().contains("needs write access"), "{err}");
        assert!(err.message().contains("`reboot_server`"), "{err}");
        assert!(err.message().contains("hostvds-com-mcp ui"), "{err}");

        let err = prepare_at(
            json!({"method": "DELETE", "path": "/compute/v2.1/servers/s1"}),
            AccessLevel::Destructive,
        )
        .unwrap_err();
        assert!(err.message().contains("confirm: true"), "{err}");
        let ok = prepare_at(
            json!({"method": "DELETE", "path": "/compute/v2.1/servers/s1", "confirm": true}),
            AccessLevel::Destructive,
        )
        .unwrap();
        assert_eq!(ok.access, AccessLevel::Destructive);

        let err = prepare_at(
            json!({"method": "GET", "path": "/compute/v2.1/servers", "body": {}}),
            AccessLevel::Read,
        )
        .unwrap_err();
        assert!(err.message().contains("cannot have a body"), "{err}");
    }

    #[test]
    fn save_to_follows_file_policy() {
        let dir = tempfile::tempdir().unwrap();
        let policy = FilePolicy::new(&[dir.path().to_path_buf()]).unwrap();
        let target = dir.path().join("servers.json");
        let request = prepare(
            &args(json!({"method": "GET", "path": "/compute/v2.1/servers/detail", "save_to": target.to_str().unwrap()})),
            AccessLevel::Read,
            &policy,
        )
        .unwrap();
        assert!(request.save_to.is_some());
        let err = prepare(
            &args(json!({"method": "GET", "path": "/compute/v2.1/servers/detail", "save_to": "/etc/x.json"})),
            AccessLevel::Read,
            &policy,
        )
        .unwrap_err();
        assert!(err.message().contains("save_to"), "{err}");
    }
}
