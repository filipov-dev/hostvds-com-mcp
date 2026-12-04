//! Сборка запроса к облаку из аргументов инструмента операции.
//!
//! Граница безопасности: неизвестные аргументы, обязательные параметры, типы и
//! подтверждение (`confirm: true` у необратимых операций) проверяются здесь, до запроса.
//! Значения параметров пути кодируются как один сегмент: `/`, `?`, `#` и `..` не могут
//! изменить путь запроса.
//!
//! Тело запроса — шаблон операции ([`OperationDef::body_template`]), заполненный
//! аргументами: лист-строка — имя параметра (передан — заменяется значением, не передан —
//! удаляется), `{"const": значение}` — константа, остальные значения остаются как есть.

use hostvds_com_api::spec::{HttpMethod, OperationDef, ParamKind, ParamLocation};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rmcp::model::JsonObject;
use serde_json::{Map, Value, json};

use crate::error::ToolError;

/// Аргумент подтверждения необратимых операций.
pub const CONFIRM_ARG: &str = "confirm";

/// Инструмент, у которого есть файловые аргументы.
pub const KEYPAIR_TOOL: &str = "create_keypair";

/// Файл с открытым ключом для `create_keypair` (вместо `public_key`).
pub const PUBLIC_KEY_FILE_ARG: &str = "public_key_file";

/// Куда сохранить закрытый ключ, который сгенерировало облако.
pub const PRIVATE_KEY_SAVE_TO_ARG: &str = "private_key_save_to";

/// Файловые аргументы `create_keypair`.
pub const KEYPAIR_FILE_ARGS: &[&str] = &[PUBLIC_KEY_FILE_ARG, PRIVATE_KEY_SAVE_TO_ARG];

/// Символы, которые остаются в сегменте пути без кодирования (RFC 3986, unreserved).
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Запрос к облаку, собранный из аргументов.
#[derive(Debug, Clone, PartialEq)]
pub struct PreparedCall {
    pub method: HttpMethod,
    /// Путь службы с подставленными параметрами, например `/v2.1/servers/abc`.
    pub path: String,
    pub query: Vec<(String, String)>,
    pub body: Option<Value>,
}

/// Добавляет в схему `create_keypair` файловые аргументы.
pub fn add_keypair_file_args(schema: &mut JsonObject) {
    let Some(Value::Object(properties)) = schema.get_mut("properties") else {
        return;
    };
    properties.insert(
        PUBLIC_KEY_FILE_ARG.to_owned(),
        json!({
            "type": "string",
            "description": "Instead of `public_key`: path of a local file with the OpenSSH \
                public key (for example `~/.ssh/id_ed25519.pub` expanded to an absolute path), \
                inside the directories allowed by the server."
        }),
    );
    properties.insert(
        PRIVATE_KEY_SAVE_TO_ARG.to_owned(),
        json!({
            "type": "string",
            "description": "When the cloud generates the keypair (no public key given): path of \
                a new local file to save the private key to (mode 0600), inside the directories \
                allowed by the server. The private key is never returned in the result; without \
                this argument it is lost."
        }),
    );
}

/// Собирает запрос операции `op` из аргументов (без `jq` и файловых аргументов: их
/// разбирает сервер).
pub fn build_call(op: &OperationDef, args: &JsonObject) -> Result<PreparedCall, ToolError> {
    reject_unknown(op, args)?;
    if op.confirm && args.get(CONFIRM_ARG).and_then(Value::as_bool) != Some(true) {
        return Err(ToolError::new(format!(
            "`{}` is irreversible and requires `{CONFIRM_ARG}: true` in the arguments; nothing \
             was executed. Confirm with the user before repeating the call with `{CONFIRM_ARG}: \
             true`",
            op.tool_name
        )));
    }
    let missing: Vec<String> = op
        .params
        .iter()
        .filter(|param| param.required && is_absent(args.get(param.name)))
        .map(|param| format!("`{}`", param.name))
        .collect();
    if !missing.is_empty() {
        return Err(ToolError::new(format!(
            "missing required argument(s) of `{}`: {}",
            op.tool_name,
            missing.join(", ")
        )));
    }

    let mut path = op.path.to_owned();
    let mut query = Vec::new();
    let mut body_args = Map::new();
    for param in op.params {
        let Some(value) = args.get(param.name).filter(|value| !value.is_null()) else {
            continue;
        };
        let typed = typed_value(op, param.name, param.kind, value)?;
        match param.location {
            ParamLocation::Path => {
                let text = plain_text(&typed);
                if text.is_empty() || text == "." || text == ".." {
                    return Err(ToolError::new(format!(
                        "argument `{}` must be an identifier, got `{text}`",
                        param.name
                    )));
                }
                let encoded = utf8_percent_encode(&text, SEGMENT).to_string();
                path = path.replace(&format!("{{{}}}", param.name), &encoded);
            }
            ParamLocation::Query => query.push((param.name.to_owned(), plain_text(&typed))),
            ParamLocation::Body => {
                body_args.insert(param.name.to_owned(), typed);
            }
        }
    }
    if path.contains('{') {
        // Генератор проверяет, что параметры пути обязательны; сюда попасть нельзя.
        return Err(ToolError::new(format!(
            "`{}`: a path parameter is missing",
            op.tool_name
        )));
    }
    let body = match op.body_template {
        Some(template) => {
            let template: Value = serde_json::from_str(template).map_err(|err| {
                ToolError::new(format!("`{}`: invalid body template: {err}", op.tool_name))
            })?;
            apply_template(&template, &body_args)
        }
        None => None,
    };
    Ok(PreparedCall {
        method: op.method,
        path,
        query,
        body,
    })
}

fn is_absent(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(text)) => text.trim().is_empty(),
        Some(_) => false,
    }
}

fn reject_unknown(op: &OperationDef, args: &JsonObject) -> Result<(), ToolError> {
    let known = |key: &str| op.param(key).is_some() || (op.confirm && key == CONFIRM_ARG);
    let unknown: Vec<String> = args
        .keys()
        .filter(|key| !known(key))
        .map(|key| format!("`{key}`"))
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    let mut allowed: Vec<String> = op
        .params
        .iter()
        .map(|param| format!("`{}`", param.name))
        .collect();
    if op.confirm {
        allowed.push(format!("`{CONFIRM_ARG}`"));
    }
    allowed.push("`jq`".to_owned());
    if op.tool_name == KEYPAIR_TOOL {
        allowed.extend(KEYPAIR_FILE_ARGS.iter().map(|name| format!("`{name}`")));
    }
    Err(ToolError::new(format!(
        "unknown argument(s) of `{}`: {}; allowed arguments: {}",
        op.tool_name,
        unknown.join(", "),
        allowed.join(", ")
    )))
}

/// Значение аргумента, приведённое к типу параметра. Числа и логические значения принимаются
/// и строкой (`"10"`, `"true"`): так их часто передают агенты.
fn typed_value(
    op: &OperationDef,
    name: &str,
    kind: ParamKind,
    value: &Value,
) -> Result<Value, ToolError> {
    let wrong = |expected: &str| {
        ToolError::new(format!(
            "argument `{name}` of `{}` must be {expected}, got {value}",
            op.tool_name
        ))
    };
    match kind {
        ParamKind::Integer => match value {
            Value::Number(number) if number.is_i64() || number.is_u64() => Ok(value.clone()),
            Value::String(text) => text
                .trim()
                .parse::<i64>()
                .map(|parsed| json!(parsed))
                .map_err(|_| wrong("an integer")),
            _ => Err(wrong("an integer")),
        },
        ParamKind::Boolean => match value {
            Value::Bool(_) => Ok(value.clone()),
            Value::String(text) => match text.trim() {
                "true" => Ok(json!(true)),
                "false" => Ok(json!(false)),
                _ => Err(wrong("`true` or `false`")),
            },
            _ => Err(wrong("`true` or `false`")),
        },
        ParamKind::String => match value {
            Value::String(_) => Ok(value.clone()),
            Value::Number(number) => Ok(Value::String(number.to_string())),
            Value::Bool(flag) => Ok(Value::String(flag.to_string())),
            _ => Err(wrong("a string")),
        },
    }
}

/// Текст значения для пути и строки запроса.
fn plain_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.trim().to_owned(),
        other => other.to_string(),
    }
}

/// Заполняет шаблон тела аргументами. `None` — лист-ссылка на не переданный параметр: такой
/// узел удаляется.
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
            if map.len() == 1
                && let Some(constant) = map.get("const")
            {
                return Some(constant.clone());
            }
            let filled = map
                .iter()
                .filter_map(|(key, value)| {
                    apply_template(value, args).map(|value| (key.clone(), value))
                })
                .collect();
            Some(Value::Object(filled))
        }
        other => Some(other.clone()),
    }
}

#[cfg(test)]
mod tests {
    use hostvds_com_api::spec::find;

    use super::*;

    fn args(value: Value) -> JsonObject {
        match value {
            Value::Object(map) => map,
            _ => JsonObject::new(),
        }
    }

    fn op(name: &str) -> &'static OperationDef {
        find(name).unwrap()
    }

    #[test]
    fn builds_path_query_and_body() {
        let call = build_call(
            op("list_servers"),
            &args(json!({"status": "ACTIVE", "limit": 5})),
        )
        .unwrap();
        assert_eq!(call.method, HttpMethod::Get);
        assert_eq!(call.path, "/v2.1/servers/detail");
        assert_eq!(
            call.query,
            [
                ("status".to_owned(), "ACTIVE".to_owned()),
                ("limit".to_owned(), "5".to_owned())
            ]
        );
        assert_eq!(call.body, None);

        let start = build_call(op("start_server"), &args(json!({"server_id": "a b/c"}))).unwrap();
        assert_eq!(start.path, "/v2.1/servers/a%20b%2Fc/action");
        let template: Value =
            serde_json::from_str(op("start_server").body_template.unwrap()).unwrap();
        assert_eq!(start.body, Some(template));

        let console =
            build_call(op("get_server_console"), &args(json!({"server_id": "s1"}))).unwrap();
        assert_eq!(
            console.body,
            Some(json!({"os-getVNCConsole": {"type": "novnc"}}))
        );

        let volume = build_call(
            op("create_volume"),
            &args(json!({"size": "10", "name": "data"})),
        )
        .unwrap();
        assert_eq!(volume.body.as_ref().unwrap()["volume"]["size"], json!(10));
        assert_eq!(volume.body.as_ref().unwrap()["volume"]["name"], "data");
    }

    #[test]
    fn checks_arguments() {
        let err = build_call(op("get_server"), &JsonObject::new()).unwrap_err();
        assert!(err.message().contains("missing required"), "{err}");
        let err = build_call(op("list_servers"), &args(json!({"x": 1}))).unwrap_err();
        assert!(err.message().contains("unknown argument(s)"), "{err}");
        let err = build_call(op("get_server"), &args(json!({"server_id": ".."}))).unwrap_err();
        assert!(err.message().contains("identifier"), "{err}");
        let err = build_call(
            op("create_volume"),
            &args(json!({"size": "ten", "name": "x"})),
        )
        .unwrap_err();
        assert!(err.message().contains("an integer"), "{err}");
    }

    #[test]
    fn destructive_operations_need_confirm() {
        let delete = op("delete_server");
        assert!(delete.confirm);
        let err = build_call(delete, &args(json!({"server_id": "s1"}))).unwrap_err();
        assert!(err.message().contains("confirm: true"), "{err}");
        let err =
            build_call(delete, &args(json!({"server_id": "s1", "confirm": false}))).unwrap_err();
        assert!(err.message().contains("nothing was executed"), "{err}");
        let call = build_call(delete, &args(json!({"server_id": "s1", "confirm": true}))).unwrap();
        assert_eq!(call.method, HttpMethod::Delete);
        // Без `confirm` в схеме аргумент неизвестен.
        let err = build_call(
            op("get_server"),
            &args(json!({"server_id": "s", "confirm": true})),
        )
        .unwrap_err();
        assert!(err.message().contains("unknown argument"), "{err}");
    }
}
