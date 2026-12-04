//! Представление ответа облака в результате инструмента.
//!
//! - JSON без следующей страницы — компактный JSON ответа как есть (пустое тело — `{}`);
//! - JSON со следующей страницей — `{"result": <ответ>, "pagination": {...}}`. Службы
//!   OpenStack отдают следующую страницу ссылкой в теле: Nova, Cinder и Neutron — в
//!   `<ресурсы>_links` с `rel: "next"`, Glance — в поле `next`. Агенту нужен только маркер:
//!   `pagination` содержит `next_marker`, куда его передать (`pass_as`: `marker` у
//!   инструментов операций, `query.marker` у `api_request`) и размер страницы (`limit`),
//!   если он был в ссылке;
//! - не JSON — текст как есть;
//! - сохранённый файл — `{"saved_to", "bytes", "content_type", "status"}`.

use std::path::Path;

use percent_encoding::percent_decode_str;
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{Map, Value, json};

use crate::error::ToolError;

/// Аргумент инструмента операции, в котором передаётся маркер следующей страницы.
pub const MARKER_ARG: &str = "marker";

/// Куда передать маркер в `api_request`: параметр `marker` аргумента `query`.
pub const QUERY_MARKER_ARG: &str = "query.marker";

/// Данные следующей страницы из тела ответа; `None` — страница последняя. `pass_as` —
/// куда агенту передать маркер при следующем вызове.
pub fn pagination(body: &Value, pass_as: &str) -> Option<Value> {
    let map = body.as_object()?;
    let href = map
        .iter()
        .filter(|(key, _)| key.ends_with("_links"))
        .filter_map(|(_, links)| links.as_array())
        .flatten()
        .find(|link| link.get("rel").and_then(Value::as_str) == Some("next"))
        .and_then(|link| link.get("href"))
        .and_then(Value::as_str)
        .or_else(|| map.get("next").and_then(Value::as_str))?;
    let query = href.split_once('?').map(|(_, query)| query).unwrap_or("");
    let param = |name: &str| {
        query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| percent_decode_str(value).decode_utf8_lossy().into_owned())
    };
    let marker = param(MARKER_ARG)?;
    let mut out = Map::new();
    out.insert("next_marker".into(), json!(marker));
    out.insert("pass_as".into(), json!(pass_as));
    if let Some(limit) = param("limit") {
        out.insert("limit".into(), json!(limit));
    }
    Some(Value::Object(out))
}

/// Склеивает результат (компактный JSON) с данными следующей страницы.
pub fn wrap(result_json: &str, pagination: Option<&Value>) -> String {
    match pagination {
        None => result_json.to_owned(),
        Some(pagination) => format!("{{\"result\":{result_json},\"pagination\":{pagination}}}"),
    }
}

/// Результат сохранения ответа в файл.
pub fn saved(path: &Path, bytes: usize, content_type: Option<&str>, status: u16) -> String {
    json!({
        "saved_to": path.display().to_string(),
        "bytes": bytes,
        "content_type": content_type,
        "status": status,
    })
    .to_string()
}

/// Успешный результат инструмента.
pub fn success(text: String) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(text)])
}

/// Результат инструмента с `isError: true`.
pub fn failure(err: &ToolError) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(err.message())])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_next_page() {
        let nova = json!({
            "servers": [{"id": "a"}],
            "servers_links": [{"rel": "next", "href": "https://os-api.hostvds.com/compute/v2.1/servers/detail?limit=1&marker=a%2Db"}]
        });
        assert_eq!(
            pagination(&nova, MARKER_ARG),
            Some(json!({"next_marker": "a-b", "pass_as": "marker", "limit": "1"}))
        );
        assert_eq!(
            pagination(&nova, QUERY_MARKER_ARG).unwrap()["pass_as"],
            json!("query.marker")
        );
        let glance = json!({"images": [], "next": "/v2/images?marker=img-1"});
        assert_eq!(
            pagination(&glance, MARKER_ARG).unwrap()["next_marker"],
            json!("img-1")
        );
        assert_eq!(pagination(&json!({"servers": []}), MARKER_ARG), None);
        assert_eq!(pagination(&json!([1, 2]), MARKER_ARG), None);
        assert_eq!(
            wrap("[1]", Some(&json!({"next_marker": "x"}))),
            r#"{"result":[1],"pagination":{"next_marker":"x"}}"#
        );
    }

    #[test]
    fn error_result_is_flagged() {
        assert_eq!(failure(&ToolError::new("boom")).is_error, Some(true));
        assert_eq!(success("ok".into()).is_error, Some(false));
        let text = saved(Path::new("/tmp/x.json"), 3, Some("application/json"), 200);
        assert!(text.contains("\"saved_to\":\"/tmp/x.json\""), "{text}");
    }
}
