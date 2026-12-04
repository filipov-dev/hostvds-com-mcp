//! Инструмент `api_search`: поиск по всем операциям облака hostvds.com.
//!
//! Ищет и по незарегистрированным операциям (выше `max_access` или вне включённых наборов),
//! чтобы агент мог узнать, что операция существует и что её включает, а не изобретал обходные
//! пути. Работает локально по таблице операций, в облако не обращается.
//!
//! Оценка простая и предсказуемая: запрос делится на слова (всё, что не буква и не цифра, —
//! разделитель), у каждого слова есть варианты ([`variants`]), каждый вариант ищется
//! подстрокой без учёта регистра в полях операции с весами ([`score`]); слово получает вес
//! лучшего поля среди вариантов. Сначала идут операции, совпавшие по большему числу слов,
//! затем по сумме весов, затем с более коротким именем, затем по алфавиту.
//!
//! Имена, пути и описания операций — на английском, а пользователи часто пишут по-русски,
//! поэтому варианты слова такие:
//!
//! - само слово (`ё` приводится к `е`);
//! - для русских слов — основа без окончания ([`russian_stem`]) и её английский перевод по
//!   словарю [`RU_EN`]: «сервера» → `server`, «диск» → `volume`;
//! - для английских слов — единственное число (`volumes` → `volume`).

use std::sync::Arc;

use hostvds_com_api::spec::{OperationDef, find, find_legacy, operations};
use rmcp::model::{JsonObject, Tool, ToolAnnotations};
use serde_json::{Map, Value, json};

use crate::dynamic_toolsets::ENABLE_TOOLSET_TOOL;
use crate::error::ToolError;
use crate::registry::{
    ToolRegistry, access_hint, access_name, settings_change, settings_place, tool_schema,
};
use crate::toolsets::available_toolsets;

/// Имя инструмента.
pub const API_SEARCH_TOOL: &str = "api_search";

/// Сколько результатов по умолчанию и максимум.
pub const DEFAULT_LIMIT: usize = 20;
pub const MAX_LIMIT: usize = 100;

const ARGUMENTS: &[&str] = &["query", "tool_name", "toolset", "limit"];

/// Бонус за точное совпадение всего запроса с именем инструмента (новым или прежним).
const EXACT_BONUS: u32 = 100;

/// Минимальная длина русской основы: короче — слово ищется как есть («поле», «цель»).
const MIN_STEM_CHARS: usize = 4;

/// Окончания русских слов, самые длинные первыми. Это не морфология, а грубое отсечение,
/// которого хватает для поиска подстрокой по описаниям справочника.
const RUSSIAN_ENDINGS: &[&str] = &[
    "иями", "ями", "ами", "его", "ого", "ему", "ому", "ыми", "ими", "иях", "ах", "ях", "ов", "ев",
    "ей", "ой", "ий", "ый", "ая", "яя", "ое", "ее", "ые", "ие", "ую", "юю", "ом", "ем", "ам", "ям",
    "а", "я", "о", "е", "ы", "и", "у", "ю", "ь", "й",
];

/// Перевод основ русских слов в слова, которые встречаются в путях и именах операций.
/// Ключ сравнивается с началом основы (или слова) запроса.
const RU_EN: &[(&str, &[&str])] = &[
    ("сервер", &["server"]),
    ("машин", &["server"]),
    ("инстанс", &["server"]),
    ("виртуалк", &["server"]),
    ("том", &["volume"]),
    ("диск", &["volume"]),
    ("снимок", &["snapshot"]),
    ("снимк", &["snapshot"]),
    ("снапшот", &["snapshot"]),
    ("образ", &["image"]),
    ("сет", &["network"]),
    ("подсет", &["subnet"]),
    ("порт", &["port"]),
    ("роутер", &["router"]),
    ("маршрутизатор", &["router"]),
    ("адрес", &["ip", "address"]),
    ("айпи", &["ip"]),
    ("плавающ", &["floating"]),
    ("групп", &["group"]),
    ("безопасност", &["security"]),
    ("файрвол", &["security"]),
    ("правил", &["rule"]),
    ("ключ", &["keypair", "key"]),
    ("флейвор", &["flavor"]),
    ("тариф", &["flavor", "resize"]),
    ("конфигурац", &["flavor"]),
    ("размер", &["resize", "flavor"]),
    ("консол", &["console"]),
    ("метрик", &["metric"]),
    ("график", &["metric", "measure"]),
    ("нагрузк", &["metric"]),
    ("перезагруз", &["reboot"]),
    ("ребут", &["reboot"]),
    ("запуст", &["start"]),
    ("запуск", &["start"]),
    ("включ", &["start"]),
    ("останов", &["stop"]),
    ("выключ", &["stop"]),
    ("удал", &["delete"]),
    ("созда", &["create"]),
    ("список", &["list"]),
    ("спасени", &["rescue"]),
    ("переустанов", &["rebuild"]),
    ("пересозда", &["rebuild"]),
    ("зон", &["availability_zone", "zone"]),
    ("квот", &["limits"]),
    ("лимит", &["limits"]),
    ("тип", &["type"]),
    ("интерфейс", &["interface"]),
    ("подключ", &["attach", "associate"]),
    ("прикреп", &["attach", "associate"]),
    ("отключ", &["detach", "disassociate"]),
    ("отцеп", &["detach", "disassociate"]),
];

/// Описание инструмента.
pub fn api_search_tool() -> Tool {
    let schema = json!({
        "type": "object",
        "properties": {
            "query": {
                "type": "string",
                "description": "Words to search for in operation names, summaries, descriptions, \
                    paths and toolsets, in English or Russian, e.g. `floating ip`, `reboot`, \
                    `диск` or `/compute/v2.1/servers`."
            },
            "tool_name": {
                "type": "string",
                "description": "Exact tool name of one operation (from a previous search) to get \
                    its full input schema instead of searching (names before version 0.3, such as \
                    `servers-list`, are accepted too). Mutually exclusive with `query`."
            },
            "toolset": {
                "type": "string",
                "description": "Limit the search to one toolset (e.g. `volumes`). Without `query`, \
                    lists all operations of the toolset."
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_LIMIT,
                "description": format!("Maximum number of results (default {DEFAULT_LIMIT}, max {MAX_LIMIT}).")
            }
        },
        "additionalProperties": false
    });
    let schema = match schema {
        Value::Object(map) => map,
        _ => JsonObject::new(),
    };
    let description = "Search all hostvds.com cloud (OpenStack) API operations, including those \
        whose tools are not enabled on this server. Each result shows the tool name, HTTP method \
        and path (as `api_request` takes it), access level, toolset, required arguments, whether \
        the tool is registered here and, if not, what enables it (`enable_with`). Pass `tool_name` to get the \
        full input schema of one operation.\n\n\
        If the tool is registered, call it directly. If only its toolset is disabled, enable it \
        with `enable_toolset` when the server offers that tool, or call the same method and \
        path with `api_request`, or ask the user to enable the toolset. If it needs a higher \
        access level, ask the user to allow it as `enable_with` and `note` say. Registered tools \
        and `api_request` accept an optional `jq` filter to shrink the response.\n\n\
        Access: read-only (does not call the API).";
    let mut tool = Tool::new(API_SEARCH_TOOL, description, Arc::new(schema));
    tool.title = Some("Search cloud API operations".to_owned());
    tool.annotations = Some(
        ToolAnnotations::with_title("Search cloud API operations")
            .read_only(true)
            .open_world(false),
    );
    tool
}

/// Выполняет поиск; результат — компактный JSON.
pub fn search(args: &JsonObject, registry: &ToolRegistry) -> Result<String, ToolError> {
    reject_unknown(args)?;
    let query = optional_string(args, "query")?.unwrap_or_default();
    let tool_name = optional_string(args, "tool_name")?;
    let toolset = optional_string(args, "toolset")?.filter(|slug| !slug.is_empty());
    let limit = parse_limit(args.get("limit"))?;

    if let Some(name) = tool_name.filter(|name| !name.is_empty()) {
        if !query.is_empty() {
            return Err(ToolError::new(
                "`query` and `tool_name` are mutually exclusive; pass `tool_name` to inspect one \
                 operation or `query` to search",
            ));
        }
        return describe(name, registry);
    }

    if let Some(slug) = toolset
        && !available_toolsets().iter().any(|t| t.slug == slug)
    {
        let list: Vec<&str> = available_toolsets().iter().map(|t| t.slug).collect();
        return Err(ToolError::new(format!(
            "unknown toolset `{slug}`; available toolsets: {}",
            list.join(", ")
        )));
    }
    if query.is_empty() && toolset.is_none() {
        return Err(ToolError::new(
            "pass `query` (words to search for), `toolset`, or `tool_name`",
        ));
    }

    let hits = rank(query, toolset);
    let total = hits.len();
    let results: Vec<Value> = hits
        .into_iter()
        .take(limit)
        .map(|(op, _)| summary_entry(op, registry))
        .collect();
    let mut out = Map::new();
    out.insert("total_matches".into(), json!(total));
    out.insert("returned".into(), json!(results.len()));
    out.insert("results".into(), Value::Array(results));
    if total > limit {
        out.insert(
            "note".into(),
            json!("More operations match: refine the query, filter by `toolset` or raise `limit`."),
        );
    } else if total == 0 {
        out.insert(
            "note".into(),
            json!("Nothing matches: try other words (English API names such as `server`, `volume`, `port` work best) or list a toolset with `toolset`."),
        );
    }
    Ok(Value::Object(out).to_string())
}

/// Операции, отсортированные по релевантности, с оценкой.
pub fn rank(query: &str, toolset: Option<&str>) -> Vec<(&'static OperationDef, u32)> {
    let tokens = tokenize(query);
    let whole = normalize(query.trim());
    let mut hits: Vec<(&'static OperationDef, usize, u32)> = operations()
        .iter()
        .filter(|op| toolset.is_none_or(|slug| op.toolset == slug))
        .filter_map(|op| {
            if tokens.is_empty() {
                return Some((op, 0, 0));
            }
            let (matched, mut score) = score(op, &tokens);
            if matched == 0 {
                return None;
            }
            if whole == op.tool_name || whole == op.legacy_name || whole == op.func {
                score += EXACT_BONUS;
            }
            Some((op, matched, score))
        })
        .collect();
    hits.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            // При равной оценке короче имя — меньше посторонних слов. Без запроса (только
            // набор) список идёт по алфавиту.
            .then_with(|| {
                if tokens.is_empty() {
                    std::cmp::Ordering::Equal
                } else {
                    a.0.tool_name.len().cmp(&b.0.tool_name.len())
                }
            })
            .then_with(|| a.0.tool_name.cmp(b.0.tool_name))
    });
    hits.into_iter().map(|(op, _, score)| (op, score)).collect()
}

/// Нижний регистр и `ё` → `е`.
fn normalize(text: &str) -> String {
    text.to_lowercase().replace('ё', "е")
}

/// Слова запроса без повторов, у каждого — список вариантов (см. описание модуля).
fn tokenize(query: &str) -> Vec<Vec<String>> {
    let mut words: Vec<String> = Vec::new();
    for word in query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
    {
        let word = normalize(word);
        if !words.contains(&word) {
            words.push(word);
        }
    }
    words.iter().map(|word| variants(word)).collect()
}

/// Варианты одного слова: само слово, русская основа и её перевод, английское единственное
/// число.
fn variants(word: &str) -> Vec<String> {
    let mut out = vec![word.to_owned()];
    let mut push = |value: &str| {
        if !value.is_empty() && !out.iter().any(|known| known == value) {
            out.push(value.to_owned());
        }
    };
    if word.chars().any(is_cyrillic) {
        let stem = russian_stem(word);
        push(&stem);
        for (key, translations) in RU_EN {
            if word.starts_with(key) || stem.starts_with(key) {
                for translation in *translations {
                    push(translation);
                }
            }
        }
    } else if word.len() > 3 {
        if let Some(stem) = word.strip_suffix("ies") {
            push(&format!("{stem}y"));
        } else if let Some(singular) = word.strip_suffix('s') {
            push(singular);
        }
    }
    out
}

fn is_cyrillic(c: char) -> bool {
    matches!(c, 'а'..='я' | 'А'..='Я' | 'ё' | 'Ё')
}

/// Основа русского слова: без самого длинного подходящего окончания, если остаётся не меньше
/// [`MIN_STEM_CHARS`] букв.
fn russian_stem(word: &str) -> String {
    let length = word.chars().count();
    for ending in RUSSIAN_ENDINGS {
        if let Some(stem) = word.strip_suffix(ending)
            && length - ending.chars().count() >= MIN_STEM_CHARS
        {
            return stem.to_owned();
        }
    }
    word.to_owned()
}

/// Сколько слов совпало и сумма весов лучших полей.
fn score(op: &OperationDef, tokens: &[Vec<String>]) -> (usize, u32) {
    let fields: [(u32, String); 6] = [
        (6, op.tool_name.to_lowercase()),
        (4, format!("{} {}", op.func, op.legacy_name).to_lowercase()),
        (3, op.service_path().to_lowercase()),
        (3, toolset_text(op)),
        (2, normalize(op.summary)),
        (
            1,
            format!("{} {}", normalize(op.description), op.method.as_str()).to_lowercase(),
        ),
    ];
    let mut matched = 0;
    let mut total = 0;
    for variants in tokens {
        let best = variants
            .iter()
            .flat_map(|needle| {
                fields
                    .iter()
                    .map(move |(weight, text)| field_score(text, needle, *weight))
            })
            .max()
            .unwrap_or(0);
        if best > 0 {
            matched += 1;
            total += best;
        }
    }
    (matched, total)
}

/// Вес совпадения слова с полем: начало слова поля (`board` в `get_board`, `/v3/boards`) —
/// двойной вес, середина слова (`board` в `dashboard`) — одинарный, нет совпадения — 0.
fn field_score(text: &str, needle: &str, weight: u32) -> u32 {
    let mut best = 0;
    for (index, _) in text.match_indices(needle) {
        let word_start = text[..index]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        if word_start {
            return weight * 2;
        }
        best = weight;
    }
    best
}

/// Slug и описание набора.
fn toolset_text(op: &OperationDef) -> String {
    let description = available_toolsets()
        .into_iter()
        .find(|t| t.slug == op.toolset)
        .map(|t| t.description)
        .unwrap_or_default();
    normalize(&format!("{} {description}", op.toolset))
}

/// Краткая запись операции для результатов поиска.
fn summary_entry(op: &'static OperationDef, registry: &ToolRegistry) -> Value {
    let mut entry = Map::new();
    entry.insert("tool_name".into(), json!(op.tool_name));
    entry.insert("method".into(), json!(op.method.as_str()));
    entry.insert("path".into(), json!(op.service_path()));
    entry.insert("summary".into(), json!(op.summary.trim()));
    entry.insert("access".into(), json!(access_name(op.access)));
    entry.insert("toolset".into(), json!(op.toolset));
    entry.insert("required_params".into(), json!(required_params(op)));
    if op.confirm {
        entry.insert("confirm".into(), json!(true));
    }
    insert_availability(&mut entry, op, registry);
    Value::Object(entry)
}

/// Полное описание одной операции со схемой аргументов.
fn describe(name: &str, registry: &ToolRegistry) -> Result<String, ToolError> {
    let Some(op) = find(name).or_else(|| find_legacy(name)) else {
        let similar: Vec<&str> = rank(name, None)
            .into_iter()
            .take(5)
            .map(|(op, _)| op.tool_name)
            .collect();
        let hint = if similar.is_empty() {
            "use `query` to search".to_owned()
        } else {
            format!("similar: {}", similar.join(", "))
        };
        return Err(ToolError::new(format!(
            "unknown operation `{name}`; {hint}"
        )));
    };
    let schema = tool_schema(op);
    let mut entry = Map::new();
    entry.insert("tool_name".into(), json!(op.tool_name));
    entry.insert("legacy_name".into(), json!(op.legacy_name));
    entry.insert("method".into(), json!(op.method.as_str()));
    entry.insert("path".into(), json!(op.service_path()));
    entry.insert("summary".into(), json!(op.summary.trim()));
    entry.insert("description".into(), json!(op.description.trim()));
    entry.insert("access".into(), json!(access_name(op.access)));
    entry.insert("toolset".into(), json!(op.toolset));
    if op.confirm {
        entry.insert("confirm".into(), json!(true));
    }
    insert_availability(&mut entry, op, registry);
    entry.insert("input_schema".into(), schema);
    Ok(Value::Object(entry).to_string())
}

/// `registered`, а для незарегистрированных — что их включает (`enable_with`) и что делать
/// (`note`). Настройки сервера — в профиле (`hostvds-com-mcp ui`, [`settings_place`]).
fn insert_availability(entry: &mut Map<String, Value>, op: &OperationDef, registry: &ToolRegistry) {
    let registered = registry.get(op.tool_name).is_some();
    entry.insert("registered".into(), json!(registered));
    if registered {
        return;
    }
    let mut needs = Vec::new();
    let access_ok = registry.max_access().allows(op.access);
    if !access_ok {
        needs.push(format!("`{}` access", access_name(op.access)));
    }
    if registry.is_dynamic() {
        // Набор агент включает сам; пользователь нужен только для уровня доступа.
        if access_ok {
            entry.insert(
                "enable_with".into(),
                json!(format!(
                    "{ENABLE_TOOLSET_TOOL} {{\"toolset\": \"{}\"}}",
                    op.toolset
                )),
            );
            entry.insert(
                "note".into(),
                json!(format!(
                    "Its toolset is not enabled: call `{ENABLE_TOOLSET_TOOL}` with this toolset, \
                     or call the same method and path with `api_request`."
                )),
            );
            return;
        }
    } else if !registry.toolset_enabled(op.toolset) {
        needs.push(format!("toolset `{}`", op.toolset));
    }
    entry.insert(
        "enable_with".into(),
        json!(format!("{} {}", needs.join(" and "), settings_place())),
    );
    let note = if access_ok {
        format!(
            "Its toolset is not enabled: call the same method and path with `api_request`, or \
             ask the user to enable the toolset {}.",
            settings_change()
        )
    } else {
        format!(
            "Needs a higher access level than this server allows: if the change is intended, \
             ask the user to {}.",
            access_hint(op.access)
        )
    };
    entry.insert("note".into(), json!(note));
}

/// Имена обязательных параметров операции.
fn required_params(op: &OperationDef) -> Vec<&'static str> {
    op.params
        .iter()
        .filter(|param| param.required)
        .map(|param| param.name)
        .collect()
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
    Err(ToolError::new(format!(
        "unknown argument(s) {}; allowed arguments: `query`, `tool_name`, `toolset`, `limit`",
        unknown.join(", ")
    )))
}

fn optional_string<'a>(args: &'a JsonObject, name: &str) -> Result<Option<&'a str>, ToolError> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.trim())),
        Some(_) => Err(ToolError::new(format!(
            "argument `{name}` must be a string"
        ))),
    }
}

fn parse_limit(value: Option<&Value>) -> Result<usize, ToolError> {
    let limit = match value {
        None | Some(Value::Null) => return Ok(DEFAULT_LIMIT),
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        Some(_) => None,
    };
    match limit {
        Some(0) | None => Err(ToolError::new(format!(
            "argument `limit` must be a positive integer (max {MAX_LIMIT})"
        ))),
        Some(n) => Ok(usize::try_from(n).unwrap_or(MAX_LIMIT).min(MAX_LIMIT)),
    }
}

#[cfg(test)]
mod tests {
    use hostvds_com_api::AccessLevel;
    use serde_json::json;

    use super::*;
    use crate::ServerOptions;

    fn registry(max_access: AccessLevel, toolsets: Option<&[&str]>) -> ToolRegistry {
        ToolRegistry::new(&ServerOptions {
            max_access,
            toolsets: toolsets.map(|t| t.iter().map(|s| s.to_string()).collect()),
            ..ServerOptions::default()
        })
        .unwrap()
    }

    fn run(value: Value, registry: &ToolRegistry) -> Result<Value, ToolError> {
        let Value::Object(args) = value else {
            panic!("не объект")
        };
        search(&args, registry).map(|text| serde_json::from_str(&text).unwrap())
    }

    fn names(result: &Value) -> Vec<&str> {
        result["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["tool_name"].as_str().unwrap())
            .collect()
    }

    fn ranked(query: &str) -> Vec<&'static str> {
        rank(query, None)
            .into_iter()
            .map(|(op, _)| op.tool_name)
            .collect()
    }

    #[test]
    fn tokenize_splits_dedupes_and_adds_variants() {
        let tokens = tokenize("Volumes  server-Server СЕРВЕРА диски");
        let first: Vec<&str> = tokens.iter().map(|v| v[0].as_str()).collect();
        assert_eq!(first, ["volumes", "server", "сервера", "диски"]);
        assert!(tokens[0].contains(&"volume".to_owned()));
        assert!(tokens[2].contains(&"server".to_owned()));
        assert!(tokens[3].contains(&"volume".to_owned()));
        assert!(tokenize("  ").is_empty());
    }

    #[test]
    fn word_starts_weigh_more() {
        assert_eq!(field_score("get_server", "server", 3), 6);
        assert_eq!(
            field_score("/compute/v2.1/servers/{server_id}", "server", 3),
            6
        );
        assert_eq!(field_score("list_floating_ips", "ip", 3), 6);
        assert_eq!(field_score("get_flavor", "lavor", 3), 3);
        assert_eq!(field_score("get_volume", "server", 3), 0);
    }

    #[test]
    fn russian_queries_find_operations() {
        for (query, expected) in [
            ("перезагрузить сервер", "reboot_server"),
            ("список серверов", "list_servers"),
            ("удалить диск", "delete_volume"),
            ("снапшоты", "list_snapshots"),
            ("плавающий адрес", "list_floating_ips"),
            ("консоль", "get_server_console"),
            ("ssh ключ", "create_keypair"),
        ] {
            let hits = ranked(query);
            let top: Vec<&str> = hits.iter().take(5).copied().collect();
            assert!(top.contains(&expected), "{query}: {expected} нет в {top:?}");
        }
    }

    #[test]
    fn ranking_prefers_exact_and_legacy_names() {
        let hits = rank("reboot_server", None);
        assert_eq!(hits[0].0.tool_name, "reboot_server");
        assert!(hits[0].1 >= EXACT_BONUS);
        let hits = rank("servers-reboot", None);
        assert_eq!(hits[0].0.tool_name, "reboot_server");
        assert!(ranked("/network/v2.0/ports")[..2].contains(&"list_ports"));
        assert!(rank("zzzqqq", None).is_empty());
    }

    #[test]
    fn results_show_registration_and_what_enables_it() {
        let read = registry(AccessLevel::Read, None);
        let result = run(json!({"query": "server", "limit": 50}), &read).unwrap();
        let entries = result["results"].as_array().unwrap();
        let reboot = entries
            .iter()
            .find(|r| r["tool_name"] == "reboot_server")
            .unwrap();
        assert_eq!(reboot["method"], "POST");
        assert_eq!(reboot["path"], "/compute/v2.1/servers/{server_id}/action");
        assert_eq!(reboot["access"], "write");
        assert_eq!(reboot["registered"], false);
        assert_eq!(
            reboot["enable_with"],
            "`write` access for the server's profile (`hostvds-com-mcp ui`)"
        );
        assert!(
            reboot["required_params"]
                .as_array()
                .unwrap()
                .contains(&json!("server_id"))
        );
        let delete = entries
            .iter()
            .find(|r| r["tool_name"] == "delete_server")
            .unwrap();
        assert_eq!(delete["confirm"], true);
        let list = entries
            .iter()
            .find(|r| r["tool_name"] == "list_servers")
            .unwrap();
        assert_eq!(list["registered"], true);
        assert!(list.get("enable_with").is_none());

        // Набор выключен: набор и подсказка про `api_request`.
        let volumes = registry(AccessLevel::Read, Some(&["volumes"]));
        let result = run(json!({"tool_name": "list_servers"}), &volumes).unwrap();
        assert_eq!(
            result["enable_with"],
            "toolset `servers` for the server's profile (`hostvds-com-mcp ui`)"
        );
        assert!(result["note"].as_str().unwrap().contains("api_request"));
        let result = run(json!({"tool_name": "delete_server"}), &volumes).unwrap();
        assert_eq!(
            result["enable_with"],
            "`destructive` access and toolset `servers` for the server's profile \
             (`hostvds-com-mcp ui`)"
        );
    }

    #[test]
    fn dynamic_mode_suggests_enable_toolset() {
        let dynamic = ToolRegistry::new(&ServerOptions {
            max_access: AccessLevel::Read,
            dynamic_toolsets: true,
            ..ServerOptions::default()
        })
        .unwrap();
        let result = run(json!({"tool_name": "list_volumes"}), &dynamic).unwrap();
        assert_eq!(result["registered"], false);
        assert_eq!(
            result["enable_with"],
            r#"enable_toolset {"toolset": "volumes"}"#
        );
        let result = run(json!({"tool_name": "create_volume"}), &dynamic).unwrap();
        assert_eq!(
            result["enable_with"],
            "`write` access for the server's profile (`hostvds-com-mcp ui`)"
        );
    }

    #[test]
    fn limits_and_toolset_filter() {
        let read = registry(AccessLevel::Read, None);
        let result = run(json!({"query": "list", "limit": 2}), &read).unwrap();
        assert_eq!(result["returned"], 2);
        assert!(result["note"].is_string());
        for bad in [json!(0), json!(-1), json!(1.5), json!("x"), json!(true)] {
            let err = run(json!({"query": "list", "limit": bad}), &read).unwrap_err();
            assert!(err.message().contains("`limit`"), "{err}");
        }
        let result = run(json!({"toolset": "volumes", "limit": 100}), &read).unwrap();
        let listed = names(&result);
        assert!(!listed.is_empty());
        assert!(listed.windows(2).all(|w| w[0] <= w[1]));
        assert!(
            result["results"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["toolset"] == "volumes")
        );
        let err = run(json!({"toolset": "Диски"}), &read).unwrap_err();
        assert!(err.message().contains("unknown toolset `Диски`"), "{err}");
        let result = run(json!({"query": "zzzqqq"}), &read).unwrap();
        assert_eq!(result["total_matches"], 0);
    }

    #[test]
    fn tool_name_returns_full_schema() {
        let read = registry(AccessLevel::Read, None);
        let result = run(json!({"tool_name": "servers-create"}), &read).unwrap();
        assert_eq!(result["tool_name"], "create_server");
        assert_eq!(result["legacy_name"], "servers-create");
        assert_eq!(result["registered"], false);
        assert_eq!(result["input_schema"]["type"], "object");
        assert!(result["input_schema"]["properties"]["jq"].is_object());
        let keypair = run(json!({"tool_name": "create_keypair"}), &read).unwrap();
        assert!(keypair["input_schema"]["properties"]["private_key_save_to"].is_object());

        let err = run(json!({"tool_name": "get_serve"}), &read).unwrap_err();
        assert!(
            err.message().contains("unknown operation `get_serve`"),
            "{err}"
        );
    }

    #[test]
    fn argument_errors() {
        let read = registry(AccessLevel::Read, None);
        for (input, expected) in [
            (json!({}), "pass `query`"),
            (
                json!({"query": "x", "tool_name": "get_server"}),
                "mutually exclusive",
            ),
            (json!({"query": 1}), "must be a string"),
            (json!({"q": "x"}), "unknown argument(s) `q`"),
        ] {
            let err = run(input.clone(), &read).unwrap_err();
            assert!(err.message().contains(expected), "{input}: {err}");
        }
        let tool = api_search_tool();
        assert_eq!(
            tool.annotations.as_ref().unwrap().read_only_hint,
            Some(true)
        );
    }
}
