//! Сборка операций из снимка спецификации облака hostvds.com.
//!
//! Результат — `$OUT_DIR/operations.rs` со статическими таблицами `OPERATIONS` (по одной
//! записи на операцию дополнения, кроме `internal`, отсортированы по имени инструмента),
//! `TOOLSETS` и `APIS`, которые подключает `src/spec.rs`. Схема аргументов инструмента
//! тоже строится здесь.
//!
//! Ошибки снимка ловятся здесь, до запуска сервера: некорректный JSON или
//! операция дополнения, ссылающаяся на функцию, которой нет в каталоге, или
//! на набор инструментов, которого нет в дополнении, ломают сборку.

use std::{env, fs, path::PathBuf};

const CATALOG_PATH: &str = "spec/catalog.json";
const OVERLAY_PATH: &str = "spec/overlay.json";

/// Имена встроенных инструментов сервера и служебных аргументов: операция не может их занять.
const RESERVED_TOOLS: &[&str] = &[
    "api_request",
    "api_search",
    "list_toolsets",
    "enable_toolset",
    "disable_toolset",
];

/// Имена аргументов, которые добавляет сервер: параметр операции не может их занять.
const RESERVED_ARGS: &[&str] = &["confirm", "jq", "save_to"];

fn main() {
    println!("cargo:rerun-if-changed={CATALOG_PATH}");
    println!("cargo:rerun-if-changed={OVERLAY_PATH}");
    println!("cargo:rerun-if-changed=build.rs");

    let catalog_raw = read(CATALOG_PATH);
    let overlay_raw = read(OVERLAY_PATH);

    let catalog = parse(&catalog_raw, CATALOG_PATH);
    let overlay = parse(&overlay_raw, OVERLAY_PATH);

    validate_catalog(&catalog);
    validate_overlay(&overlay, &catalog);

    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR не задан")).join("operations.rs");
    fs::write(&out, operations_rs(&catalog, &overlay))
        .expect("не удалось записать сгенерированные операции");
}

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("не удалось прочитать {path}: {error}"))
}

fn parse(raw: &str, path: &str) -> serde_json::Value {
    serde_json::from_str(raw).unwrap_or_else(|error| panic!("{path}: некорректный JSON: {error}"))
}

fn as_array<'a>(
    value: &'a serde_json::Value,
    path: &str,
    field: &str,
) -> &'a Vec<serde_json::Value> {
    value
        .get(field)
        .and_then(|value| value.as_array())
        .unwrap_or_else(|| panic!("{path}: нет массива {field}"))
}

fn str_field<'a>(value: &'a serde_json::Value, path: &str, field: &str) -> &'a str {
    value
        .get(field)
        .and_then(|value| value.as_str())
        .unwrap_or_else(|| panic!("{path}: нет строкового поля {field}"))
}

/// Проверка каталога: адреса сущностей, функции с уникальными именами, API, метод,
/// путь и параметры с допустимыми локациями.
fn validate_catalog(catalog: &serde_json::Value) {
    let apis = catalog
        .get("apis")
        .and_then(|value| value.as_object())
        .unwrap_or_else(|| panic!("{CATALOG_PATH}: нет объекта apis с базовыми адресами"));
    if apis.is_empty() {
        panic!("{CATALOG_PATH}: объект apis пуст");
    }
    for (key, base) in apis {
        if !matches!(
            key.as_str(),
            "identity" | "compute" | "volume" | "network" | "image" | "metric"
        ) {
            panic!("{CATALOG_PATH}: apis.{key}: неизвестная служба");
        }
        if !base.is_string() || base.as_str().unwrap().trim().is_empty() {
            panic!("{CATALOG_PATH}: apis.{key}: пустой или нестроковый адрес");
        }
    }

    let funcs = as_array(catalog, CATALOG_PATH, "funcs");
    let mut names = Vec::new();
    for func in funcs {
        let name = str_field(func, CATALOG_PATH, "name");
        if name.trim().is_empty() {
            panic!("{CATALOG_PATH}: функция без имени");
        }
        if names.contains(&name) {
            panic!("{CATALOG_PATH}: функция {name} встречается в каталоге дважды");
        }
        names.push(name);

        let api = str_field(func, CATALOG_PATH, "api");
        if !apis.contains_key(api) {
            panic!("{CATALOG_PATH}: функция {name}: api {api} не описан в apis");
        }

        let method = str_field(func, CATALOG_PATH, "method");
        if !matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
            panic!("{CATALOG_PATH}: функция {name}: метод {method} вне GET|POST|PUT|PATCH|DELETE");
        }

        let path = str_field(func, CATALOG_PATH, "path");
        if !path.starts_with('/') {
            panic!("{CATALOG_PATH}: функция {name}: путь {path} не начинается с /");
        }
        // Подстановки пути должны совпадать с параметрами location=path.
        let placeholders: Vec<&str> = path.split(['{', '}']).skip(1).step_by(2).collect();
        for placeholder in placeholders {
            if !func
                .get("params")
                .and_then(|params| params.as_array())
                .is_some_and(|params| {
                    params.iter().any(|param| {
                        param.get("name").and_then(|n| n.as_str()) == Some(placeholder)
                            && param.get("location").and_then(|l| l.as_str()) == Some("path")
                    })
                })
            {
                panic!(
                    "{CATALOG_PATH}: функция {name}: подстановка {{{placeholder}}} без параметра location=path"
                );
            }
        }

        let params = as_array(func, CATALOG_PATH, "params");
        for param in params {
            let param_name = str_field(param, CATALOG_PATH, "name");
            if RESERVED_ARGS.contains(&param_name) {
                panic!("{CATALOG_PATH}: параметр {name}.{param_name}: имя занято сервером");
            }
            let location = str_field(param, CATALOG_PATH, "location");
            if !matches!(location, "query" | "path" | "body") {
                panic!(
                    "{CATALOG_PATH}: параметр {name}.{param_name}: location {location} вне query|path|body"
                );
            }
            if !param
                .get("required")
                .is_some_and(|value| value.is_boolean())
            {
                panic!("{CATALOG_PATH}: параметр {name}.{param_name}: нет булева required");
            }
            // Тип значения тела, если задан, — строка, целое число или логическое.
            if let Some(kind) = param.get("type")
                && !matches!(
                    kind.as_str(),
                    Some("string") | Some("integer") | Some("boolean")
                )
            {
                panic!(
                    "{CATALOG_PATH}: параметр {name}.{param_name}: type вне string|integer|boolean"
                );
            }
        }

        // Лист-строки шаблона тела должны быть именами параметров location=body.
        if let Some(template) = func.get("body_template") {
            let body_params: Vec<&str> = params
                .iter()
                .filter(|param| param.get("location").and_then(|l| l.as_str()) == Some("body"))
                .filter_map(|param| param.get("name").and_then(|n| n.as_str()))
                .collect();
            validate_template(template, name, &body_params);
        }
    }
}

/// Рекурсивная проверка шаблона тела: лист-строка — имя параметра тела,
/// узел `{"const": значение}` — константа, остальные значения (null, числа,
/// объекты) копируются как есть.
fn validate_template(template: &serde_json::Value, name: &str, body_params: &[&str]) {
    match template {
        serde_json::Value::String(leaf) => {
            if !body_params.contains(&leaf.as_str()) {
                panic!(
                    "{CATALOG_PATH}: функция {name}: лист шаблона тела `{leaf}` не является параметром location=body"
                );
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                validate_template(item, name, body_params);
            }
        }
        serde_json::Value::Object(map) => {
            // Константа: {"const": значение} копируется в тело как есть.
            if map.len() == 1 && map.contains_key("const") {
                return;
            }
            for (_key, value) in map {
                validate_template(value, name, body_params);
            }
        }
        _ => {}
    }
}

/// Проверка дополнения: наборы инструментов с уникальными slug и операции,
/// каждая из которых ссылается на функцию каталога и набор из дополнения.
fn validate_overlay(overlay: &serde_json::Value, catalog: &serde_json::Value) {
    let toolsets = as_array(overlay, OVERLAY_PATH, "toolsets");
    let mut slugs = Vec::new();
    for toolset in toolsets {
        let slug = str_field(toolset, OVERLAY_PATH, "slug");
        if slug.trim().is_empty() {
            panic!("{OVERLAY_PATH}: набор без slug");
        }
        if slugs.contains(&slug) {
            panic!("{OVERLAY_PATH}: набор {slug} встречается в дополнении дважды");
        }
        slugs.push(slug);
    }

    let func_names: Vec<&str> = as_array(catalog, CATALOG_PATH, "funcs")
        .iter()
        .map(|func| str_field(func, CATALOG_PATH, "name"))
        .collect();

    let operations = as_array(overlay, OVERLAY_PATH, "operations");
    let mut tools: Vec<&str> = Vec::new();
    for operation in operations {
        let func = str_field(operation, OVERLAY_PATH, "func");
        if !func_names.contains(&func) {
            panic!("{OVERLAY_PATH}: операция {func}: функции нет в каталоге");
        }

        let access = str_field(operation, OVERLAY_PATH, "access");
        if !matches!(access, "read" | "write" | "destructive" | "internal") {
            panic!(
                "{OVERLAY_PATH}: операция {func}: access {access} вне read|write|destructive|internal"
            );
        }

        let toolset = operation
            .get("toolset")
            .unwrap_or_else(|| panic!("{OVERLAY_PATH}: операция {func}: нет поля toolset"));
        match toolset {
            serde_json::Value::Null => {}
            serde_json::Value::String(slug) => {
                if !slugs.contains(&slug.as_str()) {
                    panic!("{OVERLAY_PATH}: операция {func}: набора {slug} нет в дополнении");
                }
            }
            other => panic!(
                "{OVERLAY_PATH}: операция {func}: toolset должен быть строкой или null, получено {other}"
            ),
        }

        if access != "internal" {
            let tool = str_field(operation, OVERLAY_PATH, "tool");
            let snake = !tool.is_empty()
                && tool
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                && !tool.starts_with('_');
            if !snake {
                panic!("{OVERLAY_PATH}: операция {func}: имя инструмента {tool} не snake_case");
            }
            if RESERVED_TOOLS.contains(&tool) {
                panic!(
                    "{OVERLAY_PATH}: операция {func}: имя {tool} занято встроенным инструментом"
                );
            }
            if tools.contains(&tool) {
                panic!("{OVERLAY_PATH}: инструмент {tool} встречается дважды");
            }
            tools.push(tool);
            if operation.get("toolset").is_none_or(|value| value.is_null()) {
                panic!("{OVERLAY_PATH}: операция {func}: нет набора инструментов");
            }
        }

        let summary = str_field(operation, OVERLAY_PATH, "summary");
        if summary.trim().is_empty() {
            panic!("{OVERLAY_PATH}: операция {func}: пустое summary");
        }

        if let Some(confirm) = operation.get("confirm")
            && !confirm.is_boolean()
        {
            panic!(
                "{OVERLAY_PATH}: операция {func}: confirm должен быть булевым, получено {confirm}"
            );
        }
    }
}

/// Строковый литерал Rust (`Debug` строки — корректный литерал).
fn lit(text: &str) -> String {
    format!("{text:?}")
}

fn kind_of(param: &serde_json::Value) -> &'static str {
    match param.get("type").and_then(|value| value.as_str()) {
        Some("integer") => "Integer",
        Some("boolean") => "Boolean",
        _ => "String",
    }
}

fn json_type(kind: &str) -> &'static str {
    match kind {
        "Integer" => "integer",
        "Boolean" => "boolean",
        _ => "string",
    }
}

fn variant(key: &str) -> String {
    let mut chars = key.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// Схема аргументов инструмента: параметры операции и `confirm` у необратимых.
fn input_schema(func: &serde_json::Value, confirm: bool) -> String {
    let mut properties = serde_json::Map::new();
    let mut required = Vec::new();
    for param in as_array(func, CATALOG_PATH, "params") {
        let name = str_field(param, CATALOG_PATH, "name");
        properties.insert(
            name.to_owned(),
            serde_json::json!({
                "type": json_type(kind_of(param)),
                "description": str_field(param, CATALOG_PATH, "description"),
            }),
        );
        if param.get("required").and_then(|value| value.as_bool()) == Some(true) {
            required.push(serde_json::Value::String(name.to_owned()));
        }
    }
    if confirm {
        properties.insert(
            "confirm".to_owned(),
            serde_json::json!({
                "type": "boolean",
                "description": "Set to true to confirm this irreversible operation. Without it \
                    nothing is executed.",
            }),
        );
        required.push(serde_json::Value::String("confirm".to_owned()));
    }
    let mut schema = serde_json::Map::new();
    schema.insert("type".to_owned(), serde_json::json!("object"));
    schema.insert(
        "properties".to_owned(),
        serde_json::Value::Object(properties),
    );
    if !required.is_empty() {
        schema.insert("required".to_owned(), serde_json::Value::Array(required));
    }
    schema.insert("additionalProperties".to_owned(), serde_json::json!(false));
    serde_json::Value::Object(schema).to_string()
}

/// Текст `$OUT_DIR/operations.rs`.
fn operations_rs(catalog: &serde_json::Value, overlay: &serde_json::Value) -> String {
    let funcs = as_array(catalog, CATALOG_PATH, "funcs");
    let mut entries: Vec<(String, String)> = Vec::new();
    for operation in as_array(overlay, OVERLAY_PATH, "operations") {
        let access = str_field(operation, OVERLAY_PATH, "access");
        if access == "internal" {
            continue;
        }
        let func_name = str_field(operation, OVERLAY_PATH, "func");
        let func = funcs
            .iter()
            .find(|func| str_field(func, CATALOG_PATH, "name") == func_name)
            .expect("функция проверена");
        let tool = str_field(operation, OVERLAY_PATH, "tool");
        let confirm = operation.get("confirm").and_then(|v| v.as_bool()) == Some(true);
        let mut params = String::new();
        for param in as_array(func, CATALOG_PATH, "params") {
            let location = variant(str_field(param, CATALOG_PATH, "location"));
            let required = param.get("required").and_then(|v| v.as_bool()) == Some(true);
            params.push_str(&format!(
                "ParamDef {{ name: {}, location: ParamLocation::{location}, required: {required}, kind: ParamKind::{}, description: {} }}, ",
                lit(str_field(param, CATALOG_PATH, "name")),
                kind_of(param),
                lit(str_field(param, CATALOG_PATH, "description")),
            ));
        }
        let body_template = match func.get("body_template") {
            Some(template) => format!("Some({})", lit(&template.to_string())),
            None => "None".to_owned(),
        };
        let method = variant(&str_field(func, CATALOG_PATH, "method").to_ascii_lowercase());
        let entry = format!(
            "    OperationDef {{ tool_name: {tool}, func: {func}, legacy_name: {legacy}, toolset: {toolset}, \
             summary: {summary}, description: {description}, api: Api::{api}, method: HttpMethod::{method}, \
             path: {path}, access: AccessLevel::{access}, confirm: {confirm}, params: &[{params}], \
             body_template: {body_template}, input_schema: {schema} }},\n",
            tool = lit(tool),
            func = lit(func_name),
            legacy = lit(&func_name.replace('.', "-")),
            toolset = lit(str_field(operation, OVERLAY_PATH, "toolset")),
            summary = lit(str_field(operation, OVERLAY_PATH, "summary")),
            description = lit(str_field(func, CATALOG_PATH, "description")),
            api = variant(str_field(func, CATALOG_PATH, "api")),
            path = lit(str_field(func, CATALOG_PATH, "path")),
            access = variant(access),
            schema = lit(&input_schema(func, confirm)),
        );
        entries.push((tool.to_owned(), entry));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = String::from("/// Операции снимка, отсортированные по имени инструмента.\n");
    out.push_str("pub static OPERATIONS: &[OperationDef] = &[\n");
    for (_, entry) in &entries {
        out.push_str(entry);
    }
    out.push_str("];\n\n/// Наборы инструментов в порядке дополнения.\n");
    out.push_str("pub static TOOLSETS: &[ToolsetDef] = &[\n");
    for toolset in as_array(overlay, OVERLAY_PATH, "toolsets") {
        out.push_str(&format!(
            "    ToolsetDef {{ slug: {}, description: {} }},\n",
            lit(str_field(toolset, OVERLAY_PATH, "slug")),
            lit(str_field(toolset, OVERLAY_PATH, "description")),
        ));
    }
    out.push_str("];\n\n/// Базовые адреса служб из снимка.\n");
    out.push_str("pub static APIS: &[(Api, &str)] = &[\n");
    let apis = catalog
        .get("apis")
        .and_then(|value| value.as_object())
        .expect("apis проверены");
    for (key, url) in apis {
        out.push_str(&format!(
            "    (Api::{}, {}),\n",
            variant(key),
            lit(url.as_str().expect("адрес проверен"))
        ));
    }
    out.push_str("];\n");
    out
}
