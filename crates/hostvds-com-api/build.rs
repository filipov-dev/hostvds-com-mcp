//! Сборка операций из снимка спецификации кабинета hostvds.com.
//!
//! Результат — `$OUT_DIR/operations.rs` с сырыми строками снимка
//! (`CATALOG_JSON`, `OVERLAY_JSON`), которые подключает модуль `generated`
//! в `src/lib.rs` и превращает в операции MCP-инструментов.
//!
//! Ошибки снимка ловятся здесь, до запуска сервера: некорректный JSON или
//! операция дополнения, ссылающаяся на функцию, которой нет в каталоге, или
//! на набор инструментов, которого нет в дополнении, ломают сборку.

use std::{env, fs, path::PathBuf};

const CATALOG_PATH: &str = "spec/catalog.json";
const OVERLAY_PATH: &str = "spec/overlay.json";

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
    fs::write(&out, operations_rs(&catalog_raw, &overlay_raw))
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
        if !matches!(method, "GET" | "POST" | "PUT" | "DELETE") {
            panic!("{CATALOG_PATH}: функция {name}: метод {method} вне GET|POST|PUT|DELETE");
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
            if let Some(kind) = param.get("type") {
                if !matches!(
                    kind.as_str(),
                    Some("string") | Some("integer") | Some("boolean")
                ) {
                    panic!(
                        "{CATALOG_PATH}: параметр {name}.{param_name}: type вне string|integer|boolean"
                    );
                }
                if location != "body" {
                    panic!(
                        "{CATALOG_PATH}: параметр {name}.{param_name}: type задан вне location=body"
                    );
                }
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

/// Текст `$OUT_DIR/operations.rs`: сырые строки снимка в raw-строках Rust.
fn operations_rs(catalog_raw: &str, overlay_raw: &str) -> String {
    for (name, raw) in [("CATALOG_JSON", catalog_raw), ("OVERLAY_JSON", overlay_raw)] {
        // Завершающая последовательность raw-строки не может встретиться в снимке
        // с отступами; проверяем явно, чтобы сборка не прошла мимо искажённых данных.
        if raw.contains("\"##") {
            panic!("{name}: снимок содержит последовательность, недопустимую в raw-строке Rust");
        }
    }
    format!(
        "pub const CATALOG_JSON: &str = r##\"{catalog_raw}\"##;\n\npub const OVERLAY_JSON: &str = r##\"{overlay_raw}\"##;\n"
    )
}
