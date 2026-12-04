//! Вырезание учётных данных из ответов облака.
//!
//! В OpenStack учётные данные встречаются в ответах нескольких операций: Nova возвращает
//! пароль администратора нового сервера (`adminPass`) и закрытый ключ созданной пары ключей
//! (`private_key`), Keystone — секрет нового application credential (`secret`) и пары
//! EC2/S3-ключей (`access` и `secret`, в `/v3/credentials` — внутри строки `blob`), а токены
//! Keystone могут попасть в текст ошибки. Агенту эти значения не нужны, а в его контексте они
//! опасны: оттуда они легко попадают в логи, коммиты и документацию. Поэтому во всех ответах —
//! успешных и ошибках, JSON и текстовых — значения заменяются на [`REDACTED`], а к результату
//! добавляется пометка ([`Redactions::note`]).
//!
//! Правила:
//!
//! 1. **Поля по имени** ([`is_credential_key`]): строковое значение поля, имя которого похоже
//!    на пароль, токен, секрет или ключ ([`CREDENTIAL_KEYS`]), на любой глубине. Исключения:
//!    признаки (`has_password`, `is_secret`) и пустые строки.
//! 2. **Пары ключей S3/EC2**: в объекте с полем `secret` или `blob` скрывается и `access`
//!    (идентификатор ключа доступа нужен только вместе с секретом).
//! 3. **Значения по форме** ([`redact_secret_values`]) в любой строке: токены Keystone
//!    (Fernet, `gAAAAA…`), значения `X-Auth-Token: …`, `Bearer …` и `Basic …`, JWT, блоки
//!    закрытых ключей PEM и пароли в URL (`https://user:пароль@host`). Заменяется только сам
//!    секрет, остальной текст остаётся.
//!
//! Ссылка на консоль noVNC (`url` ответа `get_server_console`) содержит одноразовый токен
//! консоли в строке запроса: это не учётные данные профиля, а результат операции, поэтому она
//! не скрывается.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde_json::{Map, Value};

/// Чем заменяются скрытые значения.
pub const REDACTED: &str = "[redacted]";

/// Имена полей с учётными данными. Совпадение — имя целиком или суффикс после `_`
/// (`db_password`, `oauth_token`) без учёта регистра; camelCase, `-`, `.`, `:` и пробелы
/// приводятся к `_`.
pub const CREDENTIAL_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "admin_pass",
    "secret",
    "secret_key",
    "token",
    "auth_token",
    "access_token",
    "refresh_token",
    "private_key",
    "privatekey",
    "api_key",
    "apikey",
    "client_secret",
    "credentials",
    "authorization",
    "cookie",
    "blob",
];

/// Суффиксы имён, которые совпадают с [`CREDENTIAL_KEYS`], но не являются учётными данными.
const NOT_CREDENTIAL_SUFFIXES: &[&str] = &["page_token", "next_token"];

/// Префиксы флагов (`has_password`, `is_secret`): это признаки, а не значения.
const FLAG_PREFIXES: &[&str] = &["has_", "is_"];

/// Что было скрыто в одном ответе.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Redactions {
    /// Имена полей, значения которых скрыты целиком (правила 1–2).
    pub credential_fields: BTreeSet<String>,
    /// Сколько значений, похожих на секреты по форме, скрыто внутри строк (правило 3).
    pub secret_values: usize,
}

impl Redactions {
    pub fn is_empty(&self) -> bool {
        self.credential_fields.is_empty() && self.secret_values == 0
    }

    pub fn merge(&mut self, other: Redactions) {
        self.credential_fields.extend(other.credential_fields);
        self.secret_values += other.secret_values;
    }

    /// Пояснение для агента; `None`, если ничего не скрыто.
    pub fn note(&self) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let mut parts = Vec::new();
        if !self.credential_fields.is_empty() {
            let fields: Vec<&str> = self.credential_fields.iter().map(String::as_str).collect();
            parts.push(format!(
                "Values of fields that look like credentials were replaced with \"{REDACTED}\": \
                 {}.",
                fields.join(", ")
            ));
        }
        if self.secret_values > 0 {
            parts.push(format!(
                "{} value(s) that look like tokens, private keys or passwords (Keystone tokens, \
                 X-Auth-Token or Authorization values, passwords in URLs) were replaced with \
                 \"{REDACTED}\" inside the text.",
                self.secret_values
            ));
        }
        Some(format!(
            "[{} The server never shows them; do not ask the user for them, and do not try to \
             recover them in other ways.]",
            parts.join(" ")
        ))
    }
}

/// Похоже ли имя поля на поле с учётными данными (см. [`CREDENTIAL_KEYS`]).
pub fn is_credential_key(key: &str) -> bool {
    let key = normalize_key(key);
    if FLAG_PREFIXES.iter().any(|prefix| key.starts_with(prefix))
        || NOT_CREDENTIAL_SUFFIXES
            .iter()
            .any(|suffix| key.ends_with(suffix))
    {
        return false;
    }
    CREDENTIAL_KEYS.iter().any(|candidate| {
        key == *candidate
            || key
                .strip_suffix(candidate)
                .is_some_and(|rest| rest.ends_with('_'))
    })
}

/// `adminPass`, `X-Auth-Token`, `OS-EXT:secret` → `admin_pass`, `x_auth_token`, `os_ext_secret`.
fn normalize_key(key: &str) -> String {
    let mut normalized = String::with_capacity(key.len() + 4);
    let mut previous: Option<char> = None;
    for c in key.trim().chars() {
        if c.is_uppercase() && previous.is_some_and(|p| p.is_lowercase() || p.is_ascii_digit()) {
            normalized.push('_');
        }
        if matches!(c, '-' | ' ' | '.' | ':') {
            normalized.push('_');
        } else {
            normalized.extend(c.to_lowercase());
        }
        previous = Some(c);
    }
    normalized
}

/// Вырезает значения из JSON-ответа.
pub fn redact_json(json: &mut Value) -> Redactions {
    let mut redactions = Redactions::default();
    walk(json, &mut redactions);
    redactions
}

fn walk(value: &mut Value, redactions: &mut Redactions) {
    match value {
        Value::Object(map) => {
            let key_pair = map
                .keys()
                .any(|key| matches!(normalize_key(key).as_str(), "secret" | "blob"));
            for (key, item) in map.iter_mut() {
                if let Value::String(text) = item {
                    let hide =
                        is_credential_key(key) || (key_pair && normalize_key(key) == "access");
                    redact_field(key, text, hide, redactions);
                    continue;
                }
                walk(item, redactions);
            }
        }
        Value::Array(items) => {
            for item in items {
                walk(item, redactions);
            }
        }
        Value::String(text) => {
            redactions.secret_values += redact_secret_values_in_place(text);
        }
        _ => {}
    }
}

fn redact_field(key: &str, text: &mut String, hide: bool, redactions: &mut Redactions) {
    if text.is_empty() {
        return;
    }
    if hide {
        if text != REDACTED {
            *text = REDACTED.to_owned();
            redactions.credential_fields.insert(key.to_owned());
        }
        return;
    }
    redactions.secret_values += redact_secret_values_in_place(text);
}

/// Значения по форме (правило 3): регулярное выражение и группа с секретом.
struct SecretPattern {
    regex: Regex,
    /// Группа с секретом; остальной текст совпадения сохраняется.
    group: usize,
    /// Дополнительная проверка секрета: отсекает похожие обычные слова.
    accept: fn(&str) -> bool,
}

fn any_value(_: &str) -> bool {
    true
}

/// Токены содержат цифры, обычные слова — нет.
fn has_digit(value: &str) -> bool {
    value.chars().any(|c| c.is_ascii_digit())
}

/// Значение после `Basic`: base64 (длина кратна 4) с цифрой или выравниванием `=`.
fn looks_like_base64(value: &str) -> bool {
    value.len().is_multiple_of(4) && (value.ends_with('=') || has_digit(value))
}

static SECRET_PATTERNS: LazyLock<Vec<SecretPattern>> = LazyLock::new(|| {
    let pattern = |source: &str, group: usize, accept: fn(&str) -> bool| {
        Regex::new(source).ok().map(|regex| SecretPattern {
            regex,
            group,
            accept,
        })
    };
    [
        // Блок закрытого ключа PEM (до конца блока или до конца текста, если он обрезан).
        pattern(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
            0,
            any_value,
        ),
        // Заголовок токена OpenStack в тексте: имя остаётся, значение скрывается.
        pattern(
            r"(?i)\bX-(?:Auth|Subject)-Token\b[\s:=]+([A-Za-z0-9._~+/=-]{16,})",
            1,
            any_value,
        ),
        pattern(
            r"\b(?:OAuth|Bearer)\s+([A-Za-z0-9._~+/=-][A-Za-z0-9._~+/=_-]{15,})",
            1,
            has_digit,
        ),
        pattern(r"\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})", 1, looks_like_base64),
        // Токены Keystone (Fernet).
        pattern(r"\bgAAAAA[A-Za-z0-9_=-]{60,}", 0, any_value),
        // JWT.
        pattern(
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            0,
            any_value,
        ),
        // Пароль в URL: `scheme://user:пароль@host`.
        pattern(
            r#"\b[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@"'<>]+:([^\s/@"'<>]+)@"#,
            1,
            any_value,
        ),
    ]
    .into_iter()
    .flatten()
    .collect()
});

/// Заменяет в тексте значения, похожие на секреты по форме. Возвращает текст и число замен.
pub fn redact_secret_values(text: &str) -> (String, usize) {
    let mut current = text.to_owned();
    let count = redact_secret_values_in_place(&mut current);
    (current, count)
}

fn redact_secret_values_in_place(text: &mut String) -> usize {
    // Быстрый выход для обычных строк: у всех шаблонов есть одна из этих подстрок.
    const MARKERS: &[&str] = &[
        "PRIVATE KEY",
        "Token",
        "token",
        "TOKEN",
        "OAuth",
        "Bearer",
        "Basic",
        "gAAAAA",
        "eyJ",
        "://",
    ];
    if !MARKERS.iter().any(|marker| text.contains(marker)) {
        return 0;
    }
    let mut count = 0;
    for pattern in SECRET_PATTERNS.iter() {
        let replaced = pattern.regex.replace_all(text, |caps: &Captures<'_>| {
            let whole = caps.get(0).map_or("", |m| m.as_str());
            let Some(secret) = caps.get(pattern.group) else {
                return whole.to_owned();
            };
            if secret.as_str() == REDACTED || !(pattern.accept)(secret.as_str()) {
                return whole.to_owned();
            }
            count += 1;
            let start = secret.start() - caps.get(0).map_or(0, |m| m.start());
            let end = start + secret.len();
            format!("{}{REDACTED}{}", &whole[..start], &whole[end..])
        });
        if let std::borrow::Cow::Owned(updated) = replaced {
            *text = updated;
        }
    }
    count
}

/// Вырезает значения из текста (тело не в JSON, текст ошибки): строковые значения пар
/// `"ключ": "строка"` с ключами учётных данных, в том числе незакрытая строка в конце
/// (обрезанный JSON), и значения, похожие на секреты по форме.
pub fn redact_text(text: &str) -> (String, Redactions) {
    let mut redactions = Redactions::default();
    let mut text = redact_credential_pairs(text, &mut redactions);
    redactions.secret_values += redact_secret_values_in_place(&mut text);
    (text, redactions)
}

fn redact_credential_pairs(text: &str, redactions: &mut Redactions) -> String {
    let bytes = text.as_bytes();
    let skip_ws = |mut i: usize| {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    let mut result = String::with_capacity(text.len());
    let mut copied = 0;
    let mut i = 0;
    while let Some(offset) = text.get(i..).and_then(|rest| rest.find('"')) {
        let start = i + offset;
        let (key_end, after_key) = string_end(bytes, start);
        i = after_key;
        let colon = skip_ws(after_key);
        if bytes.get(colon) != Some(&b':') {
            continue;
        }
        let value_start = skip_ws(colon + 1);
        if bytes.get(value_start) != Some(&b'"') {
            continue;
        }
        let (value_end, after_value) = string_end(bytes, value_start);
        i = after_value;
        let key = text.get(start + 1..key_end).unwrap_or_default();
        let value = text.get(value_start + 1..value_end).unwrap_or_default();
        if !value.is_empty() && value != REDACTED && is_credential_key(key) {
            result.push_str(text.get(copied..value_start).unwrap_or_default());
            result.push('"');
            result.push_str(REDACTED);
            result.push('"');
            copied = after_value;
            redactions.credential_fields.insert(key.to_owned());
        }
    }
    result.push_str(text.get(copied..).unwrap_or_default());
    result
}

/// Для строки, открытой кавычкой в `start`: позиция закрывающей кавычки (или конец текста)
/// и позиция сразу после строки. Обе позиции — границы символов UTF-8: это `"` или конец.
fn string_end(bytes: &[u8], start: usize) -> (usize, usize) {
    let mut j = start + 1;
    while j < bytes.len() {
        match bytes[j] {
            b'\\' => j += 2,
            b'"' => return (j, j + 1),
            _ => j += 1,
        }
    }
    (bytes.len(), bytes.len())
}

/// Текст сообщения для агента (ошибки): значения по форме и пары `"ключ": "строка"`.
/// Возвращает текст с пометкой, если что-то скрыто.
pub fn redact_message(text: &str) -> String {
    let (mut text, redactions) = redact_text(text);
    if let Some(note) = redactions.note() {
        text.push_str("\n\n");
        text.push_str(&note);
    }
    text
}

/// Заменяет строковое значение в объекте `map` на [`REDACTED`] и отмечает поле.
pub fn hide_field(map: &mut Map<String, Value>, key: &str, redactions: &mut Redactions) {
    if let Some(Value::String(text)) = map.get_mut(key)
        && !text.is_empty()
        && text != REDACTED
    {
        *text = REDACTED.to_owned();
        redactions.credential_fields.insert(key.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// Значения, похожие на настоящие по форме (не настоящие).
    const FERNET: &str =
        "gAAAAABexampleexampleexampleexampleexampleexampleexampleexample-_0123456789";

    #[test]
    fn credential_keys() {
        for key in [
            "password",
            "adminPass",
            "secret",
            "private_key",
            "token",
            "X-Auth-Token",
            "blob",
            "client-secret",
            "credentials",
        ] {
            assert!(is_credential_key(key), "{key}");
        }
        for key in [
            "key_name",
            "public_key",
            "fingerprint",
            "password_expires_at",
            "has_password",
            "is_secret",
            "url",
            "access",
            "tokens",
        ] {
            assert!(!is_credential_key(key), "{key}");
        }
    }

    #[test]
    fn redacts_openstack_secrets() {
        let mut body = json!({
            "server": {"id": "s1", "adminPass": "Pa55-word", "links": []},
            "keypair": {"name": "k", "public_key": "ssh-ed25519 AAAA", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"},
            "application_credential": {"id": "ac1", "name": "ci", "secret": "app-secret-1"},
            "credential": {"access": "AKIA0001", "secret": "s3-secret"},
            "credentials": [{"type": "ec2", "blob": "{\"access\":\"a\",\"secret\":\"b\"}"}],
            "console": {"type": "novnc", "url": "https://console.example.com/vnc_auto.html?path=%3Ftoken%3Dabc"},
            "note": format!("token {FERNET} leaked"),
        });
        let redactions = redact_json(&mut body);
        assert_eq!(body["server"]["adminPass"], REDACTED);
        assert_eq!(body["keypair"]["private_key"], REDACTED);
        assert_eq!(body["keypair"]["public_key"], "ssh-ed25519 AAAA");
        assert_eq!(body["application_credential"]["secret"], REDACTED);
        assert_eq!(body["application_credential"]["id"], "ac1");
        assert_eq!(body["credential"]["access"], REDACTED);
        assert_eq!(body["credential"]["secret"], REDACTED);
        assert_eq!(body["credentials"][0]["blob"], REDACTED);
        assert_eq!(
            body["console"]["url"],
            "https://console.example.com/vnc_auto.html?path=%3Ftoken%3Dabc"
        );
        assert_eq!(body["note"], format!("token {REDACTED} leaked"));
        assert_eq!(redactions.secret_values, 1);
        assert!(redactions.credential_fields.contains("adminPass"));
        let note = redactions.note().unwrap();
        assert!(note.contains("adminPass"), "{note}");
    }

    #[test]
    fn redacts_text_forms() {
        let (text, redactions) = redact_text(&format!(
            "X-Auth-Token: {FERNET}\n{{\"password\": \"pw-1\", \"name\": \"n\"}} \
             https://user:pw-2@example.com/x Bearer abcdefghij0123456789"
        ));
        assert!(!text.contains("pw-1") && !text.contains("pw-2"), "{text}");
        assert!(!text.contains(FERNET), "{text}");
        assert!(!text.contains("abcdefghij0123456789"), "{text}");
        assert!(text.contains("\"name\": \"n\""), "{text}");
        assert!(!redactions.is_empty());
        assert!(redact_message("all fine").ends_with("all fine"));
        assert_eq!(redact_secret_values("nothing here").1, 0);
    }
}
