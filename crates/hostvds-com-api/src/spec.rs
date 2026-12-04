//! Описание операций облака hostvds.com (OpenStack).
//!
//! Облако состоит из служб OpenStack за общим фронтом `os-api.hostvds.com`:
//! - `identity` — Keystone v3 (`/v3/...`): аутентификация, проект, application credentials;
//! - `compute` — Nova v2.1 (`/v2.1/...`): серверы, питание, переустановка, смена тарифа,
//!   консоль, rescue, SSH-ключи и флейворы;
//! - `volume` — Cinder v3 (`/v3/...`): тома и их снапшоты;
//! - `network` — Neutron v2.0 (`/v2.0/...`): сети, подсети, порты, роутеры, floating IP и
//!   группы безопасности;
//! - `image` — Glance v2 (`/v2/...`): образы, доступные проекту;
//! - `metric` — Gnocchi (`/v1/...`): метрики серверов.
//!
//! Таблицы [`operations`], [`toolsets`] и адреса служб [`base_url`] генерирует `build.rs` из
//! снимка `spec/catalog.json` (операции служб: метод, путь, параметры, шаблон тела) и
//! дополнения `spec/overlay.json` (имя инструмента, набор, уровень доступа, `confirm`,
//! описание). Типы этого модуля — контракт между генератором, клиентом облака и MCP-сервером.
//! Правила составления снимка — `spec/README.md`.

/// Служба OpenStack, выполняющая операцию.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Api {
    /// Keystone v3: аутентификация и проект.
    Identity,
    /// Nova v2.1: серверы и их питание.
    Compute,
    /// Cinder v3: тома и снапшоты.
    Volume,
    /// Neutron v2.0: сети и адресация.
    Network,
    /// Glance v2: образы.
    Image,
    /// Gnocchi: метрики серверов.
    Metric,
}

impl Api {
    /// Все службы.
    pub const ALL: [Api; 6] = [
        Self::Identity,
        Self::Compute,
        Self::Volume,
        Self::Network,
        Self::Image,
        Self::Metric,
    ];

    /// Ключ службы: в каталоге (`apis`) и первый сегмент пути `api_request`
    /// (`/compute/v2.1/servers`).
    pub fn base_key(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Compute => "compute",
            Self::Volume => "volume",
            Self::Network => "network",
            Self::Image => "image",
            Self::Metric => "metric",
        }
    }

    /// Служба по ключу [`Api::base_key`].
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|api| api.base_key() == key)
    }

    /// Тип службы в сервис-каталоге Keystone (поле `type` записи каталога).
    pub fn service_type(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Compute => "compute",
            Self::Volume => "volumev3",
            Self::Network => "network",
            Self::Image => "image",
            Self::Metric => "metric",
        }
    }
}

/// HTTP-метод операции.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl HttpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }

    /// Метод по имени (`GET`, `post`).
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_uppercase().as_str() {
            "GET" => Some(Self::Get),
            "POST" => Some(Self::Post),
            "PUT" => Some(Self::Put),
            "PATCH" => Some(Self::Patch),
            "DELETE" => Some(Self::Delete),
            _ => None,
        }
    }
}

/// Уровень доступа операции. Уровни упорядочены: `Read < Write < Destructive`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AccessLevel {
    Read,
    Write,
    Destructive,
}

impl AccessLevel {
    /// Разрешает ли текущий уровень операцию с уровнем `required`.
    pub fn allows(self, required: Self) -> bool {
        required <= self
    }

    /// Строчное имя уровня: `read`, `write` или `destructive`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Destructive => "destructive",
        }
    }
}

/// Где передаётся параметр операции.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamLocation {
    /// Строка запроса (после `?` в URL).
    Query,
    /// Подстановка в путь-шаблон операции (`{server_id}` в пути).
    Path,
    /// JSON-тело запроса: значение попадает в [`OperationDef::body_template`] на место
    /// листа с именем параметра.
    Body,
}

/// Тип значения параметра.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamKind {
    /// Строка (по умолчанию).
    String,
    /// Целое число: в теле — JSON-число; строка из цифр тоже принимается.
    Integer,
    /// Логическое значение: `true` или `false`.
    Boolean,
}

/// Параметр операции.
#[derive(Debug, Clone, Copy)]
pub struct ParamDef {
    /// Имя параметра: ключ в аргументах инструмента, имя в пути или строке запроса.
    pub name: &'static str,
    pub location: ParamLocation,
    pub required: bool,
    pub kind: ParamKind,
    pub description: &'static str,
}

/// Набор инструментов.
#[derive(Debug, Clone, Copy)]
pub struct ToolsetDef {
    /// Короткое имя набора, например `servers`.
    pub slug: &'static str,
    /// Описание набора (на английском, как тексты для агента).
    pub description: &'static str,
}

/// Операция облака, доступная как MCP-инструмент.
#[derive(Debug, Clone, Copy)]
pub struct OperationDef {
    /// Имя MCP-инструмента (snake_case), уникально.
    pub tool_name: &'static str,
    /// Имя операции в каталоге снимка, например `servers.create`.
    pub func: &'static str,
    /// Имя инструмента до версии 0.3 (`servers-create`): по нему агенту подсказывается
    /// новое имя.
    pub legacy_name: &'static str,
    /// Slug набора инструментов ([`ToolsetDef::slug`]).
    pub toolset: &'static str,
    pub summary: &'static str,
    pub description: &'static str,
    pub api: Api,
    pub method: HttpMethod,
    /// Путь-шаблон с версией службы, например `/v2.1/servers/{server_id}`.
    pub path: &'static str,
    pub access: AccessLevel,
    /// Необратимая операция: инструмент требует аргумент `confirm: true` и без него
    /// запрос не отправляет.
    pub confirm: bool,
    pub params: &'static [ParamDef],
    /// Шаблон JSON-тела запроса (JSON-текст). Лист-строка — имя параметра тела: параметр
    /// передан — лист заменяется значением, не передан — удаляется. `null` и другие значения
    /// остаются как есть, `{"const": значение}` — константа.
    pub body_template: Option<&'static str>,
    /// JSON Schema аргументов инструмента (JSON-текст): параметры и `confirm`, без `jq`.
    pub input_schema: &'static str,
}

impl OperationDef {
    /// Параметр по имени.
    pub fn param(&self, name: &str) -> Option<&'static ParamDef> {
        self.params.iter().find(|param| param.name == name)
    }

    /// Путь операции с ключом службы, как его принимает `api_request`:
    /// `/compute/v2.1/servers/{server_id}`.
    pub fn service_path(&self) -> String {
        format!("/{}{}", self.api.base_key(), self.path)
    }
}

include!(concat!(env!("OUT_DIR"), "/operations.rs"));

/// Все операции, отсортированные по имени инструмента.
pub fn operations() -> &'static [OperationDef] {
    OPERATIONS
}

/// Операция по имени MCP-инструмента.
pub fn find(tool_name: &str) -> Option<&'static OperationDef> {
    OPERATIONS
        .binary_search_by(|op| op.tool_name.cmp(tool_name))
        .ok()
        .and_then(|index| OPERATIONS.get(index))
}

/// Операция по прежнему имени инструмента (`servers-list`) или имени каталога
/// (`servers.list`).
pub fn find_legacy(name: &str) -> Option<&'static OperationDef> {
    OPERATIONS
        .iter()
        .find(|op| op.legacy_name == name || op.func == name)
}

/// Наборы инструментов в порядке дополнения.
pub fn toolsets() -> &'static [ToolsetDef] {
    TOOLSETS
}

/// Набор инструментов по slug.
pub fn find_toolset(slug: &str) -> Option<&'static ToolsetDef> {
    TOOLSETS.iter().find(|toolset| toolset.slug == slug)
}

/// Базовый адрес службы из снимка (маршрут фронта по умолчанию, без региона).
pub fn base_url(api: Api) -> &'static str {
    APIS.iter()
        .find(|(known, _)| *known == api)
        .map(|(_, url)| *url)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_levels_are_ordered() {
        assert!(AccessLevel::Destructive.allows(AccessLevel::Write));
        assert!(AccessLevel::Write.allows(AccessLevel::Read));
        assert!(!AccessLevel::Read.allows(AccessLevel::Write));
        assert!(!AccessLevel::Write.allows(AccessLevel::Destructive));
    }

    #[test]
    fn snapshot_tables() {
        assert_eq!(
            base_url(Api::Identity),
            "https://os-api.hostvds.com/identity"
        );
        for api in Api::ALL {
            assert!(!base_url(api).is_empty(), "{api:?}");
            assert_eq!(Api::from_key(api.base_key()), Some(api));
        }
        let start = find("start_server").expect("start_server");
        assert_eq!(start.api, Api::Compute);
        assert_eq!(start.path, "/v2.1/servers/{server_id}/action");
        assert_eq!(
            start.service_path(),
            "/compute/v2.1/servers/{server_id}/action"
        );
        assert_eq!(
            start.param("server_id").map(|param| param.location),
            Some(ParamLocation::Path)
        );
        assert_eq!(start.body_template, Some(r#"{"start":null}"#));
        assert_eq!(start.legacy_name, "servers-start");
        assert_eq!(
            find_legacy("servers-start").map(|op| op.tool_name),
            Some("start_server")
        );
        assert_eq!(
            find_legacy("servers.start").map(|op| op.tool_name),
            Some("start_server")
        );

        let volume = find("create_volume").expect("create_volume");
        assert_eq!(
            volume.param("size").map(|param| param.kind),
            Some(ParamKind::Integer)
        );
        let rebuild = find("rebuild_server").expect("rebuild_server");
        assert_eq!(rebuild.access, AccessLevel::Destructive);
        assert!(rebuild.confirm);
        assert!(find_toolset("servers").is_some());
        assert!(find("identity_token").is_none());
        // Таблица отсортирована: поиск двоичный.
        assert!(
            OPERATIONS
                .windows(2)
                .all(|pair| pair[0].tool_name < pair[1].tool_name)
        );
    }
}
