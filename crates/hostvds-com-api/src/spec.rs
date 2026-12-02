//! Снимок спецификации API облака hostvds.com (OpenStack).
//!
//! Облако состоит из служб OpenStack, и все они описаны одним снимком:
//! - `identity` — Keystone v3 (`/v3/...`): аутентификация по логину и паролю,
//!   выдаёт токен `X-Subject-Token`;
//! - `compute` — Nova v2.1 (`/v2.1/...`): серверы, питание, переустановка,
//!   смена тарифа, консоль, SSH-ключи и флейворы;
//! - `volume` — Cinder v3 (`/v3/...`): тома и их снапшоты;
//! - `network` — Neutron v2.0 (`/v2.0/...`): сети, подсети, порты, роутеры,
//!   floating IP и группы безопасности;
//! - `image` — Glance v2 (`/v2/...`): образы, доступные проекту.
//!
//! Операции описаны каталогом `spec/catalog.json` (по каждой — служба, метод,
//! путь-шаблон, параметры и шаблон JSON-тела), а превращение их в MCP-инструменты
//! задано дополнением `spec/overlay.json` (наборы, уровни доступа, `confirm`,
//! описания). Типы этого модуля — контракт между снимком, генератором (`build.rs`)
//! и исполнителями запросов. Правила составления снимка — в `spec/README.md`.
//!
//! Ошибки снимка ловятся сборкой: `build.rs` проверяет, что каждая операция
//! дополнения ссылается на функцию каталога и набор инструментов, а листья
//! `body_template` — на параметры функции, поэтому разбор снимка здесь паникует
//! только на JSON, который сборка отследила бы раньше.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

/// Уровень доступа операции.
///
/// Уровни упорядочены: `Read < Write < Destructive`; [`AccessLevel::Internal`] —
/// служебная операция облака, в MCP-инструменты не превращается и в проверке
/// уровней доступа профиля не участвует.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessLevel {
    Read,
    Write,
    Destructive,
    Internal,
}

impl AccessLevel {
    /// Разрешает ли текущий уровень профиля операцию с уровнем `required`.
    pub fn allows(self, required: Self) -> bool {
        required <= self
    }

    /// Строчное имя уровня: `read`, `write`, `destructive` или `internal`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Destructive => "destructive",
            Self::Internal => "internal",
        }
    }
}

/// Служба OpenStack, выполняющая операцию.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Api {
    /// Keystone v3: аутентификация.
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
    /// Ключ базового адреса в каталоге (`apis`).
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

/// Где передаётся параметр операции.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParamLocation {
    /// Строка запроса (после `?` в URL).
    Query,
    /// Подстановка в путь-шаблон операции (`{server_id}` в пути).
    Path,
    /// JSON-тело запроса: значение попадает в [`FuncDef::body_template`] на место
    /// листа с именем параметра.
    Body,
}

/// Тип значения параметра тела; на строку запроса и путь не влияет.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParamKind {
    /// Строка (по умолчанию).
    String,
    /// Целое число: агент передаёт строку, клиент превращает её в JSON-число.
    Integer,
    /// Логическое значение: агент передаёт `true` или `false`.
    Boolean,
}

/// Параметр операции из каталога.
#[derive(Debug, Clone, Deserialize)]
pub struct ParamDef {
    /// Имя параметра в запросе.
    pub name: String,
    pub location: ParamLocation,
    pub required: bool,
    /// Тип значения тела; `None` — строка. На схему инструмента и преобразование
    /// аргумента влияет только для `location: body`.
    #[serde(rename = "type", default)]
    pub kind: Option<ParamKind>,
    pub description: String,
}

/// Операция облака из каталога снимка.
#[derive(Debug, Clone, Deserialize)]
pub struct FuncDef {
    /// Какая служба выполняет операцию.
    pub api: Api,
    /// Имя операции, например `servers.create`.
    pub name: String,
    /// HTTP-метод: `GET`, `POST`, `PUT` или `DELETE`.
    pub method: String,
    /// Путь запроса: путь-шаблон с `{подстановками}` и префиксом версии службы,
    /// например `/v2.1/servers/{server_id}`.
    pub path: String,
    pub params: Vec<ParamDef>,
    /// Шаблон JSON-тела запроса. Лист-строка шаблона — имя параметра `body`;
    /// параметр передан — лист заменяется значением, не передан (и не обязателен) —
    /// лист удаляется. Лист `null` остаётся `null`, остальные значения шаблона
    /// (числа, объекты) копируются как есть.
    #[serde(default)]
    pub body_template: Option<Value>,
    pub description: String,
}

impl FuncDef {
    /// Параметр по имени.
    pub fn param(&self, name: &str) -> Option<&ParamDef> {
        self.params.iter().find(|param| param.name == name)
    }
}

/// Набор инструментов из файла-дополнения.
#[derive(Debug, Clone, Deserialize)]
pub struct ToolsetDef {
    /// Короткое имя набора для выбора включённых наборов.
    pub slug: String,
    /// Описание набора (на английском, как тексты для агента).
    pub description: String,
}

/// Операция файла-дополнения: функция облака, превращаемая в MCP-инструмент.
#[derive(Debug, Clone, Deserialize)]
pub struct OperationSpec {
    /// Имя функции каталога.
    pub func: String,
    /// Набор инструментов; у внутренних операций (`access = internal`) набора нет.
    pub toolset: Option<String>,
    pub access: AccessLevel,
    /// Разрушающая операция: инструмент требует обязательный логический
    /// аргумент `confirm: true` и без него ничего не выполняет.
    #[serde(default)]
    pub confirm: bool,
    /// Описание MCP-инструмента (на английском).
    pub summary: String,
}

/// Каталог операций облака (`spec/catalog.json`).
#[derive(Debug, Clone, Deserialize)]
pub struct Catalog {
    /// Базовые адреса служб по ключу [`Api::base_key`].
    pub apis: BTreeMap<String, String>,
    pub funcs: Vec<FuncDef>,
}

impl Catalog {
    /// Базовый адрес службы. Паника допустима: сборка проверяет, что каждая
    /// функция ссылается на описанную в каталоге службу.
    pub fn base_of(&self, api: Api) -> &str {
        self.apis
            .get(api.base_key())
            .expect("apis: базовый адрес службы из снимка")
    }
}

/// Файл-дополнение (`spec/overlay.json`): наборы инструментов и операции.
#[derive(Debug, Clone, Deserialize)]
pub struct Overlay {
    pub toolsets: Vec<ToolsetDef>,
    pub operations: Vec<OperationSpec>,
}

const CATALOG_SNAPSHOT: &str = include_str!("../spec/catalog.json");
const OVERLAY_SNAPSHOT: &str = include_str!("../spec/overlay.json");

/// Разбор каталога из текста снимка. Паника допустима: корректность снимка
/// проверяет сборка, до запуска сервера некорректный код не доходит.
pub(crate) fn parse_catalog(raw: &str) -> Catalog {
    serde_json::from_str(raw).expect("spec/catalog.json: некорректный снимок спецификации")
}

/// Разбор файла-дополнения из текста снимка; см. [`parse_catalog`].
pub(crate) fn parse_overlay(raw: &str) -> Overlay {
    serde_json::from_str(raw).expect("spec/overlay.json: некорректный снимок спецификации")
}

/// Каталог функций из снимка спецификации.
pub fn load_catalog() -> Catalog {
    parse_catalog(CATALOG_SNAPSHOT)
}

/// Файл-дополнение из снимка спецификации.
pub fn load_overlay() -> Overlay {
    parse_overlay(OVERLAY_SNAPSHOT)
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
        // Внутренние операции ни один уровень доступа профиля не разрешает.
        assert!(!AccessLevel::Destructive.allows(AccessLevel::Internal));
    }

    #[test]
    fn access_level_names() {
        assert_eq!(AccessLevel::Read.as_str(), "read");
        assert_eq!(AccessLevel::Write.as_str(), "write");
        assert_eq!(AccessLevel::Destructive.as_str(), "destructive");
        assert_eq!(AccessLevel::Internal.as_str(), "internal");
    }

    #[test]
    fn snapshot_loads() {
        let catalog = load_catalog();
        assert_eq!(
            catalog.base_of(Api::Identity),
            "https://os-api.hostvds.com/identity"
        );
        assert_eq!(
            catalog.base_of(Api::Compute),
            "https://os-api.hostvds.com/compute"
        );
        let token = catalog
            .funcs
            .iter()
            .find(|func| func.name == "identity.token")
            .expect("функция identity.token в снимке");
        assert_eq!(token.api, Api::Identity);
        assert_eq!(token.path, "/v3/auth/tokens");

        let restart = catalog
            .funcs
            .iter()
            .find(|func| func.name == "servers.start")
            .expect("servers.start в снимке");
        assert_eq!(restart.api, Api::Compute);
        assert_eq!(restart.path, "/v2.1/servers/{server_id}/action");
        assert_eq!(
            restart.param("server_id").map(|param| param.location),
            Some(ParamLocation::Path)
        );
        // Действие питания: тело задано шаблоном с листом null.
        assert_eq!(
            restart.body_template,
            Some(serde_json::json!({"start": null}))
        );

        // Параметр тела с типом целого числа.
        let volume = catalog
            .funcs
            .iter()
            .find(|func| func.name == "volumes.create")
            .expect("volumes.create в снимке");
        assert_eq!(
            volume.param("size").map(|param| param.kind),
            Some(Some(ParamKind::Integer))
        );

        let overlay = load_overlay();
        assert!(
            overlay
                .toolsets
                .iter()
                .any(|toolset| toolset.slug == "servers")
        );
        // Переустановка — destructive с подтверждением.
        let rebuild = overlay
            .operations
            .iter()
            .find(|op| op.func == "servers.rebuild")
            .expect("servers.rebuild в дополнении");
        assert_eq!(rebuild.access, AccessLevel::Destructive);
        assert!(rebuild.confirm);
    }
}
