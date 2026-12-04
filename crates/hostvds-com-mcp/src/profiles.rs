//! Профили: настройки в `~/.config/hostvds-com-mcp/profiles.toml`, учётные данные —
//! в системном хранилище под именем профиля (`hostvds-com-api::credentials`).
//!
//! В файле профилей нет секретов: только настройки сервера ([`ProfileConfig`]): уровень
//! доступа и каталоги `allow_path` ([`mcp_kit::ProfileAccess`]), наборы инструментов и
//! параметры запуска. Формат файла версии 0.2 читается как есть; новые поля не
//! записываются, пока не заданы. Настройки пишет только TUI (`hostvds-com-mcp ui`), `serve`
//! их только читает.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use mcp_kit::ProfileAccess;
use mcp_kit::settings::{Limits, ProfileConfig};
use serde::{Deserialize, Serialize};

/// Переменная окружения, которая переопределяет каталог конфигурации (нужна для тестов).
pub const CONFIG_DIR_ENV: &str = "HOSTVDS_COM_MCP_CONFIG_DIR";

/// Имя файла профилей в каталоге конфигурации.
pub const PROFILES_FILE: &str = "profiles.toml";

/// Профиль по умолчанию.
pub const DEFAULT_PROFILE: &str = "default";

/// Максимальная длина имени профиля.
const MAX_PROFILE_LEN: usize = 64;

/// Каталог конфигурации: переменная окружения или стандартный каталог настроек.
pub fn config_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os(CONFIG_DIR_ENV).filter(|dir| !dir.is_empty()) {
        return PathBuf::from(dir);
    }
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("hostvds-com-mcp")
}

/// Проверяет имя профиля: непустое, короткое, без разделителей пути и пробелов.
pub fn validate_profile_name(name: &str) -> Result<(), anyhow::Error> {
    if name.is_empty() {
        bail!("profile name must not be empty");
    }
    if name.len() > MAX_PROFILE_LEN {
        bail!("profile name is too long (max {MAX_PROFILE_LEN} bytes)");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!(
            "profile name may contain ASCII letters, digits, `-` and `_` only: \
             invalid profile `{name}`"
        );
    }
    Ok(())
}

/// Настройки одного профиля. Секретов здесь нет.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    /// Права профиля: уровень доступа и каталоги `allow_path`. На macOS права
    /// сверх чтения действуют только после одобрения владельцем.
    pub access: ProfileAccess,
    /// Включённые наборы инструментов; пусто — все (с `dynamic_toolsets` — ни одного при
    /// запуске).
    pub toolsets: Vec<String>,
    /// Наборы инструментов включаются агентом по запросу.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub dynamic_toolsets: bool,
    /// Таймаут одного запроса к облаку, секунды.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    /// Предел ответа, который получает агент, байт.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_response_bytes: Option<usize>,
    /// Уровень или фильтр логов в stderr.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
}

impl Profile {
    /// Настройки сервера. Пользовательских инструментов у сервера нет: `tools_file` пуст.
    pub fn config(&self) -> ProfileConfig {
        ProfileConfig {
            access: self.access.clone(),
            toolsets: self.toolsets.clone(),
            dynamic_toolsets: self.dynamic_toolsets,
            tools_file: Vec::new(),
            limits: Limits {
                timeout: self.timeout,
                max_response_bytes: self.max_response_bytes,
                log_level: self.log_level.clone(),
            },
        }
    }

    /// Записывает настройки сервера.
    pub fn set_config(&mut self, config: &ProfileConfig) {
        self.access = config.access.clone();
        self.toolsets = config.toolsets.clone();
        self.dynamic_toolsets = config.dynamic_toolsets;
        self.timeout = config.limits.timeout;
        self.max_response_bytes = config.limits.max_response_bytes;
        self.log_level = config.limits.log_level.clone();
    }

    /// Настройки для `call` и `ui`, где включать наборы по запросу некому: наборы —
    /// [`ProfileConfig::console_toolsets`].
    pub fn for_console(mut self) -> Self {
        self.toolsets = self.config().console_toolsets();
        self.dynamic_toolsets = false;
        self
    }
}

/// Все профили: имя → настройки.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profiles {
    pub profiles: BTreeMap<String, Profile>,
    /// Каталог, из которого профили были прочитаны: [`Profiles::save`] пишет туда же.
    /// В файл не попадает; у набора, созданного без чтения файла (`Default`), каталога
    /// нет, и `save` для него — ошибка.
    #[serde(skip)]
    dir: PathBuf,
}

impl Profiles {
    /// Читает файл профилей из каталога конфигурации. Отсутствующий файл — пустой
    /// набор профилей (сервер работает на чтение с профилем по умолчанию); файл
    /// сам не создаётся.
    pub fn load() -> Result<Self, anyhow::Error> {
        Self::load_from_dir(&config_dir())
    }

    /// Тот же разбор из явного каталога (для тестов и TUI).
    pub fn load_from_dir(dir: &Path) -> Result<Self, anyhow::Error> {
        let path = dir.join(PROFILES_FILE);
        let mut this = if !path.exists() {
            Self::default()
        } else {
            let raw = fs::read_to_string(&path)
                .with_context(|| format!("cannot read {}", path.display()))?;
            toml::from_str(&raw).with_context(|| format!("cannot parse {}", path.display()))?
        };
        this.dir = dir.to_path_buf();
        Ok(this)
    }

    /// Настройки профиля; отсутствующий профиль — настройки по умолчанию (только
    /// чтение, все наборы). Файл при этом не меняется.
    pub fn settings(&self, profile: &str) -> Profile {
        self.profiles.get(profile).cloned().unwrap_or_default()
    }

    /// Создаёт или заменяет профиль в наборе. Файл пишет [`Profiles::save`].
    pub fn set_profile(&mut self, name: &str, profile: Profile) -> Result<(), anyhow::Error> {
        validate_profile_name(name)?;
        self.profiles.insert(name.to_owned(), profile);
        Ok(())
    }

    /// Удаляет профиль из набора; возвращает `true`, если он был. Файл пишет
    /// [`Profiles::save`].
    pub fn remove_profile(&mut self, name: &str) -> Result<bool, anyhow::Error> {
        validate_profile_name(name)?;
        Ok(self.profiles.remove(name).is_some())
    }

    /// Записывает файл профилей в каталог, из которого набор был прочитан.
    pub fn save(&self) -> Result<(), anyhow::Error> {
        if self.dir.as_os_str().is_empty() {
            bail!("the profiles were not read from a directory: there is nowhere to save them");
        }
        self.save_to_dir(&self.dir)
    }

    /// Записывает файл профилей в каталог `dir` (для тестов). Каталог создаётся; файл
    /// сначала пишется во временный файл рядом, затем переименовывается: обрыв не
    /// оставляет полупустой `profiles.toml`. Комментарии файла не сохраняются.
    pub fn save_to_dir(&self, dir: &Path) -> Result<(), anyhow::Error> {
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        let path = dir.join(PROFILES_FILE);
        let tmp = dir.join(format!("{PROFILES_FILE}.tmp"));
        let text = toml::to_string_pretty(self).context("cannot serialize profiles")?;
        fs::write(&tmp, text).with_context(|| format!("cannot write {}", tmp.display()))?;
        fs::rename(&tmp, &path).with_context(|| format!("cannot write {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcp_kit::{AccessLevel, ProfileAccess};

    #[test]
    fn missing_file_means_read_only_default() {
        let dir = tempfile::tempdir().unwrap();
        let profiles = Profiles::load_from_dir(dir.path()).unwrap();
        let settings = profiles.settings("default");
        assert!(settings.access.is_read_only());
        assert_eq!(settings.access.level, AccessLevel::Read);
        assert!(settings.toolsets.is_empty());
        assert_eq!(settings.config(), ProfileConfig::default());
    }

    #[test]
    fn profile_name_rules() {
        assert!(validate_profile_name("default").is_ok());
        assert!(validate_profile_name("ci-agent").is_ok());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("../evil").is_err());
        assert!(validate_profile_name("with space").is_err());
    }

    #[test]
    fn unknown_profile_field_in_toml_is_rejected() {
        let raw = "[profiles.default]\nunknown_field = 1\n";
        let parsed: Result<Profiles, _> = toml::from_str(raw);
        assert!(
            parsed.is_err(),
            "deny_unknown_fields must reject unknown keys"
        );
    }

    #[test]
    fn mutations_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let mut profiles = Profiles::load_from_dir(dir.path()).unwrap();
        assert!(
            profiles
                .profiles
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .is_empty()
        );

        profiles
            .set_profile(
                "work",
                Profile {
                    access: ProfileAccess::new(AccessLevel::Write, Vec::new()),
                    toolsets: vec!["servers".into()],
                    ..Profile::default()
                },
            )
            .unwrap();
        profiles.set_profile("aux", Profile::default()).unwrap();
        // Каталог сохраняется из load_from_dir: save пишет туда же.
        profiles.save().unwrap();

        let reloaded = Profiles::load_from_dir(dir.path()).unwrap();
        assert_eq!(
            reloaded
                .profiles
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["aux", "work"]
        );
        let work = reloaded.settings("work");
        assert_eq!(work.access.level, AccessLevel::Write);
        assert_eq!(work.toolsets, ["servers".to_owned()]);
        let text = fs::read_to_string(dir.path().join(PROFILES_FILE)).unwrap();
        assert!(text.contains("[profiles.work]"), "{text}");
        assert!(text.contains("level = \"write\""), "{text}");
        // Каталог, в который писали, в файл не попадает.
        assert!(!text.contains("dir"), "{text}");

        // Замена профиля.
        let mut profiles = reloaded;
        profiles.set_profile("work", Profile::default()).unwrap();
        profiles.save().unwrap();
        let reloaded = Profiles::load_from_dir(dir.path()).unwrap();
        assert_eq!(reloaded.settings("work").access.level, AccessLevel::Read);

        // Временный файл после записи не остаётся.
        let files: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(files, [std::ffi::OsString::from(PROFILES_FILE)]);

        // Удаление: первый раз удаляет, второй — нет; недопустимые имена — ошибка.
        assert!(profiles.remove_profile("aux").unwrap());
        assert!(!profiles.remove_profile("aux").unwrap());
        assert!(profiles.remove_profile("../evil").is_err());
        assert!(
            profiles
                .set_profile("with space", Profile::default())
                .is_err()
        );
        profiles.save().unwrap();
        let reloaded = Profiles::load_from_dir(dir.path()).unwrap();
        assert_eq!(
            reloaded
                .profiles
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["work"]
        );
    }

    /// Файл версии 0.2 читается как есть, а запись без новых настроек его не меняет.
    #[test]
    fn reads_profiles_of_version_0_2() {
        let dir = tempfile::tempdir().unwrap();
        let old = "[profiles.work]\ntoolsets = [\"servers\", \"volumes\"]\n\n\
                   [profiles.work.access]\nlevel = \"destructive\"\nallow_path = []\n";
        fs::write(dir.path().join(PROFILES_FILE), old).unwrap();
        let profiles = Profiles::load_from_dir(dir.path()).unwrap();
        let work = profiles.settings("work");
        assert_eq!(work.access.level, AccessLevel::Destructive);
        assert_eq!(work.toolsets, ["servers", "volumes"]);
        assert!(!work.dynamic_toolsets);
        profiles.save().unwrap();
        let text = fs::read_to_string(dir.path().join(PROFILES_FILE)).unwrap();
        for absent in [
            "dynamic_toolsets",
            "timeout",
            "max_response_bytes",
            "log_level",
        ] {
            assert!(!text.contains(absent), "{text}");
        }
    }

    #[test]
    fn config_round_trip_and_console_toolsets() {
        let config = ProfileConfig {
            access: ProfileAccess::new(AccessLevel::Write, vec![PathBuf::from("/tmp")]),
            toolsets: vec!["volumes".into()],
            dynamic_toolsets: true,
            tools_file: Vec::new(),
            limits: Limits {
                timeout: Some(30),
                max_response_bytes: Some(1024),
                log_level: Some("debug".into()),
            },
        };
        let mut profile = Profile::default();
        profile.set_config(&config);
        assert_eq!(profile.config(), config);
        let console = profile.for_console();
        assert_eq!(console.toolsets, ["all"]);
        assert!(!console.dynamic_toolsets);
    }

    #[test]
    fn save_without_a_source_dir_is_an_error() {
        let profiles = Profiles::default();
        let err = profiles.save().unwrap_err().to_string();
        assert!(err.contains("nowhere to save"), "{err}");
    }
}
