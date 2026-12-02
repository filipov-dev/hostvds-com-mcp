//! Учётные данные облака hostvds.com и их хранение по профилям.
//!
//! Один профиль — один аккаунт hostvds.com: логин и пароль существуют только в системном
//! хранилище (Keychain на macOS, Credential Manager на Windows, Secret Service на Linux).
//! Их нет ни в переменных окружения, ни в `.env`, ни в аргументах CLI и MCP-инструментов:
//! записывает их только TUI (`hostvds-com-mcp ui`).
//!
//! В одной записи хранилища лежит JSON
//! `{"login": ..., "password": ..., "project": ..., "user_domain": ..., "project_domain": ...}`;
//! учётная запись — `credentials:<профиль>` сервиса [`KEYRING_SERVICE`]. Двоеточий в именах
//! профилей нет, поэтому такая запись не совпадёт с другими записями профиля, которые
//! появятся позже.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

/// Имя сервиса записей в Keychain / Credential Manager / Secret Service.
pub const KEYRING_SERVICE: &str = "dev.filipov.hostvds-com-mcp";

/// Префикс учётной записи с учётными данными профиля: `credentials:<профиль>`.
pub const CREDENTIALS_PREFIX: &str = "credentials:";

/// Учётная запись учётных данных профиля в системном хранилище.
pub fn credentials_account(profile: &str) -> String {
    format!("{CREDENTIALS_PREFIX}{profile}")
}

/// Системное хранилище на этой платформе — Secret Service (D-Bus). На Linux keyring
/// работает только через него, и «хранилище недоступно» там почти всегда означает, что
/// в сессии нет демона Secret Service.
const USES_SECRET_SERVICE: bool = cfg!(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd"
));

/// Подсказка для Linux без Secret Service.
const SECRET_SERVICE_HINT: &str = "no Secret Service (org.freedesktop.secrets) is available \
on the D-Bus session bus. hostvds-com-mcp stores credentials only in the system keychain. Run it \
in a desktop session with a keyring daemon (GNOME Keyring, KDE Wallet, KeePassXC with Secret \
Service integration). On a headless machine start a session bus and an unlocked keyring \
first, for example: dbus-run-session -- sh, then inside it gnome-keyring-daemon --unlock \
--components=secrets (reads the keyring password from stdin)";

/// Имя домена по умолчанию (Keystone).
const DEFAULT_DOMAIN: &str = "Default";

/// Логин, пароль и проект облака hostvds.com.
///
/// Проект и домены — необязательные поля: пустой проект заменяется логином, пустые
/// домены — значением `Default` ([`OpenStackCredentials::project`],
/// [`OpenStackCredentials::user_domain`], [`OpenStackCredentials::project_domain`]).
/// `Debug` и `Display` не раскрывают значения, чтобы учётные данные не попали в логи
/// и ошибки.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenStackCredentials {
    login: String,
    password: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    user_domain: String,
    #[serde(default)]
    project_domain: String,
    /// Регион профиля: пустой — маршрут по умолчанию фронта, заданный — выбор
    /// public-эндпоинтов из сервис-каталога токена.
    #[serde(default)]
    region: String,
    /// Идентификатор application credential Keystone: заданный переключает вход
    /// на метод `application_credential` (пароль не используется).
    #[serde(default)]
    application_id: String,
    /// Секрет application credential; пары с идентификатором достаточно для входа.
    #[serde(default)]
    application_secret: String,
}

impl OpenStackCredentials {
    pub fn new(
        login: impl Into<String>,
        password: impl Into<String>,
        project: impl Into<String>,
        user_domain: impl Into<String>,
        project_domain: impl Into<String>,
    ) -> Self {
        Self {
            login: login.into(),
            password: password.into(),
            project: project.into(),
            user_domain: user_domain.into(),
            project_domain: project_domain.into(),
            region: String::new(),
            application_id: String::new(),
            application_secret: String::new(),
        }
    }

    /// Задаёт регион профиля (строитель поверх [`OpenStackCredentials::new`]).
    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = region.into();
        self
    }

    /// Задаёт application credential (строитель): вход методом
    /// `application_credential` вместо пароля.
    pub fn with_application_credential(
        mut self,
        id: impl Into<String>,
        secret: impl Into<String>,
    ) -> Self {
        self.application_id = id.into();
        self.application_secret = secret.into();
        self
    }

    /// Логин облака (имя пользователя Keystone).
    pub fn login(&self) -> &str {
        &self.login
    }

    /// Пароль облака. Использовать только для аутентификации Keystone и записи
    /// в хранилище.
    pub fn password(&self) -> &str {
        &self.password
    }

    /// Имя проекта: заданное или логин, если проект не указан.
    pub fn project(&self) -> &str {
        if self.project.is_empty() {
            &self.login
        } else {
            &self.project
        }
    }

    /// Домен пользователя: заданный или `Default`.
    pub fn user_domain(&self) -> &str {
        if self.user_domain.is_empty() {
            DEFAULT_DOMAIN
        } else {
            &self.user_domain
        }
    }

    /// Домен проекта: заданный или `Default`.
    pub fn project_domain(&self) -> &str {
        if self.project_domain.is_empty() {
            DEFAULT_DOMAIN
        } else {
            &self.project_domain
        }
    }

    /// Регион профиля: заданный или пустая строка (маршрут по умолчанию).
    pub fn region(&self) -> &str {
        &self.region
    }

    /// Идентификатор application credential; пустой — вход по паролю.
    pub fn application_id(&self) -> &str {
        &self.application_id
    }

    /// Секрет application credential. Использовать только для аутентификации
    /// Keystone и записи в хранилище.
    pub fn application_secret(&self) -> &str {
        &self.application_secret
    }

    /// Вход по application credential вместо пароля.
    pub fn is_application(&self) -> bool {
        !self.application_secret.is_empty()
    }

    /// Секреты текущего запроса: пароль, логин и секрет application credential —
    /// в тексты ошибок они попадают только в вырезанном виде.
    pub(crate) fn secrets(&self) -> Vec<String> {
        let mut secrets = Vec::new();
        for value in [&self.password, &self.login, &self.application_secret] {
            if !value.is_empty() {
                secrets.push(value.clone());
            }
        }
        secrets
    }
}

impl fmt::Debug for OpenStackCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenStackCredentials(***)")
    }
}

impl fmt::Display for OpenStackCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

/// Ошибка доступа к хранилищу учётных данных.
///
/// Значения логина и пароля в текстах ошибок не раскрываются: `BadEncoding` содержит
/// байты сохранённой записи, поэтому в текст они не выводятся.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    /// Запись есть, но не разбирается (её изменили не через hostvds-com-mcp).
    #[error(
        "the stored credentials of profile `{profile}` are damaged; set them again in \
         `hostvds-com-mcp ui`"
    )]
    Damaged { profile: String },
    /// Системное хранилище недоступно (нет демона, сессии или доступа).
    #[error("the system keychain is not available: {0}")]
    Unavailable(String),
    #[error("system keychain error: {0}")]
    Backend(String),
}

/// Хранилище учётных данных по профилям.
pub trait CredentialStore: Send + Sync {
    /// Учётные данные профиля; записи нет — `None`.
    fn load(&self, profile: &str) -> Result<Option<OpenStackCredentials>, CredentialError>;
    fn save(
        &self,
        profile: &str,
        credentials: &OpenStackCredentials,
    ) -> Result<(), CredentialError>;
    /// Удаление отсутствующей записи — не ошибка.
    fn delete(&self, profile: &str) -> Result<(), CredentialError>;
}

/// Хранилище на базе системного keyring (Keychain на macOS, Credential Manager на Windows,
/// Secret Service на Linux).
#[derive(Debug, Default, Clone, Copy)]
pub struct KeyringStore;

impl KeyringStore {
    fn entry(profile: &str) -> Result<keyring::Entry, CredentialError> {
        keyring::Entry::new(KEYRING_SERVICE, &credentials_account(profile))
            .map_err(|err| map_error(profile, err))
    }
}

/// Переводит ошибку keyring в [`CredentialError`].
fn map_error(profile: &str, err: keyring::Error) -> CredentialError {
    map_error_for(profile, err, USES_SECRET_SERVICE)
}

/// [`map_error`] с явной платформой: так подсказку для Secret Service можно проверить
/// в тестах на любой ОС.
fn map_error_for(profile: &str, err: keyring::Error, secret_service: bool) -> CredentialError {
    match err {
        // `BadEncoding` содержит байты сохранённого значения — их не выводим.
        keyring::Error::BadEncoding(_) => CredentialError::Damaged {
            profile: profile.to_owned(),
        },
        // Нет сессионной шины D-Bus, нет демона Secret Service или хранилище заблокировано.
        keyring::Error::NoStorageAccess(details) | keyring::Error::PlatformFailure(details)
            if secret_service =>
        {
            CredentialError::Unavailable(format!("{SECRET_SERVICE_HINT}. Details: {details}"))
        }
        keyring::Error::NoStorageAccess(details) => {
            CredentialError::Unavailable(details.to_string())
        }
        other => CredentialError::Backend(other.to_string()),
    }
}

impl CredentialStore for KeyringStore {
    fn load(&self, profile: &str) -> Result<Option<OpenStackCredentials>, CredentialError> {
        let stored = match Self::entry(profile)?.get_password() {
            Ok(stored) => stored,
            // Записи нет — учётные данные ещё не заданы в TUI.
            Err(keyring::Error::NoEntry) => return Ok(None),
            Err(err) => return Err(map_error(profile, err)),
        };
        // Само значение записи — JSON; в текст ошибки оно не попадает.
        serde_json::from_str(&stored)
            .map(Some)
            .map_err(|_| CredentialError::Damaged {
                profile: profile.to_owned(),
            })
    }

    fn save(
        &self,
        profile: &str,
        credentials: &OpenStackCredentials,
    ) -> Result<(), CredentialError> {
        let stored = serde_json::to_string(credentials)
            .map_err(|_| CredentialError::Backend("the credentials cannot be serialized".into()))?;
        Self::entry(profile)?
            .set_password(&stored)
            .map_err(|err| map_error(profile, err))
    }

    fn delete(&self, profile: &str) -> Result<(), CredentialError> {
        match Self::entry(profile)?.delete_credential() {
            Ok(()) => Ok(()),
            // Удаление отсутствующей записи — не ошибка.
            Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(map_error(profile, err)),
        }
    }
}

/// Хранилище в памяти для тестов: системный keychain в автотестах не используется.
#[derive(Debug, Default)]
pub struct InMemoryStore {
    entries: Mutex<HashMap<String, OpenStackCredentials>>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(
        &self,
    ) -> Result<MutexGuard<'_, HashMap<String, OpenStackCredentials>>, CredentialError> {
        self.entries.lock().map_err(|_| {
            CredentialError::Backend("the in-memory credential store is poisoned".into())
        })
    }
}

impl CredentialStore for InMemoryStore {
    fn load(&self, profile: &str) -> Result<Option<OpenStackCredentials>, CredentialError> {
        Ok(self.lock()?.get(profile).cloned())
    }

    fn save(
        &self,
        profile: &str,
        credentials: &OpenStackCredentials,
    ) -> Result<(), CredentialError> {
        self.lock()?.insert(profile.to_owned(), credentials.clone());
        Ok(())
    }

    fn delete(&self, profile: &str) -> Result<(), CredentialError> {
        self.lock()?.remove(profile);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_and_display_hide_values() {
        let credentials =
            OpenStackCredentials::new("tester", "test-password-LEAKCHECK-1", "", "", "");
        assert_eq!(format!("{credentials:?}"), "OpenStackCredentials(***)");
        assert_eq!(format!("{credentials}"), "***");
        assert_eq!(credentials.login(), "tester");
        assert_eq!(credentials.password(), "test-password-LEAKCHECK-1");
    }

    #[test]
    fn application_credential_round_trip() {
        let credentials = OpenStackCredentials::new("hostvds-1", "", "", "", "")
            .with_application_credential("app-id-1", "app-secret-LEAKCHECK-9");
        assert!(credentials.is_application());
        assert_eq!(credentials.application_id(), "app-id-1");
        let stored = serde_json::to_string(&credentials).unwrap();
        let parsed: OpenStackCredentials = serde_json::from_str(&stored).unwrap();
        assert_eq!(parsed, credentials);
        // Записи без application credential (старый формат) разбираются как парольные.
        let legacy: OpenStackCredentials =
            serde_json::from_str(r#"{"login":"u","password":"p"}"#).unwrap();
        assert!(!legacy.is_application());
    }

    #[test]
    fn region_round_trip_and_legacy_records() {
        // Регион задаётся строителем и сериализуется вместе с остальными полями.
        let credentials =
            OpenStackCredentials::new("hostvds-1", "pw", "", "", "").with_region("asia-east1");
        assert_eq!(credentials.region(), "asia-east1");
        let stored = serde_json::to_string(&credentials).unwrap();
        assert!(stored.contains("asia-east1"), "{stored}");
        let parsed: OpenStackCredentials = serde_json::from_str(&stored).unwrap();
        assert_eq!(parsed.region(), "asia-east1");

        // Записи без региона (старый формат) разбираются с пустым регионом.
        let legacy: OpenStackCredentials =
            serde_json::from_str(r#"{"login":"u","password":"p"}"#).unwrap();
        assert_eq!(legacy.region(), "");
    }

    #[test]
    fn empty_project_and_domains_have_defaults() {
        let credentials = OpenStackCredentials::new("hostvds-42", "pw", "", "", "");
        assert_eq!(credentials.project(), "hostvds-42");
        assert_eq!(credentials.user_domain(), "Default");
        assert_eq!(credentials.project_domain(), "Default");
        let explicit =
            OpenStackCredentials::new("hostvds-42", "pw", "hostvds-42-proj", "users", "UserDomain");
        assert_eq!(explicit.project(), "hostvds-42-proj");
        assert_eq!(explicit.user_domain(), "users");
        assert_eq!(explicit.project_domain(), "UserDomain");
    }

    #[test]
    fn secrets_hide_nothing_from_debug() {
        let credentials =
            OpenStackCredentials::new("hostvds-42", "test-password-LEAKCHECK-2", "", "", "");
        let debug = format!("{credentials:?}");
        assert!(!debug.contains("hostvds-42"), "{debug}");
        assert!(!debug.contains("LEAKCHECK"), "{debug}");
    }

    #[test]
    fn memory_store_round_trip() {
        let store = InMemoryStore::new();
        assert_eq!(store.load("default").unwrap(), None);

        store
            .save(
                "default",
                &OpenStackCredentials::new("user-one", "pw-1", "", "", ""),
            )
            .unwrap();
        store
            .save(
                "work",
                &OpenStackCredentials::new("user-two", "pw-2", "proj-2", "", ""),
            )
            .unwrap();
        assert_eq!(store.load("default").unwrap().unwrap().password(), "pw-1");
        assert_eq!(store.load("work").unwrap().unwrap().login(), "user-two");
        assert_eq!(store.load("work").unwrap().unwrap().project(), "proj-2");

        store
            .save(
                "default",
                &OpenStackCredentials::new("user-three", "pw-3", "", "", ""),
            )
            .unwrap();
        assert_eq!(
            store.load("default").unwrap().unwrap().login(),
            "user-three"
        );

        store.delete("default").unwrap();
        assert_eq!(store.load("default").unwrap(), None);
        // Изоляция профилей: удаление одного профиля не задевает другой.
        assert_eq!(store.load("work").unwrap().unwrap().password(), "pw-2");
        // Удаление отсутствующей записи — не ошибка.
        store.delete("default").unwrap();
    }

    #[test]
    fn stored_record_is_per_profile_json() {
        assert_eq!(credentials_account("default"), "credentials:default");

        // В записи хранилища лежит JSON со всеми полями, он разбирается обратно.
        let credentials =
            OpenStackCredentials::new("tester", "test-password-LEAKCHECK-3", "proj", "users", "ud");
        let stored = serde_json::to_string(&credentials).unwrap();
        assert!(stored.contains("tester"));
        assert!(stored.contains("test-password-LEAKCHECK-3"));
        assert!(stored.contains("proj"));
        let parsed: OpenStackCredentials = serde_json::from_str(&stored).unwrap();
        assert_eq!(parsed, credentials);

        // Запись без полей проекта и доменов (старый формат) тоже разбирается.
        let legacy = r#"{"login":"u","password":"p"}"#;
        let parsed: OpenStackCredentials = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.project(), "u");
        assert_eq!(parsed.user_domain(), "Default");
    }

    #[test]
    fn keyring_errors_are_mapped_without_values() {
        // Значение записи с битой кодировкой в текст ошибки не попадает.
        let err = map_error_for(
            "p",
            keyring::Error::BadEncoding(b"secret-bytes".to_vec()),
            false,
        );
        assert!(
            matches!(err, CredentialError::Damaged { ref profile } if profile == "p"),
            "{err:?}"
        );
        assert!(!err.to_string().contains("secret"), "{err}");

        // Нет системного хранилища на Secret Service — ошибка с подсказкой.
        let err = map_error_for(
            "p",
            keyring::Error::PlatformFailure("no session bus".into()),
            true,
        );
        assert!(matches!(err, CredentialError::Unavailable(_)), "{err:?}");
        let text = err.to_string();
        assert!(text.contains("Secret Service"), "{text}");
        assert!(text.contains("dbus-run-session"), "{text}");
        assert!(text.contains("no session bus"), "{text}");

        // На macOS и Windows подсказки про D-Bus нет.
        let err = map_error_for("p", keyring::Error::NoStorageAccess("locked".into()), true);
        assert!(matches!(err, CredentialError::Unavailable(_)), "{err:?}");
        assert!(err.to_string().contains("Secret Service"), "{err}");
        let err = map_error_for("p", keyring::Error::PlatformFailure("denied".into()), false);
        assert!(matches!(err, CredentialError::Backend(_)), "{err:?}");
        assert!(!err.to_string().contains("Secret Service"), "{err}");
    }

    /// Проверка с настоящим системным хранилищем: запускать вручную
    /// (`cargo test -p hostvds-com-api -- --ignored`).
    #[test]
    #[ignore = "touches the real system keychain"]
    fn keyring_store_round_trip() {
        let store = KeyringStore;
        let profile = "hostvds-com-mcp-test-profile";
        let credentials =
            OpenStackCredentials::new("tester", "test-password-LEAKCHECK-4", "", "", "");
        store.delete(profile).unwrap();
        assert_eq!(store.load(profile).unwrap(), None);
        store.save(profile, &credentials).unwrap();
        assert_eq!(store.load(profile).unwrap(), Some(credentials));
        store.delete(profile).unwrap();
        assert_eq!(store.load(profile).unwrap(), None);
    }
}
