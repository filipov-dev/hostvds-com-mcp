//! `hostvds-com-mcp ui` — интерактивные сценарии: создание профиля, учётные данные облака,
//! уровень доступа, проверка соединения.
//!
//! Единственное место, где учётные данные записываются в системное хранилище, а
//! `profiles.toml` — на диск; CLI-команд для записи нет. Пароль спрашивается скрыто
//! ([`Ui::read_password`]) и проверяется проверочным входом в облако: Keystone его не
//! принял — учётные данные не сохраняются. На macOS права сверх чтения действуют только
//! после одобрения владельцем ([`approval::approve`], Touch ID или пароль); на Linux и
//! Windows одобрения нет ([`approval::platform_store`] возвращает `None`) и уровень
//! сохраняется как записан.

use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use hostvds_com_api::client::{DEFAULT_MAX_RESPONSE_BYTES, OpenStackClient};
use hostvds_com_api::credentials::{
    CredentialStore, InMemoryStore, KEYRING_SERVICE, OpenStackCredentials,
};
use hostvds_com_api::spec::Api;
use mcp_kit::approval::{self, ApprovalState, ApprovalStore, ApproveOutcome, Presence};
use mcp_kit::{AccessLevel, ProfileAccess};

use crate::cli::serve::BIN_NAME;
use crate::profiles::{self, Profile, Profiles};
use crate::ui::Ui;

/// Внешние зависимости TUI: то, что в продакшене берётся из платформы, а в тестах
/// подставляется подставными реализациями.
pub struct Env<'a> {
    /// Хранилище учётных данных; в продакшене — системный keychain.
    pub store: Arc<dyn CredentialStore>,
    /// Хранилище одобрений; `None` — платформа без одобрения (Linux, Windows).
    pub approvals: Option<&'a dyn ApprovalStore>,
    /// Подтверждение владельца; `None` — платформа без одобрения.
    pub presence: Option<&'a dyn Presence>,
    /// Адрес службы identity облака: единственный хост проверочных вызовов.
    pub base_url: String,
}

/// Запускает TUI в стандартном каталоге конфигурации.
pub async fn run(ui: &mut dyn Ui, env: &Env<'_>) -> anyhow::Result<()> {
    let dir = profiles::config_dir();
    run_with(ui, env, &dir).await
}

/// Запускает TUI с явным каталогом `profiles.toml` (для тестов).
pub async fn run_with(ui: &mut dyn Ui, env: &Env<'_>, dir: &Path) -> anyhow::Result<()> {
    ui.say("hostvds-com-mcp ui — manage the profiles of the hostvds.com cloud.");
    ui.say("Credentials live only in the system keychain; profiles.toml holds no secrets.");
    loop {
        let stored = Profiles::load_from_dir(dir)?;
        let names = stored.names();
        if names.is_empty() {
            ui.say("No profiles yet.");
            if ui.confirm("Create a profile now?", true)? {
                create_profile(ui, env, dir, None).await?;
                continue;
            }
            return Ok(());
        }
        ui.say("Profiles:");
        for (index, name) in names.iter().enumerate() {
            ui.say(&format!("  {}) {name}", index + 1));
        }
        ui.say("  n) create a new profile");
        ui.say("  q) quit");
        let answer = ui.ask(&format!("Choose a profile [1-{}], n or q: ", names.len()))?;
        match answer.trim().to_ascii_lowercase().as_str() {
            "" | "q" => return Ok(()),
            "n" => create_profile(ui, env, dir, None).await?,
            other => match other.parse::<usize>() {
                Ok(index) if (1..=names.len()).contains(&index) => {
                    profile_screen(ui, env, dir, names[index - 1]).await?;
                }
                _ => ui.say("Unknown choice; enter a number from the list, n or q."),
            },
        }
    }
}

/// Экран одного профиля: состояние и действия.
async fn profile_screen(
    ui: &mut dyn Ui,
    env: &Env<'_>,
    dir: &Path,
    name: &str,
) -> anyhow::Result<()> {
    loop {
        let stored = Profiles::load_from_dir(dir)?;
        let profile = stored.settings(name);
        let credentials = match env.store.load(name) {
            Ok(Some(_)) => "stored in the system keychain".to_owned(),
            Ok(None) => "not set: choose the action below to enter them".to_owned(),
            Err(err) => format!("cannot read the keychain: {err}"),
        };
        ui.say(&format!("Profile `{name}`"));
        ui.say(&format!(
            "  Access: {} ({})",
            profile.access.summary(),
            approval_text(env, name, &profile.access)
        ));
        let toolsets = if profile.toolsets.is_empty() {
            "all".to_owned()
        } else {
            profile.toolsets.join(", ")
        };
        ui.say(&format!("  Toolsets: {toolsets}"));
        ui.say(&format!("  Credentials: {credentials}"));
        ui.say("  Registrations in MCP clients: not managed by this TUI yet.");
        ui.say("Actions:");
        ui.say("  1) check the connection to the cloud");
        ui.say("  2) set the login, password and project");
        ui.say("  3) change the access level");
        ui.say("  4) delete the stored credentials");
        ui.say("  5) delete the profile");
        ui.say("  0) back");
        match ui.ask("Choose an action [0-5]: ")?.trim() {
            "" | "0" | "q" => return Ok(()),
            "1" => check_connection(ui, env, name).await?,
            "2" => replace_credentials(ui, env, name).await?,
            "3" => change_level(ui, env, dir, name, &profile)?,
            "4" => delete_credentials(ui, env, name)?,
            "5" => {
                if delete_profile(ui, env, dir, name)? {
                    return Ok(());
                }
            }
            _ => ui.say("Unknown action; enter a number from the list."),
        }
    }
}

/// Сценарий первого запуска: имя профиля, учётные данные с проверкой входа, затем
/// уровень доступа. Пока владелец не подтвердил повышение уровня, ничего не сохраняется.
async fn create_profile(
    ui: &mut dyn Ui,
    env: &Env<'_>,
    dir: &Path,
    name: Option<&str>,
) -> anyhow::Result<()> {
    let name = match name {
        Some(name) => name.to_owned(),
        None => {
            ui.say("A profile pairs one hostvds.com account with its credentials and the access level.");
            ui.say("The name identifies the account in profiles.toml and in the system keychain.");
            let answer =
                ui.ask("Profile name (letters, digits, `-` and `_`) [empty to cancel]: ")?;
            let name = answer.trim().to_owned();
            if name.is_empty() {
                ui.say("Cancelled; nothing was stored.");
                return Ok(());
            }
            name
        }
    };
    if let Err(err) = profiles::validate_profile_name(&name) {
        ui.say(&format!("{err} Nothing was stored."));
        return Ok(());
    }
    let existing = Profiles::load_from_dir(dir)?;
    if existing.names().contains(&name.as_str()) {
        ui.say(&format!("Profile `{name}` already exists; opening it."));
        return profile_screen(ui, env, dir, &name).await;
    }
    let Some(credentials) = ask_and_check_credentials(ui, env, &name).await? else {
        return Ok(());
    };
    let level = choose_level(ui, AccessLevel::Read)?.unwrap_or(AccessLevel::Read);
    let access = ProfileAccess::new(level, Vec::new());
    if !approve_access(ui, env, &name, &access) {
        ui.say(
            "Nothing was stored: the credentials were not saved and profiles.toml was not changed.",
        );
        return Ok(());
    }
    if !save_credentials(ui, env, &name, &credentials) {
        ui.say("The profile was not created.");
        return Ok(());
    }
    write_profile(
        dir,
        &name,
        Profile {
            access,
            toolsets: Vec::new(),
        },
    )?;
    ui.say(&format!(
        "Profile `{name}` is ready; point your MCP client at `hostvds-com-mcp serve --profile {name}`."
    ));
    Ok(())
}

/// Спрашивает учётные данные облака и проверяет их проверочным входом в Keystone.
/// Учётные данные на этот шаг ещё не сохраняются: облако их не приняло — нечего
/// сохранять. Возвращает `None`, если проверка не прошла (причина напечатана).
async fn ask_and_check_credentials(
    ui: &mut dyn Ui,
    env: &Env<'_>,
    name: &str,
) -> anyhow::Result<Option<OpenStackCredentials>> {
    let login = loop {
        let value = ui.ask("Cloud login (user name, for example hostvds-42): ")?;
        let value = value.trim().to_owned();
        if value.is_empty() {
            ui.say("The login must not be empty.");
            continue;
        }
        break value;
    };
    // Application credential вместо пароля: идентификатор + секрет, scope в
    // запросе входа не участвует. Без него — пароль.
    let application_id = ui
        .ask("Application credential ID [empty = password auth]: ")?
        .trim()
        .to_owned();
    let (password, application_secret) = if application_id.is_empty() {
        let password = loop {
            let value = ui.read_password("Cloud password (hidden input): ")?;
            if value.is_empty() {
                ui.say("The password must not be empty.");
                continue;
            }
            break value;
        };
        (password, String::new())
    } else {
        let secret = loop {
            let value = ui.read_password("Application credential secret (hidden input): ")?;
            if value.is_empty() {
                ui.say("The secret must not be empty.");
                continue;
            }
            break value;
        };
        (String::new(), secret)
    };
    let project = ui
        .ask("Project name [empty = the login]: ")?
        .trim()
        .to_owned();
    let user_domain = ui.ask("User domain [empty = Default]: ")?.trim().to_owned();
    let project_domain = ui
        .ask("Project domain [empty = Default]: ")?
        .trim()
        .to_owned();
    let region = ui
        .ask("Region (for example asia-east1 or eu-west2) [empty = the default cluster]: ")?
        .trim()
        .to_owned();
    let credentials =
        OpenStackCredentials::new(login, password, project, user_domain, project_domain)
            .with_region(region)
            .with_application_credential(application_id, application_secret);
    // Проверочный вход с учётными данными только в памяти: до успеха пароль не попадает
    // ни в системное хранилище, ни на диск.
    ui.say("Checking the sign-in against the cloud...");
    let check = Arc::new(InMemoryStore::new());
    check.save(name, &credentials)?;
    match check_client(env, check, name) {
        Ok(client) => match client.verify().await {
            Ok(()) => ui.say("The sign-in works: the cloud accepted the credentials."),
            Err(err) => {
                ui.say(&format!("Sign-in check failed: {err}."));
                ui.say(check_failed_note());
                return Ok(None);
            }
        },
        Err(err) => {
            ui.say(&format!("Sign-in check failed: {err}."));
            ui.say(check_failed_note());
            return Ok(None);
        }
    }
    Ok(Some(credentials))
}

/// Что сообщать после непрошедшей проверки учётных данных.
fn check_failed_note() -> &'static str {
    "Nothing was stored: the credentials were not saved to the system keychain and \
     profiles.toml was not changed."
}

/// Клиент облака для проверочных входов: все проверки идут в службу identity.
fn check_client(
    env: &Env<'_>,
    store: Arc<dyn CredentialStore>,
    name: &str,
) -> anyhow::Result<OpenStackClient> {
    let bases = std::collections::BTreeMap::from([(Api::Identity, env.base_url.clone())]);
    OpenStackClient::new(bases, store, name.to_owned(), DEFAULT_MAX_RESPONSE_BYTES)
        .context("cloud client")
}

/// Сохраняет учётные данные профиля в хранилище; `false` — хранилище отказало.
fn save_credentials(
    ui: &mut dyn Ui,
    env: &Env<'_>,
    name: &str,
    credentials: &OpenStackCredentials,
) -> bool {
    match env.store.save(name, credentials) {
        Ok(()) => {
            ui.say(&format!(
                "The credentials of profile `{name}` are stored in the system keychain \
                 (service `{KEYRING_SERVICE}`)."
            ));
            true
        }
        Err(err) => {
            ui.say(&format!(
                "The system keychain refused to store the credentials: {err}."
            ));
            false
        }
    }
}

/// Экран действия «задать учётные данные»: проверка и сохранение.
async fn replace_credentials(ui: &mut dyn Ui, env: &Env<'_>, name: &str) -> anyhow::Result<()> {
    if let Some(credentials) = ask_and_check_credentials(ui, env, name).await? {
        save_credentials(ui, env, name, &credentials);
    }
    Ok(())
}

/// Проверка соединения: проверочный вход с учётными данными профиля из хранилища.
async fn check_connection(ui: &mut dyn Ui, env: &Env<'_>, name: &str) -> anyhow::Result<()> {
    ui.say("Checking the connection: the cloud is asked for an API token.");
    let client = match check_client(env, env.store.clone(), name) {
        Ok(client) => client,
        Err(err) => {
            ui.say(&format!("The check failed: {err}."));
            return Ok(());
        }
    };
    match client.verify().await {
        Ok(()) => ui.say("The connection works: the cloud accepted the credentials."),
        Err(err) => ui.say(&format!("The check failed: {err}.")),
    }
    Ok(())
}

/// Спрашивает новый уровень доступа; `None` — оставить как есть.
fn choose_level(ui: &mut dyn Ui, current: AccessLevel) -> anyhow::Result<Option<AccessLevel>> {
    ui.say(&format!(
        "The access level limits what the agent can do; the profile has `{current}` now."
    ));
    ui.say("  1) read — reading the cloud only");
    ui.say("  2) write — also creating and changing data");
    ui.say(
        "  3) destructive — also deleting and other lasting operations; destructive tools \
            additionally require `confirm: true` in the call",
    );
    ui.say("  0) keep the current level");
    match ui.ask("New level [1-3] or 0: ")?.trim() {
        "1" => Ok(Some(AccessLevel::Read)),
        "2" => Ok(Some(AccessLevel::Write)),
        "3" => Ok(Some(AccessLevel::Destructive)),
        _ => Ok(None),
    }
}

/// Действие «сменить уровень доступа»: выбор уровня, одобрение на macOS и запись в
/// profiles.toml. Каталоги `allow_path` профиля не меняются.
fn change_level(
    ui: &mut dyn Ui,
    env: &Env<'_>,
    dir: &Path,
    name: &str,
    profile: &Profile,
) -> anyhow::Result<()> {
    let Some(level) = choose_level(ui, profile.access.level)? else {
        ui.say("The level was not changed.");
        return Ok(());
    };
    let access = ProfileAccess::new(level, profile.access.allow_path.clone());
    if access == profile.access {
        ui.say("The profile already has this access; nothing was changed.");
        return Ok(());
    }
    if !approve_access(ui, env, name, &access) {
        return Ok(());
    }
    write_profile(
        dir,
        name,
        Profile {
            access: access.clone(),
            toolsets: profile.toolsets.clone(),
        },
    )?;
    ui.say(&format!(
        "Profile `{name}` grants `{}` access now.",
        access.summary()
    ));
    Ok(())
}

/// Одобряет права профиля на macOS (Touch ID или пароль владельца); `false` — владелец
/// не подтвердил, тогда ни файл профилей, ни хранилище одобрений менять нельзя. На
/// платформах без одобрения права сохраняются как записаны.
fn approve_access(ui: &mut dyn Ui, env: &Env<'_>, name: &str, access: &ProfileAccess) -> bool {
    match (env.approvals, env.presence) {
        (Some(store), Some(presence)) => {
            let what = format!("{BIN_NAME} profile \"{name}\"");
            match approval::approve(store, presence, name, &what, access) {
                Ok(ApproveOutcome::SavedWithoutPrompt) => {
                    ui.say("The access is saved; it was approved before.");
                }
                Ok(ApproveOutcome::SavedAfterPrompt) => {
                    ui.say("The owner confirmed the access; it is approved on this Mac.");
                }
                Ok(ApproveOutcome::Removed) => {
                    ui.say("The access is read-only; nothing stays approved on this Mac.");
                }
                Err(err) => {
                    ui.say(&format!("{err}"));
                    ui.say("The profile settings and the approved access were not changed.");
                    return false;
                }
            }
        }
        _ => {
            ui.say(
                "No owner approval is required on this platform; the access is saved as recorded.",
            );
        }
    }
    true
}

/// Состояние одобрения прав профиля для показа на экране.
fn approval_text(env: &Env<'_>, name: &str, access: &ProfileAccess) -> String {
    let Some(store) = env.approvals else {
        return "no approval is required on this platform".to_owned();
    };
    match approval::verify(Some(store), name, access) {
        Ok(verified) => match verified.state {
            ApprovalState::NotRequired | ApprovalState::ReadOnly => {
                "read-only: nothing to approve".to_owned()
            }
            ApprovalState::Approved => "approved on this Mac".to_owned(),
            ApprovalState::Missing => {
                "NOT approved: the agent runs read-only; approve it here".to_owned()
            }
            ApprovalState::Exceeds { .. } => {
                "partially approved: the agent runs with the approved subset only".to_owned()
            }
            ApprovalState::Unavailable(reason) => format!(
                "cannot read the approval from the keychain ({reason}); the agent runs read-only"
            ),
        },
        Err(err) => format!("cannot check the approval: {err}"),
    }
}

/// Пишет профиль в profiles.toml: перечитывает файл, меняет профиль и сохраняет в тот же
/// каталог, чтобы не затереть изменения, сделанные параллельно.
fn write_profile(dir: &Path, name: &str, profile: Profile) -> anyhow::Result<()> {
    let mut stored = Profiles::load_from_dir(dir)?;
    stored.set_profile(name, profile)?;
    stored.save()
}

/// Действие «удалить учётные данные»: только системное хранилище, профиль остаётся.
fn delete_credentials(ui: &mut dyn Ui, env: &Env<'_>, name: &str) -> anyhow::Result<()> {
    let question = "Delete the stored credentials of this profile from the system keychain?";
    if !ui.confirm(question, false)? {
        ui.say("The credentials were kept.");
        return Ok(());
    }
    match env.store.delete(name) {
        Ok(()) => ui.say("The credentials are deleted from the system keychain."),
        Err(err) => ui.say(&format!(
            "The system keychain refused to delete the credentials: {err}."
        )),
    }
    Ok(())
}

/// Действие «удалить профиль»: учётные данные, одобрение и запись в profiles.toml.
/// Возвращает `true`, если профиль удалён. Сначала удаляются секрет и одобрение: если
/// хранилища недоступны, профиль остаётся в файле и удаление можно повторить.
fn delete_profile(ui: &mut dyn Ui, env: &Env<'_>, dir: &Path, name: &str) -> anyhow::Result<bool> {
    let question =
        "Delete the profile: its credentials, its approval and its entry in profiles.toml?";
    if !ui.confirm(question, false)? {
        ui.say("The profile was kept.");
        return Ok(false);
    }
    if let Err(err) = env.store.delete(name) {
        ui.say(&format!(
            "The system keychain refused to delete the credentials: {err}. The profile was \
             kept; try again."
        ));
        return Ok(false);
    }
    if let Some(store) = env.approvals
        && let Err(err) = store.remove(name)
    {
        ui.say(&format!(
            "The approval could not be removed: {err}. The profile was kept; try again."
        ));
        return Ok(false);
    }
    let mut stored = Profiles::load_from_dir(dir)?;
    match stored.remove_profile(name) {
        Ok(true) => {
            stored.save()?;
            ui.say(&format!("Profile `{name}` is deleted."));
            Ok(true)
        }
        Ok(false) => {
            ui.say(&format!(
                "Profile `{name}` was not in profiles.toml; the credentials are deleted anyway."
            ));
            Ok(true)
        }
        Err(err) => {
            ui.say(&format!("{err} The profile was kept."));
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use mcp_kit::approval::testing::{FakePresence, MemoryStore};
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use super::*;
    use crate::profiles::DEFAULT_PROFILE;
    use crate::ui::testing::ScriptedUi;

    const LOGIN: &str = "hostvds-tester";
    const PASSWORD: &str = "test-password-LEAKCHECK-4";
    const PROJECT: &str = "hostvds-tester-proj";
    const TOKEN: &str = "test-api-token-LEAKCHECK-5";

    /// Успешный вход в Keystone: пароль уходит только в теле токен-запроса;
    /// `project` — имя проекта, ожидаемое в теле.
    async fn mount_sign_in_ok(server: &MockServer, project: &'static str) {
        Mock::given(method("POST"))
            .and(path("/v3/auth/tokens"))
            .respond_with(move |req: &Request| {
                let body = String::from_utf8_lossy(&req.body).into_owned();
                assert!(body.contains(LOGIN), "{body}");
                assert!(body.contains(PASSWORD), "{body}");
                assert!(body.contains(project), "{body}");
                assert!(!req.url.as_str().contains(PASSWORD), "{}", req.url);
                ResponseTemplate::new(201).append_header("X-Subject-Token", TOKEN)
            })
            .mount(server)
            .await;
    }

    fn env_with<'a>(
        store: Arc<dyn CredentialStore>,
        approvals: &'a MemoryStore,
        presence: &'a FakePresence,
        base_url: String,
    ) -> Env<'a> {
        Env {
            store,
            approvals: Some(approvals),
            presence: Some(presence),
            base_url,
        }
    }

    fn scripted(answers: &[&str], password: &str) -> ScriptedUi {
        let mut ui = ScriptedUi::default();
        ui.passwords.push_back(password.to_owned());
        ui.answers
            .extend(answers.iter().map(|answer| (*answer).to_owned()));
        ui
    }

    /// Ответы мастера учётных данных: логин, проект, домены.
    fn credential_answers() -> Vec<String> {
        vec![
            LOGIN.to_owned(),   // логин
            String::new(),      // app credential не задан → вход по паролю
            PROJECT.to_owned(), // проект
            String::new(),      // домен пользователя — Default
            String::new(),      // домен проекта — Default
            String::new(),      // регион — кластер по умолчанию
        ]
    }

    /// Сценарий «создать профиль → повысить до Write → подтвердить»: уровень в
    /// profiles.toml изменился, одобрение выполнено, учётные данные сохранены.
    #[tokio::test]
    async fn create_profile_then_raise_to_write_with_confirmation() {
        let server = MockServer::start().await;
        mount_sign_in_ok(&server, PROJECT).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryStore::new());
        let approvals = MemoryStore::default();
        let presence = FakePresence::new(true);
        let env = env_with(store.clone(), &approvals, &presence, server.uri());
        let mut answers: Vec<String> = vec![
            // Создать профиль при первом запуске, имя профиля.
            "y".to_owned(),
            "work".to_owned(),
        ];
        answers.extend(credential_answers());
        answers.extend(
            [
                "1", // уровень после создания — read
                "1", // выбрать профиль work в меню
                "3", // сменить уровень
                "2", // write
                "0", // назад
                "q", // выход
            ]
            .iter()
            .map(|answer| (*answer).to_owned()),
        );
        let mut ui = scripted(
            &answers.iter().map(String::as_str).collect::<Vec<_>>(),
            PASSWORD,
        );

        run_with(&mut ui, &env, dir.path()).await.unwrap();

        // Уровень в profiles.toml изменился.
        let stored = Profiles::load_from_dir(dir.path()).unwrap();
        assert_eq!(stored.settings("work").access.level, AccessLevel::Write);
        // Одобрение выполнено и совпадает с профилем.
        assert_eq!(
            approvals.load("work").unwrap(),
            Some(ProfileAccess::new(AccessLevel::Write, Vec::new()))
        );
        assert_eq!(presence.asked.get(), 1);
        // Учётные данные сохранены в хранилище вместе с проектом.
        let saved = store.load("work").unwrap().unwrap();
        assert_eq!(saved.login(), LOGIN);
        assert_eq!(saved.project(), PROJECT);
        assert_eq!(saved.user_domain(), "Default");
        // Пароль не попал в вывод; владелец подтвердил повышение.
        let text = ui.text();
        assert!(!text.contains(PASSWORD), "{text}");
        assert!(text.contains("The owner confirmed the access"), "{text}");
    }

    /// Сценарий «отказ входа → учётные данные не сохранены»: хранилище пусто, профиля в
    /// profiles.toml нет.
    #[tokio::test]
    async fn rejected_sign_in_stores_nothing() {
        let server = MockServer::start().await;
        // Keystone отклоняет вход.
        Mock::given(method("POST"))
            .and(path("/v3/auth/tokens"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "error": {"code": 401, "message": "The request you have made requires authentication"}
            })))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryStore::new());
        let approvals = MemoryStore::default();
        let presence = FakePresence::new(true);
        let env = env_with(store.clone(), &approvals, &presence, server.uri());
        let mut answers: Vec<String> = vec![
            // Создать профиль при первом запуске, имя профиля.
            "y".to_owned(),
            "work".to_owned(),
        ];
        answers.extend(credential_answers());
        answers.push("n".to_owned());
        let mut ui = scripted(
            &answers.iter().map(String::as_str).collect::<Vec<_>>(),
            PASSWORD,
        );

        run_with(&mut ui, &env, dir.path()).await.unwrap();

        // Учётные данные и одобрение не сохранены, профиля в файле нет.
        assert_eq!(store.load("work").unwrap(), None);
        assert!(
            Profiles::load_from_dir(dir.path())
                .unwrap()
                .names()
                .is_empty()
        );
        assert_eq!(approvals.load("work").unwrap(), None);
        assert_eq!(presence.asked.get(), 0);
        // Понятное сообщение об отказе входа.
        let text = ui.text();
        assert!(text.contains("Sign-in check failed"), "{text}");
        assert!(text.contains("Nothing was stored"), "{text}");
    }

    /// Сценарий «пустой проект → проектом становится логин»: в хранилище лежат креды,
    /// у которых project() возвращает логин.
    #[tokio::test]
    async fn empty_project_falls_back_to_login() {
        let server = MockServer::start().await;
        mount_sign_in_ok(&server, LOGIN).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryStore::new());
        let approvals = MemoryStore::default();
        let presence = FakePresence::new(true);
        let env = env_with(store.clone(), &approvals, &presence, server.uri());
        let answers: Vec<String> = vec![
            "y".to_owned(),
            "work".to_owned(),
            LOGIN.to_owned(),
            String::new(), // app credential не задан → вход по паролю
            String::new(), // проект пустой → логин
            String::new(),
            String::new(),
            String::new(),  // регион — кластер по умолчанию
            "1".to_owned(), // read
            "q".to_owned(),
        ];
        let mut ui = scripted(
            &answers.iter().map(String::as_str).collect::<Vec<_>>(),
            PASSWORD,
        );

        run_with(&mut ui, &env, dir.path()).await.unwrap();

        let saved = store.load("work").unwrap().unwrap();
        assert_eq!(saved.project(), LOGIN);
        assert_eq!(saved.user_domain(), "Default");
        assert_eq!(saved.project_domain(), "Default");
    }

    /// Сценарий «отмена на подтверждении уровня → одобрение не меняется»: ни хранилище
    /// одобрений, ни profiles.toml не изменились.
    #[tokio::test]
    async fn denied_confirmation_keeps_the_approval_and_the_profile() {
        let server = MockServer::start().await;
        let dir = tempfile::tempdir().unwrap();
        let mut stored = Profiles::load_from_dir(dir.path()).unwrap();
        stored
            .set_profile(
                "work",
                Profile {
                    access: ProfileAccess::new(AccessLevel::Write, Vec::new()),
                    toolsets: Vec::new(),
                },
            )
            .unwrap();
        stored.save().unwrap();
        let approvals = MemoryStore::default();
        approvals
            .save("work", &ProfileAccess::new(AccessLevel::Write, Vec::new()))
            .unwrap();
        let presence = FakePresence::new(false);
        let env = env_with(
            Arc::new(InMemoryStore::new()),
            &approvals,
            &presence,
            server.uri(),
        );
        let mut ui = scripted(
            &[
                "1", // выбрать профиль work
                "3", // сменить уровень
                "3", // destructive — требует подтверждения
                "0", // назад
                "q", // выход
            ],
            PASSWORD,
        );

        run_with(&mut ui, &env, dir.path()).await.unwrap();

        // Одобрение и профиль не изменились; владелец был спрошен один раз.
        assert_eq!(
            approvals.load("work").unwrap(),
            Some(ProfileAccess::new(AccessLevel::Write, Vec::new()))
        );
        assert_eq!(
            Profiles::load_from_dir(dir.path())
                .unwrap()
                .settings("work")
                .access
                .level,
            AccessLevel::Write
        );
        assert_eq!(presence.asked.get(), 1);
        let text = ui.text();
        assert!(text.contains("not approved"), "{text}");
    }

    /// В сценарии создания профиля, когда клиентский каталог совпадает со стандартным,
    /// профиль по умолчанию создаётся с уровнем чтения.
    #[test]
    fn default_profile_is_read_only_until_raised() {
        let dir = tempfile::tempdir().unwrap();
        let mut stored = Profiles::load_from_dir(dir.path()).unwrap();
        stored
            .set_profile(DEFAULT_PROFILE, Profile::default())
            .unwrap();
        stored.save().unwrap();
        let settings = Profiles::load_from_dir(dir.path()).unwrap();
        assert!(settings.settings(DEFAULT_PROFILE).access.is_read_only());
    }
}
