//! `hostvds-com-mcp auth` — учётные данные облака профиля.
//!
//! - `login` спрашивает логин и пароль (или application credential), проект, домены и
//!   регион, проверяет их проверочным входом в Keystone и только после успеха сохраняет в
//!   системное хранилище (`dev.filipov.hostvds-com-mcp`, запись `credentials:<профиль>` —
//!   как в версии 0.2). Пароль вводится скрыто и не попадает ни в аргументы, ни в файлы.
//! - `status` показывает учётную запись (без секретов), права и настройки профиля.
//! - `logout` удаляет учётные данные и кэш токена; с `--forget` — ещё и профиль с его
//!   одобрением ([`mcp_kit::approval::forget_with`]).
//!
//! Настройки сервера (права, наборы) здесь не меняются: только в `hostvds-com-mcp ui`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, anyhow};
use clap::{Args, Subcommand};
use hostvds_com_api::OpenStackClient;
use hostvds_com_api::client::{DEFAULT_MAX_RESPONSE_BYTES, token_cache_path};
use hostvds_com_api::credentials::{
    CredentialStore, InMemoryStore, KEYRING_SERVICE, KeyringStore, OpenStackCredentials,
};
use hostvds_com_api::spec::{Api, base_url};
use mcp_kit::approval::{self, ApprovalStore};

use crate::cli::serve::local_options;
use crate::clients::EXE_STEM;
use crate::profiles::{
    DEFAULT_PROFILE, PROFILES_FILE, Profile, Profiles, config_dir, validate_profile_name,
};
use crate::ui::{TerminalUi, Ui};

#[derive(Debug, Clone, Subcommand)]
pub enum AuthCommand {
    /// Store the cloud credentials of a profile in the system keychain (checked first).
    ///
    /// Asks for the login and the password (hidden input) or an application credential, the
    /// project, the domains and the region, signs in to check them and only then stores them.
    Login(ProfileArg),
    /// Show the account (never the password), the access and the settings of a profile.
    Status(StatusArgs),
    /// Delete the stored credentials and the cached token of a profile.
    Logout(LogoutArgs),
}

#[derive(Debug, Clone, Args)]
pub struct ProfileArg {
    /// Profile name.
    #[arg(long, default_value = DEFAULT_PROFILE)]
    pub profile: String,
}

#[derive(Debug, Clone, Args)]
pub struct StatusArgs {
    /// Profile name.
    #[arg(long, default_value = DEFAULT_PROFILE)]
    pub profile: String,
    /// Also sign in to the cloud to check the stored credentials.
    #[arg(long)]
    pub check: bool,
}

#[derive(Debug, Clone, Args)]
pub struct LogoutArgs {
    /// Profile name.
    #[arg(long, default_value = DEFAULT_PROFILE)]
    pub profile: String,
    /// Also delete the profile from profiles.toml and its approved access (macOS).
    #[arg(long)]
    pub forget: bool,
    /// Do not ask for confirmation.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

/// Зависимости команд; в тестах — хранилище в памяти, временный каталог и адрес заглушки.
pub struct AuthEnv<'a> {
    pub store: Arc<dyn CredentialStore>,
    pub profiles_dir: PathBuf,
    /// Адрес службы identity для проверочного входа.
    pub identity_base: String,
    pub approvals: Option<&'a dyn ApprovalStore>,
    /// Файл кэша токена профиля; `None` — кэша нет.
    pub token_cache: fn(&str) -> Option<PathBuf>,
    pub ui: &'a mut dyn Ui,
}

pub async fn run(command: AuthCommand) -> anyhow::Result<()> {
    let approvals = approval::platform_store(EXE_STEM);
    let mut env = AuthEnv {
        store: Arc::new(KeyringStore),
        profiles_dir: config_dir(),
        identity_base: base_url(Api::Identity).to_owned(),
        approvals: approvals.as_deref(),
        token_cache: token_cache_path,
        ui: &mut TerminalUi,
    };
    match command {
        AuthCommand::Login(args) => login(&mut env, &args.profile).await.map(|_| ()),
        AuthCommand::Status(args) => status(&mut env, &args).await,
        AuthCommand::Logout(args) => logout(&mut env, &args),
    }
}

/// `auth login`: спрашивает, проверяет и сохраняет учётные данные. `false` — не сохранено
/// (проверка не прошла или пользователь отказался).
pub async fn login(env: &mut AuthEnv<'_>, profile: &str) -> anyhow::Result<bool> {
    validate_profile_name(profile)?;
    if let Some(stored) = env
        .store
        .load(profile)
        .with_context(|| format!("cannot read the credentials of profile `{profile}`"))?
    {
        env.ui.say(&format!(
            "Profile `{profile}` already has credentials of `{}` ({}).",
            stored.login(),
            method(&stored)
        ));
        if !env.ui.confirm("Replace them?", false)? {
            env.ui.say("The stored credentials were kept.");
            return Ok(false);
        }
    }
    ask_and_store(env, profile).await
}

/// Спрашивает учётные данные, проверяет их и сохраняет; добавляет профиль в
/// `profiles.toml` (только чтение), если его там нет. `false` — проверка не прошла, ничего
/// не сохранено.
pub async fn ask_and_store(env: &mut AuthEnv<'_>, profile: &str) -> anyhow::Result<bool> {
    let Some(credentials) = ask_and_check(env, profile).await? else {
        return Ok(false);
    };
    env.store
        .save(profile, &credentials)
        .with_context(|| format!("the system keychain refused the credentials of `{profile}`"))?;
    // Прежний токен выдан для других учётных данных.
    remove_token_cache(env, profile);
    env.ui.say(&format!(
        "The credentials of profile `{profile}` are stored in the system keychain (service \
         `{KEYRING_SERVICE}`)."
    ));
    ensure_profile(env, profile)?;
    Ok(true)
}

/// Добавляет профиль в `profiles.toml` с настройками по умолчанию (только чтение), если его
/// там нет.
pub fn ensure_profile(env: &mut AuthEnv<'_>, profile: &str) -> anyhow::Result<()> {
    let mut profiles = Profiles::load_from_dir(&env.profiles_dir)?;
    if !profiles.profiles.contains_key(profile) {
        profiles.set_profile(profile, Profile::default())?;
        profiles.save()?;
        env.ui.say(&format!(
            "Profile `{profile}` is added to {} with read-only access; change its access and \
             toolsets with `{EXE_STEM} ui`.",
            env.profiles_dir.join(PROFILES_FILE).display()
        ));
    }
    Ok(())
}

fn method(credentials: &OpenStackCredentials) -> &'static str {
    if credentials.is_application() {
        "application credential"
    } else {
        "password"
    }
}

/// Спрашивает учётные данные облака и проверяет их проверочным входом в Keystone.
/// Учётные данные до успеха живут только в памяти. `None` — проверка не прошла (причина
/// напечатана).
async fn ask_and_check(
    env: &mut AuthEnv<'_>,
    profile: &str,
) -> anyhow::Result<Option<OpenStackCredentials>> {
    let ui = &mut *env.ui;
    let login = loop {
        let value = ui.ask("Cloud login (user name, for example hostvds-42): ")?;
        let value = value.trim().to_owned();
        if !value.is_empty() {
            break value;
        }
        ui.say("The login must not be empty.");
    };
    // Application credential вместо пароля: идентификатор и секрет. Без него — пароль.
    let application_id = ui
        .ask("Application credential ID [empty = password auth]: ")?
        .trim()
        .to_owned();
    let (password, application_secret) = if application_id.is_empty() {
        (
            ask_secret(ui, "Cloud password (hidden input): ")?,
            String::new(),
        )
    } else {
        (
            String::new(),
            ask_secret(ui, "Application credential secret (hidden input): ")?,
        )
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
    ui.say("Checking the sign-in against the cloud...");
    let check = Arc::new(InMemoryStore::new());
    check.save(profile, &credentials)?;
    let result = match check_client(&env.identity_base, check, profile) {
        Ok(client) => client.verify().await.map_err(|err| err.to_string()),
        Err(err) => Err(format!("{err:#}")),
    };
    match result {
        Ok(()) => {
            env.ui
                .say("The sign-in works: the cloud accepted the credentials.");
            Ok(Some(credentials))
        }
        Err(err) => {
            env.ui.say(&format!("Sign-in check failed: {err}."));
            env.ui.say(
                "Nothing was stored: the credentials were not saved to the system keychain and \
                 profiles.toml was not changed.",
            );
            Ok(None)
        }
    }
}

fn ask_secret(ui: &mut dyn Ui, prompt: &str) -> anyhow::Result<String> {
    loop {
        let value = ui.read_password(prompt)?;
        if !value.is_empty() {
            return Ok(value);
        }
        ui.say("The value must not be empty.");
    }
}

/// Клиент облака для проверочных входов: все проверки идут в службу identity.
fn check_client(
    identity_base: &str,
    store: Arc<dyn CredentialStore>,
    profile: &str,
) -> anyhow::Result<OpenStackClient> {
    let bases = BTreeMap::from([(Api::Identity, identity_base.to_owned())]);
    OpenStackClient::new(bases, store, profile.to_owned(), DEFAULT_MAX_RESPONSE_BYTES)
        .context("cannot create the cloud client")
}

/// `auth status`.
pub async fn status(env: &mut AuthEnv<'_>, args: &StatusArgs) -> anyhow::Result<()> {
    let profile = args.profile.as_str();
    validate_profile_name(profile)?;
    let profiles = Profiles::load_from_dir(&env.profiles_dir)?;
    let known = profiles.profiles.contains_key(profile);
    let settings = profiles.settings(profile);
    let ui = &mut *env.ui;
    ui.say(&format!("Profile: {profile}"));
    ui.say(&format!(
        "Profiles file: {}{}",
        env.profiles_dir.join(PROFILES_FILE).display(),
        if known {
            ""
        } else {
            " (the profile is not there: default settings)"
        }
    ));
    let stored = env.store.load(profile);
    match &stored {
        Ok(Some(credentials)) => {
            ui.say(&format!(
                "Credentials: stored in the system keychain ({})",
                method(credentials)
            ));
            ui.say(&format!("Login: {}", credentials.login()));
            ui.say(&format!(
                "Project: {} (domain {})",
                credentials.project(),
                credentials.project_domain()
            ));
            ui.say(&format!(
                "Region: {}",
                if credentials.region().is_empty() {
                    "the default cluster"
                } else {
                    credentials.region()
                }
            ));
        }
        Ok(None) => ui.say(&format!(
            "Credentials: missing; store them with `{EXE_STEM} auth login --profile {profile}`"
        )),
        Err(err) => ui.say(&format!("Credentials: cannot read the keychain: {err}")),
    }
    let config = settings.config();
    let verified = approval::verify(env.approvals, profile, &config.access)?;
    ui.say(&format!(
        "Access in the profile: {}",
        verified.configured.summary()
    ));
    ui.say(&format!(
        "Access in effect: {}",
        verified.effective.summary()
    ));
    if let Some(warning) = verified.warning(EXE_STEM, profile) {
        ui.say(&format!("Note: {warning}"));
    }
    ui.say(&format!(
        "Toolsets: {}{}",
        if config.toolsets.is_empty() {
            "all".to_owned()
        } else {
            config.toolsets.join(", ")
        },
        if config.dynamic_toolsets {
            " (loaded on demand by the agent)"
        } else {
            ""
        }
    ));
    ui.say(&format!(
        "Request timeout: {} s; response limit: {} bytes",
        config.limits.timeout_secs(),
        config.limits.response_bytes()
    ));
    if let Err(err) = local_options(&config) {
        ui.say(&format!(
            "Settings problem: {err:#}. Fix it with `{EXE_STEM} ui`: serve does not start."
        ));
    }
    if args.check && matches!(stored, Ok(Some(_))) {
        ui.say("Checking the sign-in against the cloud...");
        let result = match check_client(&env.identity_base, env.store.clone(), profile) {
            Ok(client) => client.verify().await.map_err(|err| err.to_string()),
            Err(err) => Err(format!("{err:#}")),
        };
        match result {
            Ok(()) => env.ui.say("Sign-in: works."),
            Err(err) => env.ui.say(&format!("Sign-in: failed: {err}")),
        }
    }
    Ok(())
}

/// `auth logout`.
pub fn logout(env: &mut AuthEnv<'_>, args: &LogoutArgs) -> anyhow::Result<()> {
    let profile = args.profile.as_str();
    validate_profile_name(profile)?;
    let question = if args.forget {
        format!(
            "Delete profile `{profile}`: its credentials, cached token, approved access and \
             entry in profiles.toml?"
        )
    } else {
        format!("Delete the stored credentials and the cached token of profile `{profile}`?")
    };
    if !args.yes && !env.ui.confirm(&question, false)? {
        env.ui.say("Nothing was deleted.");
        return Ok(());
    }
    if !args.forget {
        env.store.delete(profile).map_err(|err| {
            anyhow!("the system keychain refused to delete the credentials: {err}")
        })?;
        remove_token_cache(env, profile);
        env.ui.say(&format!(
            "The credentials of profile `{profile}` are deleted. Its settings stay in \
             profiles.toml; delete them with `--forget`."
        ));
        return Ok(());
    }
    let store = env.store.clone();
    let dir = env.profiles_dir.clone();
    // Одобрение удаляется первым: новый профиль с тем же именем не получит прежних прав.
    let removed = approval::forget_with(env.approvals, profile, || -> anyhow::Result<bool> {
        store.delete(profile).map_err(|err| {
            anyhow!("the system keychain refused to delete the credentials: {err}")
        })?;
        remove_profile(&dir, profile)
    })?;
    remove_token_cache(env, profile);
    env.ui.say(&if removed {
        format!("Profile `{profile}` is deleted with its credentials and approved access.")
    } else {
        format!(
            "Profile `{profile}` was not in profiles.toml; its credentials and approved access \
             are deleted anyway."
        )
    });
    Ok(())
}

fn remove_profile(dir: &Path, profile: &str) -> anyhow::Result<bool> {
    let mut profiles = Profiles::load_from_dir(dir)?;
    let removed = profiles.remove_profile(profile)?;
    if removed {
        profiles.save()?;
    }
    Ok(removed)
}

/// Удаляет файл кэша токена профиля; его отсутствие — не ошибка.
fn remove_token_cache(env: &mut AuthEnv<'_>, profile: &str) {
    if let Some(path) = (env.token_cache)(profile)
        && let Err(err) = std::fs::remove_file(&path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        env.ui.say(&format!(
            "Warning: cannot delete the cached token {}: {err}",
            path.display()
        ));
    }
}

#[cfg(test)]
mod tests {
    use mcp_kit::approval::testing::MemoryStore as MemoryApprovals;
    use mcp_kit::{AccessLevel, ProfileAccess};
    use wiremock::matchers::{method as http_method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use super::*;
    use crate::ui::testing::ScriptedUi;

    const LOGIN: &str = "hostvds-tester";
    const PASSWORD: &str = "test-password-LEAKCHECK-4";
    const TOKEN: &str = "test-api-token-LEAKCHECK-5";

    fn no_cache(_: &str) -> Option<PathBuf> {
        None
    }

    async fn keystone(status: u16) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(http_method("POST"))
            .and(path("/v3/auth/tokens"))
            .respond_with(move |req: &Request| {
                let body = String::from_utf8_lossy(&req.body).into_owned();
                assert!(body.contains(LOGIN) && body.contains(PASSWORD), "{body}");
                ResponseTemplate::new(status)
                    .append_header("X-Subject-Token", TOKEN)
                    .set_body_json(serde_json::json!({"token": {"catalog": []}}))
            })
            .mount(&server)
            .await;
        server
    }

    fn answers(ui: &mut ScriptedUi) {
        for answer in [LOGIN, "", "", "", "", ""] {
            ui.answers.push_back(answer.into());
        }
        ui.passwords.push_back(PASSWORD.into());
    }

    #[tokio::test]
    async fn login_checks_then_stores() {
        let server = keystone(201).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryStore::new());
        let mut ui = ScriptedUi::default();
        answers(&mut ui);
        let mut env = AuthEnv {
            store: store.clone(),
            profiles_dir: dir.path().to_path_buf(),
            identity_base: server.uri(),
            approvals: None,
            token_cache: no_cache,
            ui: &mut ui,
        };
        assert!(login(&mut env, "work").await.unwrap());
        let stored = store.load("work").unwrap().unwrap();
        assert_eq!(stored.login(), LOGIN);
        assert_eq!(stored.project(), LOGIN);
        let profiles = Profiles::load_from_dir(dir.path()).unwrap();
        assert!(profiles.settings("work").access.is_read_only());
        assert!(profiles.profiles.contains_key("work"));
        let text = ui.text();
        assert!(!text.contains(PASSWORD) && !text.contains(TOKEN), "{text}");
        let file = std::fs::read_to_string(dir.path().join(PROFILES_FILE)).unwrap();
        assert!(!file.contains(PASSWORD), "{file}");
    }

    #[tokio::test]
    async fn rejected_login_stores_nothing() {
        let server = keystone(401).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryStore::new());
        let mut ui = ScriptedUi::default();
        answers(&mut ui);
        let mut env = AuthEnv {
            store: store.clone(),
            profiles_dir: dir.path().to_path_buf(),
            identity_base: server.uri(),
            approvals: None,
            token_cache: no_cache,
            ui: &mut ui,
        };
        assert!(!login(&mut env, "work").await.unwrap());
        assert!(store.load("work").unwrap().is_none());
        assert!(!dir.path().join(PROFILES_FILE).exists());
        assert!(ui.text().contains("Nothing was stored"), "{}", ui.text());
    }

    #[tokio::test]
    async fn status_shows_account_without_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryStore::new());
        store
            .save(
                "work",
                &OpenStackCredentials::new(LOGIN, PASSWORD, "proj", "", "").with_region("eu-1"),
            )
            .unwrap();
        let mut profiles = Profiles::load_from_dir(dir.path()).unwrap();
        profiles
            .set_profile(
                "work",
                Profile {
                    access: ProfileAccess::new(AccessLevel::Write, Vec::new()),
                    ..Profile::default()
                },
            )
            .unwrap();
        profiles.save().unwrap();
        let approvals = MemoryApprovals::default();
        let mut ui = ScriptedUi::default();
        let mut env = AuthEnv {
            store,
            profiles_dir: dir.path().to_path_buf(),
            identity_base: "http://127.0.0.1:9".into(),
            approvals: Some(&approvals),
            token_cache: no_cache,
            ui: &mut ui,
        };
        let args = StatusArgs {
            profile: "work".into(),
            check: false,
        };
        status(&mut env, &args).await.unwrap();
        let text = ui.text();
        assert!(text.contains("Login: hostvds-tester"), "{text}");
        assert!(text.contains("Region: eu-1"), "{text}");
        assert!(text.contains("Access in the profile: write"), "{text}");
        assert!(text.contains("Access in effect: read"), "{text}");
        assert!(!text.contains(PASSWORD), "{text}");
    }

    #[test]
    fn logout_and_forget() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryStore::new());
        let credentials = OpenStackCredentials::new(LOGIN, PASSWORD, "", "", "");
        store.save("work", &credentials).unwrap();
        let mut profiles = Profiles::load_from_dir(dir.path()).unwrap();
        profiles.set_profile("work", Profile::default()).unwrap();
        profiles.save().unwrap();
        let approvals = MemoryApprovals::default();
        approvals
            .save("work", &ProfileAccess::new(AccessLevel::Write, Vec::new()))
            .unwrap();
        let mut ui = ScriptedUi::default();
        let mut env = AuthEnv {
            store: store.clone(),
            profiles_dir: dir.path().to_path_buf(),
            identity_base: String::new(),
            approvals: Some(&approvals),
            token_cache: no_cache,
            ui: &mut ui,
        };
        let mut args = LogoutArgs {
            profile: "work".into(),
            forget: false,
            yes: true,
        };
        logout(&mut env, &args).unwrap();
        assert!(store.load("work").unwrap().is_none());
        assert!(
            Profiles::load_from_dir(dir.path())
                .unwrap()
                .profiles
                .contains_key("work")
        );
        assert!(approvals.load("work").unwrap().is_some());

        store.save("work", &credentials).unwrap();
        args.forget = true;
        logout(&mut env, &args).unwrap();
        assert!(store.load("work").unwrap().is_none());
        assert!(
            !Profiles::load_from_dir(dir.path())
                .unwrap()
                .profiles
                .contains_key("work")
        );
        assert!(approvals.load("work").unwrap().is_none());
    }
}
