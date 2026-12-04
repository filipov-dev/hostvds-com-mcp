//! `hostvds-com-mcp connect` — подключение сервера к MCP-клиенту одной командой.
//!
//! Сценарий: учётные данные облака профиля (если их нет — ввод и проверочный вход, как в
//! `auth login`) → профиль в `profiles.toml` → запись сервера в конфигурацию клиента после
//! подтверждения. Учётные данные не проходят через агента и не попадают ни в аргументы, ни в
//! конфигурацию клиента: клиент получает только `hostvds-com-mcp serve --profile <профиль>`.
//!
//! Настройки профиля (права, наборы и остальное) `connect` не меняет: новый профиль — только
//! чтение, остальное — в `hostvds-com-mcp ui`.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::Args;
use hostvds_com_api::client::token_cache_path;
use hostvds_com_api::credentials::KeyringStore;
use hostvds_com_api::spec::{Api, base_url};
use mcp_kit::approval;
use mcp_kit::exe::registration_path;
use mcp_kit::registrations::ConfigPaths;

use crate::cli::auth::{self, AuthEnv};
use crate::clients::claude::{self, CommandRunner, SystemRunner};
use crate::clients::{ClientKind, DEFAULT_SERVER_NAME, EXE_STEM, Scope, ServerSpec, codex};
use crate::profiles::{Profiles, config_dir, validate_profile_name};
use crate::ui::TerminalUi;

#[derive(Debug, Clone, Args)]
#[command(after_help = "\
If the profile has no credentials yet, connect asks for them as `hostvds-com-mcp auth login` \
does (the password with hidden input), signs in to check them and stores them only in the \
system keychain under the profile name. The client config gets only the command \
`hostvds-com-mcp serve --profile <profile>`.

A new profile is read-only. connect does not change the settings of an existing profile: the \
access, toolsets and other settings are changed only in `hostvds-com-mcp ui`.

An entry of this server with the same name is updated. In Claude Code it is added again, so \
connect does this only when no environment variables of the entry would be lost; otherwise it \
changes nothing and tells you what to do. An entry that already runs this command is left as \
it is. In Codex only `command` and `args` change.

Use a separate profile for every client, so each can be changed on its own.")]
pub struct ConnectArgs {
    /// MCP client to register the server in.
    #[arg(value_enum)]
    pub client: ClientKind,
    /// Profile name. Defaults to the client name.
    #[arg(long)]
    pub profile: Option<String>,
    /// MCP server name in the client config.
    #[arg(long, default_value = DEFAULT_SERVER_NAME)]
    pub name: String,
    /// Where to register the server in the client. Codex supports only `user`.
    #[arg(long, value_enum, default_value_t = Scope::User)]
    pub scope: Scope,
    /// Do not ask for confirmation: keep stored credentials and change the client config.
    ///
    /// An entry with the same name that does not run hostvds-com-mcp is never replaced with
    /// --yes.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

pub async fn run(args: ConnectArgs) -> anyhow::Result<()> {
    let exe = registration_path().context("cannot determine the path of hostvds-com-mcp")?;
    let codex_home = match args.client {
        ClientKind::Codex => codex::default_codex_home()?,
        ClientKind::ClaudeCode => PathBuf::new(),
    };
    let approvals = approval::platform_store(EXE_STEM);
    let mut ui = TerminalUi;
    let mut env = ConnectEnv {
        auth: AuthEnv {
            store: Arc::new(KeyringStore),
            profiles_dir: config_dir(),
            identity_base: base_url(Api::Identity).to_owned(),
            approvals: approvals.as_deref(),
            token_cache: token_cache_path,
            ui: &mut ui,
        },
        runner: &mut SystemRunner,
        exe,
        codex_home,
        paths: ConfigPaths::discover(std::env::current_dir().ok().as_deref()),
    };
    connect(&mut env, &args).await
}

/// Зависимости `connect`; в тестах подменяются хранилищем в памяти и временными каталогами.
pub struct ConnectEnv<'a> {
    pub auth: AuthEnv<'a>,
    pub runner: &'a mut dyn CommandRunner,
    pub exe: PathBuf,
    pub codex_home: PathBuf,
    /// Где искать прежнюю запись Claude Code.
    pub paths: ConfigPaths,
}

pub async fn connect(env: &mut ConnectEnv<'_>, args: &ConnectArgs) -> anyhow::Result<()> {
    let client = args.client;
    let profile = args
        .profile
        .clone()
        .unwrap_or_else(|| client.name().to_owned());
    validate_profile_name(&profile)?;

    // Всё, что можно проверить без вопросов, — до первого вопроса пользователю.
    let spec = ServerSpec::new(&args.name, &env.exe, &profile)?;
    let claude_up_to_date =
        client == ClientKind::ClaudeCode && claude::is_up_to_date(&env.paths, args.scope, &spec)?;
    match client {
        ClientKind::ClaudeCode if claude_up_to_date => {}
        ClientKind::ClaudeCode => claude::ensure_available(env.runner)?,
        ClientKind::Codex => codex::ensure_scope(args.scope)?,
    }

    // Учётные данные: сохранённые можно оставить, иначе — ввод и проверочный вход.
    let stored = env
        .auth
        .store
        .load(&profile)
        .with_context(|| format!("cannot read the credentials of profile `{profile}`"))?;
    let keep = match &stored {
        None => false,
        Some(credentials) => {
            env.auth.ui.say(&format!(
                "Profile `{profile}` already has credentials of `{}` in the system keychain.",
                credentials.login()
            ));
            args.yes || env.auth.ui.confirm("Keep the stored credentials?", true)?
        }
    };
    if keep {
        auth::ensure_profile(&mut env.auth, &profile)?;
    } else if !auth::ask_and_store(&mut env.auth, &profile).await? {
        bail!(
            "the credentials of profile `{profile}` were not stored; the client config was not \
             changed"
        );
    }

    let ui = &mut *env.auth.ui;
    let registered = match client {
        ClientKind::ClaudeCode if claude_up_to_date => {
            ui.say("Claude Code config already up to date.");
            true
        }
        ClientKind::ClaudeCode => claude::register(env.runner, ui, args.scope, &spec, args.yes)?,
        ClientKind::Codex => codex::register(ui, &env.codex_home, &spec, args.yes)?,
    };
    if registered {
        ui.say(&format!(
            "Done: {} now runs `{}` as MCP server `{}`. Restart the client to pick it up.",
            client.display_name(),
            spec.display(),
            spec.name
        ));
    } else {
        ui.say(&format!(
            "{} config was not changed. The credentials and the profile are kept; re-run \
             `{EXE_STEM} connect {}` to register later.",
            client.display_name(),
            client.name()
        ));
    }
    let access = Profiles::load_from_dir(&env.auth.profiles_dir)?
        .settings(&profile)
        .config()
        .access
        .summary();
    env.auth.ui.say(&format!(
        "Access in the profile: {access}. Change the access, toolsets and other settings of the \
         profile with `{EXE_STEM} ui`."
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use hostvds_com_api::credentials::{CredentialStore, InMemoryStore, OpenStackCredentials};

    use super::*;
    use crate::clients::TEST_EXE;
    use crate::clients::claude::testing::FakeRunner;
    use crate::profiles::PROFILES_FILE;
    use crate::ui::testing::ScriptedUi;

    fn args(client: ClientKind) -> ConnectArgs {
        ConnectArgs {
            client,
            profile: None,
            name: DEFAULT_SERVER_NAME.into(),
            scope: Scope::User,
            yes: true,
        }
    }

    fn no_cache(_: &str) -> Option<PathBuf> {
        None
    }

    #[tokio::test]
    async fn codex_with_stored_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("codex");
        std::fs::create_dir_all(&home).unwrap();
        let store = Arc::new(InMemoryStore::new());
        store
            .save(
                "codex",
                &OpenStackCredentials::new("tester", "connect-secret-pw", "", "", ""),
            )
            .unwrap();
        let mut ui = ScriptedUi::default();
        let mut runner = FakeRunner::default();
        let mut env = ConnectEnv {
            auth: AuthEnv {
                store,
                profiles_dir: dir.path().join("config"),
                identity_base: String::new(),
                approvals: None,
                token_cache: no_cache,
                ui: &mut ui,
            },
            runner: &mut runner,
            exe: PathBuf::from(TEST_EXE),
            codex_home: home.clone(),
            paths: ConfigPaths::default(),
        };
        connect(&mut env, &args(ClientKind::Codex)).await.unwrap();
        let config = std::fs::read_to_string(codex::config_path(&home)).unwrap();
        assert!(config.contains("[mcp_servers.hostvds-com]"), "{config}");
        assert!(config.contains("\"--profile\", \"codex\""), "{config}");
        assert!(!config.contains("connect-secret-pw"), "{config}");
        let profiles = std::fs::read_to_string(dir.path().join("config").join(PROFILES_FILE));
        assert!(profiles.unwrap().contains("[profiles.codex]"));
        let text = ui.text();
        assert!(text.contains("Access in the profile: read"), "{text}");
        assert!(runner.calls.is_empty());
    }

    #[tokio::test]
    async fn codex_supports_only_user_scope() {
        let dir = tempfile::tempdir().unwrap();
        let mut ui = ScriptedUi::default();
        let mut runner = FakeRunner::default();
        let mut env = ConnectEnv {
            auth: AuthEnv {
                store: Arc::new(InMemoryStore::new()),
                profiles_dir: dir.path().to_path_buf(),
                identity_base: String::new(),
                approvals: None,
                token_cache: no_cache,
                ui: &mut ui,
            },
            runner: &mut runner,
            exe: PathBuf::from(TEST_EXE),
            codex_home: dir.path().to_path_buf(),
            paths: ConfigPaths::default(),
        };
        let mut args = args(ClientKind::Codex);
        args.scope = Scope::Project;
        assert!(connect(&mut env, &args).await.is_err());
        // Ни одного вопроса до проверки области.
        assert!(ui.prompts.is_empty());
    }
}
