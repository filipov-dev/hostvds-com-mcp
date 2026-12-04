//! `hostvds-com-mcp ui` — TUI профилей ([`mcp_kit::tui`]): профили и их настройки, права и
//! одобрение на macOS, регистрации в Claude Code и Codex, проверка учётных данных в облаке и
//! инструменты с вызовом.
//!
//! Настройки сервера меняются только здесь. В этом модуле — сервисная часть
//! ([`HostvdsAdapter`]): чтение и запись `profiles.toml`, проверка настроек как при запуске
//! ([`local_options`]), состояние учётных данных (без секретов), проверочный вход в облако,
//! сборка сервера и повторная регистрация. Сервер для инструментов собирается так же, как
//! `serve`, с наборами [`mcp_kit::settings::ProfileConfig::console_toolsets`].
//!
//! Учётные данные облака TUI не вводит (в [`mcp_kit::tui`] нет скрытого ввода): их
//! сохраняет `hostvds-com-mcp auth login`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::anyhow;
use clap::Args;
use hostvds_com_api::credentials::{CredentialStore, KeyringStore, OpenStackCredentials};
use hostvds_com_mcp_core::available_toolsets;
use mcp_kit::approval;
use mcp_kit::call::Session;
use mcp_kit::exe::registration_path;
use mcp_kit::registrations::{self, Registration, ServerIdentity};
use mcp_kit::removed;
use mcp_kit::settings::{ProfileConfig, SettingsSpec, ToolsetChoice};
use mcp_kit::tui::{self, Field, ProfileView, ServiceAdapter};
use rmcp::model::{CallToolResult, JsonObject, Tool};
use serde_json::Value;

use crate::cli::serve::{Setup, local_options};
use crate::clients::claude::{self, SystemRunner};
use crate::clients::{EXE_STEM, IDENTITY, Scope, ServerSpec, codex};
use crate::profiles::{Profiles, config_dir};
use crate::ui::CaptureUi;

const UI_HELP: &str = "\
Tabs of the selected profile:
  1 Profile   the cloud account (never the password), the access and whether it is approved
  2 Settings  access, directories for local files, toolsets, request timeout, response limit
              and logs of the server
  3 Clients   where the server is registered in Claude Code and Codex, and what is wrong there
  4 Account   signs in to the cloud with the stored credentials: the project, the region and
              the services
  5 Tools     the tools the profile gives the agent

Settings: the right arrow moves to the rows, Enter or Space changes a row, x removes or resets \
it, r, w and d set the access level, a adds a directory, * turns on all toolsets and 0 the \
default ones, u undoes the changes, s saves them. The settings take effect after the MCP client \
restarts. On macOS, saving more access than was approved asks for Touch ID or the macOS \
password; access that is not approved does not take effect.

Clients: f registers the selected entry again as `hostvds-com-mcp serve --profile <profile>`.

The cloud credentials are not entered here: store them with `hostvds-com-mcp auth login \
--profile <profile>`.";

#[derive(Debug, Clone, Args)]
#[command(after_help = UI_HELP)]
pub struct UiArgs {}

pub async fn run(_args: UiArgs) -> anyhow::Result<()> {
    let adapter = HostvdsAdapter {
        dir: config_dir(),
        store: Arc::new(KeyringStore),
        exe: registration_path()
            .map_err(|err| anyhow!("cannot determine the path of {EXE_STEM}: {err}"))?,
        codex_home: codex::default_codex_home().ok(),
    };
    tui::run(&adapter).await.map_err(|err| anyhow!(err))
}

/// Сервисная часть TUI для облака hostvds.com.
pub struct HostvdsAdapter {
    /// Каталог `profiles.toml`.
    pub dir: PathBuf,
    pub store: Arc<dyn CredentialStore>,
    /// Путь к бинарнику для повторной регистрации.
    pub exe: PathBuf,
    /// `$CODEX_HOME`; `None` — не определить (тогда Codex не регистрируется заново).
    pub codex_home: Option<PathBuf>,
}

impl HostvdsAdapter {
    fn profiles(&self) -> Result<Profiles, String> {
        Profiles::load_from_dir(&self.dir).map_err(|err| format!("{err:#}"))
    }

    fn setup(&self, profile: &str) -> Result<Setup, String> {
        let settings = self.profiles()?.settings(profile).for_console();
        let approvals = approval::platform_store(EXE_STEM);
        Setup::load(profile, &settings, self.store.clone(), approvals.as_deref())
            .map_err(|err| format!("{err:#}"))
    }

    async fn session(&self, profile: &str) -> Result<Session, String> {
        let server = self
            .setup(profile)?
            .server()
            .map_err(|err| format!("{err:#}"))?;
        Session::start(server).await.map_err(|err| err.to_string())
    }

    fn profile_fields(&self, name: &str) -> Vec<Field> {
        match self.store.load(name) {
            Ok(Some(credentials)) => credential_fields(&credentials),
            Ok(None) => vec![Field::new(
                "Credentials",
                format!("missing: run `{EXE_STEM} auth login --profile {name}`"),
            )],
            Err(err) => vec![Field::new(
                "Credentials",
                format!("cannot read the keychain: {err}"),
            )],
        }
    }
}

/// Учётная запись без секретов.
fn credential_fields(credentials: &OpenStackCredentials) -> Vec<Field> {
    let method = if credentials.is_application() {
        "application credential"
    } else {
        "password"
    };
    let region = if credentials.region().is_empty() {
        "the default cluster"
    } else {
        credentials.region()
    };
    vec![
        Field::new(
            "Credentials",
            format!("stored in the system keychain ({method})"),
        ),
        Field::new("Login", credentials.login()),
        Field::new(
            "Project",
            format!(
                "{} (domain {})",
                credentials.project(),
                credentials.project_domain()
            ),
        ),
        Field::new("Region", region),
    ]
}

impl ServiceAdapter for HostvdsAdapter {
    fn bin(&self) -> &str {
        EXE_STEM
    }

    fn service_name(&self) -> &str {
        "hostvds.com cloud"
    }

    fn identity(&self) -> ServerIdentity<'_> {
        IDENTITY
    }

    fn load_profiles(&self) -> Result<Vec<ProfileView>, String> {
        let profiles = self.profiles()?;
        Ok(profiles
            .profiles
            .iter()
            .map(|(name, settings)| ProfileView {
                name: name.clone(),
                config: settings.config(),
                fields: self.profile_fields(name),
            })
            .collect())
    }

    fn settings(&self) -> SettingsSpec {
        SettingsSpec {
            toolsets: available_toolsets()
                .into_iter()
                .map(|toolset| ToolsetChoice {
                    slug: toolset.slug.to_owned(),
                    description: toolset.description.to_owned(),
                    default: toolset.default,
                })
                .collect(),
            dynamic_toolsets: true,
            grants: Vec::new(),
        }
    }

    fn check_config(&self, config: &ProfileConfig) -> Result<(), String> {
        local_options(config)
            .map(|_| ())
            .map_err(|err| format!("{err:#}"))
    }

    fn save_config(&self, profile: &str, config: &ProfileConfig) -> Result<(), String> {
        let mut profiles = self.profiles()?;
        let mut settings = profiles.profiles.get(profile).cloned().unwrap_or_default();
        settings.set_config(config);
        profiles
            .set_profile(profile, settings)
            .and_then(|()| profiles.save())
            .map_err(|err| format!("{err:#}"))
    }

    async fn check_account(&self, profile: &str) -> Result<Vec<Field>, String> {
        let credentials = match self.store.load(profile) {
            Ok(Some(credentials)) => credentials,
            Ok(None) => {
                return Err(format!(
                    "profile `{profile}` has no credentials: run `{EXE_STEM} auth login \
                     --profile {profile}`"
                ));
            }
            Err(err) => return Err(format!("cannot read the keychain: {err}")),
        };
        let setup = self.setup(profile)?;
        let mut fields = credential_fields(&credentials);
        match setup.client.service_catalog().await {
            Ok(catalog) => {
                let (services, regions) = catalog_summary(&catalog);
                fields.push(Field::new("Sign-in", "works"));
                fields.push(Field::new("Services", services));
                fields.push(Field::new("Regions", regions));
            }
            Err(err) => fields.push(Field::new(
                "Sign-in",
                format!("failed: {}", setup.client.scrub(err.to_string())),
            )),
        }
        Ok(fields)
    }

    async fn tools(&self, profile: &str) -> Result<Vec<Tool>, String> {
        let session = self.session(profile).await?;
        let tools = session.tools().await.map_err(|err| err.to_string());
        session.close().await;
        tools
    }

    async fn call_tool(
        &self,
        profile: &str,
        tool: &str,
        arguments: JsonObject,
    ) -> Result<CallToolResult, String> {
        let session = self.session(profile).await?;
        let result = session
            .call(tool, arguments)
            .await
            .map_err(|err| err.to_string());
        session.close().await;
        result
    }

    fn reregister(&self, registration: &Registration) -> Result<String, String> {
        reregister(
            registration,
            &self.exe,
            self.codex_home.as_deref(),
            std::env::current_dir().ok().as_deref(),
        )
    }
}

/// Службы и регионы из сервис-каталога Keystone (`[{type, endpoints: [{region}]}]`).
fn catalog_summary(catalog: &Value) -> (String, String) {
    let mut services = BTreeSet::new();
    let mut regions = BTreeSet::new();
    for service in catalog.as_array().into_iter().flatten() {
        if let Some(kind) = service.get("type").and_then(Value::as_str) {
            services.insert(kind.to_owned());
        }
        for endpoint in service
            .get("endpoints")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(region) = endpoint
                .get("region")
                .or_else(|| endpoint.get("region_id"))
                .and_then(Value::as_str)
            {
                regions.insert(region.to_owned());
            }
        }
    }
    let join = |set: BTreeSet<String>| {
        if set.is_empty() {
            "-".to_owned()
        } else {
            set.into_iter().collect::<Vec<_>>().join(", ")
        }
    };
    (join(services), join(regions))
}

/// Регистрирует запись заново: `serve --profile <профиль>` и путь к текущему бинарнику; имя,
/// область и окружение остаются. Если так записать нельзя, ошибка говорит, что сделать
/// руками. Удалённые флаги записи перечисляются: профиль мог не содержать этих настроек.
fn reregister(
    registration: &Registration,
    exe: &Path,
    codex_home: Option<&Path>,
    cwd: Option<&Path>,
) -> Result<String, String> {
    let name = &registration.name;
    if !registration.is_stdio_serve() {
        return Err(format!(
            "`{name}` does not run `{EXE_STEM} serve` over stdio; change it by hand"
        ));
    }
    let spec = ServerSpec::new(name, exe, &registration.serve.profile)
        .map_err(|err| format!("{err:#}"))?;
    let removed = if registration.serve.removed.is_empty() {
        String::new()
    } else {
        format!(
            ". Removed options: {}. Check them on tab 2 (Settings): the profile may not have \
             these settings",
            removed::describe(&registration.serve.removed)
        )
    };
    let by_hand = |reason: &str| {
        format!(
            "`{name}` {reason}; change its command there by hand to `{}`{removed}",
            spec.display()
        )
    };

    let mut ui = CaptureUi::default();
    let done = match registration.client {
        registrations::Client::ClaudeCode => {
            let scope = match &registration.scope {
                registrations::Scope::User => Scope::User,
                registrations::Scope::Project(dir) if Some(dir.as_path()) == cwd => Scope::Project,
                other => return Err(by_hand(&format!("is registered for {other}"))),
            };
            // `claude mcp` заменяет запись целиком, а значения переменных программа не читает
            // и в аргументы не передаёт.
            if !registration.env_names.is_empty() {
                return Err(by_hand(&format!(
                    "has environment variables ({}) that a new registration would lose",
                    registration.env_names.join(", ")
                )));
            }
            claude::register(&mut SystemRunner, &mut ui, scope, &spec, true)
        }
        registrations::Client::Codex => {
            let home = codex_home.ok_or("cannot determine $CODEX_HOME")?;
            codex::register(&mut ui, home, &spec, true)
        }
    }
    .map_err(|err| format!("{err:#}"))?;
    if !done {
        return Err(ui
            .lines
            .last()
            .cloned()
            .unwrap_or_else(|| "not changed".into()));
    }
    Ok(format!(
        "{} now runs `{}` as `{name}`; restart the client to pick it up{removed}",
        registration.client.display_name(),
        spec.display(),
    ))
}

#[cfg(test)]
mod tests {
    use hostvds_com_api::credentials::InMemoryStore;
    use mcp_kit::settings::Limits;
    use mcp_kit::{AccessLevel, ProfileAccess};
    use serde_json::json;

    use super::*;
    use crate::clients::TEST_EXE;
    use crate::profiles::{DEFAULT_PROFILE, Profile};

    fn adapter(dir: &Path, store: Arc<InMemoryStore>) -> HostvdsAdapter {
        HostvdsAdapter {
            dir: dir.join("config"),
            store,
            exe: PathBuf::from(TEST_EXE),
            codex_home: Some(dir.join("codex")),
        }
    }

    #[test]
    fn shows_profiles_without_secrets_and_saves_settings() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryStore::new());
        store
            .save(
                "work",
                &OpenStackCredentials::new("tester", "tui-secret-password", "proj", "", "")
                    .with_region("eu-west2"),
            )
            .unwrap();
        let adapter = adapter(dir.path(), store);
        let mut profiles = adapter.profiles().unwrap();
        profiles.set_profile("work", Profile::default()).unwrap();
        profiles.set_profile("empty", Profile::default()).unwrap();
        profiles.save().unwrap();

        let views = adapter.load_profiles().unwrap();
        assert_eq!(views.len(), 2);
        let work = views.iter().find(|p| p.name == "work").unwrap();
        let text = format!("{:?}", work.fields);
        assert!(text.contains("stored in the system keychain"), "{text}");
        assert!(text.contains("eu-west2"), "{text}");
        assert!(!text.contains("tui-secret-password"), "{text}");
        let empty = views.iter().find(|p| p.name == "empty").unwrap();
        assert!(format!("{:?}", empty.fields).contains("auth login --profile empty"));

        let config = ProfileConfig {
            access: ProfileAccess::new(
                AccessLevel::Destructive,
                vec![dir.path().canonicalize().unwrap()],
            ),
            toolsets: vec!["volumes".into()],
            dynamic_toolsets: true,
            tools_file: Vec::new(),
            limits: Limits {
                timeout: Some(5),
                max_response_bytes: Some(1000),
                log_level: Some("debug".into()),
            },
        };
        adapter.check_config(&config).unwrap();
        adapter.save_config("work", &config).unwrap();
        let saved = adapter.profiles().unwrap().settings("work");
        assert_eq!(saved.config(), config);
        // Новый профиль сохраняется тоже.
        adapter.save_config("fresh", &config).unwrap();
        assert!(adapter.profiles().unwrap().profiles.contains_key("fresh"));
    }

    #[test]
    fn settings_offer_every_toolset_and_reject_tools_files() {
        let dir = tempfile::tempdir().unwrap();
        let adapter = adapter(dir.path(), Arc::new(InMemoryStore::new()));
        let spec = adapter.settings();
        assert_eq!(spec.toolsets.len(), hostvds_com_api::spec::toolsets().len());
        assert!(spec.toolsets.iter().all(|toolset| toolset.default));
        assert!(spec.dynamic_toolsets && spec.grants.is_empty());
        let err = adapter
            .check_config(&ProfileConfig {
                tools_file: vec![dir.path().join("tools.toml")],
                ..ProfileConfig::default()
            })
            .unwrap_err();
        assert!(err.contains("not supported"), "{err}");
        let err = adapter
            .check_config(&ProfileConfig {
                toolsets: vec!["repos".into()],
                ..ProfileConfig::default()
            })
            .unwrap_err();
        assert!(err.contains("unknown toolset `repos`"), "{err}");
    }

    #[test]
    fn catalog_summary_lists_services_and_regions() {
        let catalog = json!([
            {"type": "compute", "endpoints": [{"region": "eu-west2"}, {"region": "asia-east1"}]},
            {"type": "network", "endpoints": [{"region_id": "eu-west2"}]},
        ]);
        let (services, regions) = catalog_summary(&catalog);
        assert_eq!(services, "compute, network");
        assert_eq!(regions, "asia-east1, eu-west2");
        assert_eq!(catalog_summary(&json!({})), ("-".into(), "-".into()));
    }

    #[tokio::test]
    async fn account_without_credentials_says_what_to_do() {
        let dir = tempfile::tempdir().unwrap();
        let adapter = adapter(dir.path(), Arc::new(InMemoryStore::new()));
        let err = adapter.check_account("work").await.unwrap_err();
        assert!(err.contains("auth login --profile work"), "{err}");
    }

    fn registration(
        client: registrations::Client,
        scope: registrations::Scope,
        args: &[&str],
    ) -> Registration {
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        Registration {
            client,
            scope,
            name: "hostvds-com".into(),
            command: PathBuf::from(TEST_EXE),
            serve: registrations::parse_serve(&args, None, DEFAULT_PROFILE),
            args,
            env_names: vec![],
            enabled: true,
        }
    }

    #[test]
    fn reregisters_codex_with_the_profile_only() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("codex");
        std::fs::create_dir_all(&home).unwrap();
        let args = ["serve", "--profile", "work", "--allow-write"];
        std::fs::write(
            codex::config_path(&home),
            format!(
                "[mcp_servers.hostvds-com]\ncommand = {TEST_EXE:?}\nargs = {args:?}\n\
                 tool_timeout_sec = 30\n"
            ),
        )
        .unwrap();
        let reg = registration(
            registrations::Client::Codex,
            registrations::Scope::User,
            &args,
        );
        let message = reregister(&reg, Path::new(TEST_EXE), Some(&home), None).unwrap();
        assert!(message.contains("Codex now runs"), "{message}");
        assert!(
            message.contains("Removed options: `--allow-write`"),
            "{message}"
        );
        let text = std::fs::read_to_string(codex::config_path(&home)).unwrap();
        assert!(
            text.contains(&format!("args = {:?}\n", reg.repaired_args())),
            "{text}"
        );
        assert!(text.contains("tool_timeout_sec = 30"), "{text}");
    }

    #[test]
    fn other_registrations_are_changed_by_hand() {
        let here = Path::new(if cfg!(windows) { r"C:\here" } else { "/here" });
        let mut with_env = registration(
            registrations::Client::ClaudeCode,
            registrations::Scope::User,
            &["serve", "--profile", "work"],
        );
        with_env.env_names = vec!["RUST_LOG".into()];
        let err = reregister(&with_env, Path::new(TEST_EXE), None, Some(here)).unwrap_err();
        assert!(err.contains("RUST_LOG"), "{err}");
        assert!(err.contains("serve --profile work`"), "{err}");
        let local = registration(
            registrations::Client::ClaudeCode,
            registrations::Scope::Local(here.into()),
            &["serve", "--profile", "work"],
        );
        let err = reregister(&local, Path::new(TEST_EXE), None, Some(here)).unwrap_err();
        assert!(err.contains("local"), "{err}");
    }

    #[test]
    fn identity_matches_own_registrations() {
        let found = registrations::codex_toml(
            &format!(
                "[mcp_servers.hostvds-com]\ncommand = {TEST_EXE:?}\nargs = [\"serve\", \"--profile\", \"codex\", \"--allow-destructive\"]\n\n[mcp_servers.other]\ncommand = \"/usr/bin/node\"\nargs = []\n"
            ),
            &IDENTITY,
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].serve.profile, "codex");
        assert_eq!(found[0].serve.removed, ["--allow-destructive"]);
    }
}
