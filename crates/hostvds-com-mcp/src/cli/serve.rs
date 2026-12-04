//! `hostvds-com-mcp serve` — MCP-сервер через stdio.
//!
//! stdout занят протоколом MCP, всё остальное (логи, ошибки запуска) — только в stderr.
//! Всё берётся из профиля: учётные данные облака — из системного хранилища, настройки
//! сервера — из `profiles.toml` (их меняет только `hostvds-com-mcp ui`). Флагов, кроме
//! `--profile`, нет: прежние флаги разбирает [`mcp_kit::removed`]. На macOS права сверх
//! чтения ещё и должны быть одобрены владельцем ([`mcp_kit::approval`]).
//!
//! Учётные данные при запуске не проверяются: вход происходит при первом вызове
//! инструмента, а вызов без учётных данных возвращает ошибку с подсказкой
//! `hostvds-com-mcp auth login`.
//!
//! Настройки проверяет [`local_options`]: она же проверяет их в `ui` перед сохранением и в
//! `auth status`. Фильтры `jq` выполняются в дочернем процессе этого бинарника
//! ([`crate::cli::jq_worker`]).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use clap::Args;
use hostvds_com_api::OpenStackClient;
use hostvds_com_api::client::token_cache_path;
use hostvds_com_api::credentials::{CredentialStore, KeyringStore};
use hostvds_com_api::spec::AccessLevel;
use hostvds_com_mcp_core::{FilePolicy, HostvdsServer, ServerOptions, normalize_toolsets};
use mcp_kit::approval::{self, ApprovalStore};
use mcp_kit::settings::ProfileConfig;
use rmcp::ServiceExt;
use rmcp::transport::stdio;
use tracing_subscriber::EnvFilter;

use crate::cli::jq_worker;
use crate::clients::EXE_STEM;
use crate::profiles::{DEFAULT_PROFILE, Profile, Profiles, validate_profile_name};

/// Уровень логов в stderr, если его не задают ни настройки, ни `RUST_LOG`.
pub const DEFAULT_LOG_LEVEL: &str = "warn";

#[derive(Debug, Clone, Args)]
#[command(after_help = "\
The server takes everything from the profile: the cloud credentials from the system keychain \
(`hostvds-com-mcp auth login` stores them) and the settings from profiles.toml. The settings \
(access, directories for local files, toolsets, timeout, response limit, logs) are changed \
only in `hostvds-com-mcp ui` and take effect after the MCP client restarts; \
`hostvds-com-mcp auth status` shows them. On macOS, access above read-only takes effect only \
after the owner approved it in `ui` (Touch ID or the macOS password); without the approval the \
server runs read-only and says so in stderr.

Local files: file arguments of tools (`public_key_file` and `private_key_save_to` of \
`create_keypair`, `save_to` of `api_request`) must be inside the server's working directory \
(unless it is the filesystem root or the home directory), the system temp directory, or a \
directory of the profile. Paths are checked after resolving `..` and symbolic links, and \
existing files are never overwritten.

Logs go to stderr (stdout carries the MCP protocol). The level comes from the settings, \
otherwise from RUST_LOG, otherwise `warn`.")]
pub struct ServeArgs {
    /// Profile with the credentials and the settings of the server.
    #[arg(long, default_value = DEFAULT_PROFILE)]
    pub profile: String,
}

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    let profile = args.profile.as_str();
    validate_profile_name(profile)?;
    let settings = Profiles::load()?.settings(profile);
    init_logging(settings.log_level.as_deref())?;
    let approvals = approval::platform_store(EXE_STEM);
    let setup = Setup::load(
        profile,
        &settings,
        Arc::new(KeyringStore),
        approvals.as_deref(),
    )?;
    if let Some(warning) = &setup.warning {
        eprintln!("{EXE_STEM}: {warning}");
    }
    tracing::info!(
        profile,
        access = ?setup.options.max_access,
        toolsets = ?setup.options.toolsets,
        dynamic_toolsets = setup.options.dynamic_toolsets,
        roots = %setup.files.describe_roots(),
        "запуск MCP-сервера hostvds.com"
    );
    let running = setup
        .server()?
        .serve(stdio())
        .await
        .context("MCP initialization over stdio failed")?;
    running.waiting().await.context("MCP server task failed")?;
    Ok(())
}

/// Фильтр логов: из настроек, иначе `RUST_LOG`, иначе [`DEFAULT_LOG_LEVEL`].
fn log_filter(level: Option<&str>) -> anyhow::Result<EnvFilter> {
    match level {
        Some(level) => {
            EnvFilter::try_new(level).map_err(|err| anyhow!("invalid `log_level` `{level}`: {err}"))
        }
        None => {
            Ok(EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_LEVEL)))
        }
    }
}

/// Логи — только в stderr: stdout занят протоколом MCP.
pub fn init_logging(level: Option<&str>) -> anyhow::Result<()> {
    // Повторная инициализация (тесты) не ошибка: остаётся первый подписчик.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(log_filter(level)?)
        .try_init();
    Ok(())
}

/// Уровень доступа ядра по уровню из mcp-kit.
pub fn api_level(level: mcp_kit::AccessLevel) -> AccessLevel {
    match level {
        mcp_kit::AccessLevel::Read => AccessLevel::Read,
        mcp_kit::AccessLevel::Write => AccessLevel::Write,
        mcp_kit::AccessLevel::Destructive => AccessLevel::Destructive,
    }
}

/// Настройки ядра и политика файлов. Ошибка — с такими настройками сервер не запустится.
/// Сеть, учётные данные и одобрение не нужны.
pub fn local_options(config: &ProfileConfig) -> anyhow::Result<(ServerOptions, FilePolicy)> {
    config.validate().map_err(|err| anyhow!(err))?;
    if !config.tools_file.is_empty() {
        bail!(
            "custom tools files are not supported by {EXE_STEM}: remove them from the profile \
             (`api_request` calls any cloud operation within the access level)"
        );
    }
    log_filter(config.limits.log_level.as_deref())?;
    let toolsets = normalize_toolsets(&config.toolsets).map_err(|err| anyhow!(err))?;
    let options = ServerOptions {
        max_access: api_level(config.access.level),
        toolsets: (!toolsets.is_empty()).then_some(toolsets),
        dynamic_toolsets: config.dynamic_toolsets,
        jq: jq_worker::current_runner(),
        profile: None,
    };
    let access = config.access.canonicalized()?;
    let files = FilePolicy::with_defaults(&access.allow_path).map_err(|err| anyhow!(err))?;
    Ok((options, files))
}

/// Всё, что нужно для запуска сервера профиля: настройки ядра, политика файлов и клиент
/// облака.
pub struct Setup {
    pub options: ServerOptions,
    pub files: FilePolicy,
    pub client: OpenStackClient,
    /// Предупреждение для stderr: права профиля урезаны до одобренных (macOS).
    pub warning: Option<String>,
}

impl Setup {
    /// Собирает сервер профиля `profile` с настройками `settings` (учётные данные — из
    /// `store`, одобренные права — из `approvals`). `call` и `ui` передают сюда
    /// [`Profile::for_console`].
    pub fn load(
        profile: &str,
        settings: &Profile,
        store: Arc<dyn CredentialStore>,
        approvals: Option<&dyn ApprovalStore>,
    ) -> anyhow::Result<Self> {
        let mut config = settings.config();
        let invalid = || format!("invalid settings of profile `{profile}`");
        let verified =
            approval::verify(approvals, profile, &config.access).with_context(invalid)?;
        let warning = verified.warning(EXE_STEM, profile);
        config.access = verified.effective;
        let (mut options, files) = local_options(&config).with_context(invalid)?;
        options.profile = Some(profile.to_owned());

        let mut client = OpenStackClient::from_catalog(
            store,
            profile.to_owned(),
            config.limits.response_bytes(),
        )
        .context("cannot create the cloud client")?
        .with_timeout(Duration::from_secs(config.limits.timeout_secs()))
        .context("cannot create the cloud client")?;
        // Дисковый кэш токена: файл 0600 в каталоге кэша, сброс при 401 и по сроку.
        if let Some(cache) = token_cache_path(profile) {
            client = client.with_token_cache(cache);
        }
        Ok(Self {
            options,
            files,
            client,
            warning,
        })
    }

    pub fn server(self) -> anyhow::Result<HostvdsServer> {
        HostvdsServer::new(Arc::new(self.client), self.options, self.files)
            .map_err(|err| anyhow!(err))
    }
}

#[cfg(test)]
mod tests {
    use hostvds_com_api::credentials::InMemoryStore;
    use mcp_kit::ProfileAccess;
    use mcp_kit::approval::testing::MemoryStore as MemoryApprovals;
    use mcp_kit::settings::Limits;

    use super::*;

    fn profile(level: mcp_kit::AccessLevel) -> Profile {
        Profile {
            access: ProfileAccess::new(level, Vec::new()),
            ..Profile::default()
        }
    }

    #[test]
    fn unapproved_access_runs_read_only() {
        let approvals = MemoryApprovals::default();
        let setup = Setup::load(
            "work",
            &profile(mcp_kit::AccessLevel::Destructive),
            Arc::new(InMemoryStore::new()),
            Some(&approvals),
        )
        .unwrap();
        assert_eq!(setup.options.max_access, AccessLevel::Read);
        let warning = setup.warning.unwrap();
        assert!(warning.contains("hostvds-com-mcp ui"), "{warning}");

        approvals
            .save(
                "work",
                &ProfileAccess::new(mcp_kit::AccessLevel::Write, Vec::new()),
            )
            .unwrap();
        let setup = Setup::load(
            "work",
            &profile(mcp_kit::AccessLevel::Destructive),
            Arc::new(InMemoryStore::new()),
            Some(&approvals),
        )
        .unwrap();
        assert_eq!(setup.options.max_access, AccessLevel::Write);
        assert_eq!(setup.options.profile.as_deref(), Some("work"));

        // Без хранилища одобрений (Linux, Windows) права профиля действуют как записаны.
        let setup = Setup::load(
            "work",
            &profile(mcp_kit::AccessLevel::Destructive),
            Arc::new(InMemoryStore::new()),
            None,
        )
        .unwrap();
        assert_eq!(setup.options.max_access, AccessLevel::Destructive);
        assert!(setup.warning.is_none());
    }

    #[test]
    fn checks_settings_like_serve() {
        let ok = ProfileConfig::default();
        let (options, _) = local_options(&ok).unwrap();
        assert_eq!(options.max_access, AccessLevel::Read);
        assert!(options.toolsets.is_none());

        let mut bad = ProfileConfig {
            toolsets: vec!["nope".into()],
            ..ProfileConfig::default()
        };
        let err = local_options(&bad).unwrap_err().to_string();
        assert!(err.contains("unknown toolset `nope`"), "{err}");
        bad.toolsets.clear();
        bad.tools_file = vec![std::env::temp_dir().join("tools.toml")];
        let err = local_options(&bad).unwrap_err().to_string();
        assert!(err.contains("not supported"), "{err}");
        let bad = ProfileConfig {
            limits: Limits {
                log_level: Some("[".into()),
                ..Limits::default()
            },
            ..ProfileConfig::default()
        };
        assert!(local_options(&bad).is_err());
    }
}
