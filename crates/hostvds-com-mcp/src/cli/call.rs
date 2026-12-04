//! `hostvds-com-mcp call` — вызов инструментов сервера из консоли.
//!
//! Сервер собирается так же, как в `serve` (настройки профиля, одобрение на macOS), и
//! вызывается MCP-клиентом в этом же процессе ([`mcp_kit::call`]): проверка аргументов,
//! уровни доступа и вырезание учётных данных те же, что у агента. Если в профиле включены
//! наборы по запросу, доступны все наборы.

use std::process::ExitCode;
use std::sync::Arc;

use anyhow::anyhow;
use clap::Args;
use hostvds_com_api::credentials::KeyringStore;
use mcp_kit::approval;
use mcp_kit::call::{self, CallArgs, Session, TerminalIo};

use crate::cli::serve::{Setup, init_logging};
use crate::clients::EXE_STEM;
use crate::profiles::{DEFAULT_PROFILE, Profiles, validate_profile_name};

const CALL_HELP: &str = "\
Without TOOL, lists the tools the profile can use, with their access level. With TOOL and \
--schema, prints the input schema of the tool. Otherwise calls the tool and prints its result; \
the exit code is 1 when the tool returns an error.

Arguments: `name=value` takes the type from the tool's schema (numbers, booleans, JSON arrays \
and objects; a comma-separated list for an array of strings), `name:=JSON` is always JSON, and \
--args takes all arguments as one JSON object (`-` reads it from stdin). Examples:
  hostvds-com-mcp call list_servers jq='[.servers[] | {id, name}]'
  hostvds-com-mcp call api_request method=GET path=/compute/v2.1/flavors

Options (--profile, --args, --schema, --yes, --raw) go before the first tool argument: \
everything after it is passed to the tool.

The settings are those of the profile, as in `serve`; they are changed only with \
`hostvds-com-mcp ui`. On macOS, the access must be approved there. If the profile loads \
toolsets on demand, every toolset is available here. Destructive tools ask for confirmation \
unless --yes is given.";

#[derive(Debug, Clone, Args)]
#[command(after_help = CALL_HELP)]
pub struct CallCommand {
    /// Profile with the credentials and the settings of the server.
    #[arg(long, default_value = DEFAULT_PROFILE)]
    pub profile: String,
    #[command(flatten)]
    pub call: CallArgs,
}

pub async fn run(args: CallCommand) -> anyhow::Result<ExitCode> {
    validate_profile_name(&args.profile)?;
    let settings = Profiles::load()?.settings(&args.profile).for_console();
    init_logging(settings.log_level.as_deref())?;
    let approvals = approval::platform_store(EXE_STEM);
    let setup = Setup::load(
        &args.profile,
        &settings,
        Arc::new(KeyringStore),
        approvals.as_deref(),
    )?;
    if let Some(warning) = &setup.warning {
        eprintln!("{EXE_STEM}: {warning}");
    }
    let outcome = call_with(setup, &args.call, &mut TerminalIo::default()).await?;
    Ok(ExitCode::from(outcome.exit_code()))
}

/// Собирает сервер из `setup` и выполняет `call`. Отдельно от [`run`] для тестов.
pub async fn call_with(
    setup: Setup,
    args: &CallArgs,
    io: &mut dyn call::CallIo,
) -> anyhow::Result<call::CallOutcome> {
    let session = Session::start(setup.server()?)
        .await
        .map_err(|err| anyhow!(err))?;
    let outcome = call::run(&session, args, io).await;
    session.close().await;
    outcome.map_err(|err| anyhow!(err))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;
    use std::io::{self, Write};

    use clap::Parser;
    use hostvds_com_api::OpenStackClient;
    use hostvds_com_api::credentials::{CredentialStore, InMemoryStore, OpenStackCredentials};
    use hostvds_com_api::spec::Api;
    use mcp_kit::{AccessLevel, ProfileAccess};
    use serde_json::json;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::profiles::Profile;

    pub(crate) const TOKEN: &str = "call-test-token-LEAKCHECK";
    pub(crate) const PASSWORD: &str = "call-test-password-LEAKCHECK";

    #[derive(Debug, Parser)]
    struct Wrapper {
        #[command(flatten)]
        call: CallCommand,
    }

    fn parse(args: &[&str]) -> CallCommand {
        let mut argv = vec!["call"];
        argv.extend_from_slice(args);
        Wrapper::try_parse_from(argv).unwrap().call
    }

    #[derive(Default)]
    struct BufferIo {
        out: Vec<u8>,
        confirm: bool,
        asked: Vec<String>,
    }

    impl call::CallIo for BufferIo {
        fn out(&mut self) -> &mut dyn Write {
            &mut self.out
        }
        fn read_stdin(&mut self) -> io::Result<String> {
            Ok(String::new())
        }
        fn confirm(&mut self, question: &str) -> io::Result<bool> {
            self.asked.push(question.to_owned());
            Ok(self.confirm)
        }
    }

    /// Заглушка облака: Keystone выдаёт токен, остальные службы — по путям теста.
    pub(crate) async fn cloud() -> MockServer {
        let api = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/identity/v3/auth/tokens"))
            .respond_with(
                ResponseTemplate::new(201)
                    .append_header("X-Subject-Token", TOKEN)
                    .set_body_json(json!({"token": {
                        "expires_at": "2999-01-01T00:00:00Z",
                        "catalog": [{"type": "compute", "endpoints": [
                            {"interface": "public", "region": "eu-west2", "url": "https://c"}
                        ]}]
                    }})),
            )
            .mount(&api)
            .await;
        api
    }

    /// Сервер профиля с учётными данными в памяти и всеми службами на заглушке `api`.
    pub(crate) fn load_setup(profile: &Profile, api: &MockServer) -> Setup {
        let store = Arc::new(InMemoryStore::new());
        store
            .save(
                "ci",
                &OpenStackCredentials::new("tester", PASSWORD, "", "", ""),
            )
            .unwrap();
        let settings = profile.clone().for_console();
        let mut setup = Setup::load("ci", &settings, store.clone(), None).unwrap();
        let bases: BTreeMap<Api, String> = Api::ALL
            .into_iter()
            .map(|service| (service, format!("{}/{}", api.uri(), service.base_key())))
            .collect();
        setup.client = OpenStackClient::new(bases, store, "ci".into(), 256 * 1024).unwrap();
        // В тестах текущий бинарник — тестовый, подкоманды `jq-worker` у него нет.
        setup.options.jq = hostvds_com_mcp_core::JqRunner::in_process();
        setup
    }

    pub(crate) fn profile(level: AccessLevel) -> Profile {
        Profile {
            access: ProfileAccess::new(level, Vec::new()),
            // Наборы по запросу в профиле не мешают консоли.
            dynamic_toolsets: true,
            toolsets: vec!["volumes".into()],
            ..Profile::default()
        }
    }

    #[test]
    fn options_go_before_tool_arguments() {
        assert_eq!(parse(&[]).profile, "default");
        let args = parse(&["--profile", "ci", "get_server", "server_id=s1", "jq={id}"]);
        assert_eq!(args.profile, "ci");
        assert_eq!(args.call.tool.as_deref(), Some("get_server"));
        assert_eq!(args.call.params, ["server_id=s1", "jq={id}"]);
        assert!(parse(&["get_server", "--schema"]).call.schema);
    }

    #[tokio::test]
    async fn lists_and_calls_tools_within_the_profile_access() {
        let api = cloud().await;
        Mock::given(method("GET"))
            .and(path("/compute/v2.1/servers/detail"))
            .and(header("x-auth-token", TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "servers": [{"id": "s1", "name": "web", "adminPass": "leak-me-please"}]
            })))
            .expect(1)
            .mount(&api)
            .await;

        let args = parse(&["--profile", "ci"]);
        let mut io = BufferIo::default();
        let outcome = call_with(
            load_setup(&profile(AccessLevel::Read), &api),
            &args.call,
            &mut io,
        )
        .await
        .unwrap();
        assert_eq!(outcome.exit_code(), 0);
        let list = String::from_utf8(io.out).unwrap();
        // Все наборы, но только чтение: инструментов записи и наборов по запросу нет.
        assert!(list.contains("list_servers"), "{list}");
        assert!(list.contains("list_volumes"), "{list}");
        assert!(!list.contains("create_server"), "{list}");
        assert!(!list.contains("enable_toolset"), "{list}");

        let args = parse(&["--profile", "ci", "list_servers"]);
        let mut io = BufferIo::default();
        call_with(
            load_setup(&profile(AccessLevel::Read), &api),
            &args.call,
            &mut io,
        )
        .await
        .unwrap();
        let out = String::from_utf8(io.out).unwrap();
        assert!(out.contains("web"), "{out}");
        assert!(
            !out.contains(TOKEN) && !out.contains("leak-me-please"),
            "{out}"
        );
    }

    #[tokio::test]
    async fn destructive_tools_ask_first() {
        let api = cloud().await;
        let args = parse(&["--profile", "ci", "delete_server", "server_id=s1"]);
        let mut io = BufferIo::default();
        let setup = load_setup(&profile(AccessLevel::Destructive), &api);
        let err = call_with(setup, &args.call, &mut io).await.unwrap_err();
        assert!(err.to_string().contains("delete_server"), "{err}");
        assert_eq!(io.asked.len(), 1);
        assert!(api.received_requests().await.unwrap().is_empty());
    }
}
