//! Сквозная проверка: сервер в процессе, клиент `rmcp` через in-memory транспорт, облако
//! (Keystone и службы) подменено `wiremock`. Реальное облако, keychain и сеть не
//! используются.

use std::collections::BTreeMap;
use std::sync::Arc;

use hostvds_com_mcp_core::hostvds_com_api::credentials::{
    CredentialStore, InMemoryStore, OpenStackCredentials,
};
use hostvds_com_mcp_core::hostvds_com_api::spec::Api;
use hostvds_com_mcp_core::hostvds_com_api::{AccessLevel, OpenStackClient};
use hostvds_com_mcp_core::{FilePolicy, HostvdsServer, JqRunner, ServerOptions};
use rmcp::model::{CallToolRequestParams, CallToolResult, JsonObject};
use rmcp::service::RunningService;
use rmcp::{RoleClient, ServiceExt};
use serde_json::{Value, json};
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "server-test-token-LEAKCHECK";
const PASSWORD: &str = "server-test-password-LEAKCHECK";

/// Облако: Keystone выдаёт токен; службы — по путям теста.
async fn cloud() -> MockServer {
    let api = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/v3/auth/tokens"))
        .respond_with(
            ResponseTemplate::new(201)
                .append_header("X-Subject-Token", TOKEN)
                .set_body_json(json!({"token": {
                    "expires_at": "2999-01-01T00:00:00Z",
                    "catalog": []
                }})),
        )
        .mount(&api)
        .await;
    api
}

fn client(api: &MockServer) -> OpenStackClient {
    let store = Arc::new(InMemoryStore::new());
    store
        .save(
            "test",
            &OpenStackCredentials::new("tester", PASSWORD, "", "", ""),
        )
        .unwrap();
    let bases: BTreeMap<Api, String> = Api::ALL
        .into_iter()
        .map(|service| (service, format!("{}/{}", api.uri(), service.base_key())))
        .collect();
    OpenStackClient::new(bases, store, "test".into(), 64 * 1024).unwrap()
}

fn options(max_access: AccessLevel) -> ServerOptions {
    ServerOptions {
        max_access,
        jq: JqRunner::in_process(),
        profile: Some("test".into()),
        ..ServerOptions::default()
    }
}

async fn start(
    api: &MockServer,
    options: ServerOptions,
    files: FilePolicy,
) -> RunningService<RoleClient, ()> {
    let server = HostvdsServer::new(Arc::new(client(api)), options, files).unwrap();
    let (server_io, client_io) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let running = server.serve(server_io).await.unwrap();
        let _ = running.waiting().await;
    });
    ().serve(client_io).await.unwrap()
}

fn args(value: Value) -> JsonObject {
    match value {
        Value::Object(map) => map,
        _ => panic!("не объект"),
    }
}

fn text(result: &CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// JSON ответа без заметки о вырезанных значениях (она идёт после пустой строки).
fn json_body(result: &CallToolResult) -> Value {
    let all = text(result);
    let json = all.split("\n\n").next().unwrap_or_default();
    serde_json::from_str(json).unwrap()
}

async fn call(
    client: &RunningService<RoleClient, ()>,
    name: &'static str,
    value: Value,
) -> CallToolResult {
    client
        .call_tool(CallToolRequestParams::new(name).with_arguments(args(value)))
        .await
        .unwrap()
}

async fn tool_names(client: &RunningService<RoleClient, ()>) -> Vec<String> {
    client
        .list_all_tools()
        .await
        .unwrap()
        .into_iter()
        .map(|tool| tool.name.to_string())
        .collect()
}

#[tokio::test]
async fn read_only_server_end_to_end() {
    let api = cloud().await;
    Mock::given(method("GET"))
        .and(path("/compute/v2.1/servers/detail"))
        .and(header("x-auth-token", TOKEN))
        .and(query_param("limit", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "servers": [{"id": "s1", "name": "web", "adminPass": "very-secret-admin-pass"}],
            "servers_links": [{
                "rel": "next",
                "href": "https://os-api.hostvds.com/compute/v2.1/servers/detail?limit=1&marker=s1"
            }]
        })))
        .expect(3)
        .mount(&api)
        .await;

    let client = start(&api, options(AccessLevel::Read), FilePolicy::disabled()).await;
    let info = client.peer_info().unwrap();
    let instructions = info.instructions.clone().unwrap_or_default();
    assert!(instructions.contains("read-only"), "{instructions}");

    let names = tool_names(&client).await;
    for expected in ["list_servers", "get_server", "api_search", "api_request"] {
        assert!(names.iter().any(|n| n == expected), "{expected}: {names:?}");
    }
    assert!(!names.iter().any(|n| n == "reboot_server"), "{names:?}");
    assert!(!names.iter().any(|n| n == "enable_toolset"), "{names:?}");

    // Пагинация — обёртка с маркером; учётные данные вырезаны, токен не виден.
    let result = call(&client, "list_servers", json!({"limit": 1})).await;
    assert_ne!(result.is_error, Some(true), "{}", text(&result));
    let body = json_body(&result);
    assert_eq!(body["pagination"]["next_marker"], "s1");
    assert_eq!(body["pagination"]["pass_as"], "marker");
    assert_eq!(body["result"]["servers"][0]["adminPass"], "[redacted]");
    let all = text(&result);
    assert!(!all.contains(TOKEN) && !all.contains(PASSWORD), "{all}");
    assert!(!all.contains("very-secret-admin-pass"), "{all}");

    // jq: фильтр после вырезания, пагинация остаётся снаружи.
    let result = call(
        &client,
        "list_servers",
        json!({"limit": 1, "jq": "[.servers[] | .name]"}),
    )
    .await;
    let body = json_body(&result);
    assert_eq!(body["result"], json!(["web"]));
    assert_eq!(body["pagination"]["next_marker"], "s1");

    // У `api_request` маркер передаётся в `query`.
    let result = call(
        &client,
        "api_request",
        json!({"method": "GET", "path": "/compute/v2.1/servers/detail", "query": {"limit": 1}}),
    )
    .await;
    let body = json_body(&result);
    assert_eq!(body["pagination"]["pass_as"], "query.marker");
    assert_eq!(body["pagination"]["next_marker"], "s1");

    // Сломанный фильтр — до запроса.
    let result = call(&client, "list_servers", json!({"jq": "[.servers"})).await;
    assert_eq!(result.is_error, Some(true));
}

#[tokio::test]
async fn disabled_and_renamed_tools_explain_themselves() {
    let api = cloud().await;
    let client = start(&api, options(AccessLevel::Read), FilePolicy::disabled()).await;

    let result = call(
        &client,
        "reboot_server",
        json!({"server_id": "s1", "type": "SOFT"}),
    )
    .await;
    assert_eq!(result.is_error, Some(true));
    let message = text(&result);
    assert!(message.contains("`write` access"), "{message}");
    assert!(message.contains("hostvds-com-mcp ui"), "{message}");

    let result = call(&client, "servers-list", json!({})).await;
    assert_eq!(result.is_error, Some(true));
    assert!(
        text(&result).contains("renamed to `list_servers`"),
        "{}",
        text(&result)
    );

    let err = client
        .call_tool(CallToolRequestParams::new("no_such_tool").with_arguments(JsonObject::new()))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("unknown tool"), "{err}");
    assert!(api.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn write_tools_and_api_request_respect_the_access_level() {
    let api = cloud().await;
    Mock::given(method("POST"))
        .and(path("/compute/v2.1/servers/s1/action"))
        .and(body_json(json!({"reboot": {"type": "SOFT"}})))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path("/network/v2.0/networks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"networks": []})))
        .expect(1)
        .mount(&api)
        .await;

    let client = start(&api, options(AccessLevel::Write), FilePolicy::disabled()).await;
    let names = tool_names(&client).await;
    assert!(names.iter().any(|n| n == "reboot_server"), "{names:?}");
    assert!(!names.iter().any(|n| n == "delete_server"), "{names:?}");

    let result = call(
        &client,
        "reboot_server",
        json!({"server_id": "s1", "type": "SOFT"}),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "{}", text(&result));

    let result = call(
        &client,
        "api_request",
        json!({"method": "GET", "path": "/network/v2.0/networks"}),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "{}", text(&result));

    // Удаление выше уровня сервера — и через `api_request`.
    let result = call(
        &client,
        "api_request",
        json!({"method": "DELETE", "path": "/compute/v2.1/servers/s1"}),
    )
    .await;
    assert_eq!(result.is_error, Some(true));
    assert!(text(&result).contains("destructive"), "{}", text(&result));
    // Вход в Keystone через `api_request` закрыт.
    let result = call(
        &client,
        "api_request",
        json!({"method": "POST", "path": "/identity/v3/auth/tokens", "body": {}}),
    )
    .await;
    assert_eq!(result.is_error, Some(true));
}

#[tokio::test]
async fn destructive_tools_need_confirm() {
    let api = cloud().await;
    Mock::given(method("DELETE"))
        .and(path("/compute/v2.1/servers/s1"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&api)
        .await;
    let client = start(
        &api,
        options(AccessLevel::Destructive),
        FilePolicy::disabled(),
    )
    .await;
    let result = call(&client, "delete_server", json!({"server_id": "s1"})).await;
    assert_eq!(result.is_error, Some(true));
    assert!(text(&result).contains("confirm"), "{}", text(&result));
    let result = call(
        &client,
        "delete_server",
        json!({"server_id": "s1", "confirm": true}),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "{}", text(&result));
}

#[tokio::test]
async fn api_request_saves_redacted_responses_inside_allowed_directories() {
    let api = cloud().await;
    Mock::given(method("GET"))
        .and(path("/compute/v2.1/servers/s1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "server": {"id": "s1", "adminPass": "saved-secret-pass"}
        })))
        .mount(&api)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let client = start(
        &api,
        options(AccessLevel::Read),
        FilePolicy::new(std::slice::from_ref(&root)).unwrap(),
    )
    .await;
    let target = root.join("server.json");
    let result = call(
        &client,
        "api_request",
        json!({"method": "GET", "path": "/compute/v2.1/servers/s1", "save_to": target}),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "{}", text(&result));
    let saved = std::fs::read_to_string(&target).unwrap();
    assert!(
        saved.contains("s1") && !saved.contains("saved-secret-pass"),
        "{saved}"
    );

    // Существующий файл не перезаписывается, путь вне каталогов отклоняется.
    let result = call(
        &client,
        "api_request",
        json!({"method": "GET", "path": "/compute/v2.1/servers/s1", "save_to": target}),
    )
    .await;
    assert_eq!(result.is_error, Some(true));
    let outside = std::env::current_dir().unwrap().join("outside.json");
    let result = call(
        &client,
        "api_request",
        json!({"method": "GET", "path": "/compute/v2.1/servers/s1", "save_to": outside}),
    )
    .await;
    assert_eq!(result.is_error, Some(true));
}

#[tokio::test]
async fn dynamic_toolsets_are_enabled_on_demand() {
    let api = cloud().await;
    let client = start(
        &api,
        ServerOptions {
            dynamic_toolsets: true,
            ..options(AccessLevel::Read)
        },
        FilePolicy::disabled(),
    )
    .await;
    let names = tool_names(&client).await;
    for expected in [
        "list_toolsets",
        "enable_toolset",
        "disable_toolset",
        "api_search",
    ] {
        assert!(names.iter().any(|n| n == expected), "{expected}: {names:?}");
    }
    assert!(!names.iter().any(|n| n == "list_volumes"), "{names:?}");

    let result = call(&client, "list_volumes", json!({})).await;
    assert!(
        text(&result).contains("enable_toolset"),
        "{}",
        text(&result)
    );

    let result = call(&client, "enable_toolset", json!({"toolset": "volumes"})).await;
    assert_ne!(result.is_error, Some(true), "{}", text(&result));
    let names = tool_names(&client).await;
    assert!(names.iter().any(|n| n == "list_volumes"), "{names:?}");
    assert!(!names.iter().any(|n| n == "list_servers"), "{names:?}");

    let result = call(&client, "disable_toolset", json!({"toolset": "volumes"})).await;
    assert_ne!(result.is_error, Some(true), "{}", text(&result));
    assert!(
        !tool_names(&client)
            .await
            .iter()
            .any(|n| n == "list_volumes")
    );
}

#[tokio::test]
async fn api_search_finds_disabled_operations() {
    let api = cloud().await;
    let client = start(&api, options(AccessLevel::Read), FilePolicy::disabled()).await;
    let result = call(
        &client,
        "api_search",
        json!({"query": "перезагрузить сервер"}),
    )
    .await;
    let body = json_body(&result);
    let reboot = body["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["tool_name"] == "reboot_server")
        .unwrap();
    assert_eq!(reboot["registered"], false);
    assert!(reboot["enable_with"].as_str().unwrap().contains("write"));
}

/// Тома подключаются через Nova (`os-volume_attachments`), а не внутренним действием
/// Cinder `os-attach`: только так том действительно подключается к ВМ.
#[tokio::test]
async fn volumes_are_attached_through_nova() {
    let api = cloud().await;
    Mock::given(method("POST"))
        .and(path("/compute/v2.1/servers/s1/os-volume_attachments"))
        .and(body_json(
            json!({"volumeAttachment": {"volumeId": "v1", "device": "/dev/vdb"}}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "volumeAttachment": {"id": "v1", "serverId": "s1", "volumeId": "v1", "device": "/dev/vdb"}
        })))
        .expect(1)
        .mount(&api)
        .await;
    Mock::given(method("POST"))
        .and(path("/compute/v2.1/servers/s2/os-volume_attachments"))
        .and(body_json(json!({"volumeAttachment": {"volumeId": "v2"}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&api)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/compute/v2.1/servers/s1/os-volume_attachments/v1"))
        .respond_with(ResponseTemplate::new(202))
        .expect(2)
        .mount(&api)
        .await;
    let client = start(&api, options(AccessLevel::Write), FilePolicy::disabled()).await;
    for (tool, args) in [
        (
            "attach_volume",
            json!({"server_id": "s1", "volume_id": "v1", "device": "/dev/vdb"}),
        ),
        (
            "attach_volume",
            json!({"server_id": "s2", "volume_id": "v2"}),
        ),
        (
            "detach_volume",
            json!({"server_id": "s1", "volume_id": "v1"}),
        ),
    ] {
        let result = call(&client, tool, args).await;
        assert_ne!(result.is_error, Some(true), "{tool}: {}", text(&result));
    }
    // Отключение через `api_request` — тот же уровень записи, без `confirm`.
    let result = call(
        &client,
        "api_request",
        json!({"method": "DELETE", "path": "/compute/v2.1/servers/s1/os-volume_attachments/v1"}),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "{}", text(&result));
}
