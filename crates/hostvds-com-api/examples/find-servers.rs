//! Поиск серверов проекта по всем регионам: каталог даёт публичные compute-URL
//! каждого региона, утилита запрашивает `servers/detail` в каждом и печатает
//! имена серверов. Креды — из системного хранилища профиля.
//!
//! Запуск: `cargo run -p hostvds-com-api --example find-servers -- <профиль>`.

use std::sync::Arc;

use hostvds_com_api::client::{DEFAULT_MAX_RESPONSE_BYTES, OpenStackClient};
use hostvds_com_api::credentials::{CredentialStore, KeyringStore};
use hostvds_com_api::spec::{Api, load_catalog};
use serde_json::Value;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run())
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let profile = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "default".to_owned());
    let bases = std::collections::BTreeMap::from([(
        Api::Identity,
        load_catalog().base_of(Api::Identity).to_owned(),
    )]);
    let client = OpenStackClient::new(
        bases,
        Arc::new(KeyringStore) as Arc<dyn CredentialStore>,
        profile.clone(),
        DEFAULT_MAX_RESPONSE_BYTES,
    )?;
    let token = client.auth_token().await?;
    let catalog = client.service_catalog().await?;

    let http = reqwest::Client::new();
    let mut found_any = false;
    for service in catalog.as_array().cloned().unwrap_or_default() {
        if service["type"].as_str() != Some("compute") {
            continue;
        }
        for endpoint in service["endpoints"].as_array().cloned().unwrap_or_default() {
            if endpoint["interface"].as_str() != Some("public") {
                continue;
            }
            let region = endpoint["region"].as_str().unwrap_or("?").to_owned();
            let base = endpoint["url"].as_str().unwrap_or("").to_owned();
            let base = base.trim_end_matches('/');
            let url = format!("{base}/servers/detail");
            let response = match http
                .get(&url)
                .header("X-Auth-Token", &token)
                .timeout(std::time::Duration::from_secs(20))
                .send()
                .await
            {
                Ok(response) => response,
                Err(err) => {
                    println!("{region:<12} недоступен: {err}");
                    continue;
                }
            };
            let status = response.status().as_u16();
            let value: Value = response.json().await.unwrap_or(Value::Null);
            let servers = value["servers"].as_array().cloned().unwrap_or_default();
            if servers.is_empty() {
                println!("{region:<12} HTTP {status}: серверов нет");
                continue;
            }
            for server in &servers {
                let name = server["name"].as_str().unwrap_or("?");
                let id = server["id"].as_str().unwrap_or("?");
                let server_status = server["status"].as_str().unwrap_or("?");
                let addresses = server["addresses"].to_string();
                println!("{region:<12} HTTP {status}: {name} ({id}) [{server_status}] {addresses}");
                found_any = true;
            }
        }
    }
    if !found_any {
        println!("Ни в одном регионе серверов не найдено.");
    }
    Ok(())
}
