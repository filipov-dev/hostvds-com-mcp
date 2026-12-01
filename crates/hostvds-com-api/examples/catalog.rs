//! Печать сервис-каталога проекта: службы, эндпоинты, регионы, интерфейсы.
//!
//! Утилита для разбора разметки каталога живого облака: креды берутся из
//! системного хранилища профиля и никуда не выводятся; печатаются только
//! URL'ы эндпоинтов. Запуск: `cargo run -p hostvds-com-api --example catalog -- <профиль>`.

use std::sync::Arc;

use hostvds_com_api::client::{DEFAULT_MAX_RESPONSE_BYTES, OpenStackClient};
use hostvds_com_api::credentials::{CredentialStore, KeyringStore};
use hostvds_com_api::spec::{Api, load_catalog};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let profile = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "default".to_owned());
    let bases = std::collections::BTreeMap::from([(
        Api::Identity,
        load_catalog().base_of(Api::Identity).to_owned(),
    )]);
    let client = runtime.block_on(async {
        OpenStackClient::new(
            bases,
            Arc::new(KeyringStore) as Arc<dyn CredentialStore>,
            profile.clone(),
            DEFAULT_MAX_RESPONSE_BYTES,
        )
    })?;
    let catalog = runtime.block_on(client.service_catalog())?;
    let Some(services) = catalog.as_array() else {
        return Err(format!("каталог не является массивом: {catalog}").into());
    };
    println!("Сервис-каталог проекта профиля `{profile}`:");
    for service in services {
        let service_type = service["type"].as_str().unwrap_or("?");
        for endpoint in service["endpoints"].as_array().cloned().unwrap_or_default() {
            let region = endpoint["region"].as_str().unwrap_or("-");
            let interface = endpoint["interface"].as_str().unwrap_or("-");
            let url = endpoint["url"].as_str().unwrap_or("-");
            println!("  {service_type:<10} region={region:<10} interface={interface:<8} {url}");
        }
    }
    Ok(())
}
