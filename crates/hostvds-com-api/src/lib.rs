//! Клиент облака hostvds.com (OpenStack).
//!
//! Модули крейта:
//! - `client` — [`OpenStackClient`]: аутентификация Keystone v3, токен в памяти и в дисковом
//!   кэше, выполнение запросов к службам облака;
//! - `credentials` — учётные данные и системное хранилище по профилям;
//! - `spec` — операции облака, сгенерированные `build.rs` из снимка `spec/catalog.json` и
//!   дополнения `spec/overlay.json`; правила составления — `spec/README.md`.

pub mod client;
pub mod credentials;
pub mod error;
pub mod spec;

pub use client::{OpenStackClient, RawResponse};
pub use credentials::{
    CredentialError, CredentialStore, InMemoryStore, KeyringStore, OpenStackCredentials,
};
pub use error::OpenStackError;
pub use spec::{AccessLevel, Api, HttpMethod, OperationDef, ParamDef, ParamKind, ParamLocation};
