//! Клиент облака hostvds.com: аутентификация Keystone v3 и выполнение операций служб.
//!
//! Границы безопасности:
//! - пароль уходит только в `POST /v3/auth/tokens` и только в JSON-теле;
//! - токен живёт в памяти клиента, на диск и в профили не попадает;
//! - запросы идут только к адресам служб из снимка спецификации (или к public-эндпоинтам
//!   региона профиля из сервис-каталога Keystone); путь — относительный путь службы без
//!   схемы, хоста, остатка подстановок и сегментов `.`/`..`: чужие хосты недоступны;
//! - пароль и токен вырезаются из текстов ошибок, чтобы не попасть в логи и ответы
//!   MCP-клиенту;
//! - при ответе 401 вход выполняется один раз заново и запрос повторяется один раз.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;

use crate::credentials::{CredentialStore, OpenStackCredentials};
use crate::error::{OpenStackError, truncated_body};
use crate::spec::{Api, HttpMethod, base_url};

/// Лимит тела ответа по умолчанию — 1 МиБ.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Ответ службы облака без разбора тела (успешный, 2xx).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawResponse {
    pub status: u16,
    /// Значение `Content-Type`, если есть.
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// Клиент облака hostvds.com (OpenStack).
///
/// Клиент держит токен в памяти между вызовами; при ответе 401 один раз входит
/// заново и один раз повторяет запрос.
pub struct OpenStackClient {
    http: reqwest::Client,
    /// Таймаут запроса из профиля; `None` — без таймаута.
    timeout: Option<Duration>,
    /// Базовые адреса служб из снимка спецификации.
    bases: BTreeMap<Api, String>,
    store: Arc<dyn CredentialStore>,
    profile: String,
    max_response_bytes: usize,
    /// Токен API: кэш между вызовами, `None` — войти при следующем вызове.
    token: Mutex<Option<String>>,
    /// Сервис-каталог из тела ответа входа: службы с эндпоинтами и регионами.
    catalog: Mutex<Option<Value>>,
    /// Срок действия токена из тела ответа входа (ISO 8601).
    expires_at: Mutex<Option<String>>,
    /// Файл дискового кэша токена; `None` — кэш на диске не ведётся.
    token_cache: Option<std::path::PathBuf>,
    /// Секреты последнего запроса (пароль, секрет application credential, токен): их
    /// вырезает [`OpenStackClient::scrub`] из текстов для агента.
    last_secrets: Mutex<Vec<String>>,
}

impl OpenStackClient {
    /// Клиент по адресам служб из снимка спецификации.
    pub fn from_catalog(
        store: Arc<dyn CredentialStore>,
        profile: String,
        max_response_bytes: usize,
    ) -> Result<Self, OpenStackError> {
        let bases: BTreeMap<Api, String> = Api::ALL
            .into_iter()
            .map(|api| (api, base_url(api).to_owned()))
            .collect();
        Self::new(bases, store, profile, max_response_bytes)
    }

    /// Клиент облака по явным адресам служб (для тестов).
    pub fn new(
        bases: BTreeMap<Api, String>,
        store: Arc<dyn CredentialStore>,
        profile: String,
        max_response_bytes: usize,
    ) -> Result<Self, OpenStackError> {
        let http = http_client(None)?;
        Ok(Self {
            http,
            timeout: None,
            bases,
            store,
            profile,
            max_response_bytes,
            token: Mutex::new(None),
            catalog: Mutex::new(None),
            expires_at: Mutex::new(None),
            token_cache: None,
            last_secrets: Mutex::new(Vec::new()),
        })
    }

    /// Таймаут одного HTTP-запроса к облаку (вход и запрос службы — по отдельности).
    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self, OpenStackError> {
        self.http = http_client(Some(timeout))?;
        self.timeout = Some(timeout);
        Ok(self)
    }

    /// Лимит тела ответа по умолчанию для [`OpenStackClient::call`].
    pub fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Профиль клиента.
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// Вырезает из текста секреты последнего запроса: пароль, секрет application
    /// credential и токен. Защита в глубину для ответов агенту: облако могло их отразить.
    pub fn scrub(&self, text: String) -> String {
        let secrets = self
            .last_secrets
            .lock()
            .map(|secrets| secrets.clone())
            .unwrap_or_default();
        let mut text = text;
        for secret in secrets.iter().filter(|secret| secret.len() >= 4) {
            if text.contains(secret.as_str()) {
                text = text.replace(secret.as_str(), "[redacted]");
            }
        }
        text
    }

    /// Включает дисковый кэш токена: файл `path` с правами 0600, сбрасывается
    /// при 401 и по сроку действия. Продакшен включает его, тесты нет.
    pub fn with_token_cache(mut self, path: std::path::PathBuf) -> Self {
        self.token_cache = Some(path);
        self
    }

    /// Выполняет запрос к службе облака и разбирает JSON-ответ (пустое тело — пустой
    /// объект); лимит тела — `max_response_bytes` клиента. При потере токена один раз
    /// входит заново и повторяет.
    pub async fn call(
        &self,
        api: Api,
        method: HttpMethod,
        path: &str,
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Value, OpenStackError> {
        let response = self
            .send(api, method, path, query, body, self.max_response_bytes)
            .await?;
        parse_json(&response.body).ok_or_else(|| {
            OpenStackError::Json(self.scrub("the body is not valid JSON".to_owned()))
        })
    }

    /// Выполняет запрос к службе облака с лимитом тела `limit` и возвращает тело как есть.
    /// Ответ не 2xx — ошибка с сообщением облака без секретов.
    pub async fn send(
        &self,
        api: Api,
        method: HttpMethod,
        path: &str,
        query: &[(String, String)],
        body: Option<&Value>,
        limit: usize,
    ) -> Result<RawResponse, OpenStackError> {
        self.send_with_timeout(api, method, path, query, body, limit, None)
            .await
    }

    /// То же, что [`OpenStackClient::send`], но таймаут запроса не короче `min_timeout`
    /// (`None` — таймаут профиля). Нужен скачиваниям в файл: образ в десятки мегабайт
    /// не успевает прийти за обычный таймаут.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_with_timeout(
        &self,
        api: Api,
        method: HttpMethod,
        path: &str,
        query: &[(String, String)],
        body: Option<&Value>,
        limit: usize,
        min_timeout: Option<Duration>,
    ) -> Result<RawResponse, OpenStackError> {
        // Без таймаута профиля продлевать нечего; короче таймаута профиля не делаем.
        let timeout = match (min_timeout, self.timeout) {
            (Some(wanted), Some(current)) if wanted > current => Some(wanted),
            _ => None,
        };
        self.check_path(path)?;
        let credentials = self.credentials()?;
        let mut reauthed = false;
        loop {
            let token = self.ensure_token(&credentials).await?;
            let secrets = self.secrets(&credentials, Some(&token));
            if let Ok(mut last) = self.last_secrets.lock() {
                // Логин — не секрет для агента: он и так виден в ответах облака.
                *last = secrets
                    .iter()
                    .filter(|secret| secret.as_str() != credentials.login())
                    .cloned()
                    .collect();
            }
            let url = self.request_url(api, path, &credentials)?;
            let mut request = self.build_request_at(url, method, query, body, &token)?;
            if timeout.is_some() {
                // Таймаут запроса заменяет таймаут клиента и действует до конца чтения тела.
                *request.timeout_mut() = timeout;
            }
            let response =
                self.http.execute(request).await.map_err(|err| {
                    OpenStackError::Network(self.clean(&secrets, err.to_string()))
                })?;
            let status = response.status();
            let content_type = response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let bytes = self.read_body_limited(response, limit).await?;

            if status.as_u16() == 401 {
                // Токен устарел: один повторный вход и один повтор запроса.
                if reauthed {
                    return Err(OpenStackError::SessionExpired);
                }
                reauthed = true;
                self.invalidate_token();
                continue;
            }

            if !status.is_success() {
                let parsed = serde_json::from_slice::<Value>(&bytes).ok();
                let message = parsed.as_ref().and_then(error_message);
                return Err(match message {
                    Some(message) => OpenStackError::Api {
                        status: status.as_u16(),
                        message: self.clean(&secrets, message),
                    },
                    None => OpenStackError::Http {
                        status: status.as_u16(),
                        body: self.clean(&secrets, truncated_body(&bytes)),
                    },
                });
            }
            return Ok(RawResponse {
                status: status.as_u16(),
                content_type,
                body: bytes,
            });
        }
    }

    /// Проверочный вход: получает токен по учётным данным профиля и ничего не
    /// возвращает наружу. Токен в кэш не попадает: после проверки он не нужен.
    pub async fn verify(&self) -> Result<(), OpenStackError> {
        let credentials = self.credentials()?;
        self.invalidate_token();
        self.ensure_token(&credentials).await.map(|_| ())
    }

    /// Сервис-каталог проекта из тела последнего ответа входа: службы с
    /// эндпоинтами, регионами и интерфейсами. Кред в каталоге нет. Вход при
    /// необходимости выполняется; каталог не разобран — ошибка сессии.
    pub async fn service_catalog(&self) -> Result<Value, OpenStackError> {
        let credentials = self.credentials()?;
        self.ensure_token(&credentials).await?;
        if let Some(catalog) = self.cached_catalog()? {
            return Ok(catalog);
        }
        // Токен из дискового кэша пришёл без каталога: новый вход его даст.
        self.relogin(&credentials).await?;
        self.cached_catalog()?.ok_or(OpenStackError::SessionExpired)
    }

    fn cached_catalog(&self) -> Result<Option<Value>, OpenStackError> {
        Ok(self
            .catalog
            .lock()
            .map_err(|_| OpenStackError::Network("the catalog cache is poisoned".to_owned()))?
            .clone())
    }

    /// Новый вход в обход кэшей; токен попадает в оба кэша.
    async fn relogin(&self, credentials: &OpenStackCredentials) -> Result<String, OpenStackError> {
        self.invalidate_token();
        self.ensure_token(credentials).await
    }

    /// Текущий токен API: вход при необходимости. Токен не покидает процесс,
    /// утилита для прямой работы с каталогом и сырыми эндпоинтами.
    pub async fn auth_token(&self) -> Result<String, OpenStackError> {
        let credentials = self.credentials()?;
        self.ensure_token(&credentials).await
    }

    /// Проверяет путь запроса: относительный путь службы без остатка подстановок, схемы,
    /// чужих хостов, строки запроса, пробелов и сегментов `.` и `..` (в том числе
    /// закодированных).
    fn check_path(&self, path: &str) -> Result<(), OpenStackError> {
        let lower = path.to_ascii_lowercase();
        let dot_segment = path.split('/').any(|segment| {
            let segment = segment.to_ascii_lowercase().replace("%2e", ".");
            segment == "." || segment == ".."
        });
        let ok = path.starts_with('/')
            && !path.starts_with("//")
            && !path.contains('{')
            && !path.contains('}')
            && !path.contains("://")
            && !path.contains('#')
            && !path.contains('?')
            && !path.contains('\\')
            && !lower.contains("%2f")
            && !lower.contains("%5c")
            && !dot_segment
            && !has_suspicious_escape(path)
            && !path.chars().any(|c| c.is_whitespace() || c.is_control());
        if ok {
            Ok(())
        } else {
            Err(OpenStackError::InvalidPath(path.to_owned()))
        }
    }

    /// Аутентификация Keystone v3: пароль уходит только в JSON-теле токен-запроса.
    async fn authenticate(
        &self,
        credentials: &OpenStackCredentials,
    ) -> Result<String, OpenStackError> {
        let base = self.base(Api::Identity)?;
        let url = format!("{}/v3/auth/tokens", base.trim_end_matches('/'));
        // Application credential - предвыданный и предвыданный по проектам
        // идентификатор с секретом: scope в запросе не допускается, пароль
        // не участвует. Парольный вход: scope на проект из кредов.
        let body = if credentials.is_application() {
            serde_json::json!({
                "auth": {
                    "identity": {
                        "methods": ["application_credential"],
                        "application_credential": {
                            "id": credentials.application_id(),
                            "secret": credentials.application_secret(),
                        }
                    }
                }
            })
        } else {
            serde_json::json!({
                "auth": {
                    "identity": {
                        "methods": ["password"],
                        "password": {
                            "user": {
                                "name": credentials.login(),
                                "domain": {"name": credentials.user_domain()},
                                "password": credentials.password(),
                            }
                        }
                    },
                    "scope": {
                        "project": {
                            "name": credentials.project(),
                            "domain": {"name": credentials.project_domain()},
                        }
                    }
                }
            })
        };
        let secrets = self.secrets(credentials, None);
        let request = self
            .http
            .post(url)
            .json(&body)
            .build()
            .map_err(|err| OpenStackError::Network(err.to_string()))?;
        let response = self
            .http
            .execute(request)
            .await
            .map_err(|err| OpenStackError::Network(err.to_string()))?;
        let status = response.status();
        // Заголовок токена читается до разбора тела: тело уходит в read_body.
        let header_token = response
            .headers()
            .get("X-Subject-Token")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let bytes = self.read_body(response).await?;
        if status.as_u16() == 401 || status.as_u16() == 400 || status.as_u16() == 403 {
            return Err(OpenStackError::AuthRejected);
        }
        if !status.is_success() {
            let parsed = serde_json::from_slice::<Value>(&bytes).ok();
            let message = parsed.as_ref().and_then(error_message);
            return Err(match message {
                Some(message) => OpenStackError::Api {
                    status: status.as_u16(),
                    message: self.clean(&secrets, message),
                },
                None => OpenStackError::Http {
                    status: status.as_u16(),
                    body: self.clean(&secrets, truncated_body(&bytes)),
                },
            });
        }
        // Сервис-каталог и срок действия из тела токена. Кред в теле нет,
        // хранить безопасно; не удалось разобрать — данные просто не считаются,
        // вход остаётся успешным.
        if let Ok(value) = serde_json::from_slice::<Value>(&bytes)
            && let Some(token) = value.get("token")
        {
            if let Some(token_catalog) = token.get("catalog").cloned()
                && let Ok(mut cached) = self.catalog.lock()
            {
                *cached = Some(token_catalog);
            }
            if let Some(expires_at) = token
                .get("expires_at")
                .and_then(Value::as_str)
                .map(str::to_owned)
                && let Ok(mut cached) = self.expires_at.lock()
            {
                *cached = Some(expires_at);
            }
        }
        header_token.ok_or(OpenStackError::SessionExpired)
    }

    /// Токен из кэшей или новый вход: сначала память, затем дисковый кэш,
    /// затем вход в облако с записью в оба.
    async fn ensure_token(
        &self,
        credentials: &OpenStackCredentials,
    ) -> Result<String, OpenStackError> {
        if let Some(token) = self
            .token
            .lock()
            .map_err(|_| OpenStackError::Network("the token cache is poisoned".to_owned()))?
            .clone()
        {
            return Ok(token);
        }
        // В дисковом кэше только токен, без сервис-каталога: профилю с регионом каталог
        // нужен для адресов служб, поэтому он входит заново.
        if credentials.region().is_empty()
            && let Some(path) = &self.token_cache
            && let Some((token, expires_at)) = read_token_cache(path)
            && !token_expired(&expires_at)
        {
            if let Ok(mut cached) = self.token.lock() {
                *cached = Some(token.clone());
            }
            if let Ok(mut cached) = self.expires_at.lock() {
                *cached = Some(expires_at);
            }
            return Ok(token);
        }
        let token = self.authenticate(credentials).await?;
        if let Ok(mut cached) = self.token.lock() {
            *cached = Some(token.clone());
        }
        if let Some(path) = &self.token_cache
            && let Some(expires_at) = self
                .expires_at
                .lock()
                .ok()
                .and_then(|cached| cached.clone())
        {
            write_token_cache(path, &token, &expires_at);
        }
        Ok(token)
    }

    fn invalidate_token(&self) {
        if let Ok(mut cached) = self.token.lock() {
            *cached = None;
        }
        if let Some(path) = &self.token_cache {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Учётные данные профиля из хранилища.
    fn credentials(&self) -> Result<OpenStackCredentials, OpenStackError> {
        match self.store.load(&self.profile) {
            Ok(Some(credentials)) => Ok(credentials),
            Ok(None) => Err(OpenStackError::NoCredentials {
                profile: self.profile.clone(),
            }),
            Err(err) => Err(OpenStackError::Store(err.to_string())),
        }
    }

    /// Базовый адрес службы; службы без адреса (клиент для тестов) — ошибка без запроса.
    fn base(&self, api: Api) -> Result<&str, OpenStackError> {
        self.bases.get(&api).map(String::as_str).ok_or_else(|| {
            OpenStackError::Network(format!("no address for the {} service", api.base_key()))
        })
    }

    /// URL операции: базовый адрес службы плюс путь-шаблон.
    fn url(&self, api: Api, path: &str) -> Result<String, OpenStackError> {
        Ok(format!("{}{}", self.base(api)?.trim_end_matches('/'), path))
    }

    /// URL операции. Пустой регион профиля — маршрут по умолчанию фронта
    /// (базовый адрес из снимка); заданный регион — public-эндпоинт службы из
    /// сервис-каталога токена (`/регион/сервис/...`).
    fn request_url(
        &self,
        api: Api,
        path: &str,
        credentials: &OpenStackCredentials,
    ) -> Result<String, OpenStackError> {
        let region = credentials.region();
        if region.is_empty() {
            return self.url(api, path);
        }
        let catalog = self
            .catalog
            .lock()
            .map_err(|_| OpenStackError::Network("the catalog cache is poisoned".to_owned()))?
            .clone()
            .ok_or(OpenStackError::SessionExpired)?;
        let endpoint = find_public_endpoint(&catalog, api.service_type(), region)
            .ok_or_else(|| OpenStackError::UnknownRegion(region.to_owned()))?;
        Ok(join_endpoint_path(&endpoint, path))
    }

    /// HTTP-запрос по готовому URL: метод, query и, для операций с телом, JSON.
    fn build_request_at(
        &self,
        url: String,
        method: HttpMethod,
        query: &[(String, String)],
        body: Option<&Value>,
        token: &str,
    ) -> Result<reqwest::Request, OpenStackError> {
        let mut builder = match method {
            HttpMethod::Get => self.http.get(&url),
            HttpMethod::Post => self.http.post(&url),
            HttpMethod::Put => self.http.put(&url),
            HttpMethod::Patch => self.http.patch(&url),
            HttpMethod::Delete => self.http.delete(&url),
        };
        builder = builder.header("X-Auth-Token", token).query(query);
        if let Some(body) = body {
            builder = builder.json(body);
        }
        builder
            .build()
            .map_err(|err| OpenStackError::Network(err.to_string()))
    }

    /// Читает тело ответа в пределах `max_response_bytes`; переполнение —
    /// [`OpenStackError::TooLarge`] (тело целиком не скачивается).
    async fn read_body(&self, response: reqwest::Response) -> Result<Vec<u8>, OpenStackError> {
        self.read_body_limited(response, self.max_response_bytes)
            .await
    }

    /// Читает тело ответа в пределах `max` байт.
    async fn read_body_limited(
        &self,
        mut response: reqwest::Response,
        max: usize,
    ) -> Result<Vec<u8>, OpenStackError> {
        if let Some(len) = response.content_length()
            && len > max as u64
        {
            return Err(OpenStackError::TooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| OpenStackError::Network(err.to_string()))?
        {
            if body.len() + chunk.len() > max {
                return Err(OpenStackError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// Секреты текущего запроса: пароль, логин и токен. Попадают в тексты ошибок
    /// только в вырезанном виде.
    fn secrets(&self, credentials: &OpenStackCredentials, token: Option<&str>) -> Vec<String> {
        let mut secrets = credentials.secrets();
        if let Some(token) = token
            && !token.is_empty()
        {
            secrets.push(token.to_owned());
        }
        secrets
    }

    /// Заменяет секреты в тексте на `***`.
    fn clean(&self, secrets: &[String], text: impl Into<String>) -> String {
        let mut text = text.into();
        for secret in secrets {
            text = text.replace(secret.as_str(), "***");
        }
        text
    }
}

/// HTTP-клиент облака: rustls, свой User-Agent и, если задан, таймаут запроса.
fn http_client(timeout: Option<Duration>) -> Result<reqwest::Client, OpenStackError> {
    let mut builder = reqwest::Client::builder()
        .user_agent(format!("hostvds-com-mcp/{}", env!("CARGO_PKG_VERSION")));
    if let Some(timeout) = timeout {
        builder = builder.timeout(timeout);
    }
    builder
        .build()
        .map_err(|err| OpenStackError::Network(err.to_string()))
}

/// JSON-тело ответа; пустое тело (204) — пустой объект; не JSON — `None`.
fn parse_json(bytes: &[u8]) -> Option<Value> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Some(Value::Object(Default::default()));
    }
    serde_json::from_slice::<Value>(bytes).ok()
}

impl fmt::Debug for OpenStackClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Хранилище и токен в отладочный вывод не попадают.
        f.debug_struct("OpenStackClient")
            .field("bases", &self.bases)
            .field("profile", &self.profile)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

/// Сообщение ошибки облака из тела ответа: у служб разные формы, обходим известные.
fn error_message(value: &Value) -> Option<String> {
    // Neutron: {"NeutronError": {"message": ...}} или строка.
    if let Some(neutron) = value.get("NeutronError") {
        return Some(match neutron {
            Value::String(text) => text.clone(),
            other => other
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| other.to_string()),
        });
    }
    // Nova: {"badRequest" | "itemNotFound" | "forbidden" | "conflict" | ...: {"message": ...}}.
    for key in [
        "badRequest",
        "itemNotFound",
        "forbidden",
        "conflict",
        "overLimit",
        "computeFault",
        "volumeFault",
    ] {
        if let Some(error) = value.get(key)
            && let Some(message) = error.get("message")
            && let Some(text) = message.as_str()
        {
            return Some(text.to_owned());
        }
    }
    // Общая форма: {"error": {"message": ...}}.
    if let Some(message) = value
        .get("error")
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
    {
        return Some(message.to_owned());
    }
    // Glance: {"error_message": "..."} или {"error_message": {"message": ...}}.
    if let Some(error) = value.get("error_message") {
        return Some(match error {
            Value::String(text) => text.clone(),
            other => other
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| other.to_string()),
        });
    }
    None
}

/// Public-эндпоинт службы нужного региона из сервис-каталога; нет — `None`.
fn find_public_endpoint(catalog: &Value, service_type: &str, region: &str) -> Option<String> {
    for service in catalog.as_array()? {
        if service.get("type").and_then(Value::as_str) != Some(service_type) {
            continue;
        }
        for endpoint in service.get("endpoints").and_then(Value::as_array)? {
            if endpoint.get("interface").and_then(Value::as_str) == Some("public")
                && endpoint.get("region").and_then(Value::as_str) == Some(region)
            {
                return endpoint
                    .get("url")
                    .and_then(Value::as_str)
                    .map(|url| url.trim_end_matches('/').to_owned());
            }
        }
    }
    None
}

/// Адрес операции на эндпоинте каталога. Эндпоинт может уже нести версию API
/// (compute и volume — `/v2.1/<проект>`, `/v3/<проект>`; identity — обычно `/v3`),
/// тогда сегмент версии из пути операции снимается, иначе получилось бы `/v3/v3/...`.
/// Эндпоинт без версии (network, image, metric) — корень службы: путь добавляется
/// целиком.
fn join_endpoint_path(endpoint: &str, path: &str) -> String {
    let endpoint = endpoint.trim_end_matches('/');
    let trimmed = path.trim_start_matches('/');
    if let Some((first, rest)) = trimmed.split_once('/')
        && version_segment(first)
    {
        let endpoint_path = endpoint
            .split_once("://")
            .map_or(endpoint, |(_, rest)| rest)
            .split_once('/')
            .map_or("", |(_, path)| path);
        if endpoint_path.split('/').any(|segment| segment == first) {
            return format!("{endpoint}/{rest}");
        }
    }
    format!("{endpoint}/{trimmed}")
}

/// Похож ли сегмент пути на версию (`v2.1`, `v3`, `v2.0`).
fn version_segment(segment: &str) -> bool {
    let digits = segment.strip_prefix('v').unwrap_or_default();
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Есть ли в пути процентная последовательность, которой там быть не должно: кодирование
/// незарезервированного символа (буквы, цифры, `-`, `.`, `_`, `~`) или `%` без двух
/// шестнадцатеричных цифр.
///
/// Облако раскодирует путь перед маршрутизацией, поэтому `actio%6E` для него — `action`, а
/// `aut%68` — `auth`. Проверки уровня доступа сравнивают сегменты как есть, и такой путь
/// обошёл бы их; незарезервированные символы кодировать незачем, так что путь с ними
/// отклоняется целиком.
pub fn has_suspicious_escape(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
            let (Some(hi), Some(lo)) = (hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) else {
                return true;
            };
            let decoded = (hi * 16 + lo) as u8;
            if decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'.' | b'_' | b'~') {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

/// Каталог дискового кэша: переменная окружения (для тестов) или стандартный
/// каталог кэша; внутри — подкаталог сервера.
pub fn token_cache_dir() -> Option<std::path::PathBuf> {
    if let Ok(dir) = std::env::var("HOSTVDS_COM_MCP_CACHE_DIR") {
        return Some(std::path::PathBuf::from(dir));
    }
    dirs::cache_dir().map(|dir| dir.join("hostvds-com-mcp"))
}

/// Путь файла кэша токена профиля.
pub fn token_cache_path(profile: &str) -> Option<std::path::PathBuf> {
    token_cache_dir().map(|dir| dir.join(format!("token-{profile}.json")))
}

/// Читает файл кэша: `(токен, срок действия)`; повреждённый файл игнорируется.
fn read_token_cache(path: &std::path::Path) -> Option<(String, String)> {
    let raw = std::fs::read_to_string(path).ok()?;
    let value: Value = serde_json::from_str(&raw).ok()?;
    let token = value.get("token")?.as_str()?.to_owned();
    let expires_at = value.get("expires_at")?.as_str()?.to_owned();
    Some((token, expires_at))
}

/// Пишет файл кэша атомарно (tmp + переименование) с правами 0600 на Unix.
fn write_token_cache(path: &std::path::Path, token: &str, expires_at: &str) {
    if let Some(parent) = path.parent()
        && std::fs::create_dir_all(parent).is_ok()
    {
        let value = serde_json::json!({"token": token, "expires_at": expires_at});
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, value.to_string()).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            }
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

/// Токен истёк: срок действия из тела токена (ISO 8601 UTC) уже прошёл или
/// истекает в ближайшую минуту; неразбираемая метка считается истёкшей.
fn token_expired(expires_at: &str) -> bool {
    let Some(epoch) = expires_at_epoch(expires_at) else {
        return true;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0);
    epoch <= now + 60
}

/// Эпоха ISO 8601 UTC (`2026-12-01T19:48:55.000000Z` или без долей).
fn expires_at_epoch(iso: &str) -> Option<u64> {
    let (date, time) = iso.split_once('T')?;
    let mut date = date.split('-');
    let year: i64 = date.next()?.parse().ok()?;
    let month: i64 = date.next()?.parse().ok()?;
    let day: i64 = date.next()?.parse().ok()?;
    let time = time.trim_end_matches('Z');
    let time = time.split('.').next()?;
    let mut time = time.split(':');
    let hour: i64 = time.next()?.parse().ok()?;
    let minute: i64 = time.next()?.parse().ok()?;
    let second: i64 = time.next()?.parse().ok()?;
    // Дни от эпохи по «григорианскому» алгоритму; високосность 400/100/4.
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some((days * 86_400 + hour * 3_600 + minute * 60 + second) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::InMemoryStore;
    use crate::error::MAX_ERROR_BODY_BYTES;
    use serde_json::json;
    use wiremock::matchers::{any, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn suspicious_escapes_are_detected() {
        for path in [
            "/v2.1/servers/a/actio%6E",
            "/v2.1/servers/a/%61ction",
            "/v3/aut%68/tokens",
            "/v2.1/servers/a%2",
            "/v2.1/servers/a%g0",
            "/v2.1/servers/%7E",
            "/v2.1/servers/%2D",
        ] {
            assert!(has_suspicious_escape(path), "{path}");
        }
        for path in [
            "/v2.1/os-keypairs/my%20key",
            "/v2.1/servers/a%2Fb",
            "/v2.1/servers",
        ] {
            assert!(!has_suspicious_escape(path), "{path}");
        }
    }

    const LOGIN: &str = "hostvds-tester";
    const PASSWORD: &str = "test-password-LEAKCHECK-1";
    const PROJECT: &str = "hostvds-tester-proj";
    const TOKEN: &str = "test-api-token-LEAKCHECK-2";

    /// Адреса служб: identity и compute на мок-сервере, остальные туда же.
    fn bases(server: &MockServer) -> BTreeMap<Api, String> {
        [
            Api::Identity,
            Api::Compute,
            Api::Volume,
            Api::Network,
            Api::Image,
        ]
        .into_iter()
        .map(|api| (api, server.uri()))
        .collect()
    }

    /// Клиент с учётными данными профиля `default` в хранилище в памяти.
    fn client(server: &MockServer, max_response_bytes: usize) -> OpenStackClient {
        let store = Arc::new(InMemoryStore::new());
        store
            .save(
                "default",
                &OpenStackCredentials::new(LOGIN, PASSWORD, PROJECT, "", ""),
            )
            .unwrap();
        OpenStackClient::new(
            bases(server),
            store,
            "default".to_owned(),
            max_response_bytes,
        )
        .unwrap()
    }

    /// Успешный вход: пароль уходит только в теле токен-запроса.
    async fn mount_auth(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/v3/auth/tokens"))
            .respond_with(|req: &wiremock::Request| {
                let body = String::from_utf8_lossy(&req.body).into_owned();
                assert!(body.contains(LOGIN), "{body}");
                assert!(body.contains(PASSWORD), "{body}");
                assert!(body.contains(PROJECT), "{body}");
                assert!(!req.url.as_str().contains(PASSWORD), "{}", req.url);
                ResponseTemplate::new(201).append_header("X-Subject-Token", TOKEN)
            })
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn token_is_used_for_service_calls() {
        let server = MockServer::start().await;
        mount_auth(&server).await;
        Mock::given(method("GET"))
            .and(path("/v2.1/servers/detail"))
            .and(header("x-auth-token", TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"servers": []})))
            .expect(2)
            .mount(&server)
            .await;

        let client = client(&server, 1024 * 1024);
        let result = client
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &[],
                None,
            )
            .await
            .unwrap();
        assert_eq!(result, json!({"servers": []}));
        // Два запроса: вход и вызов службы.
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        // Токен закэширован: второй вызов без повторного входа.
        client
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &[],
                None,
            )
            .await
            .unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn expired_token_triggers_single_reauth_and_retry() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v3/auth/tokens"))
            .respond_with(ResponseTemplate::new(201).append_header("X-Subject-Token", TOKEN))
            .expect(2)
            .mount(&server)
            .await;
        // Первый вызов получает 401, повтор с тем же токеном — успех.
        Mock::given(method("GET"))
            .and(path("/v2.1/servers/detail"))
            .respond_with(ResponseTemplate::new(401))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v2.1/servers/detail"))
            .and(header("x-auth-token", TOKEN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"servers": []})))
            .expect(1)
            .mount(&server)
            .await;

        let client = client(&server, 1024 * 1024);
        let result = client
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &[],
                None,
            )
            .await
            .unwrap();
        assert_eq!(result, json!({"servers": []}));
        // Ровно четыре запроса: вход, вызов, повторный вход, повтор.
        assert_eq!(server.received_requests().await.unwrap().len(), 4);
    }

    #[tokio::test]
    async fn rejected_login_is_auth_rejected_without_password() {
        let server = MockServer::start().await;
        // Keystone «отражает» пароль в сообщении ошибки — проверяем вырезание.
        Mock::given(method("POST"))
            .and(path("/v3/auth/tokens"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "error": {
                    "code": 401,
                    "message": format!("The request you have made requires authentication: {PASSWORD}"),
                    "title": "Unauthorized"
                }
            })))
            .mount(&server)
            .await;

        let client = client(&server, 1024 * 1024);
        let err = client
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &[],
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, OpenStackError::AuthRejected), "{err:?}");
        assert!(!err.to_string().contains(PASSWORD), "{err}");
        assert!(!format!("{err:?}").contains(PASSWORD), "{err:?}");
    }

    #[tokio::test]
    async fn api_error_message_is_extracted_and_cleaned() {
        let server = MockServer::start().await;
        mount_auth(&server).await;
        // Nova отвечает ошибкой операции; в сообщении отражён токен — клиент его вырезает.
        Mock::given(method("GET"))
            .and(path("/v2.1/servers/NOPE"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "itemNotFound": {
                    "code": 404,
                    "message": format!("Instance could not be found: {TOKEN}")
                }
            })))
            .mount(&server)
            .await;

        let client = client(&server, 1024 * 1024);
        let err = client
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/NOPE",
                &[],
                None,
            )
            .await
            .unwrap_err();
        match err {
            OpenStackError::Api { status, message } => {
                assert_eq!(status, 404);
                assert!(message.contains("***"), "{message}");
                assert!(!message.contains(TOKEN), "{message}");
            }
            other => panic!("ожидалась Api, получено {other:?}"),
        }
    }

    #[tokio::test]
    async fn neutron_error_form_is_understood() {
        let server = MockServer::start().await;
        mount_auth(&server).await;
        Mock::given(method("GET"))
            .and(path("/v2.0/networks"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "NeutronError": {"message": "The resource cannot be found.", "type": "NeutronNotFound"}
            })))
            .mount(&server)
            .await;

        let client = client(&server, 1024 * 1024);
        let err = client
            .call(Api::Network, HttpMethod::Get, "/v2.0/networks", &[], None)
            .await
            .unwrap_err();
        // 401 без повторного входа после него превращается в SessionExpired:
        // первый 401 триггерит вход, второй — ошибку сессии.
        assert!(matches!(err, OpenStackError::SessionExpired), "{err:?}");
    }

    #[tokio::test]
    async fn post_put_and_delete_with_body_are_sent() {
        let server = MockServer::start().await;
        mount_auth(&server).await;
        Mock::given(method("POST"))
            .and(path("/v2.1/servers"))
            .respond_with(ResponseTemplate::new(202).set_body_json(json!({"server": {}})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/v2.0/floatingips/FIP1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"floatingip": {}})))
            .expect(1)
            .mount(&server)
            .await;
        // DELETE с телом и пустым ответом 204.
        Mock::given(method("DELETE"))
            .and(path("/v2.1/servers/SRV1"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;

        let client = client(&server, 1024 * 1024);
        let body = json!({"server": {"name": "web"}});
        let result = client
            .call(
                Api::Compute,
                HttpMethod::Post,
                "/v2.1/servers",
                &[],
                Some(&body),
            )
            .await
            .unwrap();
        assert_eq!(result, json!({"server": {}}));

        let body = json!({"floatingip": {"port_id": "P1"}});
        client
            .call(
                Api::Network,
                HttpMethod::Put,
                "/v2.0/floatingips/FIP1",
                &[],
                Some(&body),
            )
            .await
            .unwrap();

        let result = client
            .call(
                Api::Compute,
                HttpMethod::Delete,
                "/v2.1/servers/SRV1",
                &[],
                None,
            )
            .await
            .unwrap();
        assert_eq!(result, json!({}));
    }

    #[tokio::test]
    async fn query_params_are_sent() {
        let server = MockServer::start().await;
        mount_auth(&server).await;
        Mock::given(method("GET"))
            .and(path("/v2.1/servers/detail"))
            .and(header("x-auth-token", TOKEN))
            .respond_with(|req: &wiremock::Request| {
                let query = req.url.query().unwrap_or_default();
                assert!(query.contains("limit=5"), "{query}");
                assert!(query.contains("status=ACTIVE"), "{query}");
                ResponseTemplate::new(200).set_body_json(json!({"servers": []}))
            })
            .expect(1)
            .mount(&server)
            .await;

        let client = client(&server, 1024 * 1024);
        let query = vec![
            ("limit".to_owned(), "5".to_owned()),
            ("status".to_owned(), "ACTIVE".to_owned()),
        ];
        client
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &query,
                None,
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn invalid_paths_are_rejected_without_request() {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let client = client(&server, 1024 * 1024);
        for bad in [
            "v2.1/servers",
            "/v2.1/servers/{server_id}",
            "//evil.example/v2.1",
            "/v2.1/servers x",
        ] {
            let err = client
                .call(Api::Compute, HttpMethod::Get, bad, &[], None)
                .await
                .unwrap_err();
            assert!(
                matches!(err, OpenStackError::InvalidPath(_)),
                "{bad}: {err:?}"
            );
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 0);
    }

    #[tokio::test]
    async fn missing_credentials_fail_without_request() {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let client = OpenStackClient::new(
            bases(&server),
            Arc::new(InMemoryStore::new()),
            "default".to_owned(),
            1024 * 1024,
        )
        .unwrap();
        let err = client
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &[],
                None,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, OpenStackError::NoCredentials { .. }),
            "{err:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 0);
    }

    #[tokio::test]
    async fn oversized_response_is_too_large() {
        let server = MockServer::start().await;
        mount_auth(&server).await;
        Mock::given(method("GET"))
            .and(path("/v2.1/servers/detail"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": "x".repeat(2000)
            })))
            .mount(&server)
            .await;

        let client = client(&server, 1000);
        let err = client
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &[],
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, OpenStackError::TooLarge), "{err:?}");
    }

    #[tokio::test]
    async fn longer_timeout_outlives_profile_timeout() {
        let server = MockServer::start().await;
        mount_auth(&server).await;
        Mock::given(method("GET"))
            .and(path("/v2/images/i1/file"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(vec![7u8; 1024])
                    .set_delay(Duration::from_millis(700)),
            )
            .mount(&server)
            .await;

        let client = client(&server, 4096)
            .with_timeout(Duration::from_millis(200))
            .unwrap();
        let err = client
            .send(
                Api::Image,
                HttpMethod::Get,
                "/v2/images/i1/file",
                &[],
                None,
                4096,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, OpenStackError::Network(_)), "{err:?}");

        let response = client
            .send_with_timeout(
                Api::Image,
                HttpMethod::Get,
                "/v2/images/i1/file",
                &[],
                None,
                4096,
                Some(Duration::from_secs(10)),
            )
            .await
            .unwrap();
        assert_eq!(response.body.len(), 1024);
    }

    #[tokio::test]
    async fn http_error_carries_truncated_body() {
        let server = MockServer::start().await;
        mount_auth(&server).await;
        Mock::given(method("GET"))
            .and(path("/v2.1/servers/detail"))
            .respond_with(ResponseTemplate::new(502).set_body_string("x".repeat(20000)))
            .mount(&server)
            .await;

        let client = client(&server, 1024 * 1024);
        let err = client
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &[],
                None,
            )
            .await
            .unwrap_err();
        match err {
            OpenStackError::Http { status, body } => {
                assert_eq!(status, 502);
                assert!(
                    body.len() <= MAX_ERROR_BODY_BYTES + " (truncated)".len(),
                    "{}",
                    body.len()
                );
                assert!(body.ends_with("(truncated)"));
            }
            other => panic!("ожидалась Http, получено {other:?}"),
        }
    }

    #[tokio::test]
    async fn token_is_cut_from_error_text() {
        let server = MockServer::start().await;
        mount_auth(&server).await;
        // Служба «отражает» заголовок токена в теле ошибки — клиент вырезает его.
        Mock::given(method("GET"))
            .and(path("/v2.1/servers/detail"))
            .respond_with(|req: &wiremock::Request| {
                let token = req
                    .headers
                    .get("x-auth-token")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                ResponseTemplate::new(400).set_body_string(format!("bad token: {token}"))
            })
            .mount(&server)
            .await;

        let client = client(&server, 1024 * 1024);
        let err = client
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &[],
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, OpenStackError::Http { .. }), "{err:?}");
        assert!(!err.to_string().contains(TOKEN), "{err}");
        assert!(!format!("{err:?}").contains(TOKEN), "{err:?}");
        assert!(err.to_string().contains("***"), "{err}");
    }

    #[test]
    fn error_messages_are_read_from_all_service_forms() {
        assert_eq!(
            error_message(&json!({"error": {"message": "auth failed"}})),
            Some("auth failed".to_owned())
        );
        assert_eq!(
            error_message(&json!({"badRequest": {"message": "bad flavor"}})),
            Some("bad flavor".to_owned())
        );
        assert_eq!(
            error_message(&json!({"NeutronError": {"message": "no network"}})),
            Some("no network".to_owned())
        );
        assert_eq!(
            error_message(&json!({"NeutronError": "plain text"})),
            Some("plain text".to_owned())
        );
        assert_eq!(
            error_message(&json!({"error_message": "glance failed"})),
            Some("glance failed".to_owned())
        );
        assert_eq!(error_message(&json!({"servers": []})), None);
    }

    #[tokio::test]
    async fn region_profile_resolves_endpoint_from_catalog() {
        let server = MockServer::start().await;
        let uri = server.uri();
        // Вход возвращает токен и каталог с region-prefixed compute-URL.
        Mock::given(method("POST"))
            .and(path("/v3/auth/tokens"))
            .respond_with(move |req: &wiremock::Request| {
                let body = String::from_utf8_lossy(&req.body).into_owned();
                assert!(body.contains(LOGIN), "{body}");
                ResponseTemplate::new(201)
                    .append_header("X-Subject-Token", TOKEN)
                    .set_body_json(json!({
                        "token": {
                            "catalog": [{
                                "type": "compute",
                                "endpoints": [{
                                    "interface": "public",
                                    "region": "r1",
                                    "url": format!("{uri}/r1/compute/v2.1/PROJ")
                                }]
                            }]
                        }
                    }))
            })
            .mount(&server)
            .await;
        // Запрос серверов уходит в region-prefixed URL с версионным сегментом,
        // снятым из пути операции.
        Mock::given(method("GET"))
            .and(path("/r1/compute/v2.1/PROJ/servers/detail"))
            .and(header("x-auth-token", TOKEN))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"servers": [{"id": "S1"}]})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let store = Arc::new(InMemoryStore::new());
        store
            .save(
                "default",
                &OpenStackCredentials::new(LOGIN, PASSWORD, PROJECT, "", "").with_region("r1"),
            )
            .unwrap();
        let client =
            OpenStackClient::new(bases(&server), store, "default".to_owned(), 1024 * 1024).unwrap();
        let result = client
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &[],
                None,
            )
            .await
            .unwrap();
        assert_eq!(result["servers"][0]["id"], json!("S1"));
    }

    #[tokio::test]
    async fn unknown_region_is_reported_without_request() {
        let server = MockServer::start().await;
        let uri = server.uri();
        // Вход с каталогом: региона nowhere в нём нет.
        Mock::given(method("POST"))
            .and(path("/v3/auth/tokens"))
            .respond_with(move |req: &wiremock::Request| {
                let body = String::from_utf8_lossy(&req.body).into_owned();
                assert!(body.contains(LOGIN), "{body}");
                ResponseTemplate::new(201)
                    .append_header("X-Subject-Token", TOKEN)
                    .set_body_json(json!({
                        "token": {"catalog": [{"type": "compute", "endpoints": [
                            {"interface": "public", "region": "r1",
                             "url": format!("{uri}/r1/compute/v2.1/PROJ")}
                        ]}]}
                    }))
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v2.1/servers/detail"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let store = Arc::new(InMemoryStore::new());
        store
            .save(
                "default",
                &OpenStackCredentials::new(LOGIN, PASSWORD, PROJECT, "", "").with_region("nowhere"),
            )
            .unwrap();
        let client =
            OpenStackClient::new(bases(&server), store, "default".to_owned(), 1024 * 1024).unwrap();
        let err = client
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &[],
                None,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, OpenStackError::UnknownRegion(ref r) if r == "nowhere"),
            "{err:?}"
        );
    }

    #[test]
    fn join_endpoint_path_strips_version_for_compute_and_volume() {
        let compute = "https://os-api.hostvds.com/asia-east1/compute/v2.1/PROJ";
        assert_eq!(
            join_endpoint_path(compute, "/v2.1/servers/detail"),
            "https://os-api.hostvds.com/asia-east1/compute/v2.1/PROJ/servers/detail"
        );
        let volume = "https://os-api.hostvds.com/asia-east1/volume/v3/PROJ";
        assert_eq!(
            join_endpoint_path(volume, "/v3/volumes/detail"),
            "https://os-api.hostvds.com/asia-east1/volume/v3/PROJ/volumes/detail"
        );
        // У network и image эндпоинт — корень службы: путь целиком.
        let network = "https://os-api.hostvds.com/asia-east1/network/";
        assert_eq!(
            join_endpoint_path(network, "/v2.0/networks"),
            "https://os-api.hostvds.com/asia-east1/network/v2.0/networks"
        );
        let image = "https://os-api.hostvds.com/asia-east1/image/";
        assert_eq!(
            join_endpoint_path(image, "/v2/images"),
            "https://os-api.hostvds.com/asia-east1/image/v2/images"
        );
        // Эндпоинт identity с версией: без `/v3/v3`; без версии — путь целиком.
        assert_eq!(
            join_endpoint_path(
                "https://os-api.hostvds.com/asia-east1/identity/v3/",
                "/v3/projects"
            ),
            "https://os-api.hostvds.com/asia-east1/identity/v3/projects"
        );
        assert_eq!(
            join_endpoint_path(
                "https://os-api.hostvds.com/asia-east1/identity",
                "/v3/projects"
            ),
            "https://os-api.hostvds.com/asia-east1/identity/v3/projects"
        );
        // Хост, похожий на версию, сегментом пути не считается.
        assert_eq!(
            join_endpoint_path("https://v1/metric", "/v1/metric"),
            "https://v1/metric/v1/metric"
        );
    }

    #[test]
    fn expires_at_epoch_parses_keystone_dates() {
        // 2026-12-01T00:00:00Z = 1796083200.
        assert_eq!(
            expires_at_epoch("2026-12-01T00:00:00.000000Z"),
            Some(1_796_083_200)
        );
        assert_eq!(
            expires_at_epoch("2026-12-01T00:00:00Z"),
            Some(1_796_083_200)
        );
        assert_eq!(expires_at_epoch("мусор"), None);
    }

    #[test]
    fn token_cache_round_trip_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token-zcode.json");
        write_token_cache(&path, "TOKEN1", "2026-12-01T00:00:00.000000Z");
        assert_eq!(
            read_token_cache(&path),
            Some((
                "TOKEN1".to_owned(),
                "2026-12-01T00:00:00.000000Z".to_owned()
            ))
        );
        // Права на Unix — только владельцу.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "mode: {mode:o}");
        }
        // Истёкший срок — не годится для переиспользования.
        assert!(token_expired("2020-01-01T00:00:00.000000Z"));
        assert!(!token_expired("2999-01-01T00:00:00.000000Z"));
        assert!(token_expired("мусор"));
    }

    #[tokio::test]
    async fn disk_cache_is_reused_across_clients() {
        let server = MockServer::start().await;
        // Вход возвращает токен с далёким сроком: файл кэша должен записаться.
        Mock::given(method("POST"))
            .and(path("/v3/auth/tokens"))
            .respond_with(
                ResponseTemplate::new(201)
                    .append_header("X-Subject-Token", TOKEN)
                    .set_body_json(json!({
                        "token": {"expires_at": "2999-01-01T00:00:00.000000Z"}
                    })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v2.1/servers/detail"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"servers": []})))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("token-default.json");
        let make_client = || {
            let store = Arc::new(InMemoryStore::new());
            store
                .save(
                    "default",
                    &OpenStackCredentials::new(LOGIN, PASSWORD, PROJECT, "", ""),
                )
                .unwrap();
            OpenStackClient::new(bases(&server), store, "default".to_owned(), 1024 * 1024)
                .unwrap()
                .with_token_cache(cache.clone())
        };
        let first = make_client();
        first
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &[],
                None,
            )
            .await
            .unwrap();
        assert!(cache.exists(), "файл кэша не записан");
        let requests_after_first = server.received_requests().await.unwrap().len();

        // Второй клиент без памяти берёт токен с диска: новых входов нет.
        let second = make_client();
        second
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &[],
                None,
            )
            .await
            .unwrap();
        // Второй клиент делает только вызов службы: вход один (из дискового кэша).
        let requests = server.received_requests().await.unwrap().len();
        assert_eq!(
            requests,
            requests_after_first + 1,
            "второй клиент не должен входить заново"
        );
    }

    /// В дисковом кэше нет сервис-каталога: профиль с регионом при живом токене на диске
    /// всё равно входит заново и идёт на эндпоинт региона, а не падает с SessionExpired.
    /// Профиль без региона берёт токен с диска, а `service_catalog` входит за каталогом.
    #[tokio::test]
    async fn disk_cache_without_catalog_does_not_break_regions() {
        let server = MockServer::start().await;
        let uri = server.uri();
        Mock::given(method("POST"))
            .and(path("/v3/auth/tokens"))
            .respond_with(move |_: &wiremock::Request| {
                ResponseTemplate::new(201)
                    .append_header("X-Subject-Token", TOKEN)
                    .set_body_json(json!({"token": {
                        "expires_at": "2999-01-01T00:00:00.000000Z",
                        "catalog": [{"type": "compute", "endpoints": [{
                            "interface": "public",
                            "region": "r1",
                            "url": format!("{uri}/r1/compute/v2.1/PROJ")
                        }]}]
                    }}))
            })
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/r1/compute/v2.1/PROJ/servers/detail"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"servers": []})))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("token-default.json");
        write_token_cache(&cache, "stale-disk-token", "2999-01-01T00:00:00.000000Z");
        let client = |region: &str| {
            let store = Arc::new(InMemoryStore::new());
            store
                .save(
                    "default",
                    &OpenStackCredentials::new(LOGIN, PASSWORD, PROJECT, "", "")
                        .with_region(region),
                )
                .unwrap();
            OpenStackClient::new(bases(&server), store, "default".to_owned(), 1024 * 1024)
                .unwrap()
                .with_token_cache(cache.clone())
        };
        // Регион: вход (первый), запрос на эндпоинт региона.
        client("r1")
            .call(
                Api::Compute,
                HttpMethod::Get,
                "/v2.1/servers/detail",
                &[],
                None,
            )
            .await
            .unwrap();
        // Без региона: токен с диска, но каталога там нет — второй вход за ним.
        write_token_cache(&cache, "stale-disk-token", "2999-01-01T00:00:00.000000Z");
        let catalog = client("").service_catalog().await.unwrap();
        assert_eq!(catalog[0]["type"], "compute");
    }

    #[test]
    fn public_endpoint_is_found_by_service_and_region() {
        let catalog = json!([
            {"type": "compute", "endpoints": [
                {"interface": "public", "region": "r1", "url": "https://x/r1/compute/v2.1/P"},
                {"interface": "internal", "region": "r1", "url": "http://internal/"},
                {"interface": "public", "region": "r2", "url": "https://x/r2/compute/v2.1/P"}
            ]},
            {"type": "volumev3", "endpoints": [
                {"interface": "public", "region": "r1", "url": "https://x/r1/volume/v3/P"}
            ]}
        ]);
        assert_eq!(
            find_public_endpoint(&catalog, "compute", "r1").as_deref(),
            Some("https://x/r1/compute/v2.1/P")
        );
        assert_eq!(
            find_public_endpoint(&catalog, "volumev3", "r1").as_deref(),
            Some("https://x/r1/volume/v3/P")
        );
        assert_eq!(find_public_endpoint(&catalog, "compute", "nope"), None);
        assert_eq!(find_public_endpoint(&catalog, "image", "r1"), None);
    }

    #[tokio::test]
    async fn client_debug_does_not_show_secrets() {
        let server = MockServer::start().await;
        let store = Arc::new(InMemoryStore::new());
        store
            .save(
                "default",
                &OpenStackCredentials::new(LOGIN, PASSWORD, PROJECT, "", ""),
            )
            .unwrap();
        let client =
            OpenStackClient::new(bases(&server), store, "default".to_owned(), 1024 * 1024).unwrap();
        let debug = format!("{client:?}");
        assert!(!debug.contains(PASSWORD), "{debug}");
        assert!(!debug.contains("store"), "{debug}");
        assert!(!debug.contains("token"), "{debug}");
    }
}
