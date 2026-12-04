//! Ошибки вызова инструмента.
//!
//! Любая ошибка вызова возвращается MCP-клиенту как `CallToolResult` с `isError: true` и
//! текстом для агента на английском: агент должен понять, что исправить в аргументах или
//! что попросить у пользователя. Пароль и токен в тексты ошибок не попадают: клиент облака
//! вырезает их из ошибок, а сервер дополнительно вырезает их из итогового текста.

use std::fmt;

use hostvds_com_api::OpenStackError;

/// Ошибка вызова инструмента с текстом для агента.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolError(String);

impl ToolError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ToolError {}

impl From<OpenStackError> for ToolError {
    fn from(err: OpenStackError) -> Self {
        Self(describe_error(&err))
    }
}

/// Текст ошибки клиента облака для агента.
pub fn describe_error(err: &OpenStackError) -> String {
    match err {
        OpenStackError::NoCredentials { profile } => format!(
            "no cloud credentials are stored for profile `{profile}`: ask the user to run \
             `hostvds-com-mcp auth login --profile {profile}` in a terminal (the server never \
             takes credentials in tool arguments)"
        ),
        OpenStackError::AuthRejected => "hostvds.com rejected the stored credentials of the \
             profile (HTTP 401): ask the user to store them again with `hostvds-com-mcp auth \
             login`"
            .to_owned(),
        OpenStackError::TooLarge => "the cloud response is larger than the server's limit and \
             was not returned. Narrow the request: use filters and `limit` (with `marker` for \
             the next page), or select less with `jq`"
            .to_owned(),
        OpenStackError::UnknownRegion(region) => format!(
            "region `{region}` of the profile is not in the project's service catalog; ask the \
             user to fix the region with `hostvds-com-mcp auth login`"
        ),
        other => other.to_string(),
    }
}
