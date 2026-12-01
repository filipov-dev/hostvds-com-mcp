//! Ядро MCP-инструментов hostvds.com: реестр инструментов из снимка спецификации,
//! уровни доступа и инструкции агентам. Транспорт (`crates/hostvds-com-mcp`) сюда
//! не входит: ядро не знает, как сервер запущен и кем.

pub mod instructions;
pub mod registry;

pub use registry::{PreparedCall, ToolClients, build_call, build_tools, run_operation, tool_name};
