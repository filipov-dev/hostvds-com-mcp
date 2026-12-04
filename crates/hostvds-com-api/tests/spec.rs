//! Проверки снимка спецификации через сгенерированные операции.
//!
//! Состав и атрибуты операций снимка фиксируются здесь: от них зависит реестр
//! MCP-инструментов и модель доступа. Ссылки операций на функции каталога и
//! наборы инструментов дополнительно проверяет сборка (`build.rs`).

use hostvds_com_api::spec::{
    AccessLevel, Api, ParamLocation, find, find_legacy, find_toolset, operations,
};

/// Аутентификация — внутренняя операция: в MCP-инструменты не превращается.
#[test]
fn auth_is_not_an_operation() {
    assert!(!operations().is_empty());
    assert!(
        operations().iter().all(|op| op.func != "identity.token"),
        "identity.token не должен становиться MCP-инструментом"
    );
}

/// У каждой операции непустое описание — оно становится описанием MCP-инструмента.
#[test]
fn every_operation_has_summary_and_toolset() {
    for op in operations() {
        assert!(!op.summary.trim().is_empty(), "{}", op.tool_name);
        assert!(find_toolset(op.toolset).is_some(), "{}", op.tool_name);
    }
}

/// Разрушающие операции удаления и переустановки требуют подтверждения.
#[test]
fn destructive_operations_require_confirm() {
    for op in operations() {
        assert_eq!(
            op.confirm,
            op.access == AccessLevel::Destructive,
            "{}: confirm только у destructive",
            op.tool_name
        );
        let schema: serde_json::Value = serde_json::from_str(op.input_schema).unwrap();
        assert_eq!(schema["additionalProperties"], false, "{}", op.tool_name);
        if op.confirm {
            assert!(
                schema["required"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|name| name == "confirm"),
                "{}",
                op.tool_name
            );
        }
    }
    for tool in [
        "delete_server",
        "rebuild_server",
        "delete_keypair",
        "delete_volume",
        "delete_snapshot",
        "delete_network",
        "delete_subnet",
        "delete_router",
        "delete_floating_ip",
        "delete_security_group",
        "delete_security_group_rule",
    ] {
        let op = find(tool).unwrap_or_else(|| panic!("нет операции {tool}"));
        assert_eq!(op.access, AccessLevel::Destructive, "{tool}");
    }
}

/// Питание, создание и attach — write, чтение списков и карточек — read.
#[test]
fn access_levels_of_key_operations() {
    for tool in [
        "list_servers",
        "get_server",
        "get_server_console",
        "list_flavors",
        "list_keypairs",
        "list_volumes",
        "list_snapshots",
        "list_images",
        "list_networks",
        "list_subnets",
        "list_ports",
        "list_routers",
        "list_floating_ips",
        "list_security_groups",
        "list_security_group_rules",
        "list_server_metrics",
        "get_server_metric_measures",
    ] {
        let op = find(tool).unwrap_or_else(|| panic!("нет операции {tool}"));
        assert_eq!(op.access, AccessLevel::Read, "{tool}");
    }
    for tool in [
        "create_server",
        "start_server",
        "stop_server",
        "reboot_server",
        "resize_server",
        "rescue_server",
        "unrescue_server",
        "create_keypair",
        "create_volume",
        "attach_volume",
        "detach_volume",
        "create_snapshot",
        "create_network",
        "create_subnet",
        "create_router",
        "create_floating_ip",
        "create_security_group",
        "create_security_group_rule",
    ] {
        let op = find(tool).unwrap_or_else(|| panic!("нет операции {tool}"));
        assert_eq!(op.access, AccessLevel::Write, "{tool}");
    }
}

/// У всех действий над сервером есть тело: пустой POST облако отклоняет.
#[test]
fn server_actions_have_bodies() {
    for op in operations() {
        if op.path.ends_with("/action") {
            assert!(op.body_template.is_some(), "{}", op.tool_name);
        }
    }
    assert_eq!(
        find("rescue_server").and_then(|op| op.body_template),
        Some(r#"{"rescue":{}}"#)
    );
}

/// Операции служб ссылаются на правильные службы и версии путей.
#[test]
fn operations_carry_service_and_versioned_paths() {
    for (tool, api, prefix) in [
        ("list_servers", Api::Compute, "/v2.1/"),
        ("list_volumes", Api::Volume, "/v3/"),
        ("list_networks", Api::Network, "/v2.0/"),
        ("list_images", Api::Image, "/v2/"),
        ("list_server_metrics", Api::Metric, "/v1/"),
    ] {
        let op = find(tool).unwrap_or_else(|| panic!("нет операции {tool}"));
        assert_eq!(op.api, api, "{tool}");
        assert!(op.path.starts_with(prefix), "{tool}: {}", op.path);
    }
}

/// Path-параметры обязательны и присутствуют в путях-шаблонах.
#[test]
fn path_params_are_required_and_substituted() {
    for op in operations() {
        for param in op.params {
            if param.location != ParamLocation::Path {
                continue;
            }
            assert!(param.required, "{}.{}", op.tool_name, param.name);
            assert!(
                op.path.contains(&format!("{{{}}}", param.name)),
                "{}: {}",
                op.tool_name,
                op.path
            );
        }
    }
}

/// Прежние имена инструментов (`servers-list`) находят новые.
#[test]
fn legacy_names_are_known() {
    assert_eq!(
        find_legacy("servers-list").map(|op| op.tool_name),
        Some("list_servers")
    );
    assert_eq!(
        find_legacy("security-rules-delete").map(|op| op.tool_name),
        Some("delete_security_group_rule")
    );
    assert!(find_legacy("list_servers").is_none());
}
