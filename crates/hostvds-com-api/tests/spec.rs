//! Проверки снимка спецификации через сгенерированные операции.
//!
//! Состав и атрибуты операций снимка фиксируются здесь: от них зависит реестр
//! MCP-инструментов и модель доступа. Ссылки операций на функции каталога и
//! наборы инструментов дополнительно проверяет сборка (`build.rs`).

use hostvds_com_api::generated::operations;
use hostvds_com_api::spec::load_overlay;

/// Аутентификация — внутренняя операция: в MCP-инструменты не превращается.
#[test]
fn auth_is_not_an_operation() {
    let operations = operations();
    assert!(!operations.is_empty());
    assert!(
        operations
            .iter()
            .all(|(operation, _)| operation.func != "identity.token"),
        "identity.token не должен становиться MCP-инструментом"
    );
}

/// У каждой операции непустое описание — оно становится описанием MCP-инструмента.
#[test]
fn every_operation_has_summary() {
    for (operation, _) in operations() {
        assert!(
            !operation.summary.trim().is_empty(),
            "пустое summary у операции {}",
            operation.func
        );
    }
}

/// Разрушающие операции удаления и переустановки требуют подтверждения.
#[test]
fn destructive_operations_require_confirm() {
    let operations = operations();
    for func in [
        "servers.delete",
        "servers.rebuild",
        "keypairs.delete",
        "volumes.delete",
        "snapshots.delete",
        "networks.delete",
        "subnets.delete",
        "routers.delete",
        "floatingips.delete",
        "security-groups.delete",
        "security-rules.delete",
    ] {
        let (operation, _) = operations
            .iter()
            .find(|(operation, _)| operation.func == func)
            .unwrap_or_else(|| panic!("операции {func} нет среди операций"));
        assert!(
            operation.confirm,
            "операция {func} должна требовать confirm: true"
        );
    }
}

/// Питание, создание и attach — write, чтение списков и карточек — read.
#[test]
fn access_levels_of_key_operations() {
    let operations = operations();
    let read = [
        "servers.list",
        "servers.get",
        "servers.console",
        "flavors.list",
        "keypairs.list",
        "volumes.list",
        "snapshots.list",
        "images.list",
        "networks.list",
        "subnets.list",
        "ports.list",
        "routers.list",
        "floatingips.list",
        "security-groups.list",
        "security-rules.list",
        "metrics.list",
        "metrics.measures",
    ];
    let write = [
        "servers.create",
        "servers.start",
        "servers.stop",
        "servers.reboot",
        "servers.resize",
        "servers.rescue",
        "servers.unrescue",
        "keypairs.create",
        "volumes.create",
        "volumes.attach",
        "volumes.detach",
        "snapshots.create",
        "networks.create",
        "subnets.create",
        "routers.create",
        "floatingips.create",
        "security-groups.create",
        "security-rules.create",
    ];
    for func in read {
        let (operation, _) = operations
            .iter()
            .find(|(operation, _)| operation.func == func)
            .unwrap_or_else(|| panic!("операции {func} нет среди операций"));
        assert_eq!(
            operation.access,
            hostvds_com_api::spec::AccessLevel::Read,
            "операция {func} должна быть read"
        );
    }
    for func in write {
        let (operation, _) = operations
            .iter()
            .find(|(operation, _)| operation.func == func)
            .unwrap_or_else(|| panic!("операции {func} нет среди операций"));
        assert_eq!(
            operation.access,
            hostvds_com_api::spec::AccessLevel::Write,
            "операция {func} должна быть write"
        );
    }
}

/// Внутренние операции не попадают в инструменты.
#[test]
fn internal_funcs_are_not_operations() {
    assert!(
        operations()
            .iter()
            .all(|(operation, _)| operation.func != "identity.token"),
        "identity.token не должен становиться MCP-инструментом"
    );
}

/// Операции служб ссылаются на правильные службы и версии путей.
#[test]
fn operations_carry_service_and_versioned_paths() {
    let operations = operations();
    let expected: &[(&str, hostvds_com_api::spec::Api, &str)] = &[
        (
            "servers.list",
            hostvds_com_api::spec::Api::Compute,
            "/v2.1/",
        ),
        ("volumes.list", hostvds_com_api::spec::Api::Volume, "/v3/"),
        (
            "networks.list",
            hostvds_com_api::spec::Api::Network,
            "/v2.0/",
        ),
        ("images.list", hostvds_com_api::spec::Api::Image, "/v2/"),
    ];
    for (func, api, prefix) in expected {
        let (_, f) = operations
            .iter()
            .find(|(operation, _)| operation.func == *func)
            .unwrap_or_else(|| panic!("операции {func} нет среди операций"));
        assert_eq!(f.api, *api, "операция {func}: не та служба");
        assert!(
            f.path.starts_with(prefix),
            "операция {func}: путь {} не начинается с {prefix}",
            f.path
        );
    }
}

/// Path-параметры обязательны и присутствуют в путях-шаблонах.
#[test]
fn path_params_are_required_and_substituted() {
    for (operation, func) in operations() {
        if func.name.starts_with("identity.") {
            continue;
        }
        for param in &func.params {
            if param.location != hostvds_com_api::spec::ParamLocation::Path {
                continue;
            }
            assert!(
                param.required,
                "path-параметр {} операции {} должен быть обязательным",
                param.name, operation.func
            );
            assert!(
                func.path.contains(&format!("{{{}}}", param.name)),
                "в пути {} нет подстановки {{{}}}",
                func.path,
                param.name
            );
        }
    }
}

/// Каждая операция принадлежит существующему набору инструментов.
#[test]
fn every_operation_references_existing_toolset() {
    let overlay = load_overlay();
    let slugs: Vec<&str> = overlay
        .toolsets
        .iter()
        .map(|toolset| toolset.slug.as_str())
        .collect();
    for (operation, _) in operations() {
        let toolset = operation
            .toolset
            .as_deref()
            .unwrap_or_else(|| panic!("у операции {} нет набора инструментов", operation.func));
        assert!(
            slugs.contains(&toolset),
            "операция {}: набора {toolset} нет в дополнении",
            operation.func
        );
    }
}
