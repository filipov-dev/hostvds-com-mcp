//! Наборы инструментов.
//!
//! Набор — группа операций облака (серверы, тома, сети и т. д.) с коротким slug из
//! `hostvds_com_api::spec::toolsets()`. Набор выбирается точным совпадением slug; `all`
//! включает все наборы. Неизвестный набор — ошибка запуска со списком допустимых.
//!
//! Без выбора включены все наборы: операций у облака немного, и так сервер вёл себя до
//! появления настроек наборов. Клиенты без отложенной загрузки инструментов могут включить
//! наборы по запросу (`dynamic_toolsets` профиля).

use hostvds_com_api::spec::{find_toolset, operations, toolsets};

/// Имя, которое включает все наборы.
pub const ALL_TOOLSETS: &str = "all";

/// Набор инструментов: slug, описание и число операций.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toolset {
    pub slug: &'static str,
    pub description: &'static str,
    pub operations: usize,
    /// Включён без выбора наборов (все наборы).
    pub default: bool,
}

/// Все наборы в порядке дополнения спецификации.
pub fn available_toolsets() -> Vec<Toolset> {
    toolsets()
        .iter()
        .map(|toolset| Toolset {
            slug: toolset.slug,
            description: toolset.description,
            operations: operations()
                .iter()
                .filter(|op| op.toolset == toolset.slug)
                .count(),
            default: true,
        })
        .collect()
}

/// Проверяет имена наборов: пробелы по краям и пустые элементы отбрасываются, повторы
/// убираются, `all` раскрывается во все наборы. Неизвестный набор — ошибка.
pub fn normalize_toolsets<S: AsRef<str>>(names: &[S]) -> Result<Vec<String>, String> {
    let mut result: Vec<String> = Vec::new();
    for name in names {
        let name = name.as_ref().trim();
        if name.is_empty() {
            continue;
        }
        if name == ALL_TOOLSETS {
            return Ok(toolsets().iter().map(|t| t.slug.to_owned()).collect());
        }
        if find_toolset(name).is_none() {
            let list: Vec<&str> = toolsets().iter().map(|t| t.slug).collect();
            return Err(format!(
                "unknown toolset `{name}`; available toolsets: {}, or `{ALL_TOOLSETS}`",
                list.join(", ")
            ));
        }
        if !result.iter().any(|known| known == name) {
            result.push(name.to_owned());
        }
    }
    Ok(result)
}

/// Наборы, которые действуют при выборе `selected` (`None` или пусто — все).
pub fn effective_toolsets(selected: Option<&[String]>) -> Vec<String> {
    match selected {
        Some(names) if !names.is_empty() => names.to_vec(),
        _ => toolsets().iter().map(|t| t.slug.to_owned()).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_names() {
        assert_eq!(
            normalize_toolsets(&[" servers", "volumes", "servers", ""]).unwrap(),
            ["servers", "volumes"]
        );
        let all = normalize_toolsets(&["all"]).unwrap();
        assert_eq!(all.len(), toolsets().len());
        let err = normalize_toolsets(&["nope"]).unwrap_err();
        assert!(err.contains("unknown toolset `nope`"), "{err}");
        assert!(err.contains("servers"), "{err}");
    }

    #[test]
    fn default_is_all_toolsets() {
        assert_eq!(effective_toolsets(None).len(), toolsets().len());
        assert_eq!(effective_toolsets(Some(&["volumes".into()])), ["volumes"]);
        assert!(
            available_toolsets()
                .iter()
                .all(|t| t.default && t.operations > 0)
        );
    }
}
