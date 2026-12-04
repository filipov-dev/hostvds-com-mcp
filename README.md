# hostvds-com-mcp

MCP-сервер и CLI для облака [hostvds.com](https://hostvds.com) — OpenStack-платформы с API на `os-api.hostvds.com`. Даёт Claude Code, Codex и другим MCP-клиентам управлять проектом облака: серверы и питание (включая rescue-режим), консоль noVNC, SSH-ключи, тома и снапшоты, образы, метрики серверов, сети и подсети, роутеры, floating IP, security groups.

- **Инструмент на каждую операцию.** Инструменты генерируются при сборке из снимка спецификации стандартных OpenStack API (`crates/hostvds-com-api/spec/`). `api_search` находит любую операцию по-русски и по-английски, в том числе выключенную, и говорит, что её включает; `api_request` вызывает любой путь служб облака в пределах уровня доступа.
- **Только чтение по умолчанию.** Права профиля — `read`, `write` или `destructive`; меняются только в `hostvds-com-mcp ui`, на macOS повышение подтверждается Touch ID или паролем. Удаление и переустановка выполняются только с `confirm: true` в вызове.
- **Учётные данные — только в системном хранилище.** Логин и пароль (или application credential), проект, домены и регион вводятся скрытым вводом в `hostvds-com-mcp auth login` и сохраняются после проверочного входа; ни переменные окружения, ни конфигурация клиента их не содержат. В ответах агенту пароли, ключи и токены заменяются на `[redacted]`.
- **Компактные ответы.** Фильтр `jq` у каждого инструмента, постраничная выдача в обёртке `pagination`, предел размера ответа, наборы инструментов и загрузка наборов по запросу.

Обновляетесь с версии 0.2 — смотрите [переход с 0.2](docs/migration.md): инструменты переименованы в `snake_case`.

## Установка

Готовые бинарники для Linux, macOS и Windows — в релизах GitHub-копии публичного репозитория вместе с `SHA256SUMS`; там же формула Homebrew (`brew install filipov-dev/tap/hostvds-com-mcp`) и скрипт `install.sh`. Из исходников:

```sh
cargo install --path crates/hostvds-com-mcp
```

Подробности — в [установке](docs/installation.md).

## Быстрый старт

```sh
hostvds-com-mcp connect claude-code   # или: hostvds-com-mcp connect codex
```

Команда спросит учётные данные облака (если у профиля их ещё нет), проверит вход и после подтверждения пропишет в клиенте `hostvds-com-mcp serve --profile <профиль>`. Новый профиль — только чтение; права и наборы меняются в `hostvds-com-mcp ui`. Перезапустите клиент.

| Команда | Что делает |
| --- | --- |
| `serve --profile <профиль>` | MCP-сервер через stdio с настройками профиля |
| `auth login`, `auth status`, `auth logout` | учётные данные облака профиля: ввод с проверкой, состояние (без пароля), удаление |
| `connect claude-code` / `connect codex` | учётные данные (если их нет) и регистрация сервера в клиенте |
| `call [инструмент] [аргументы]` | вызов инструмента из консоли с правами профиля; без инструмента — список |
| `ui` | настройки профилей (права, каталоги, наборы, пределы), регистрации в клиентах, проверка входа, инструменты |

## Уровни доступа

| Уровень | Что видно агенту |
|---|---|
| `read` (по умолчанию) | 32 инструмента чтения: списки и карточки серверов, томов, снапшотов, образов, сетей, портов, роутеров, floating IP, security groups, flavors, SSH-ключей, квоты, noVNC-консоль, метрики |
| `write` | плюс 24: создание серверов, томов, снапшотов, ключей и сетевых объектов, питание, rescue, reboot и resize серверов, подключение томов, привязка floating IP, правила security groups |
| `destructive` | плюс 11: удаление серверов, томов, снапшотов, ключей и сетевых объектов, `rebuild_server` — каждое действие с `confirm: true` |

`api_search` и `api_request` регистрируются всегда; `api_request` проверяет уровень каждого запроса. Без одобрения на macOS сервер работает на чтение с предупреждением в stderr.

## Инструменты

67 инструментов операций в одиннадцати наборах; аргументы, ответы и частые задачи — в [инструментах](docs/tools.md):

| Набор | чтение | запись | удаление (`confirm: true`) |
|---|---|---|---|
| `servers` | `list_servers`, `get_server`, `list_server_interfaces`, `list_flavors`, `get_flavor`, `list_availability_zones`, `get_compute_limits` | `create_server`, `start_server`, `stop_server`, `reboot_server`, `rescue_server`, `unrescue_server`, `resize_server`, `confirm_server_resize`, `revert_server_resize` | `delete_server`, `rebuild_server` |
| `console` | `get_server_console` | — | — |
| `ssh-keys` | `list_keypairs`, `get_keypair` | `create_keypair` | `delete_keypair` |
| `volumes` | `list_volumes`, `get_volume`, `list_volume_types` | `create_volume`, `attach_volume`, `detach_volume` | `delete_volume` |
| `snapshots` | `list_snapshots`, `get_snapshot` | `create_snapshot` | `delete_snapshot` |
| `images` | `list_images`, `get_image` | — | — |
| `networks` | `list_networks`, `get_network`, `list_subnets`, `get_subnet`, `list_ports`, `get_port` | `create_network`, `create_subnet` | `delete_network`, `delete_subnet` |
| `routers` | `list_routers`, `get_router` | `create_router`, `add_router_interface`, `remove_router_interface` | `delete_router` |
| `floating-ips` | `list_floating_ips`, `get_floating_ip` | `create_floating_ip`, `associate_floating_ip`, `disassociate_floating_ip` | `delete_floating_ip` |
| `security-groups` | `list_security_groups`, `get_security_group`, `list_security_group_rules` | `create_security_group`, `create_security_group_rule` | `delete_security_group`, `delete_security_group_rule` |
| `metrics` | `list_server_metrics`, `get_server_metric_measures` | — | — |

По умолчанию включены все наборы; профиль может ограничить их или загружать по запросу агента (`list_toolsets`, `enable_toolset`, `disable_toolset`).

## Безопасность

- Один профиль — одна учётная запись облака hostvds.com. Учётные данные — только в системном хранилище; команд, печатающих пароль, нет, из переменных окружения и аргументов они не читаются.
- Пароль уходит только в POST-запрос аутентификации Keystone (`/v3/auth/tokens`); токен живёт в памяти и в кэше профиля с правами 0600, в логи не попадает; при 401 сервер один раз входит заново и повторяет запрос.
- Запросы идут только к `os-api.hostvds.com` стандартными префиксами служб OpenStack; учётные данные вырезаются из ответов и текстов ошибок.
- Локальные файлы (`save_to`, ключи `create_keypair`) — только в рабочем, временном и разрешённых в профиле каталогах; существующие файлы не перезаписываются.
- stdout занят протоколом MCP: логи и диагностика — только в stderr. Подробнее — [безопасность](docs/security.md).

## Сборка и проверки

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo clippy --all-targets --target x86_64-pc-windows-msvc -- -D warnings
cargo clippy --all-targets --target x86_64-unknown-linux-musl -- -D warnings
```

Тесты не обращаются к настоящему облаку: OpenStack API эмулируется поддельным HTTP-сервером (wiremock), хранилище учётных данных — реализацией в памяти.
