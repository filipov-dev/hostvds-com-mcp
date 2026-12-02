# hostvds-com-mcp

MCP-сервер и CLI для облака [hostvds.com](https://hostvds.com) — OpenStack-платформы с API на `os-api.hostvds.com`. Даёт Claude Code, Codex и другим MCP-клиентам управлять проектом облака: серверы и питание (включая rescue-режим), консоль noVNC, SSH-ключи, тома и снапшоты, образы, метрики серверов, сети и подсети, роутеры, floating IP, security groups.

- **Инструменты генерируются при сборке** из снимка спецификации стандартных OpenStack API (`crates/hostvds-com-api/spec/`): каждая операция становится инструментом только с записью в дополнении — с набором, уровнем доступа и описанием для агента.
- **Только чтение по умолчанию.** Уровень доступа профиля — `read`, `write` или `destructive`; write- и destructive-инструменты регистрируются только на соответствующем уровне. На macOS права сверх чтения действуют только после одобрения владельцем (Touch ID или пароль).
- **Профили и учётные данные — только в TUI.** Первый запуск `hostvds-com-mcp ui` создаёт профиль: логин, пароль, проект и домены OpenStack плюс регион (скрытый ввод пароля), проверка входа через Keystone и уровень доступа. Регион выбирает кластер облака: серверы других регионов аккаунта видны только профилю с их регионом. Учётные данные хранятся только в системном хранилище (macOS Keychain, Secret Service в Linux, Credential Manager в Windows); ни переменные окружения, ни `.env`, ни конфигурация клиента их не содержат. Токен облака живёт в памяти и в дисковом кэше с правами 0600 (сбрасывается при 401 и по сроку действия); вход поддерживает и application credentials вместо пароля. CLI-команд для записи учётных данных и уровня нет.
- **Опасные операции требуют подтверждения в вызове.** Удаление серверов, томов, снапшотов, ключей и сетевых объектов, а также `servers-rebuild` выполняются только с `confirm: true` в аргументах: без него ничего не отправляется в облако.

## Установка

До первого релиза — сборка из исходников:

```sh
cargo install --path crates/hostvds-com-mcp
```

С релиза — готовые бинарники для Linux, macOS и Windows в релизах GitHub-копии публичного репозитория вместе с `SHA256SUMS`; там же формула Homebrew (`brew install filipov-dev/tap/hostvds-com-mcp`) и скрипт `install.sh`. Подробности — в [установке](docs/installation.md).

## Быстрый старт

1. Создайте профиль и введите учётные данные облака:

```sh
hostvds-com-mcp ui
```

2. Поднимите уровень доступа, если агенту нужны операции с серверами (по умолчанию — только чтение). На macOS приложение попросит Touch ID или пароль.
3. Добавьте сервер в конфигурацию MCP-клиента:

```json
{
  "mcpServers": {
    "hostvds-com": {
      "command": "hostvds-com-mcp",
      "args": ["serve", "--profile", "default"]
    }
  }
}
```

Имя сервера в клиенте: `hostvds-com` для профиля `default`, `hostvds-com-<профиль>` для остальных. Для отдельного агента создайте свой профиль (`hostvds-com-mcp ui`) и укажите его в `--profile` — у каждого профиля свои учётные данные и свой уровень доступа.

## Уровни доступа

| Уровень | Что видно агенту |
|---|---|
| `read` (по умолчанию) | 18 инструментов чтения: списки и карточки серверов, томов, снапшотов, образов, сетей, роутеров, floating IP, security groups, flavors, SSH-ключей, noVNC-консоль |
| `write` | плюс 21: создание серверов, томов, снапшотов, ключей и сетевых объектов, питание, reboot и resize серверов, подключение томов, правила security groups |
| `destructive` | плюс 11: удаление серверов, томов, снапшотов, ключей и сетевых объектов, `servers-rebuild` — каждое действие с `confirm: true` |

Уровень меняется только в `hostvds-com-mcp ui`. На macOS расширение прав проходит через одобрение владельца; без одобрения сервер работает на чтение с предупреждением в stderr.

## Инструменты

Облако — стандартный OpenStack: identity (Keystone), compute (Nova), volume (Cinder), network (Neutron), image (Glance) по общему адресу `os-api.hostvds.com` со стандартными префиксами сервисов. Имена инструментов образованы от операций с точкой, заменённой на дефис (`servers.create` становится `servers-list`); в вызовах принимаются оба написания. Сейчас 50 инструментов в десяти наборах; аргументы и статусы — в [инструментах](docs/tools.md):

| Набор | чтение | запись | удаление (`confirm: true`) |
|---|---|---|---|
| `servers` | `servers-list`, `servers-get`, `flavors-list` | `servers-create`, `servers-start`, `servers-stop`, `servers-reboot`, `servers-resize`, `servers-resize-confirm`, `servers-resize-revert` | `servers-delete`, `servers-rebuild` |
| `console` | `servers-console` | — | — |
| `ssh-keys` | `keypairs-list` | `keypairs-create` | `keypairs-delete` |
| `volumes` | `volumes-list`, `volumes-get` | `volumes-create`, `volumes-attach`, `volumes-detach` | `volumes-delete` |
| `snapshots` | `snapshots-list`, `snapshots-get` | `snapshots-create` | `snapshots-delete` |
| `images` | `images-list`, `images-get` | — | — |
| `networks` | `networks-list`, `subnets-list`, `ports-list` | `networks-create`, `subnets-create` | `networks-delete`, `subnets-delete` |
| `routers` | `routers-list` | `routers-create`, `routers-add-interface`, `routers-remove-interface` | `routers-delete` |
| `floating-ips` | `floatingips-list` | `floatingips-create`, `floatingips-associate` | `floatingips-delete` |
| `security-groups` | `security-groups-list`, `security-rules-list` | `security-groups-create`, `security-rules-create` | `security-groups-delete`, `security-rules-delete` |

Наборы (`toolsets`) фильтруют список инструментов, если в профиле указаны. Идентификаторы для карточек и действий агент берёт из списков: `servers-list` → `servers-get`, `volumes-list` → `volumes-attach` и так далее.

## Безопасность

- Один профиль — одна учётная запись облака hostvds.com. Логин, пароль, проект, домены и регион — только в системном хранилище; команд, печатающих их, не существует, из переменных окружения и аргументов они не читаются.
- Пароль уходит только в POST-запрос аутентификации Keystone (`/v3/auth/tokens`); полученный токен живёт в памяти клиента, на диск не пишется и в логи не попадает; при 401 сервер один раз получает новый токен и повторяет запрос.
- Запросы идут только к `os-api.hostvds.com` стандартными префиксами сервисов OpenStack; учётные данные и токен вырезаются из текстов ошибок.
- stdout занят протоколом MCP: логи и диагностика — только в stderr.

## Сборка и проверки

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo clippy --all-targets --target x86_64-pc-windows-msvc -- -D warnings
cargo clippy --all-targets --target x86_64-unknown-linux-musl -- -D warnings
```

Тесты не обращаются к настоящему облаку: OpenStack API эмулируется поддельным HTTP-сервером (wiremock), хранилище учётных данных — реализацией в памяти.
