# Переход с версии 0.2

В версии 0.3 `hostvds-com-mcp` устроен так же, как соседние MCP-серверы на общем каркасе: инструменты названы в `snake_case`, появились `api_search` и `api_request`, наборы по запросу, фильтр `jq` и команды `auth`, `connect` и `call`. Профили, учётные данные и одобренные права из версии 0.2 продолжают работать: переносить ничего не нужно.

На этой странице: что переименовано, что добавлено и что изменилось в поведении.

## Что делать при обновлении

1. Обновите бинарник ([установка](installation.md)).
2. Проверьте профиль: `hostvds-com-mcp auth status --profile <профиль>` — учётная запись, права и наборы.
3. Если в инструкциях агентов, скриптах или заметках встречаются прежние имена инструментов (`servers-list`, `volumes-attach`), замените их по таблице ниже. Вызов по прежнему имени не выполняется: сервер отвечает ошибкой с новым именем.
4. Перезапустите MCP-клиент.

Регистрацию в клиенте менять не нужно: команда по-прежнему `hostvds-com-mcp serve --profile <профиль>`. Удобнее перерегистрировать сервер командой `hostvds-com-mcp connect claude-code --profile <прежний профиль>` или `connect codex --profile <прежний профиль>` — она пропишет полный путь к бинарнику. Укажите тот профиль, с которым сервер был зарегистрирован раньше: без `--profile` команда берёт профиль `default`.

## Что сохраняется

- `profiles.toml` версии 0.2 читается как есть: уровень доступа, каталоги `allow_path` и наборы профиля остаются. Новые настройки (наборы по запросу, таймаут, предел ответа, уровень логов) необязательны и добавляются в `hostvds-com-mcp ui`.
- Учётные данные облака — в той же записи системного хранилища (`dev.filipov.hostvds-com-mcp`, запись `credentials:<профиль>`), кэш токена — в том же файле.
- Одобренные на macOS права (Keychain, сервис `hostvds-com-mcp.access`) действуют без повторного одобрения.

## Переименованные инструменты

Имя инструмента теперь образовано как у соседних серверов: действие и объект в `snake_case`. В колонке «Запрос» — метод и путь в том виде, в каком их принимает `api_request`.

| До 0.3 | С 0.3 | Запрос | Уровень | Набор |
| --- | --- | --- | --- | --- |
| `flavors-list` | `list_flavors` | `GET /compute/v2.1/flavors/detail` | чтение | `servers` |
| `floatingips-associate` | `associate_floating_ip` | `PUT /network/v2.0/floatingips/{floatingip_id}` | запись | `floating-ips` |
| `floatingips-create` | `create_floating_ip` | `POST /network/v2.0/floatingips` | запись | `floating-ips` |
| `floatingips-delete` | `delete_floating_ip` | `DELETE /network/v2.0/floatingips/{floatingip_id}` | удаление (`confirm: true`) | `floating-ips` |
| `floatingips-list` | `list_floating_ips` | `GET /network/v2.0/floatingips` | чтение | `floating-ips` |
| `images-get` | `get_image` | `GET /image/v2/images/{image_id}` | чтение | `images` |
| `images-list` | `list_images` | `GET /image/v2/images` | чтение | `images` |
| `keypairs-create` | `create_keypair` | `POST /compute/v2.1/os-keypairs` | запись | `ssh-keys` |
| `keypairs-delete` | `delete_keypair` | `DELETE /compute/v2.1/os-keypairs/{keypair_name}` | удаление (`confirm: true`) | `ssh-keys` |
| `keypairs-list` | `list_keypairs` | `GET /compute/v2.1/os-keypairs` | чтение | `ssh-keys` |
| `metrics-list` | `list_server_metrics` | `GET /metric/v1/resource/generic/{resource_id}/metric` | чтение | `metrics` |
| `metrics-measures` | `get_server_metric_measures` | `GET /metric/v1/resource/generic/{resource_id}/metric/{metric_name}/measures` | чтение | `metrics` |
| `networks-create` | `create_network` | `POST /network/v2.0/networks` | запись | `networks` |
| `networks-delete` | `delete_network` | `DELETE /network/v2.0/networks/{network_id}` | удаление (`confirm: true`) | `networks` |
| `networks-list` | `list_networks` | `GET /network/v2.0/networks` | чтение | `networks` |
| `ports-list` | `list_ports` | `GET /network/v2.0/ports` | чтение | `networks` |
| `routers-add-interface` | `add_router_interface` | `PUT /network/v2.0/routers/{router_id}/add_router_interface` | запись | `routers` |
| `routers-create` | `create_router` | `POST /network/v2.0/routers` | запись | `routers` |
| `routers-delete` | `delete_router` | `DELETE /network/v2.0/routers/{router_id}` | удаление (`confirm: true`) | `routers` |
| `routers-list` | `list_routers` | `GET /network/v2.0/routers` | чтение | `routers` |
| `routers-remove-interface` | `remove_router_interface` | `PUT /network/v2.0/routers/{router_id}/remove_router_interface` | запись | `routers` |
| `security-groups-create` | `create_security_group` | `POST /network/v2.0/security-groups` | запись | `security-groups` |
| `security-groups-delete` | `delete_security_group` | `DELETE /network/v2.0/security-groups/{security_group_id}` | удаление (`confirm: true`) | `security-groups` |
| `security-groups-list` | `list_security_groups` | `GET /network/v2.0/security-groups` | чтение | `security-groups` |
| `security-rules-create` | `create_security_group_rule` | `POST /network/v2.0/security-group-rules` | запись | `security-groups` |
| `security-rules-delete` | `delete_security_group_rule` | `DELETE /network/v2.0/security-group-rules/{rule_id}` | удаление (`confirm: true`) | `security-groups` |
| `security-rules-list` | `list_security_group_rules` | `GET /network/v2.0/security-group-rules` | чтение | `security-groups` |
| `servers-console` | `get_server_console` | `POST /compute/v2.1/servers/{server_id}/action` | чтение | `console` |
| `servers-create` | `create_server` | `POST /compute/v2.1/servers` | запись | `servers` |
| `servers-delete` | `delete_server` | `DELETE /compute/v2.1/servers/{server_id}` | удаление (`confirm: true`) | `servers` |
| `servers-get` | `get_server` | `GET /compute/v2.1/servers/{server_id}` | чтение | `servers` |
| `servers-list` | `list_servers` | `GET /compute/v2.1/servers/detail` | чтение | `servers` |
| `servers-reboot` | `reboot_server` | `POST /compute/v2.1/servers/{server_id}/action` | запись | `servers` |
| `servers-rebuild` | `rebuild_server` | `POST /compute/v2.1/servers/{server_id}/action` | удаление (`confirm: true`) | `servers` |
| `servers-rescue` | `rescue_server` | `POST /compute/v2.1/servers/{server_id}/action` | запись | `servers` |
| `servers-resize` | `resize_server` | `POST /compute/v2.1/servers/{server_id}/action` | запись | `servers` |
| `servers-resize-confirm` | `confirm_server_resize` | `POST /compute/v2.1/servers/{server_id}/action` | запись | `servers` |
| `servers-resize-revert` | `revert_server_resize` | `POST /compute/v2.1/servers/{server_id}/action` | запись | `servers` |
| `servers-start` | `start_server` | `POST /compute/v2.1/servers/{server_id}/action` | запись | `servers` |
| `servers-stop` | `stop_server` | `POST /compute/v2.1/servers/{server_id}/action` | запись | `servers` |
| `servers-unrescue` | `unrescue_server` | `POST /compute/v2.1/servers/{server_id}/action` | запись | `servers` |
| `snapshots-create` | `create_snapshot` | `POST /volume/v3/snapshots` | запись | `snapshots` |
| `snapshots-delete` | `delete_snapshot` | `DELETE /volume/v3/snapshots/{snapshot_id}` | удаление (`confirm: true`) | `snapshots` |
| `snapshots-get` | `get_snapshot` | `GET /volume/v3/snapshots/{snapshot_id}` | чтение | `snapshots` |
| `snapshots-list` | `list_snapshots` | `GET /volume/v3/snapshots/detail` | чтение | `snapshots` |
| `subnets-create` | `create_subnet` | `POST /network/v2.0/subnets` | запись | `networks` |
| `subnets-delete` | `delete_subnet` | `DELETE /network/v2.0/subnets/{subnet_id}` | удаление (`confirm: true`) | `networks` |
| `subnets-list` | `list_subnets` | `GET /network/v2.0/subnets` | чтение | `networks` |
| `volumes-attach` | `attach_volume` | `POST /compute/v2.1/servers/{server_id}/os-volume_attachments` | запись | `volumes` |
| `volumes-create` | `create_volume` | `POST /volume/v3/volumes` | запись | `volumes` |
| `volumes-delete` | `delete_volume` | `DELETE /volume/v3/volumes/{volume_id}` | удаление (`confirm: true`) | `volumes` |
| `volumes-detach` | `detach_volume` | `DELETE /compute/v2.1/servers/{server_id}/os-volume_attachments/{volume_id}` | запись | `volumes` |
| `volumes-get` | `get_volume` | `GET /volume/v3/volumes/{volume_id}` | чтение | `volumes` |
| `volumes-list` | `list_volumes` | `GET /volume/v3/volumes/detail` | чтение | `volumes` |

## Новые инструменты

| Инструмент | Запрос | Уровень | Набор |
| --- | --- | --- | --- |
| `list_availability_zones` | `GET /compute/v2.1/os-availability-zone` | чтение | `servers` |
| `get_flavor` | `GET /compute/v2.1/flavors/{flavor_id}` | чтение | `servers` |
| `disassociate_floating_ip` | `PUT /network/v2.0/floatingips/{floatingip_id}` | запись | `floating-ips` |
| `get_floating_ip` | `GET /network/v2.0/floatingips/{floatingip_id}` | чтение | `floating-ips` |
| `get_keypair` | `GET /compute/v2.1/os-keypairs/{keypair_name}` | чтение | `ssh-keys` |
| `get_compute_limits` | `GET /compute/v2.1/limits` | чтение | `servers` |
| `get_network` | `GET /network/v2.0/networks/{network_id}` | чтение | `networks` |
| `get_port` | `GET /network/v2.0/ports/{port_id}` | чтение | `networks` |
| `get_router` | `GET /network/v2.0/routers/{router_id}` | чтение | `routers` |
| `get_security_group` | `GET /network/v2.0/security-groups/{security_group_id}` | чтение | `security-groups` |
| `list_server_interfaces` | `GET /compute/v2.1/servers/{server_id}/os-interface` | чтение | `servers` |
| `get_subnet` | `GET /network/v2.0/subnets/{subnet_id}` | чтение | `networks` |
| `list_volume_types` | `GET /volume/v3/types` | чтение | `volumes` |

Кроме операций облака, сервер всегда регистрирует:

- `api_search` — поиск по всем операциям облака на русском и английском, в том числе по выключенным; показывает, что включает операцию;
- `api_request` — любой путь служб облака (`/compute/v2.1/...`, `/volume/v3/...`, `/network/v2.0/...`, `/image/v2/...`, `/metric/v1/...`) в пределах уровня доступа профиля ([подробнее](tools.md#api_search-и-api_request));
- с наборами по запросу — `list_toolsets`, `enable_toolset`, `disable_toolset`.

## Что изменилось в поведении

- **Учётные данные вводятся в `auth login`, а не в `ui`.** `hostvds-com-mcp ui` теперь только меняет настройки профиля (права, наборы, пределы), показывает регистрации в клиентах, проверяет вход в облако и вызывает инструменты. Логин и пароль (или application credential), проект, домены и регион вводит `hostvds-com-mcp auth login --profile <профиль>` или `hostvds-com-mcp connect <клиент>`; удаляет — `auth logout`.
- **Прежние флаги.** Флаги прав и наборов у `serve`, `call` и `connect` не поддерживаются: команда завершается с кодом 2 и объясняет, что настройка теперь в `hostvds-com-mcp ui`.
- **Предел ответа.** По умолчанию — 256 КиБ (было 1 МиБ). Больший ответ — ошибка с советом сузить запрос или выбрать нужное фильтром `jq`. Предел меняется в `ui`.
- **Таймаут запроса.** Каждый запрос к облаку (вход и запрос службы — по отдельности) ограничен 60 секундами; в 0.2 таймаута не было. Таймаут меняется в `ui`. Скачивание в файл (`save_to` у `api_request`, например образа Glance) ждёт до 10 минут, но не меньше таймаута профиля, и сохраняет ответ до 64 МиБ.
- **Наборы профиля не ограничивают `api_request`.** Наборы решают, какие инструменты зарегистрированы, а `api_request` вызывает любой путь служб облака в пределах уровня доступа профиля. Чтобы запретить изменения, понижайте уровень доступа, а не выключайте наборы.
- **Постраничная выдача.** Если у списка есть следующая страница, ответ оборачивается: `{"result": …, "pagination": {"next_marker": …, "pass_as": "marker"}}`. Следующая страница — тот же вызов с `marker`; у `api_request` — `pass_as: "query.marker"`, то есть `marker` в `query`. `list_security_groups` и `list_security_group_rules` теперь принимают `marker` и `limit`.
- **Учётные данные в ответах** (`adminPass`, закрытый ключ `private_key` у `create_keypair`, токены и пароли) заменяются на `[redacted]`, и в ответе есть заметка об этом. Закрытый ключ нового SSH-ключа сохраняется в файл аргументом `private_key_save_to` (права 0600), а открытый ключ можно передать файлом — `public_key_file`.
- **`jq`.** Инструменты операций и `api_request` принимают необязательный фильтр `jq` для ответа.
- **Подключение подсети к роутеру** (`add_router_interface`, `remove_router_interface`) отправляется методом `PUT`, как требует Neutron (в 0.2 — `POST` и `DELETE`, облако такие запросы отклоняло).
- **Подключение томов** (`attach_volume`, `detach_volume`) идёт через Nova (`os-volume_attachments`). В 0.2 инструменты вызывали внутренние действия Cinder `os-attach` и `os-detach`, которые предназначены для самой Nova: том помечался подключённым, но к ВМ не подключался. Аргументы изменились: `attach_volume` — `server_id`, `volume_id` и необязательный `device` (было `volume_id`, `instance_uuid`, `mountpoint`); `detach_volume` — `server_id` и `volume_id` (было `volume_id` и `attachment_id`).
- **`rescue_server` и `unrescue_server`** отправляют тело действия (`{"rescue": {}}`, `{"unrescue": null}`); в 0.2 тело было пустым.
- **Удаление через `api_request`** (метод `DELETE` и необратимые действия) требует уровня удаления и `confirm: true`, как у инструментов удаления.
