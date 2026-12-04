# Установка и обновление

`hostvds-com-mcp` — один бинарник: сервер MCP (`serve`), учётные данные (`auth`), подключение к клиенту (`connect`), вызов инструментов из консоли (`call`) и настройка профилей (`ui`). Готовые сборки есть для macOS, Linux и Windows; на других платформах соберите бинарник из исходников.

## Платформы

| Платформа | Сборка | Хранилище учётных данных |
| --- | --- | --- |
| macOS, Apple silicon и Intel | универсальный бинарник, подписан и нотаризован | Keychain |
| Linux x86_64 | статический бинарник (musl), без зависимостей | Secret Service |
| Linux aarch64 | статический бинарник (musl), без зависимостей | Secret Service |
| Windows x86_64 | [архив `.zip`](#windows), без зависимостей, не подписан | Credential Manager |

Linux-бинарник собран статически: ему не нужны glibc определённой версии, `libdbus-1` и другие системные библиотеки, он запускается в любом дистрибутиве, включая Alpine и slim-образы. Для HTTPS-запросов к облаку нужны корневые сертификаты системы (пакет `ca-certificates`; в обычных дистрибутивах он уже есть).

В Linux учётные данные хранятся через Secret Service (GNOME Keyring, KDE Wallet, KeePassXC и т. п.): демон должен быть запущен в сессии D-Bus пользователя. На безголовой машине сначала поднимите сессию с разблокированным хранилищем, например `dbus-run-session -- sh`, а внутри него `gnome-keyring-daemon --unlock --components=secrets` (пароль хранилища читается из stdin).

## Установочный скрипт

Одна команда для Linux (x86_64, aarch64) и macOS, Homebrew не нужен:

```bash
curl -fsSL https://codeload.github.com/filipov-dev/hostvds-com-mcp/tar.gz/refs/heads/install | tar -xzO | sh
```

Адрес — архив ветки `install` копии репозитория на GitHub: в ней лежит только `install.sh` со списком релизов (адреса архивов и их SHA-256); список туда записывает релизный конвейер. `tar -xzO` печатает скрипт, `sh` выполняет. Архивы релизов тоже лежат на GitHub.

Что делает скрипт:

- определяет ОС и архитектуру и выбирает архив релиза (`linux-x86_64`, `linux-aarch64` или `macos-universal`; для macOS один универсальный бинарник и для Apple silicon, и для Intel);
- скачивает архив и `SHA256SUMS` релиза (через `curl` или `wget`, только HTTPS) и сверяет сумму архива с `SHA256SUMS` и со списком в скрипте; при расхождении ничего не устанавливает;
- проверяет, что скачанный бинарник запускается на этой системе, и кладёт его в `~/.local/bin/hostvds-com-mcp` без `sudo`; замена атомарная — уже запущенный сервер продолжает работать со старой копией;
- если каталога нет в `PATH`, подсказывает, как его добавить.

Повторный запуск обновляет бинарник до последней версии; если она уже стоит, ничего не скачивает (переустановить можно с `--force`). Путь не меняется, поэтому конфигурацию клиентов править не нужно.

Параметры передаются через `sh -s --`:

```bash
# Конкретная версия
curl -fsSL https://codeload.github.com/filipov-dev/hostvds-com-mcp/tar.gz/refs/heads/install | tar -xzO | sh -s -- --version v0.1.0

# Другой каталог: бинарник попадёт в /opt/hostvds-com-mcp/bin
curl -fsSL https://codeload.github.com/filipov-dev/hostvds-com-mcp/tar.gz/refs/heads/install | tar -xzO | sh -s -- --prefix /opt/hostvds-com-mcp
```

| Параметр | Что делает |
| --- | --- |
| `--version vX.Y.Z` | Версия вместо последней (с `v` или без). Список версий — `--list`. |
| `--prefix DIR` | Установить в `DIR/bin` (по умолчанию `~/.local`). |
| `--bin-dir DIR` | Установить ровно в `DIR` (важнее `--prefix`). |
| `--force` | Переустановить, даже если эта версия уже стоит. |
| `--list` | Показать доступные версии и выйти. |
| `-h`, `--help` | Справка. |

Нужны `sh`, `tar`, `curl` или `wget`, `sha256sum` или `shasum`. Чтобы прочитать скрипт перед запуском, сохраните его в файл: `curl -fsSL https://codeload.github.com/filipov-dev/hostvds-com-mcp/tar.gz/refs/heads/install | tar -xzO > install.sh`.

## Homebrew

```bash
brew install filipov-dev/tap/hostvds-com-mcp
hostvds-com-mcp --version
```

Формула ставит готовый бинарник (macOS и Linux). Обновление и удаление:

```bash
brew update && brew upgrade filipov-dev/tap/hostvds-com-mcp
brew uninstall filipov-dev/tap/hostvds-com-mcp
```

## Готовый архив

Архивы и файл `SHA256SUMS` публикуются на [странице релизов](https://github.com/filipov-dev/hostvds-com-mcp/releases). Имя архива: `hostvds-com-mcp-<тег>-<платформа>.tar.gz`, например `hostvds-com-mcp-v0.1.0-linux-x86_64.tar.gz` (для Windows — `.zip`, см. [ниже](#windows)). Внутри — каталог с бинарником `hostvds-com-mcp`, `README.md` и лицензиями.

Проверьте контрольную сумму (из каталога, куда скачаны архив и `SHA256SUMS`):

```bash
# Linux
grep linux-x86_64 SHA256SUMS | sha256sum -c -

# macOS
grep macos-universal SHA256SUMS | shasum -a 256 -c -
```

Распакуйте и установите бинарник в каталог из `PATH`:

```bash
tar -xzf hostvds-com-mcp-v0.1.0-linux-x86_64.tar.gz
sudo install -m 0755 hostvds-com-mcp-v0.1.0-linux-x86_64/hostvds-com-mcp /usr/local/bin/
hostvds-com-mcp --version
```

Чтобы обновиться, замените бинарник новым по тому же пути: конфигурацию клиентов трогать не нужно.

## Windows

Для Windows есть только архив `hostvds-com-mcp-<тег>-windows-x86_64.zip` на [странице релизов](https://github.com/filipov-dev/hostvds-com-mcp/releases): установочный скрипт и Homebrew Windows не поддерживают. Внутри архива — каталог с `hostvds-com-mcp.exe`, `README.md` и лицензиями. Бинарнику не нужен Visual C++ Redistributable и другие библиотеки. Учётные данные хранятся в Windows Credential Manager, настройки профилей — в `%APPDATA%\hostvds-com-mcp\profiles.toml`.

Скачайте архив и `SHA256SUMS` в один каталог и выполните в PowerShell из него (тег замените на тег нужного релиза):

```powershell
$tag = 'vX.Y.Z'
$zip = "hostvds-com-mcp-$tag-windows-x86_64.zip"

# Контрольная сумма: значение должно совпасть со строкой архива в SHA256SUMS
(Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
Select-String -SimpleMatch $zip SHA256SUMS

# Распаковка и установка в профиль пользователя (права администратора не нужны)
Unblock-File $zip
Expand-Archive $zip -DestinationPath "$env:TEMP\hostvds-com-mcp" -Force
$dir = "$env:LOCALAPPDATA\Programs\hostvds-com-mcp"
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item "$env:TEMP\hostvds-com-mcp\hostvds-com-mcp-$tag-windows-x86_64\hostvds-com-mcp.exe" $dir -Force
```

Добавьте каталог в `PATH` пользователя (один раз) и откройте новое окно терминала:

```powershell
$dir = "$env:LOCALAPPDATA\Programs\hostvds-com-mcp"
$path = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($path -split ';') -notcontains $dir) {
  [Environment]::SetEnvironmentVariable('Path', "$path;$dir", 'User')
}
```

```powershell
hostvds-com-mcp --version
```

Бинарник не подписан сертификатом подписи кода. Если открыть его из Проводника или браузера, SmartScreen может показать «Система Windows защитила ваш компьютер»: проверьте контрольную сумму и нажмите «Подробнее» → «Выполнить в любом случае». `Unblock-File` снимает с архива отметку «загружено из интернета», и распакованный бинарник её не получает.

Чтобы обновиться, замените `hostvds-com-mcp.exe` новым по тому же пути: конфигурацию клиентов трогать не нужно. Пока клиент держит сервер запущенным, файл занят — закройте клиент или сначала переименуйте старый файл (`Rename-Item hostvds-com-mcp.exe hostvds-com-mcp.old.exe`; переименовать запущенный файл Windows разрешает) и удалите его после перезапуска клиента.

## Из исходников

Нужен Rust 1.88 или новее (`rustup` подхватит канал из `rust-toolchain.toml`) и компилятор C для криптографии TLS. Системные библиотеки D-Bus и OpenSSL не нужны. Для сборки в Windows нужны Visual Studio Build Tools с компилятором MSVC ([Разработка](development.md#windows)).

```bash
cargo build --release
```

Бинарник: `target/release/hostvds-com-mcp` (в Windows — `target\release\hostvds-com-mcp.exe`). Скопируйте его в каталог из `PATH` или установите сразу:

```bash
cargo install --path crates/hostvds-com-mcp
```

## Первый запуск

Командам `auth login`, `connect` и `ui` нужен интерактивный терминал: запускайте их в окне терминала, а не из скрипта или агента.

1. Подключите сервер к клиенту одной командой:

```sh
hostvds-com-mcp connect claude-code   # или: hostvds-com-mcp connect codex
```

Если у профиля (по умолчанию он называется как клиент: `claude-code` или `codex`) ещё нет учётных данных, команда спросит логин облака, пароль скрытым вводом (или идентификатор и секрет application credential), проект (по умолчанию совпадает с логином), домены пользователя и проекта (по умолчанию `Default`) и регион, затем проверит вход в Keystone: облако не приняло — ничего не сохраняется. Учётные данные уходят только в системное хранилище. После подтверждения в конфигурацию клиента записывается `hostvds-com-mcp serve --profile <профиль>` под именем `hostvds-com` (`--name` меняет имя, `--scope project` — запись в `.mcp.json` проекта для Claude Code). Новый профиль — только чтение.

2. Поднимите уровень доступа, если агенту нужны операции с серверами: `hostvds-com-mcp ui`, вкладка Settings. На macOS приложение попросит Touch ID или пароль владельца. Подробно об уровнях — [в безопасности](security.md#уровни-доступа-и-одобрение).

3. Перезапустите клиент.

Вручную то же самое: `hostvds-com-mcp auth login --profile <профиль>` сохраняет учётные данные, а в конфигурацию клиента добавляется запись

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

Для отдельного агента заведите свой профиль: у каждого профиля свои учётные данные, свои права и наборы.

Проверка без клиента: `hostvds-com-mcp auth status --profile <профиль> --check` показывает учётную запись (без пароля), права и наборы и проверяет вход; `hostvds-com-mcp call --profile <профиль>` перечисляет инструменты профиля, а `hostvds-com-mcp call --profile <профиль> list_servers` вызывает инструмент.

Файл профилей: `~/.config/hostvds-com-mcp/profiles.toml` в Linux (учитывается `XDG_CONFIG_HOME`), `~/Library/Application Support/hostvds-com-mcp/profiles.toml` в macOS, `%APPDATA%\hostvds-com-mcp\profiles.toml` в Windows. Каталог можно переопределить переменной `HOSTVDS_COM_MCP_CONFIG_DIR` (в первую очередь для тестов). В файле нет секретов: только права, наборы и пределы. Настройки меняет `hostvds-com-mcp ui`; `auth login` и `connect` только добавляют новый профиль с правами на чтение. Файл версии 0.2 читается как есть ([переход с 0.2](migration.md)).

## Удаление

1. Отключите сервер в конфигурации клиентов (запись `hostvds-com` в `mcpServers` или `[mcp_servers]` Codex).
2. Удалите учётные данные, кэш токена, профиль и его одобренные права: `hostvds-com-mcp auth logout --profile <профиль> --forget`.
3. Удалите бинарник (`brew uninstall filipov-dev/tap/hostvds-com-mcp`, скрипт ставит его в `~/.local/bin`, из исходников — путь из `PATH`) и, если он больше не нужен, файл `profiles.toml`.
