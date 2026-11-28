# Native host manifest — `com.flicker.vpn`

Шаблон: `sign/native-host-manifest.json`. Это готовый рабочий файл, а не
заготовка с плейсхолдерами: оба плейсхолдера, которые были в нём раньше
(`C:\Users\ТВОЁ_ИМЯ\...` в `path` и `ТВОЙ-ID-ИЗ-AMO@example.com` в
`allowed_extensions`), убраны в round 2, и файл можно копировать как есть.

## Куда ставится

- Файл манифеста: `%LOCALAPPDATA%\flicker-vpn\com.flicker.vpn.json`
  (так говорит `sign/build-xpi.mjs:63`).
- Исполняемый файл хоста: `%LOCALAPPDATA%\flicker-vpn\flicker-host.exe`
  (`ext/background.js:3065` — ручной запуск `flicker-host.exe -version`
  должен напечатать `flicker-host 5.5.4`; там же, в
  `INSTALL-FIX-5.5.14.txt:51`, лог хоста лежит в том же каталоге:
  `C:\Users\Rabbit\AppData\Local\flicker-vpn\host-log.txt`).
- Ключ реестра: `HKCU\Software\Mozilla\NativeMessagingHosts\com.flicker.vpn`,
  значение по умолчанию — путь к `com.flicker.vpn.json`
  (`ext/background.js:3063`).
- Установка per-user, без прав администратора и без драйверов
  (`ext/background.js:3062`, `INSTALL-FIX-5.5.14.txt`, шаг 1).

## Почему `path` — относительный

Раньше в `path` стоял абсолютный путь с чужим именем пользователя
(`C:\Users\ТВОЁ_ИМЯ\...`). Такой путь не работает ни на одной реальной
машине: Firefox требует, чтобы `path` вёл на существующий `.exe`
(`ext/background.js:3064`), а имя пользователя у каждого своё.

Исправлено не подстановкой имени, а относительным путём `flicker-host.exe`.
Это разрешено документацией Firefox: на Windows `path` «may be relative
to the manifest itself» (MDN, «Native manifests»,
https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests).
Манифест и exe лежат в одном каталоге (`%LOCALAPPDATA%\flicker-vpn`), поэтому
относительный путь работает для любого пользователя без правок при установке.
Переменная окружения (`%LOCALAPPDATA%`) в `path` писать нельзя — манифест
это обычный JSON, подстановок окружения там нет.

## Что такое `allowed_extensions` — и чего туда писать нельзя

`allowed_extensions` — это массив **ID дополнений** (значение
`browser_specific_settings.gecko.id` из `manifest.json` расширения), а не
числовые идентификаторы AMO. Это прямо сказано в MDN («An array of Add-on
ID values») и подтверждается кодом: диагностика требует, чтобы
`allowed_extensions` содержал `flicker-vpn@local.dev`
(`ext/background.js:3064`), а это id из `ext/manifest.json:45`.

Поэтому сюда **нельзя** писать ничего из этого (всё это не ID дополнения):

- `3089117` — числовой add-on id в AMO;
- `6651030` — version id;
- `5195129` — file id.

Все три числа есть только в `MANIFEST.txt` / `README-FIX-5.5.14.md` как
данные о подписанном xpi. Если их внести в `allowed_extensions`, Firefox
просто не узнает в них дополнение, и хост не пустит никого.

Сейчас в списке только один реальный id — `flicker-vpn@local.dev`.
Плейсхолдер `ТВОЙ-ID-ИЗ-AMO@example.com` удалён: по форме он был похож на
id дополнения, но реальным id не является, а файл должен работать как есть,
без ручных правок.

## Если дополнение подписано под своим AMO-аккаунтом

Подписать в AMO можно только id, принадлежащий твоему аккаунту
(`sign/build-xpi.mjs:4-8`: id `flicker-vpn@local.dev` — чужой). Для этого
есть `node sign/build-xpi.mjs --id my-flicker@example.com --version ...`:

1. Собери xpi с `--id <свой-id>` и подпиши его в AMO.
2. Открой установленный `%LOCALAPPDATA%\flicker-vpn\com.flicker.vpn.json`
   и **добавь** свой id в `allowed_extensions` рядом с
   `flicker-vpn@local.dev` (не заменяй его, если старый xpi ещё используется).
3. `path` трогать не надо — он относительный.
4. Полностью перезапусти Firefox (`ext/background.js:3068`).

Скрипт сам напоминает об этом после сборки (`sign/build-xpi.mjs:60-64`).

## Что делает установщик (по документации, НЕ проверено запуском)

По тексту самой диагностики (`ext/background.js:3084`) установщик
`FlickerVPN-Setup-5.5.4.exe` при повторном запуске «сам перезаписывает
манифест с ключом реестра и проверяет запуск хоста». Косвенное
подтверждение: `README-FIX-5.5.14.md:9` — «id `flicker-vpn@local.dev` не
менялся → native host пускает без правок манифеста», то есть установленный
манифест уже содержит настоящий id, а не шаблон.

**Не проверено, потому что .exe не запускался** (и не должен запускаться в
этой среде): в репозитории нет ни NSIS-скрипта, ни исходников хоста
(`README-FIX-5.5.14.md:5-6`: «Go-исходников хоста нет»), поэтому
неизвестно, действительно ли установщик переписывает манифест, что именно
он туда пишет (абсолютный путь с реальным именем пользователя или
относительный) и регистрирует ли он ключ реестра сам. Это проверяется
только на машине с Windows: поставить `FlickerVPN-Setup-5.5.4.exe`,
открыть установленный `com.flicker.vpn.json` и сверить его с
`sign/native-host-manifest.json`, затем `reg query
"HKCU\Software\Mozilla\NativeMessagingHosts\com.flicker.vpn" /ve`.

Если окажется, что установщик пишет абсолютный путь — это тоже рабочий
вариант, но относительный путь из этого файла предпочтительнее: он не
зависит от имени пользователя и переживает переустановку под другим
аккаунтом. Если установщик манифест НЕ переписывает вообще, то файл из
`sign/` — это именно то, что надо положить в
`%LOCALAPPDATA%\flicker-vpn\` вручную вместе с ключом реестра.

## Проверка после установки

Из `ext/background.js:3062-3068` (чеклист native host, Windows):

1. «Параметры → Приложения» — есть ли «FLICKER VPN».
2. `reg query "HKCU\Software\Mozilla\NativeMessagingHosts\com.flicker.vpn" /ve` —
   ключ существует и указывает на `com.flicker.vpn.json`.
3. В `.json`: `"name"` ровно `com.flicker.vpn`, `"path"` ведёт на
   существующий `.exe`, `"allowed_extensions"` содержит id установленного
   дополнения (`flicker-vpn@local.dev` для подписанного 5.5.14).
4. `%LOCALAPPDATA%\flicker-vpn\flicker-host.exe -version` печатает
   `flicker-host 5.5.4`.
5. После любых правок — полностью перезапустить Firefox.

Замечание: пункты 1–2 чеклиста для Linux (`ext/background.js:3071-3073`)
ссылаются на `native/install.sh` и `native/install.ps1`, которых нет в
репозитории. Этот документ — только про Windows-установку.
