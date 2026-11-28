# Что изменилось в 5.5.15 / 5.5.15.1 (background.js)

Сравнение `ext/background.js` (после dedup `endpointDead`, HEAD b103137)
с `background.js` из подписанных XPI в `flicker-vpn-5.5.15/`.
Дата анализа: 2026-11-28. Все три XPI чистые от троения патча 5.5.14
(`endpointDead` ×1, `declareSoftDead` ×1) — троение есть только
в рабочем дереве репозитория, в XPI оно не попало.

## 5.5.14 → 5.5.15: одна фича — `portConfirmed` (33 строки diff)

| Изменение | Суть |
|---|---|
| `VERSION_FALLBACK` `5.5.4` → `5.5.15` | версия расширения |
| `STATE.portConfirmed: false` | новый флаг: порт подтверждён ack/diagnose |
| Сверка версий хоста и расширения | при несовпадении — предупреждение в журнал/консоль/UI, работа продолжается (хост 5.5.4 совместим по протоколу; полный гейт только для major < 5) |
| `STATE.portConfirmed = true` при `ack.listen` | подтверждение порта от хоста |
| Режим `pending-port` в `applyProxyMode()` | SOCKS не вооружается, пока хост не подтвердил фактический порт (`ack.listen` / `diagnose.listenAddr`). Лечит гонку autoPort: трафик уходил на 1080, когда хост слушал 1082 |
| `portConfirmed = false` в двух местах | сброс при переподключении/старте — ждём новый `ack.listen` |

Файлы XPI: изменились только `background.js` и `manifest.json` (версия `5.5.15`).

## 5.5.15 → 5.5.15.1: фикс регрессии 5.5.15 (50 строк diff)

Проблема 5.5.15: хост 5.5.4 часто отдаёт `socksListening=true` без
`listenAddr`. `portConfirmed` оставался `false` навсегда → вечный
`pending-port`, `proxy=none`, браузер без VPN.

Исправление 5.5.15.1:
- `socksListening === true` в diagnose тоже подтверждает порт
  (порт берётся из `parseListenPort(d.listenAddr) || STATE.socksPort || 1080`,
  при расхождении — `reconcileSocksPort`);
- если раньше сидели в `pending-port` — сразу перевооружение через `applyProxyMode()`;
- грация 8 с после старта (`STATE.lastStartAt`): если подтверждение порта
  не пришло, порт считается подтверждённым текущим `STATE.socksPort`
  (по умолчанию 1080 / autoPort), лог троттлится (не чаще раза в 2 с).

Файлы XPI: изменились только `background.js` и `manifest.json` (версия `5.5.15.1`).

## Зазор между репозиторием (5.5.14) и 5.5.15

`ext/background.js` после dedup `endpointDead` (6035 строк) vs XPI 5.5.15
(5778 строк): 320 строк diff. Это:
- отсутствующая в репозитории фича `portConfirmed` / `pending-port` (5.5.15);
- остатки троения патча 5.5.14 в рабочем дереве (безвредные дубли ключей
  STATE — `lastSocksListening` ×3 и т.п., последний выигрывает — и
  `declareSoftDead` ×3, который ломает загрузку модуля, см. README/тесты).
