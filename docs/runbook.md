# Runbook оператора blindkey

Действия при инцидентах и плановом обслуживании шлюза. Все команды, флаги и сообщения в этом
документе проверены на тестовом шлюзе версии 0.6.0. Код и протокол не меняются.

## Как пользоваться

- Команды `gatekeeper` выполняются на машине шлюза от пользователя службы (`gatekeeper`):
  `sudo -u gatekeeper gatekeeper ...` или из окружения службы.
- Каталоги по умолчанию: конфигурация `/etc/gatekeeper`, данные `/var/lib/gatekeeper`. Если
  используются другие, задайте `GATEKEEPER_CONFIG_DIR` и `GATEKEEPER_DATA_DIR` или глобальные
  `--config-dir` и `--data-dir` **до** подкоманды.
- `/safe/` — офлайн-носитель для `ca.key`, `ca.pass`, `registry.key` и якорей. На шлюзе этих
  файлов (кроме ключа реестра, если включено шифрование) быть не должно.
- `<...>` — плейсхолдеры, подставьте свои значения. Реальные секреты не пишите в файлы
  документации, тикеты и чат.
- Если реестр зашифрован (`GATEKEEPER_REGISTRY_KEY_FILE`), этот ключ нужен шлюзу и командам
  `list-clients`, `add-client`, `renew`, `decoy-create`, а также для полной проверки в `doctor` и
  `status`. Для CLI: `export GATEKEEPER_REGISTRY_KEY_FILE=/run/credentials/gatekeeper.service/registry-key`.
  Без ключа эти четыре команды сразу завершаются с кодом 1 и понятной ошибкой
  `clients.json is encrypted: set GATEKEEPER_REGISTRY_KEY_FILE ...` и не меняют реестр (см.
  раздел «Шифрованный реестр без ключа»). `freeze`, `unfreeze` и `revoke` работают и без ключа.
- Перезапуск и остановка службы: `systemctl stop gatekeeper`, `systemctl start gatekeeper`,
  `systemctl restart gatekeeper` (пример юнита — `deploy/gatekeeper.service`; имя службы может
  отличаться). Шлюз не перечитывает секреты и конфигурацию на лету — нужен перезапуск.
- Подробности о модели угроз и принятых решениях — в [docs/threat-model.md](threat-model.md),
  история уязвимостей — в [docs/SECURITY-HISTORY.md](SECURITY-HISTORY.md), ограничения — в
  [docs/roadmap.md](roadmap.md) и [README.ru.md](../README.ru.md).

## Сценарии

1. [Утёк токен upstream](#1-утёк-токен-upstream)
2. [Утёк клиентский пакет](#2-утёк-клиентский-пакет-clientkey--mastersecret)
3. [Утёк ключ CA](#3-утёк-ключ-ca-cakey)
4. [Сломался или подозрителен журнал](#4-сломался-или-подозрителен-журнал)
5. [Истёк или истекает сертификат](#5-истёк-или-истекает-сертификат)
6. [ALERT, приманка или автозаморозка](#6-alert-приманка-или-автозаморозка)
7. [Состояние intent-only в replay](#7-состояние-intent-only-в-replay)
8. [Резервное копирование и восстановление](#8-резервное-копирование-и-восстановление)
9. [Обновление версии](#9-обновление-версии)
10. [Ежедневное и еженедельное обслуживание](#10-ежедневное-и-еженедельное-обслуживание)

## Быстрая шпаргалка команд

```bash
gatekeeper doctor
gatekeeper status
gatekeeper list-clients
gatekeeper replay --client <id> --all-segments
gatekeeper audit-verify --all-segments --anchors /safe/anchors.log
gatekeeper audit-anchor --out /safe/anchors.log
gatekeeper freeze --id <id>
gatekeeper unfreeze --id <id>
gatekeeper revoke --id <id>
gatekeeper renew --id <id> --ca-key /safe/ca.key --ca-key-pass-file /safe/ca.pass --out ./bundle-new
gatekeeper renew-server --ca-key /safe/ca.key --ca-key-pass-file /safe/ca.pass
gatekeeper pending
gatekeeper approve --id <id>
gatekeeper reject --id <id>
```

## 1. Утёк токен upstream

**Признаки**

- Токен найден в открытом виде вне шлюза (репозиторий, лог, скриншот, чат, резервная копия).
- Поставщик (Telegram, GitHub, OpenAI, Vercel, Cloudflare) прислал уведомление об утечке.
- В журнале после смены токена появились `request_ok` со статусом `401`/`403` или
  `upstream_error`; `gatekeeper doctor` пишет
  `warning: provider <имя>: upstream secret not found (env variable or secret_file)` или
  `warning: provider <имя>: cannot read secret file`.
- В журнале значения токена нет — искать его нужно в файлах, окружении, дампах и у поставщика.

**Срочные действия**

1. Выпустите новый токен у поставщика и **отзовите старый** там же.
2. Замените секрет на шлюзе. Горячей перезагрузки секрета пока нет (см. «Ограничения» и
   [roadmap, 0.8.0](roadmap.md#080-эксплуатация-и-надёжность)), поэтому замена идёт с остановкой:
   ```bash
   systemctl stop gatekeeper
   # secret_file: старый файл 0400 нельзя переписать перенаправлением — замените атомарно
   install -o gatekeeper -g gatekeeper -m 0400 /dev/null /etc/gatekeeper/upstream.token.new
   printf '%s' '<новый_токен>' > /etc/gatekeeper/upstream.token.new
   mv /etc/gatekeeper/upstream.token.new /etc/gatekeeper/upstream.token
   # secret_env: обновите переменную в /etc/gatekeeper/env (или где она задана службе)
   systemctl start gatekeeper
   ```
   Окно простоя — от `stop` до `start`; заранее подготовьте новый токен, чтобы оно было минимальным.
   Если используется `secret_env`, новое значение попадёт в процесс только после перезапуска.
3. Проверьте шлюз сразу после старта:
   ```bash
   gatekeeper doctor
   gatekeeper status
   ```

**Проверка, что помогло**

- `gatekeeper doctor` показывает `ok: provider <имя>: secret is available` и `doctor: no failures`.
- `gatekeeper replay --client <id> --since <unix-время_после_перезапуска>` показывает
  `executed` для новых запросов; `request_ok` после последнего `server_started` имеет
  `status: 200`, а не `401`. В журнале значения токена нет:
  ```bash
  grep '"type":"server_started"' /var/lib/gatekeeper/audit/audit.log | tail -1
  grep '"type":"request_ok"' /var/lib/gatekeeper/audit/audit.log | tail -5
  grep -c '<фрагмент_старого_токена>' /var/lib/gatekeeper/audit/audit.log
  ```
  Ожидается `0` совпадений (команда вернёт код 1); на стороне поставщика старый токен должен
  быть отозван, а его использование — отклоняться. Если старый токен всё ещё где-то работает,
  в журнале появятся `request_ok` со статусом `401`/`403` или `upstream_error`.
- Отправьте один контрольный запрос тестовым клиентом и убедитесь, что он получает `200`.

**Что делать потом**

- Найдите канал утечки (файл, репозиторий, лог, машина) и закройте его; проверьте, не попали ли
  туда же `clients.json`, `ca.key`, `master.secret`.
- Если утёк токен и есть подозрение на доступ к машине шлюза, считайте скомпрометированными и
  клиентские пакеты: выполните сценарий 2 и при необходимости сценарий 3.
- Уведомите ответственного за сервис и зафиксируйте инцидент. Ссылки на модель угроз:
  [docs/threat-model.md](threat-model.md).

**Чего НЕ делать**

- Не оставляйте старый токен действительным у поставщика «на время».
- Не пишите новый секрет в `config.toml` (в нём только имя переменной или путь к файлу).
- Не перезаписывайте файл `0400` через `>` и не выставляйте ему права шире `0400`.
- Не рассчитывайте на перечитывание секрета без перезапуска — этого пока нет.

## 2. Утёк клиентский пакет (client.key / master.secret)

**Признаки**

- Пакет (`ca.pem`, `client.pem`, `client.key`, `master.secret`) найден у постороннего или в
  открытом репозитории/бэкапе.
- В журнале неожиданные `request_ok` от клиента, `deny_replay` (повтор подписанного запроса),
  `deny_bad_signature` (неверная подпись), `client_frozen` с `"auto": true`.
- Клиент жалуется на ошибки подписи или повторы.

**Срочные действия**

1. Немедленно заморозьте клиента (действует без перезапуска шлюза):
   ```bash
   gatekeeper freeze --id <id>
   ```
2. Если пакет точно скомпрометирован — отзовите клиента навсегда:
   ```bash
   gatekeeper revoke --id <id>
   ```
   Если нужно сохранить клиента с теми же правами — перевыпустите пакет (старый сертификат
   перестанет работать сразу, новый пакет нужно передать по безопасному каналу):
   ```bash
   gatekeeper renew --id <id> --ca-key /safe/ca.key --ca-key-pass-file /safe/ca.pass --out ./bundle-new
   ```
   Для `renew` нужны `ca.key` и `--ca-key-pass-file` (или `GATEKEEPER_CA_KEY_PASSPHRASE`).
3. Проверьте и закройте заявки на подтверждение этого клиента: `approve` одноразовый и привязан
   к телу, но пока заявка/подтверждение живы, вор может ими воспользоваться.
   ```bash
   gatekeeper pending
   gatekeeper reject --id <id_заявки>
   ```
4. Если журнал недоступен, а нужно срочно отозвать клиента, есть аварийный режим (состояние
   меняется без записи в журнал, с предупреждением):
   ```bash
   gatekeeper revoke --id <id> --force-no-audit
   ```

**Как отличить кражу от ошибки**

```bash
gatekeeper replay --client <id> --all-segments
gatekeeper replay --client <id> --all-segments --json
```

- `denied` с причиной `deny_replay: replay` — запрос с тем же nonce/подписью уже был принят:
  кто-то повторяет перехваченный запрос или один пакет стоит на двух машинах.
- `denied` с `deny_bad_signature: bad_signature` — неверная подпись: обычно испорченный или
  чужой `client.key`/`master.secret`, ошибка копирования, а не обязательно кража.
- `denied` с `deny_stale_time` — расхождение часов (в автозаморозку не засчитывается).
- В `--json` смотрите поля `ip`, `client`, `api`, `start`, `outcome`, `detail`. Учтите NAT:
  один IP может быть у нескольких клиентов.
- Подряд идущие `deny_replay`/`deny_bad_signature` могут привести к автозаморозке
  (`client_frozen`, `"auto": true`); это не отдельное основание считать кражу доказанной.

**Проверка, что помогло**

- `gatekeeper list-clients` показывает `frozen` или `revoked` у клиента; после `renew` —
  новый отпечаток.
- `gatekeeper replay --client <id> --all-segments` после момента реакции не показывает новых
  `request_ok` от старого отпечатка/сессии.
- Старый пакет после `freeze`/`revoke`/`renew` получает `403` (проверено: старый пакет — `403`,
  новый после `renew` — `200`). После `freeze` можно снять блокировку:
  `gatekeeper unfreeze --id <id>` — только если пакет не скомпрометирован.
- `gatekeeper pending` не содержит заявок этого клиента (или они отклонены).

**Что делать потом**

- Передайте новый пакет по защищённому каналу; на машине клиента `client.key` и `master.secret`
  должны иметь права `0600` (клиент откажется работать при более широких правах).
- Проверьте, не был ли пакет скопирован в бэкап/репозиторий; при утечке `master.secret` старые
  подписи бесполезны после `renew`/`revoke`.
- Разберите по журналу, что успел сделать клиент до реакции:
  `gatekeeper replay --client <id> --since <время> --json`.
- Уведомите владельца клиента и зафиксируйте инцидент.

**Чего НЕ делать**

- Не делайте `unfreeze`, пока не уверены, что пакет не у вора.
- Не пытайтесь «вернуть» отозванного клиента: `revoke` необратим, `unfreeze`, `freeze` и `renew`
  вернут ошибку `client is revoked: issue a new client instead` (код 1); `unfreeze` и `freeze`
  при этом не пишут в журнал `client_unfrozen`/`client_frozen`/`request_aborted`. Выпустите нового
  клиента через `add-client`.
- Не правьте `clients.json` вручную: изменение не попадёт в журнал и сломает доверие к нему.
- Не пересылайте пакет по тому же каналу, по которому он утёк.

## 3. Утёк ключ CA (ca.key)

**Признаки**

- `ca.key` (или его копия/пароль) найден вне офлайн-хранилища; в `doctor --ca-key` видно
  `warning: ca.key is NOT encrypted: anyone who reads it can issue client certificates`
  (если ключ был без пароля).
- Клиенты или журнал сообщают о сертификатах, которых вы не выпускали; подозрительные
  подключения с валидным mTLS-сертификатом.
- Сам шлюз утечку `ca.key` не обнаруживает: это внешний инцидент.

**Что это значит**

Скомпрометирован корень доверия: злоумышленник может выпускать клиентские и серверные
сертификаты. Особенно опасно то, что клиенты доверяют `ca.pem` и могут подключиться к
поддельному серверу с сертификатом от этого CA (см. [docs/threat-model.md](threat-model.md),
строка «Компрометация ca.key»). Нужен новый CA и перевыпуск всех пакетов.

**Срочные действия**

Штатной команды «сменить CA» нет; `init` на существующем каталоге ничего не меняет:
`already initialised: ... (nothing to change)`. Рабочий порядок (проверен, с простоем):

1. Остановите шлюз и сделайте резервную копию (сценарий 8).
   ```bash
   systemctl stop gatekeeper
   ```
2. Создайте новый CA во временном (staging) каталоге; ключ сразу шифруйте паролем и храните
   офлайн:
   ```bash
   gatekeeper init --host <gw.example.com> --ca-key-out /safe/ca-new.key --ca-key-pass-file /safe/ca-new.pass
   ```
   Здесь `--config-dir`/`--data-dir` указывают на **отдельные** staging-каталоги (например,
   `/tmp/gk-stage/cfg` и `/tmp/gk-stage/data`), а не на рабочие. Новый `ca.pem` появится в
   `<staging-data>/pki/ca.pem`.
3. Замените корневой сертификат в рабочем каталоге данных и перевыпустите серверный сертификат
   новым CA:
   ```bash
   install -o gatekeeper -g gatekeeper -m 0600 <staging-data>/pki/ca.pem /var/lib/gatekeeper/pki/ca.pem
   gatekeeper renew-server --ca-key /safe/ca-new.key --ca-key-pass-file /safe/ca-new.pass --days 365
   ```
   `renew-server` проверит, что ключ соответствует новому `ca.pem`, и заменит `server.pem` и
   `server.key`.
4. Перевыпустите каждого активного клиента новым CA (`renew` сохраняет `allow` и статус, старые
   пакеты перестают работать; отозванных продлить нельзя — `client is revoked`):
   ```bash
   gatekeeper list-clients
   gatekeeper renew --id <id> --ca-key /safe/ca-new.key --ca-key-pass-file /safe/ca-new.pass --out ./bundle-<id>-new
   ```
   Повторите для каждого клиента; новый `--out` должен быть пустым или несуществующим.
5. Раздайте новые пакеты, запустите шлюз и проверьте:
   ```bash
   systemctl start gatekeeper
   gatekeeper doctor
   gatekeeper status
   ```
   `gatekeeper doctor --ca-key /safe/ca-new.key` должен показать `ok: ca.key is encrypted`.

Без простоя эту замену сейчас выполнить нельзя: шлюз предъявляет один серверный сертификат от
одного CA, старые и новые клиенты одновременно не поддерживаются. Горячий резерв (два активных
узла) не поддержан, см. [roadmap, 1.0.0](roadmap.md#100-отказоустойчивость-и-финал). Приготовьте новый
CA, пароль и план выдачи пакетов заранее, чтобы окно простоя было минимальным.

**Проверка, что помогло**

- `gatekeeper doctor` не показывает ошибок по CA/серверному сертификату и `clients.json`.
- Старый пакет после замены CA не подключается (в тесте: TLS-ошибка
  `certificate verify failed: self-signed certificate in certificate chain`), новый пакет
  получает `200`.
- `gatekeeper list-clients` показывает новые отпечатки; `gatekeeper audit-verify --all-segments`
  — `OK`.

**Что делать потом**

- Уничтожьте старый `ca.key`/`ca.pem` и старые пакеты; обновите офлайн-копии.
- Если был доступ к машине шлюза, считайте скомпрометированными токен upstream, `clients.json`,
  `server.key`, `state.db` и журнал: выполните сценарий 1 и проверьте журнал (сценарий 4).
- Уведомите всех владельцев клиентов о перевыпуске.

**Чего НЕ делать**

- Не пытайтесь «переинициализировать» рабочий каталог через `init` — он идемпотентен и
  существующий CA не перезаписывает.
- Не копируйте только `ca.pem` без перевыпуска `server.pem`/клиентов: старый серверный
  сертификат и старые пакеты перестанут проходить проверку.
- Не оставляйте старый `ca.pem` на шлюзе и не продолжайте пользоваться старым `ca.key`.
- Не делайте `renew` отозванному клиенту — выпустите нового через `add-client`.

## 4. Сломался или подозрителен журнал

**Признаки**

- `gatekeeper doctor`: `warning: audit log ends with an incomplete line; the gateway repairs it at
  start (or run gatekeeper audit-repair)` (оборванная последняя строка) или
  `error: audit log: <причина> (line N)` (цепочка сломана; код возврата 1).
- `gatekeeper status`: `audit: FAILED: <причина> (line N)` (код возврата 2); либо
  `error: anchors: ...` — якорь впереди журнала (`the last anchor ... is ahead of the log`),
  несовпадение хеша якоря (`record hash mismatch`), якорь сегмента, которого нет ни в журнале,
  ни в архивах, или нечитаемый/некорректный файл якорей: это тоже код возврата 2 (в `--json` —
  `ok: false`, `exit_code: 2`, `audit_anchors.ok: false`). Предупреждения (`audit anchors: <файл>
  does not exist yet`, `N record(s) after it are not covered`) остаются кодом 0.
  `warning: ... chain.head is missing` (хвост можно удалить незаметно) код не меняет.
- `gatekeeper audit-verify` возвращает `audit chain BROKEN ...` (код 2), `replay` отказывается
  работать на сломанном журнале (код 2).
- Журнал слишком большой/ротировался: в каталоге `audit/` есть `audit.log.<unix-ts>` и
  `audit.log.<unix-ts>.head`; проверка текущего файла не проверяет архивы без `--all-segments`.

**Срочные действия**

1. Остановите шлюз, чтобы никто не писал в журнал, и сделайте копию каталога `audit/` целиком
   (для разбора и на случай ошибки):
   ```bash
   systemctl stop gatekeeper
   cp -a /var/lib/gatekeeper/audit /safe/incident-audit-$(date -u +%Y%m%dT%H%M%SZ)
   ```
2. Проверьте журнал и якоря:
   ```bash
   gatekeeper audit-verify --all-segments --anchors /safe/anchors.log
   ```
3. Если `audit-verify` пишет `log ends with an incomplete line` — это недописанная последняя
   строка (fsync не прошёл). Шлюз усекает её сам при старте, либо вручную при остановленном
   шлюзе:
   ```bash
   gatekeeper audit-repair
   gatekeeper audit-verify
   ```
   `audit-repair` отрежет строку по последнему `\n` и запишет событие `audit_tail_repaired` с
   числом и SHA-256 удалённых байт. Другие повреждения он не чинит и вернёт код 2.
4. Если `audit-verify` пишет `record hash mismatch (record was modified)`,
   `prev hash does not match previous record`, `sequence number mismatch` или
   `chain.head does not match log` — журнал изменяли/удаляли/переставляли записи. Это не
   чинится `audit-repair`. Восстановите каталог `audit/` из доверенной резервной копии (сценарий
   8), затем проверьте якорями. Если чистой копии нет — считайте журнал после места повреждения
   недостоверным и разбирайте инцидент как компрометацию машины/каталога данных.
5. Если `audit-verify` без якорей пишет `OK`, а с `--anchors` — `log is shorter than anchor
   (seq N): tail removed` или `log does not match anchor`: хвост удалён/журнал переписан (в том
   числе с перезаписью `chain.head`). Восстановите из резервной копии; если записи после
   последнего якоря не покрыты, создайте свежий якорь после восстановления.
6. После починки/восстановления создайте свежий якорь и запустите шлюз:
   ```bash
   gatekeeper audit-anchor --out /safe/anchors.log
   systemctl start gatekeeper
   gatekeeper status
   ```

Если `[audit] anchor_file` задан, но файла ещё нет, `gatekeeper status` печатает
предупреждение `warning: audit anchors: <файл> does not exist yet (created on the first anchor)`
(в `--json` — строка с уровнем `warning`, код возврата 0), так же как `doctor`. Создайте первый
якорь или дождитесь `anchor_interval` — после этого сообщение исчезнет.

**Проверка, что помогло**

- `gatekeeper audit-verify --all-segments --anchors /safe/anchors.log` → `OK: N records in M segments`
  (или `OK: N records, head checked: True, anchors checked: K`).
- `gatekeeper status` → `audit: ok; records N; size ...; head ...`, якоря покрывают голову
  (`nothing after it`) или показывают, сколько записей не покрыто.
- `gatekeeper replay --client <id> --all-segments` работает (код 0) и не сообщает
  `audit chain BROKEN`.
- Значения, которые вы видели при поломке: например, после `audit-repair` —
  `removed 26 bytes of an incomplete last line ...; recorded as audit_tail_repaired`.

**Что делать потом**

- Разберитесь, кто и как писал в каталог данных; при подозрении на взлом ротируйте `server.key`,
  клиентские `master.secret`, `ca.key` и токен upstream (сценарии 1–3).
- Проверьте, что архивные сегменты и их `.head` не потеряны; при ротации старые сегменты
  хранятся по `[server] audit_keep` (по умолчанию 10) и проверяются `--all-segments`.
- Настройте регулярный `audit-anchor` (cron/таймер) и хранение якорей вне шлюза; включите
  `[audit] anchor_file` и при возможности `[alerts] push_anchors`.
- Уведомите ответственного и сохраните копию журнала для разбора.

**Чего НЕ делать**

- Не запускайте `audit-repair` на журнале с `hash mismatch`/`prev mismatch`/`sequence mismatch`:
  он откажется, а ручное редактирование уничтожит доказательства.
- Не удаляйте `audit.log`, `chain.head` и `.head` у сегментов и не «пересобирайте» журнал вручную.
- Не доверяйте `audit-verify` без якорей как доказательству, что хвост не удалён: без внешних
  якорей удаление хвоста вместе с `chain.head` не обнаруживается.
- Не проверяйте только текущий `audit.log`, если были ротации: используйте `--all-segments`.
- Не запускайте шлюз на сломанном журнале: он не стартует и пишет ошибку проверки.

## 5. Истёк или истекает сертификат

**Признаки**

- Серверный сертификат: `gatekeeper doctor` пишет
  `warning: server certificate expires in N day(s) (gatekeeper renew-server, then restart)` при
  остатке ≤ 30 дней или `server certificate EXPIRED N day(s) ago`; `status` выводит
  `error: warning: server certificate expires in N day(s)...` / `EXPIRED ...` (код 0 у status,
  ошибка в тексте); при старте шлюз пишет в stderr
  `gatekeeper: warning: server certificate expires in N day(s): run gatekeeper renew-server, then restart`
  и событие `server_cert_expiring` в журнал (`sev: warning`). После истечения клиенты не
  подключатся (TLS-ошибка).
- Клиентский сертификат: `gatekeeper list-clients` показывает `expires YYYY-MM-DD`; клиент
  получает ошибку TLS при истечении. `doctor` и `status` срок клиентских сертификатов не
  предупреждают — следите через `list-clients` (см. «Ограничения»).
- `/metrics` (если включён `metrics_listen` или `metrics_socket`) не содержит срока сертификата;
  используйте `doctor`/`status`/`list-clients`.

**Срочные действия**

Серверный сертификат (CA не меняется, клиентские пакеты остаются действительными):

```bash
gatekeeper renew-server --ca-key /safe/ca.key --ca-key-pass-file /safe/ca.pass --days 365
systemctl restart gatekeeper
```

Без `--host` берутся SAN текущего сертификата; при смене имени/адреса укажите
`--host <gw.example.com>` (можно несколько раз). Команда заменяет `server.pem`/`server.key`
атомарно; до перезапуска шлюз использует старый сертификат.

Клиентский сертификат:

```bash
gatekeeper renew --id <id> --ca-key /safe/ca.key --ca-key-pass-file /safe/ca.pass --out ./bundle-<id>-new --days 90
```

Старый сертификат клиента перестаёт работать сразу; передайте новый пакет клиенту, он должен
заменить файлы пакета и перезапустить клиент. Права `allow` и статус сохраняются; отозванному
клиенту `renew` откажет — выпустите нового через `add-client`.

**Проверка, что помогло**

- `gatekeeper doctor` → `ok: server certificate: N days left`, `doctor: no failures`.
- `gatekeeper status` → `server certificate: N days left` .
- `gatekeeper list-clients` показывает новый срок для клиента; старый пакет получает `403`,
  новый отвечает `200`.
- После `renew-server` и перезапуска проверьте запрос существующим клиентом: CA не менялся,
  пакет клиента должен работать без перевыпуска.

**Что делать потом**

- Заведите напоминание/проверку за 30 дней до срока серверного сертификата; для клиентских
  сертификатов проверяйте `gatekeeper list-clients` (например, еженедельно) и планируйте
  перевыпуск.
- Проверьте, что `ca.key` и пароль доступны офлайн; без них перевыпуск невозможен.
- Если сертификат уже истёк и клиенты не подключаются — сначала `renew-server`, перезапуск,
  затем проверьте `doctor`; для клиентских — `renew` и выдача пакетов.

**Чего НЕ делать**

- Не продлевайте серверный сертификат без перезапуска шлюза: он продолжит использовать старый.
- Не перезаписывайте `server.pem`/`server.key` вручную и не копируйте сертификат без ключа.
- Не выпускайте новый сертификат от другого CA: клиенты доверяют `ca.pem` из своего пакета.
- Не игнорируйте `expires` в `list-clients`: автоматического продления клиентских сертификатов
  пока нет (см. roadmap, 0.8.0).

## 6. ALERT, приманка или автозаморозка

**Признаки**

- Вебхук тревог (если настроен `[alerts]`): сообщение `severity: "alert"` с полями `type`,
  `seq`, `hash`, `data` (только безопасные поля: клиент, причина, API, провайдер, IP,
  `suppressed`; тело запроса/ответа и секреты не передаются). Заголовок подписи —
  `X-Gatekeeper-Signature: sha256=...` (и `X-Gatekeeper-Timestamp`), если задан `secret_env`.
- В журнале записи с `"sev":"alert"`: `decoy_triggered`, `client_frozen` (автозаморозка
  `"auto":true`), `deny_confirm_required` (новая заявка/подтверждение), `client_revoked`,
  `response_secret_blocked`, `response_seal_violation`, `egress_seal_violation`,
  `response_budget_exceeded`, `request_unlogged`, `audit_archive_failed`, `confirm_action_failed`.
- `gatekeeper status` / `doctor`: `state.db: N autofrozen client(s): <id>` или
  `autofrozen (state db, registry untouched): <id>`; `list-clients` показывает статус `+auto`
  (например, `active+auto`).
- Метрики: `curl -s http://127.0.0.1:9464/metrics | grep gk_alert_notify_total`
  (или через Unix-сокет `metrics_socket`); счётчик с меткой `result="sent|failed|dropped|throttled"`.
- Если вебхук не настроен, `doctor` предупреждает `alerts: no webhook configured: ALERT events
  are only written to the journal`.

**Срочные действия**

1. Определите событие и клиента:
   ```bash
   gatekeeper status
   gatekeeper replay --type <тип_события> --all-segments --json
   gatekeeper replay --client <id> --all-segments
   ```
   Для приманки в `decoy_triggered` смотрите `ip`, `fingerprint`, `rid` (клиента нет).
2. Приманка (`decoy_triggered`): IP источника забанен на `[limits] decoy_ban_seconds`
   (по умолчанию 3600 с; бан действует на весь IP, включая законных клиентов за тем же NAT).
   Ничего вручную разбанивать не нужно; проверьте, где лежала приманка, и найдите, кто её взял.
3. Автозаморозка (`client_frozen`, `"auto": true`): клиент заблокирован слоем в `state.db`,
   реестр не меняется. Сначала разберитесь по `replay`, что вызвало серию отказов
   (`deny_bad_signature`, `deny_replay`, `deny_policy`; считаются только они; `rate`, `budget`,
   `stale_time`, `nonce_cache_full` и приманка не считаются). Если это атака/утечка пакета —
   сначала `revoke`/`renew` (сценарий 2), затем снимайте заморозку:
   ```bash
   gatekeeper unfreeze --id <id>
   ```
   Если это ошибка клиента (например, неверная политика), исправьте клиента и снимите:
   `gatekeeper unfreeze --id <id>`. Заморозку нельзя снять у `revoked` — вернётся ошибка
   `client is revoked: issue a new client instead` (код 1), в журнал ничего не пишется.
   Повторный `freeze` уже замороженного клиента идемпотентен: `already frozen`, код 0, в
   журнал ничего не пишется; `freeze` отозванного клиента вернёт ошибку `freeze: client is
   revoked: issue a new client instead` (код 1) тоже без записей в журнале.
4. Заявка на подтверждение (`deny_confirm_required` с причиной `confirm_new:<id>`): клиент
   получил нейтральный 403, заявка ждёт оператора. Посмотрите параметры и решите:
   ```bash
   gatekeeper pending
   gatekeeper approve --id <id_заявки>
   gatekeeper reject --id <id_заявки>
   ```
   Для подписанных одобрений (`[confirm] require_signed_approvals`) используйте
   `gatekeeper approve --id <id> --sign-key operator.key` (или `--approval-out approval.json`
   и на шлюзе `gatekeeper approve --id <id> --approval-file approval.json`). Подробности —
   в [README.ru.md](../README.ru.md), раздел про подтверждения.
5. Если сработал `response_secret_blocked` или `response_seal_violation`/`egress_*` — не
   повторяйте неидемпотентный запрос вслепую; разберите `rid` через
   `gatekeeper replay --rid <rid> --json` и проверьте, что действие не ушло/ушло провайдеру.

**Как читать причины deny_***

Причины есть только в журнале (клиенту отдаётся нейтральный 403/429). `gatekeeper replay
--client <id>` печатает `denied ... (deny_policy: param_mismatch:chat_id)`:

- `deny_policy`: `not_allowed` (метод не в `--allow`), `provider_unavailable` (провайдер не
  настроен на шлюзе), `param_not_json`, `param_missing:<имена>`, `param_mismatch:<имена>`,
  `param_ambiguous:<имена>` — последние четыре из параметрических правил
  ([docs/policy-params.md](policy-params.md)); в журнал пишутся только имена параметров, не
  значения.
- `deny_bad_signature` (`bad_signature`), `deny_replay` (`replay`), `deny_stale_time`,
  `deny_rate_limit` (`rate`, `provider_busy`), `deny_budget` (`daily_budget`),
  `deny_malformed`, `deny_unknown_client`, `deny_confirm_required`
  (`confirm_new:<id>`, `confirm_consumed:<id>`), `deny_tls_handshake`.
- `deny_confirm_required` с `confirm_new` — это ALERT и заявка в `pending`;
  `confirm_consumed` — попытка использовать уже израсходованное/параллельное подтверждение.

**Проверка, что помогло**

- `gatekeeper list-clients` показывает `active`/`frozen`/`revoked` (и `+auto` для автозаморозки);
  `gatekeeper status` больше не показывает `autofrozen` после `unfreeze`.
- `gatekeeper replay --client <id>` после снятия/отзыва не содержит новых `request_ok`.
- `gatekeeper pending` не содержит неожиданных заявок; отклонённые исчезли.
- Вебхук: в логе приёмника есть сообщения с ожидаемым `type` и корректной подписью; метрика
  `gk_alert_notify_total{result="sent"}` растёт (при недоступном приёмнике — `failed`/`dropped`,
  тревоги при этом остаются в журнале).
- После приманки источник получает 403 до истечения `decoy_ban_seconds`; после окончания бана
  законные клиенты снова работают.

**Что делать потом**

- Разберите каждую тревогу по `replay --rid <rid> --json`; сохраните `rid`, время, клиента/IP.
- Проверьте, что вебхук настроен и подписан (`doctor`: `alerts: json webhook to <host>, signed`);
  при отсутствии секрета `doctor` предупреждает `[alerts] <ENV> is not set`, а шлюз не стартует
  с `ConfigError: [alerts] <ENV> is not set` — задайте переменную в окружении службы.
- Пересмотрите порог `[anomaly] autofreeze_threshold` и `autofreeze_window`; включите
  уведомления и проверяйте журнал (сценарий 10).

**Чего НЕ делать**

- Не снимайте `unfreeze` у клиента, пока не понятна причина серии отказов: вор продолжит работу.
- Не одобряйте заявку `approve` без просмотра параметров в `pending`; одобрение одноразовое и
  привязано к телу, но действует до истечения `ttl`.
- Не считайте доставку вебхука гарантированной: очередь ограничена, повторов нет, надёжный
  источник — журнал и `replay`.
- Не разбанивайте IP вручную правкой `state.db`: бан истечёт сам; правка базы без журнала
  недопустима.
- Не публикуйте содержимое вебхука и журнала с персональными данными без учёта DLP
  ([docs/threat-model.md](threat-model.md)).

## 7. Состояние intent-only в replay

**Признаки**

- `gatekeeper replay` печатает строку вида
  `2026-... <rid> intent-only <client> <api>@<provider> (no result recorded: check the provider side)`
  и предупреждение `N request(s) have an intent but no recorded result (executed state unknown): <rids>`.
- В журнале у этого `rid` есть `request_intent`, но нет итога (`request_ok`, `request_aborted`,
  `response_secret_blocked`, `upstream_error` и т. п.). Это может случиться при аварийном
  завершении шлюза между записью намерения и записью результата (проверено: `kill -9` во время
  ожидания upstream).
- Если после `request_intent` записан `upstream_error`, это НЕ `intent-only`: `replay`
  показывает отдельное состояние `upstream-error <client> <api>@<provider> (<причина>)` и не
  включает такой `rid` в предупреждение о неизвестном исходе. Итог запроса в журнале есть,
  судьба запроса известна (обращение к провайдеру завершилось ошибкой).

**Срочные действия**

1. Посмотрите события запроса целиком:
   ```bash
   gatekeeper replay --rid <rid> --json
   ```
   Нужны `client`, `api`, `provider`, `method`, `bytes`, `body_sha256`, `seal`, время и `ip`.
   Команда `replay` ничего не отправляет и не выполняет.
2. Проверьте результат **вручную у провайдера** по этим данным:
   - Telegram: история чата/канала, `getUpdates`/offset, логи бота; для `sendMessage` сравните
     текст/`chat_id`/время;
   - GitHub: audit log/уведомления/созданные объекты; OpenAI: usage/logs проекта; Vercel/Cloudflare:
     журнал активности и созданные записи; для `custom` — журнал вашего сервиса.
   Учитывайте, что `request_intent` означает только намерение: запрос мог не дойти или
   выполниться. Если в событиях есть `upstream_error` с причиной (`ConnectionRefusedError`,
   `timeout` и т. п.), `replay` показывает состояние `upstream-error`, а не `intent-only`:
   результат в журнале записан, но соединение с провайдером завершилось ошибкой; если причина
   не исключает доставку, проверьте поставщика.
3. Зафиксируйте решение в тикете инцидента: «выполнено/не выполнено/повторять нельзя»,
   кто проверил, время, ссылка на `rid`. Команды «разобрано оператором» с записью в журнал в
   0.6.1 нет (см. [roadmap, 0.8.0](roadmap.md#080-эксплуатация-и-надёжность)); запись в
   журнал вручную не добавляйте.
4. Если решение «не выполнено» и запрос идемпотентен/безопасен для повтора — клиент может
   повторить его после согласования; для неидемпотентных (`sendMessage`, `createDnsRecord` и
   т. п.) не повторяйте вслепую до проверки у провайдера.

**Проверка, что помогло**

- `gatekeeper replay --rid <rid> --json` показывает полную хронологию событий этого запроса;
  после решения вы можете опираться на неё в тикете.
- Для новых запросов после восстановления шлюза `gatekeeper replay --client <id>` показывает
  `executed`/`denied` с итогом; `gatekeeper doctor` — `audit log: ... chain intact`,
  `gatekeeper status` — `audit: ok`.
- Если запрос всё же завершился на стороне шлюза после вашей проверки, в журнале появится
  `request_ok` с тем же `rid` — перечитайте `replay --rid <rid>`.

**Что делать потом**

- Найдите причину обрыва (аварийное завершение, нехватка места, сбой питания) и устраните.
- Проверьте, не осталось ли других `intent-only` запросов:
  `gatekeeper replay --all-segments --type request_intent` не показывает итогов; полный список
  предупреждений удобно получить через `gatekeeper replay --all-segments`.
- Включите внешние якоря и мониторинг; следите за свободным местом на диске.

**Чего НЕ делать**

- Не отправляйте запрос повторно «на всякий случай», особенно неидемпотентный.
- Не правьте `audit.log`, чтобы «закрыть» намерение; цепочка хешей сломается.
- Не считайте `intent-only` доказательством выполнения или невыполнения — это неизвестный исход.
- Не путайте `upstream-error` с `intent-only`: у `upstream-error` есть записанный результат
  (`upstream_error`) и причина в выводе `replay`; смотрите события `--rid`.

## 8. Резервное копирование и восстановление

**Что бэкапить**

- `/etc/gatekeeper/config.toml` (без секретов в открытом виде; там пути/имена переменных).
- `/etc/gatekeeper/clients.json` — реестр. Если реестр зашифрован (`master_secret_enc`), это
  безопаснее; ключ реестра (`GATEKEEPER_REGISTRY_KEY_FILE`) храните **отдельно** от бэкапа.
  Если шифрование включено (`gatekeeper encrypt-registry`), в открытом виде `master_secret` нет.
- `/var/lib/gatekeeper/pki/` (`ca.pem`, `server.pem`, `server.key`).
- `/var/lib/gatekeeper/audit/` целиком: `audit.log`, `chain.head`, ротированные
  `audit.log.<unix-ts>` и их `.head`.
- `/var/lib/gatekeeper/state.db` (и `state.db-wal`/`state.db-shm`, если есть; лучше копировать
  при остановленном шлюзе или через `sqlite3 .backup`), `approvals.json`, `decoys.json`.
- Файл якорей (`/safe/anchors.log` или `[audit] anchor_file`) — отдельно, на другом носителе.
- `ca.key` и `ca.pass` — только офлайн, в зашифрованном виде и отдельно от остальных копий.

**Что НЕ бэкапить в открытом виде**

- `ca.key`, `ca.pass`, `registry.key` — только офлайн/в шифрованном хранилище, не вместе с
  дампом шлюза.
- `master.secret` и `client.key` из клиентских пакетов, если `clients.json` не зашифрован:
  тогда `clients.json` содержит `master_secret` открытым текстом — шифруйте сам бэкап и
  ограничьте доступ; лучше заранее включить `gatekeeper encrypt-registry`.
- `server.key` — приватный ключ; бэкап с ним должен быть зашифрован и доступен только
  администратору.
- Токены провайдеров (`upstream.token`, переменные окружения) — не храните в дампе; при
  восстановлении используйте безопасное хранилище или выпустите заново.

**Как сделать бэкап (проверено на остановленном шлюзе)**

```bash
systemctl stop gatekeeper
install -d -m 0700 -o gatekeeper -g gatekeeper /safe/backup
tar -czf /safe/backup/blindkey-$(date -u +%Y%m%dT%H%M%SZ).tar.gz \
  -C / etc/gatekeeper var/lib/gatekeeper -C /safe anchors/anchors.log
# зашифруйте архив или храните на носителе с шифрованием; ключ реестра — отдельно
systemctl start gatekeeper
```

**Как восстановить на чистой машине**

1. Установите ту же версию blindkey и создайте пользователя/каталоги (см.
   [README.ru.md](../README.ru.md), `deploy/gatekeeper.service`), права на оба каталога —
   `0700`; для восстановления достаточно `data` и `config`.
2. Восстановите файлы из архива с сохранением прав (`tar -xzf ... -C /`), верните владельца
   `gatekeeper`; восстановите ключ реестра в `/run/credentials/...` или укажите
   `GATEKEEPER_REGISTRY_KEY_FILE`, верните `secret_file`/переменные окружения провайдеров.
3. Проверьте до запуска:
   ```bash
   gatekeeper doctor
   gatekeeper audit-verify --all-segments --anchors /safe/anchors.log
   gatekeeper status
   ```
   Ожидается `doctor: no failures`, `OK: N records in M segments` и `audit: ok`. Предупреждения
   о правах каталогов (`chmod 700`) исправьте правами; предупреждение `audit anchors: anchor_file
   ... does not exist yet` — создайте якорь или дождитесь первого.
4. Запустите шлюз `systemctl start gatekeeper` и проверьте одним тестовым клиентом, что
   запрос возвращает `200`.

Проверено на практике: архив с `cfg`, `data`, `anchors` распакован после удаления `cfg` и
`data`; `doctor` — `no failures`, `audit-verify --all-segments --anchors` — `OK`, `status` —
`clients: 3 (3 active)`, шлюз стартовал и тестовый клиент получил `200`.

**Проверка, что помогло**

- `gatekeeper doctor` — `doctor: no failures` (предупреждения разберите отдельно).
- `gatekeeper audit-verify --all-segments --anchors /safe/anchors.log` — `OK`.
- `gatekeeper status` — `audit: ok`, `state db: present`, `anchors` покрывают голову.
- `gatekeeper list-clients` — ожидаемые клиенты и статусы; `gatekeeper replay --client <id>`
  читает журнал; тестовый запрос клиента — `200`.
- `ls -l /etc/gatekeeper/clients.json /var/lib/gatekeeper/audit/audit.log` — права `0600`,
  владелец `gatekeeper`.

**Что делать потом**

- Храните минимум две ротации бэкапа; проверяйте восстановление на отдельном каталоге/машине
  не реже раза в месяц или после изменений.
- После восстановления из старого бэкапа помните: записи журнала после бэкапа потеряны, а
  `state.db` может отставать; после запуска проверьте `replay` и при необходимости создайте
  свежий якорь (`gatekeeper audit-anchor --out /safe/anchors.log`).
- Если восстанавливаете `clients.json`, убедитесь, что ключ реестра тот же (иначе
  `cannot decrypt master_secret: wrong key or a modified file`).

**Чего НЕ делать**

- Не храните `ca.key`, `registry.key`, `master.secret` и токены в одном архиве с дампом шлюза.
- Не восстанавливайте частично: `audit.log` без `chain.head`/архивов и `.head` даст предупреждения
  или ложную тревогу; `clients.json` без ключа реестра не пройдёт проверку.
- Не копируйте `state.db` на живой базе без SQLite backup API: возможна несогласованная копия.
- Не оставляйте права `0644` на восстановленных файлах: шлюз проверяет права и откажется
  работать с небезопасным `clients.json`/`server.key`.

## 9. Обновление версии

> Не проверено на практике: порядок обновления и отката описан по устройству пакета, команды pip и systemctl на тестовом шлюзе не запускались.

**Признаки**

- Вышла новая версия blindkey; нужно обновить шлюз или исправить известную проблему.
- Перед обновлением откройте `CHANGELOG.md`: в разделе нужной версии смотрите `### Upgrade
  notes`, `### Security` и `### Fixed`; план — в [docs/roadmap.md](roadmap.md).

**Порядок действий**

1. Сделайте резервную копию (сценарий 8) и запишите текущую версию:
   ```bash
   pip show blindkey
   ```
2. Остановите шлюз:
   ```bash
   systemctl stop gatekeeper
   ```
3. Обновите пакет в том же venv (пример):
   ```bash
   /opt/gatekeeper/.venv/bin/pip install --upgrade 'blindkey==<X.Y.Z>'
   ```
   Для установки из репозитория с lock-файлами используйте принятый у вас способ
   (`pip install --require-hashes -r requirements.lock`, затем `pip install --no-deps -e .`).
4. Проверьте до запуска:
   ```bash
   gatekeeper doctor
   ```
   `doctor` должен пройти без ошибок; проверьте, что он читает `state.db`, `clients.json` и
   журнал. Если новая версия требует миграцию/ключ и `doctor` падает — не запускайте шлюз,
   откатитесь (ниже).
5. Запустите и проверьте после запуска:
   ```bash
   systemctl start gatekeeper
   gatekeeper status
   gatekeeper audit-verify --all-segments --anchors /safe/anchors.log
   ```
   Отправьте контрольный запрос тестовым клиентом; проверьте `journalctl -u gatekeeper -n 50`
   (если служба под systemd) на ошибки. Создайте свежий якорь после проверки:
   `gatekeeper audit-anchor --out /safe/anchors.log`.

**Откат**

1. Остановите службу.
2. Установите предыдущую версию: `/opt/gatekeeper/.venv/bin/pip install 'blindkey==<старая_версия>'`.
3. Запустите `gatekeeper doctor`; если новая версия успела изменить формат данных, которого
   старая не понимает, восстановите `cfg`/`data` из резервной копии (сценарий 8).
4. Запустите службу и проверьте `status`, `audit-verify`, тестовый запрос.
   Сверяйте совместимость по `### Upgrade notes` в `CHANGELOG.md`: для 0.6.1 формат реестра,
   журнала и протокол не менялись, миграция не нужна.

**Проверка, что помогло**

- `gatekeeper status` — `audit: ok`, клиенты на месте, сертификат в порядке.
- `gatekeeper audit-verify --all-segments --anchors /safe/anchors.log` — `OK`.
- `gatekeeper doctor` — `no failures`; тестовый клиент получает `200`; в логе службы нет
  ошибок старта.

**Чего НЕ делать**

- Не обновляйтесь без бэкапа и без чтения `### Upgrade notes` новой версии.
- Не запускайте `pip install -U blindkey` без указания версии в рабочий venv: легко получить
  неожиданную версию.
- Не пропускайте `doctor` до старта: ошибка формата/прав проявится только при запуске.
- Не откатывайтесь на старую версию после несовместимой миграции без восстановления бэкапа.

## 10. Ежедневное и еженедельное обслуживание

**Ежедневно**

- `gatekeeper doctor` — код 0, нет `fail`; разберите новые `warning`.
- `gatekeeper status` — `audit: ok`, срок серверного сертификата, `anchors` (сколько записей не
  покрыто), `state db`, `autofrozen`.
- `gatekeeper list-clients` — нет неожиданных `revoked`/`frozen+auto`; следите за `expires`.
- Проверьте место и размер журнала/состояния:
  ```bash
  df -h /etc /var/lib
  du -sh /var/lib/gatekeeper/audit /var/lib/gatekeeper/state.db
  ls -lh /var/lib/gatekeeper/audit
  ```
- Проверьте якоря и при необходимости добавьте свежий:
  ```bash
  gatekeeper audit-verify --all-segments --anchors /safe/anchors.log
  gatekeeper audit-anchor --out /safe/anchors.log
  ```
- Прочитайте тревоги: сообщения вебхука и записи `sev: alert` в журнале:
  ```bash
  grep -h '"sev":"alert"' /var/lib/gatekeeper/audit/audit.log /var/lib/gatekeeper/audit/audit.log.[0-9]* | grep -o '"type":"[a-z_]*"' | sort | uniq -c
  ```
  (или `gatekeeper replay --type <тип> --all-segments --json` для разбора конкретной тревоги).
- Если включены метрики, проверьте `/metrics` и `/healthz` на loopback:
  `curl -s http://127.0.0.1:9464/healthz` и `curl -s http://127.0.0.1:9464/metrics`
  (для `metrics_socket` — через `curl --unix-socket /run/gatekeeper/ops.sock http://localhost/healthz`).

**Еженедельно**

- Повторите ежедневные проверки и посмотрите, что журнал ротируется и старые сегменты не
  теряются (`--all-segments`; при `[server] audit_max_bytes` и `audit_keep`).
- Проверьте, что свежий бэкап существует и восстанавливается в отдельный каталог (сценарий 8);
  якоря лежат вне шлюза и копируются на отдельный носитель/хост.
- Проверьте сроки всех клиентских сертификатов (`gatekeeper list-clients`) и запланируйте
  `renew` заранее; проверьте срок серверного сертификата (`doctor`/`status`).
- Проверьте, что `ca.key` и `ca.pass`/`registry.key` лежат офлайн отдельно от бэкапов; при
  выключенном шифровании реестра оцените переход на `gatekeeper encrypt-registry`.
- Просмотрите новые записи `CHANGELOG.md` и `docs/roadmap.md`; при необходимости обновите шлюз
  по сценарию 9.

**Чего НЕ делать при обслуживании**

- Не оставляйте `doctor` с ошибками без разбора и не игнорируйте `anchors ... not covered`.
- Не удаляйте старые сегменты журнала вручную до истечения срока хранения и проверки.
- Не проверяйте `doctor`/`status` без окружения службы: без `GATEKEEPER_REGISTRY_KEY_FILE`
  проверка записей реестра будет неполной, а без `secret_env`/`secret_file` будет предупреждение
  о недоступности секрета.
- Не храните `ca.key` и ключ реестра рядом с бэкапами.

## Шифрованный реестр без ключа

Если `clients.json` зашифрован (`master_secret_enc`), командам, которым нужен `master_secret`,
нужен ключ из файла в `GATEKEEPER_REGISTRY_KEY_FILE` (32 байта или 64 hex-символа, права не шире
0400). Без переменной `list-clients`, `add-client`, `renew` и `decoy-create` сразу завершаются с
кодом 1 и сообщением:

    clients.json is encrypted: set GATEKEEPER_REGISTRY_KEY_FILE to the registry key file
    (for example: export GATEKEEPER_REGISTRY_KEY_FILE=/run/credentials/gatekeeper.service/registry-key;
    then run `gatekeeper list-clients`); status/freeze/unfreeze/revoke work without the key

Трассировки нет, пакет клиента не создаётся, `clients.json` не меняется. Укажите ключ и повторите:
```bash
export GATEKEEPER_REGISTRY_KEY_FILE=/run/credentials/gatekeeper.service/registry-key
gatekeeper list-clients
```
`status` и `doctor` без ключа работают в режиме метаданных (предупреждают, что записи не
проверены); `freeze`, `unfreeze` и `revoke` работают без ключа и сохраняют шифротекст.

## Что не умеет шлюз сейчас

- **Перезагрузка секрета upstream и конфигурации без перезапуска.** Изменение токена, политики,
  лимитов, `[confirm]`, `[alerts]` требует остановки и запуска службы (окно простоя). В
  [roadmap.md](roadmap.md#080-эксплуатация-и-надёжность), 0.8.0: «Ротация токена upstream без
  простоя (перезагрузка секрета на лету)» и «Горячая перезагрузка конфигурации (SIGHUP):
  политика, лимиты, `[confirm]`».
- **Смена корневого CA без перевыпуска всех клиентов.** Отдельной команды нет; `init`
  идемпотентен и CA не меняет. Обходной путь — вручную: staging-`init`, замена `pki/ca.pem`,
  `renew-server`, `renew` каждого клиента с простоем (проверено, сценарий 3). Отдельного пункта
  про смену CA в [roadmap.md](roadmap.md) нет; ближайшее — 1.0.0 «Ротация ключей подписи (Epoch)
  без отключения старых клиентов».
- **Горячий резерв (два активных узла).** Не поддержан: цепочка журнала линейная, два активных
  узла её сломают — [roadmap.md](roadmap.md#100-отказоустойчивость-и-финал), 1.0.0: «Горячий резерв
  (не активная пара...)».
- **Предупреждение об истечении клиентских сертификатов в `doctor`/`status` и автообновление.**
  Срок виден в `list-clients`; автообновление — [roadmap.md](roadmap.md), 0.8.0:
  «Короткоживущие сертификаты (30 дней) с автообновлением».
- **Команда «разобрано оператором» для `intent-only`.** Решение фиксируется вне журнала;
  [roadmap.md](roadmap.md#080-эксплуатация-и-надёжность), 0.8.0: «Закрытие состояния intent-only:
  ключи идемпотентности ... и команда "разобрано оператором" с записью в журнал».
- **Выгрузка журнала в syslog/SIEM и готовые правила мониторинга.** Есть `/metrics` и вебхук
  ALERT; выгрузка — [roadmap.md](roadmap.md), 0.8.0: «Выгрузка журнала наружу: syslog или
  JSON-поток для SIEM».
- **Повторы и гарантированная доставка вебхука.** Очередь ограничена, повторов нет; метрика
  `gk_alert_notify_total` показывает `dropped`/`failed`; журнал остаётся источником истины.
- **Стриминг ответов upstream и длинные `getUpdates`.** Ответ буферизуется целиком —
  [roadmap.md](roadmap.md#090-стриминг), 0.9.0.
- **Автоматическое резервное копирование.** Бэкап и проверка восстановления — задача оператора
  (сценарий 8).
- **Смена токена/секрета и сертификатов без остановки уже описанных процедур** (см. выше);
  остальные ограничения продукта — в [README.ru.md](../README.ru.md) и
  [docs/threat-model.md](threat-model.md).
