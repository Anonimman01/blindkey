# gatekeeper (BlindKey)

**Язык:** [English](README.md) · Русский

Лёгкий mTLS-шлюз для Telegram Bot API, GitHub, OpenAI, Vercel и Cloudflare. Настоящий токен хранится только на шлюзе,
клиенты (боты, скрипты, агенты) получают отзываемые сертификаты с белым списком методов. Шлюз
проверяет подпись каждого запроса, ведёт журнал с цепочкой хешей и ловит использование приманок.

Репозиторий и пакет на PyPI называются blindkey (`pip install blindkey`), команда `gatekeeper` (псевдоним `blindkey`). Не ставьте `pip install gatekeeper`: это другой проект. Версия 0.3.8, лицензия Apache-2.0.
Независимого аудита нет, см. [SECURITY.md](SECURITY.md) и [docs/threat-model.md](docs/threat-model.md).
Один экземпляр шлюза может обслуживать несколько провайдеров (`[providers.<имя>]`, см. ниже); каждый клиент привязан к одному из них.

## Установка

Linux и macOS:

    python -m venv .venv && source .venv/bin/activate
    pip install --require-hashes -r requirements.lock
    pip install --require-hashes -r requirements-dev.lock
    pip install --no-deps -e .
    python -m pytest

Lockfiles собраны `pip-compile --generate-hashes` и проверяются в CI
(`scripts/check_lock.py`): дрейф между `requirements*.in` и lock ломает сборку. Обновить оба lock:

    scripts/update_lock.sh

Windows (PowerShell) годится для разработки:

    python -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -e ".[dev]"
    python -m pytest -q; python -m ruff check src tests; python -m mypy

## Запуск на сервере (Linux)

Боевой запуск только на Linux: на Windows права 0600/0700 не применяются, годится для разработки.

    useradd --system --create-home gatekeeper && su - gatekeeper
    export GATEKEEPER_CONFIG_DIR=$HOME/etc GATEKEEPER_DATA_DIR=$HOME/data

    # 1. CA и сертификат шлюза. --host: адреса, по которым к шлюзу ходят клиенты.
    gatekeeper init --host 203.0.113.10 --host gw.example.com --ca-key-out /safe/ca.key
    #    ca.key унесите офлайн: на шлюзе он не нужен. init можно повторять: недостающие
    #    файлы он создаст, существующие не тронет.
    #    Шифрование ca.key (PKCS8) — фразой из файла 0400:
    # gatekeeper init ... --ca-key-pass-file /safe/ca.pass
    #    Та же опция есть у add-client, renew, decoy-create и renew-server.

    # 2. Клиент: пакет появится в --out, права только из --allow.
    gatekeeper add-client --id mybot --ca-key /safe/ca.key --out ./mybot-bundle \
        --allow GET:getMe --allow POST:sendMessage --allow POST:getFile --allow POST:downloadFile
    #    Передайте mybot-bundle на машину бота безопасным каналом. client.key и master.secret секретны.

    # 3. Токен бота и запуск.
    export GATEKEEPER_UPSTREAM_TOKEN='123456:ABC...'    # или secret_file в config.toml (0400)
    gatekeeper run                                      # настройки: examples/config.example.toml

Правила `--allow` проверяются тем же разбором, что и на шлюзе: метод только `GET` или `POST`, имя API
`[A-Za-z][A-Za-z0-9_]{0,63}`. `clients.json` хранит `master_secret` открытым текстом, поэтому шлюз
не запустится, если файл доступен группе или остальным (нужно `chmod 600`) или принадлежит
другому пользователю; то же показывает `gatekeeper status`.

### Шифрование `master_secret` на диске (необязательно)

По умолчанию секрет лежит в `clients.json` открытым текстом: права 0600 защищают только от
других пользователей на машине, но не от копии файла в бэкапе. Включается одним переключателем —
переменной окружения с путём к ключу (32 байта или 64 hex-символа, права не шире 0400):

    gatekeeper encrypt-registry        # с GATEKEEPER_REGISTRY_KEY_FILE: master_secret -> master_secret_enc
    gatekeeper encrypt-registry --decrypt

С ключом шлюз, `add-client`, `renew`, `freeze` и `list-clients` пишут и читают зашифрованный
реестр. Для systemd значение в окружение не попадает:

    # /etc/systemd/system/gatekeeper.service.d/registry-key.conf
    [Service]
    LoadCredential=registry-key:/etc/gatekeeper/registry.key
    Environment=GATEKEEPER_REGISTRY_KEY_FILE=%d/registry-key

Честно: это защищает копию файла (бэкап, snapshot, случайная выкладка), но **не** взломанный
процесс шлюза — ключ лежит в памяти процесса. Права 0600, отдельный пользователь и отдельная
машина остаются обязательными. Ключ нужно хранить отдельно от бэкапов реестра, иначе шифрование
не даёт ничего.

Long polling (Telegram): добавьте клиенту `--allow POST:getUpdates` (Telegram допускает одного потребителя
getUpdates на бота, выдавайте правило одному клиенту) и вызывайте `BotApi.get_updates(offset, timeout=30)`.
Шлюз держит запрос к Telegram `timeout` секунд (не больше 50) плюс 10 с запаса; каждый вызов тратит
дневной бюджет и лимит частоты клиента. Очереди на стороне шлюза: v2.

Состояние и наблюдаемость: `gatekeeper status` показывает клиентов, срок серверного сертификата
(с предупреждением за 30 дней) и проверку журнала (код 2, если цепочка сломана). Каждый ответ шлюза несёт `X-Request-Id`, тот же `rid` стоит в записи журнала; ответы 429
содержат `Retry-After`. Для мониторинга задайте `[server] metrics_socket = "/run/gatekeeper/ops.sock"`:
по этому Unix-сокету (права 0600, только Linux) отдаются `GET /healthz` и `GET /metrics` (формат Prometheus).

Управление клиентами (действует сразу, перезапуск шлюза не нужен):

    gatekeeper freeze   --id mybot      # временно заблокировать
    gatekeeper unfreeze --id mybot
    gatekeeper revoke   --id mybot      # навсегда; вернуть нельзя, выпустите нового клиента
    gatekeeper renew    --id mybot --ca-key /safe/ca.key --out ./mybot-bundle-new [--days 90]
    #    новый сертификат и ключ, права и статус сохраняются, старый пакет перестаёт работать сразу
    gatekeeper renew-server --ca-key /safe/ca.key [--days 365] [--host gw.example.com]
    #    серверный сертификат шлюза (365 дней по умолчанию); SAN берутся из текущего,
    #    после замены перезапустите службу. CA не меняется, клиентские пакеты остаются действительны.

Автозаморозка (по умолчанию выключена). Шлюз сам замораживает клиента, у которого за `autofreeze_window`
секунд набралось `autofreeze_threshold` отказов из набора: неверная подпись, повтор, нарушение политики.
Включается в `config.toml`:

    [anomaly]
    autofreeze_threshold = 10   # 0 = выключено
    autofreeze_window = 60

Считаются только отказы клиента с действующим сертификатом, поэтому чужак заморозить клиента не может.
Квоты, расхождение часов и приманки не считаются. В журнал пишется `client_frozen` с `"auto": true`
(уровень alert); снять блокировку: `gatekeeper unfreeze`. Счётчики хранятся в `state.db` и
переживают перезапуск шлюза.

Подтверждение опасных действий (по умолчанию выключено). Методы из `[confirm] apis` шлюз выполняет
только после того, как оператор подтвердил конкретный запрос на машине шлюза:

    [confirm]
    apis = ["deleteMessage", "banChatMember"]   # пусто = выключено
    ttl = 300                                   # сколько секунд живут заявка и подтверждение

Первый запрос создаёт заявку и получает обычный нейтральный 403 (причина только в журнале:
`deny_confirm_required`, `confirm_new:<id>`). Дальше:

    gatekeeper pending                 # id, клиент, метод, размер и хеш тела, предпросмотр (секреты замаскированы)
    gatekeeper approve --id <id>       # хватит первых 6 символов; действует сразу, перезапуск не нужен
    gatekeeper reject  --id <id>       # отклонить заявку или отозвать неиспользованное подтверждение

После `approve` клиент повторяет тот же вызов, и он проходит один раз. Подтверждение привязано к
клиенту, методу, имени API и SHA-256 тела: изменённое тело, другой клиент или второй вызов требуют
новой заявки. Метод должен быть и в правилах клиента (`--allow`): `[confirm]` политику не обходит.

Тело подтверждаемого метода обязано быть строгим JSON: дубли ключей (на любой глубине), `NaN`,
`Infinity` и не-JSON отклоняются с 400, потому что иначе оператор не увидит, что уйдёт в хвосте тела.
`gatekeeper pending` показывает оператору сами параметры (`params: {...}`), а не первые байты тела;
секреты в них замаскированы. Отсюда ограничение: `[confirm]` не подходит для form/multipart-загрузок.

Заявки создаёт только клиент с верной подписью и действующим сертификатом; такие отказы в
автозаморозку не засчитываются. Лимит: 20 заявок на клиента и 100 всего (дальше `confirm_queue_full`
в журнале). Дневная квота проверяется до подтверждения: отказ по бюджету не расходует одобрение.
Клиент не отличает «ждёт подтверждения» от обычного отказа: повторяйте вызов после сообщения оператора.

### Подписанные одобрения

Шлюз и `approve` по умолчанию работают под одним пользователем: процесс шлюза может одобрить
заявку сам. Это закрывается опцией (по умолчанию выключена):

    [confirm]
    require_signed_approvals = true
    operator_public_key = "/etc/gatekeeper/operator.pub"   # PEM, только публичная часть

Ключ Ed25519 создаётся на машине оператора, закрытая часть на шлюз не попадает:

    openssl genpkey -algorithm ed25519 -out operator.key && openssl pkey -in operator.key -pubout -out operator.pub

`gatekeeper approve --id <id> --sign-key operator.key` подписывает одобрение (подпись привязана
к клиенту, методу, имени API, хешу тела, `Content-Type` и времени выпуска). Если шлюз на другой
машине, добавьте `--approval-out approval.json`: файл создаётся на машине оператора, а на шлюзе
применяется `gatekeeper approve --id <id> --approval-file approval.json`. Без подписи одобрение
не выдаётся, а уже лежащая в `approvals.json` запись без подписи не действует.
Заявки лежат в `<data-dir>/approvals.json` (0600). Повреждённая запись пропускается и вычищается,
а не ломает `pending`. `approve` и `reject` сначала пишут событие в журнал, затем меняют заявку:
если журнал недоступен, подтверждение не выдаётся.

Для systemd: `User=gatekeeper`, `ExecStart=/путь/к/.venv/bin/gatekeeper run`, `Restart=on-failure`.
Токен провайдера лучше не держать в `EnvironmentFile=` (он виден в `/proc/<pid>/environ`): положите его
в файл 0400 и передайте через `LoadCredential=upstream-token:/etc/gatekeeper/upstream-token`, а в
`config.toml` укажите `secret_file = "/run/credentials/gatekeeper.service/upstream-token"`.
Готовый юнит с этими настройками: `deploy/gatekeeper.service`.

## Несколько провайдеров на одном шлюзе

В `config.toml` вместо `[provider]`:

    [providers.telegram]
    secret_env = "GK_TG_TOKEN"
    [providers.github]
    secret_file = "/etc/gatekeeper/github.token"

Клиент привязывается к провайдеру при выпуске (токен другого провайдера он не увидит и не вызовет):

    gatekeeper add-client --id tgbot --provider telegram --allow POST:sendMessage ...
    gatekeeper add-client --id ci --provider github --allow GET:getUser ...

Клиент без поля `provider` работает с `[server] default_provider` (если не задан, то с первым провайдером; при нескольких провайдерах шлюз тогда не запустится, пока такие клиенты есть, либо задайте `default_provider`, либо перевыпустите их с `--provider`).

На провайдера задаются `confirm_apis`, `max_response_bytes`, `max_inflight`; метрики `gk_upstream_*` имеют метку `provider`. Нужны оба
провайдера одному приложению: выпустите ему два клиента (два сертификата). Если провайдер клиента
не настроен на шлюзе, запрос получает отказ `provider_unavailable`. Секреты всех провайдеров маскируются в журнале и предпросмотре подтверждений; в записи `request_ok` есть поле `provider`.

## OpenAI, Vercel и Cloudflare

Подключаются так же, как GitHub: таблицы `[providers.openai]`, `[providers.vercel]`,
`[providers.cloudflare]` (секрет по умолчанию в `GATEKEEPER_<ИМЯ>_TOKEN` или в `secret_file`):

    [providers.openai]
    secret_file = "/etc/gatekeeper/openai.key"
    max_response_bytes = 16777216
    [providers.cloudflare]
    confirm_apis = ["createDnsRecord", "purgeCache"]

    gatekeeper add-client --id agent --provider openai --allow POST:chatCompletions ...

- **OpenAI:** `listModels` (`GET`), `chatCompletions`, `createResponse`, `createEmbedding` (`POST` с
  JSON-телом). Стриминг (`stream: true`) запрещён: шлюз отдаёт ответ целиком. Шлюз ограничивает число
  запросов клиента, но не расход токенов и деньги: лимит трат задайте в самом OpenAI (project budget).
- **Vercel (только чтение):** `getUser`, `listProjects`, `listDeployments`, `listDomains`, `getProject`,
  `getDeployment`. Политика не допускает query-параметров, поэтому `teamId` передать нельзя: выпустите
  токен, ограниченный командой или проектом.
- **Cloudflare:** `verifyToken`, `listAccounts`, `listZones`, `getZone`, `listDnsRecords`,
  `createDnsRecord`, `purgeCache`. Нужен API-токен (`cfut_`, `cfat_` или старый 40-символьный), Global
  API Key не поддерживается. Выдайте токену минимальные права и добавьте `createDnsRecord` и
  `purgeCache` в `confirm_apis`.

Методы с идентификатором принимают его в JSON-теле `POST`, шлюз сам вставляет его в путь и выбирает
метод upstream: `BotApi(...).call("getDeployment", {"id": "dpl_..."})`. Для долгих ответов OpenAI передайте
`timeout=120` (клиентский таймаут по умолчанию 30 с). Новый метод
добавляется одной строкой в таблицу `ROUTES` провайдера (`src/gatekeeper/server/providers/`). Шлюз
поддерживает только `GET` и `POST`: методы `PUT`, `PATCH`, `DELETE` (изменение и удаление DNS-записей,
удаление деплоев) недоступны.

## Произвольный провайдер (`type = "custom"`)

Для API вне встроенного списка — внутреннего сервиса, самописного API, чего угодно в
офлайн/закрытом окружении — код писать не нужно. Задайте таблицу `[providers.<имя>]` с
`type = "custom"`, `upstream_host` и хотя бы одной таблицей маршрутов
`[providers.<имя>.routes.<api_name>]`. Как и у встроенных провайдеров, путь к upstream
берётся из этой таблицы, а не из запроса клиента — именно это защищает от SSRF, так что
маршруты нужно перечислить явно, как и для GitHub/Vercel/OpenAI в коде.

    [providers.myservice]
    type = "custom"
    upstream_host = "internal.example.local"
    secret_env = "GATEKEEPER_MYSERVICE_TOKEN"   # Authorization: Bearer <секрет>

    [providers.myservice.routes.listThings]
    client_method = "GET"
    path = "/v1/things"

    [providers.myservice.routes.getThing]
    client_method = "POST"       # клиент шлёт POST с {"id": "..."}
    method = "GET"                # шлюз делает upstream GET
    path = "/v1/things/{id}"
    params = ["id"]

    [providers.myservice.routes.createThing]
    client_method = "POST"
    method = "POST"
    path = "/v1/things"
    body = true                   # остальные поля JSON-тела уходят upstream как есть

    gatekeeper add-client --id svc --provider myservice --allow GET:listThings --allow POST:getThing ...

Поля маршрута: `client_method`/`method` — только `GET`/`POST`; `path` — обязателен,
начинается с `/`, без query (`?`), без `..`, без пробелов; `params` — имена
path-параметров (должны совпадать с `{плейсхолдерами}` в пути; клиент передаёт их
значения в JSON-теле, шлюз сам подставляет в путь после строгой проверки символов);
`body` — `true`, если остальные поля JSON-тела нужно переслать upstream как есть
(шлюз разбирает и собирает JSON заново, а не пересылает байты клиента). Не больше 64
маршрутов на провайдера.

Формат токена для `custom` — любые печатаемые ASCII-символы без пробелов, 8–4096 символов
(шире, чем у встроенных провайдеров, т.к. формат секрета заранее не известен); токен
подставляется только в заголовок `Authorization: Bearer`, в журнал и ответы не попадает —
те же гарантии, что и у GitHub/Vercel/OpenAI. `name` (ключ `[providers.<имя>]`) и `type`
не обязаны совпадать: можно завести и несколько экземпляров одного встроенного типа под
разными именами (`[providers.bot_a]` / `type = "telegram"`, `[providers.bot_b]` / `type
= "telegram"`), и несколько разных `custom`-провайдеров одновременно.

## GitHub вместо Telegram

В `config.toml`:

    [provider]
    name = "github"
    # токен: GATEKEEPER_UPSTREAM_TOKEN или secret_file (классический ghp_... или fine-grained github_pat_...)

Доступны методы `getUser`, `listRepos`, `listNotifications`, `getRateLimit` (только `GET`, без тела):

    gatekeeper add-client --id ci --ca-key /safe/ca.key --out ./ci-bundle --allow GET:getUser --allow GET:listRepos

Клиент: `BotApi("./ci-bundle", "gw.example.com", 8443).call("getUser", http_method="GET")`.
Новый метод GitHub добавляется одной строкой в `_ROUTES` (`src/gatekeeper/server/providers/github.py`).
Токен, найденный в ответе GitHub, блокируется так же, как у Telegram. Если вам хватает fine-grained
токена GitHub с минимальными правами, шлюз нужен прежде всего для отзыва клиентов, подписи и журнала.

## Клиент

    from gatekeeper.client.botapi import BotApi
    bot = BotApi("./mybot-bundle", "gw.example.com", 8443)
    bot.send_message(chat_id, "привет")

Полный пример: `examples/client_send_message.py`. Скачивание файлов идёт через метод
`downloadFile` (правило `POST:downloadFile`): ссылки с токеном клиент не получает.

## Приманки

    gatekeeper decoy-create --name old-backup --ca-key /safe/ca.key --out ./decoy --hint "~/old/"

Положите `./decoy` туда, где вор будет искать секреты. Любой запрос с этим сертификатом даёт
запись `decoy_triggered` в журнале и бан IP на `decoy_ban_seconds`.

## Журнал

    gatekeeper audit-verify     # проверка цепочки хешей: правка, удаление или перестановка записей ломают её
    gatekeeper audit-repair     # отрезать недописанную последнюю строку и записать audit_tail_repaired
    gatekeeper audit-anchor --out /путь/вне/шлюза/anchors.log   # якорь головы цепочки
    gatekeeper audit-verify --anchors /путь/вне/шлюза/anchors.log
    gatekeeper list-clients

Размер журнала ограничен: при `[server] audit_max_bytes` (по умолчанию 64 МиБ) запись начинает
новый сегмент, старый переименовывается в `audit.log.<unix-ts>` и рядом пишется его голова
`audit.log.<unix-ts>.head` (сегмент проверяется отдельно: `audit-verify` с этим файлом головы).
Первый сегмент начинается с события `audit_segment_started`, в нём зафиксированы seq/hash/размер
предыдущего. `audit_keep` (по умолчанию 10) задаёт число сохраняемых архивов; `audit_max_bytes = 0`
выключает ротацию. Ротация происходит при записи, поэтому долго работающий шлюз тоже не растёт без границ.

Архивацию можно поручить внешней команде: `[audit] archive_command = ["/usr/local/bin/archive-audit"]`.
Она вызывается после закрытия сегмента списком аргументов (без shell) с двумя путями — сегментом
и его `.head`. Ошибка команды (ненулевой код, таймаут 30 с) шлюз не останавливает: сегмент уже
ротирован, а в журнал пишется событие `audit_archive_failed`.

### Внешние якоря

Цепочка хешей и `chain.head` лежат рядом с журналом, поэтому тот, кто может писать в каталог
данных, способен обрезать хвост или переписать журнал целиком. Якорь это строка
`{"hash":...,"seq":N,"ts":T}` с головой цепочки; он не содержит секретов. Храните якоря там, куда
взломщик со шлюза не дотянется: другой хост, носитель только для добавления (`chattr +a`), git,
почта. Автоякорь: `[audit] anchor_file` и `anchor_interval` (по умолчанию выключено) — шлюз сам
дописывает якорь головы цепочки раз в `anchor_interval` секунд. Файл должен лежать вне каталога
данных и вне зоны записи взломщика (другой хост, носитель только для добавления), иначе защита
бессмысленна: **хранение якорей остаётся задачей оператора**. `gatekeeper status` показывает,
сколько записей прошло после последнего якоря — они якорями не прикрыты.

`audit-anchor` печатает якорь в stdout, так что его можно сразу переслать:

    gatekeeper audit-anchor | ssh backup-host 'cat >> gatekeeper-anchors.log'

Удобно запускать из cron. `audit-verify --anchors FILE` сверяет журнал с каждым якорем: якорь
с seq больше длины журнала значит, что хвост удалён; несовпадение хеша значит, что журнал
переписан. Защита действует только для записей, которые уже были заякорены.

Причины отказов (подпись, повтор, политика, лимиты, приманка) есть только в журнале; клиент
получает нейтральный ответ (403/429) без причины.

### Журнал с оборванной последней строкой

Если запись оборвалась на середине (`kill -9`, нет места на диске, потеря питания), `audit.log`
заканчивается без `\n`. Такая строка не была подтверждена клиенту (fsync не прошёл), поэтому её
безопасно отрезать по последнему `\n`:

- шлюз делает это сам при старте и при следующей записи (усечение с событием
  `audit_tail_repaired`: число и SHA-256 удалённых байт). Раньше он не стартовал или отвечал 500;
- вручную, если шлюз остановлен: `gatekeeper audit-repair`, затем `gatekeeper audit-verify`.

Другие повреждения (правка, удаление записи, разрыв цепочки) команда не чинит: она сообщает об
ошибке и возвращает 2. Если в файле нет ни одной полной строки, автоматическое усечение тоже
отказывается — восстанавливайте из бэкапа. После починки создайте свежий якорь (`audit-anchor`) и
зафиксируйте инцидент отдельно: хвост удалён, но кто и почему оборвал запись, журнал не знает.

## Что клиенту не отдаётся

Токен бота, пути upstream, причины отказов. Ответ upstream, содержащий точное значение токена
шлюза (или его секретной части), блокируется (502) и пишется как `response_secret_blocked`.
Посторонняя строка, лишь похожая на токен (например, в чужом сообщении), ответ не блокирует.

## Известные ограничения MVP

- Nonce, суточный бюджет, баны и счётчики аномалий пишутся в SQLite (`state.db`, WAL) и переживают
  перезапуск службы. Режим `synchronous=NORMAL` (по умолчанию, `[state] synchronous`) не гарантирует
  последние транзакции при внезапной потере питания; `synchronous = "full"` включает fsync каждой
  транзакции (медленнее на записи). Журнал аудита пишется с fsync в обоих режимах.
  Токен-бакет частоты запросов остаётся в памяти.
- Журнал: запись идёт пачками (group commit): один fsync на пачку одновременных записей, каждый
  вызывающий ждёт fsync своей пачки. Это даёт выигрыш только при параллельных запросах.
- Журнал можно писать из нескольких процессов (шлюз, add-client, decoy-create): запись идёт под
  файловым замком `audit.log.lock`, хвост журнала подхватывается под замком. Замок рекомендательный
  и на сетевых ФС (NFS) не гарантирован; запускайте один шлюз на один каталог данных.
- Тело запроса до 1 МБ по умолчанию (`max_body_bytes`); большие загрузки пока не поддерживаются.
- Бан приманки действует на IP целиком (и на настоящих клиентов с того же адреса).
- Без внешних якорей удаление хвоста журнала вместе с `chain.head` не обнаруживается; якоря
  создаются вручную или по cron (`audit-anchor`), автоматической отправки нет.
- Подтверждения не защищают от оператора, который одобряет не глядя, и от компрометации самого шлюза.
- Реализованы провайдеры Telegram, GitHub, OpenAI, Vercel и Cloudflare; несколько провайдеров на одном шлюзе с версии 0.3.5
  (клиент привязан к одному провайдеру; приложению, которому нужны оба, выдаются два клиента).
  v2: ротация ключей, один клиент на несколько провайдеров, очереди getUpdates, больше методов GitHub.

## Известные проблемы

Результаты внутренних аудитов 0.3.1, 0.3.2, 0.3.3 и пентеста 0.3.3 (22.11.2026). Критических
уязвимостей не найдено. История исправлений: [docs/SECURITY-HISTORY.md](docs/SECURITY-HISTORY.md).
Исправлено в 0.3.2: проверка `--allow`, fsync каталога при записи реестра, проверка прав `clients.json`.
Исправлено в 0.3.3: блокировка ответа по токеноподобной строке, квадратичное время фильтра и
маскирования, регистр имён в `[confirm]`, `fullmatch` вместо `match`, `upstream_tls = false` только
для loopback, удаление сокета метрик только если это сокет.
Исправлено в 0.3.4: фильтр ответа (полный токен, повторяющиеся ключи JSON, любое `Content-Encoding`
кроме `identity`, JSON по содержимому), права файлов данных, проверка записей `approvals.json`,
границы значений конфига, SIGTERM, ограничение записей об отказах HMAC в журнал.
0.3.5 и 0.3.6: несколько провайдеров на одном шлюзе (см. `CHANGELOG.md`).
Исправлено в 0.3.8 (аудит 0.3.7):

- журнал: оборванная последняя строка чинится автоматически или `audit-repair` (B-02); ротация по
  размеру с проверяемыми сегментами и `audit_keep` (C-06); намерение пишется до upstream (C-07);
  `gk_*_seconds` — настоящие гистограммы (B-09).
- SQLite-состояние (nonce, бюджет, баны, аномалии) пишется через `asyncio.to_thread` (B-04).
- серверный сертификат продлевается `renew-server`, `status` предупреждает за 30 дней (C-03);
  `init` идемпотентен и не меняет права существующих каталогов (B-12); `ca.key` можно шифровать
  фразой (C-09).
- подтверждения: строгий разбор JSON с запретом дублей ключей и показ параметров (C-04);
  квота проверяется до подтверждения; повреждённая запись не ломает `pending` (B-10).
- `freeze`/`revoke` меняют состояние первыми и явно сообщают, если журнал не записан; `approve`
  пишется в журнал первым (C-05); `add-client` пишет пакет до реестра.
- слоты соединений считают IPv6 сетью /64 и занимаются после mTLS (C-13); общий потолок памяти под
  ответы upstream `max_total_response_bytes` (C-14); `list-clients` терпит нечисловой `expires` (B-15).
- CI: Actions запинены по SHA (B-06), `requirements-dev.lock` с хешами и проверка дрейфа lock (B-07,
  B-13), линтер проверяет `scripts/` (B-18); константа `X-Request-Id` одна (B-08).
Исправлено в 0.4.0: `status` больше не даёт ложной тревоги «хвост удалён» на якоря
архивного сегмента после штатной ротации; клиент строго отказывается работать, если
`client.key`/`master.secret` доступны группе/остальным (раньше было предупреждение).

Открыто:

- `Content-Type` не входит в подпись запроса: его изменение не ломает подпись. Это потребует
  протокола v2 (клиент и шлюз меняются вместе), поэтому не менялось в 0.3.8.
- `master_secret` лежит в `clients.json` открытым текстом, если не задан
  `GATEKEEPER_REGISTRY_KEY_FILE`; с ним — `master_secret_enc` (защищает копию файла, не
  взломанный процесс шлюза).
- `[confirm]` ограничивает метод, а не параметры (тело подтверждается целиком по хешу): клиент с
  `POST:sendMessage` может писать в любой чат. Дизайн параметрических правил:
  `docs/policy-params.md`, кода пока нет.
- Шлюз и `approve` по умолчанию работают под одним пользователем. С
  `[confirm] require_signed_approvals` одобрение требует подписи ключом оператора; от взломанной
  машины оператора это не защищает.
- Бан приманки действует на IP целиком (в том числе на законных клиентов за тем же NAT).
- Без внешних якорей удаление хвоста журнала вместе с архивом и `chain.head` не обнаруживается;
  автоякорь (`[audit] anchor_file`) пишет только в тот файл, который вы указали, а хранить его
  вне шлюза остаётся задачей оператора.
- Под нагрузкой и на реальном systemd-юните (`systemd-analyze security`) не измерялось; нагрузочные
  тесты, фаззинг HTTP-парсера, TLS-клиента и JSON-фильтра и независимый пентест не проводились.