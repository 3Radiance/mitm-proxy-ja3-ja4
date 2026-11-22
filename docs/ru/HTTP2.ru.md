# Подмена HTTP/2-отпечатка (Akamai)

[English](../eng/HTTP2.md) | [Русский](HTTP2.ru.md)

HTTP/2-фингерпринтинг (Akamai-хэш по SETTINGS, размерам окон,
приоритетам и порядку заголовков) полностью настраивается секцией
`http2` YAML-профиля. Прокси формирует **апстрим**-соединение — префейс,
SETTINGS-фрейм, приоритеты потоков, порядок заголовков, — а клиентская
сторона просто принимает то, что предлагает браузер
(`src/h2_fingerprint/`).

## Схема соединения

```
браузер ──h2 хендшейк──▶ прокси ──h2 хендшейк (по профилю)──▶ апстрим
браузер ──HEADERS───────▶ прокси ──HEADERS (переупорядочены)──▶ апстрим
```

`handle_h2` гоняет оба хендшейка конкурентно, с таймаутом 5 секунд на
каждый: обычный серверный в сторону клиента и профилированный клиентский
в сторону апстрима (собирается `build_upstream_h2_builder`). Каждый
запрос потом пересобирается через `apply_http_headers` (порядок +
значения) и уходит на апстрим с настроенным приоритетом и размещением
`END_STREAM`; тела стримятся без буферизации, трейлеры включительно.

Если апстрим-соединение рвётся посреди запроса, прокси переподключается
(`upstream_reconnect`, с тем же TCP/TLS/HTTP2-профилем — включая
маркированный сокет) и падает на несовпадении ALPN, так что реконнект
никогда не даунгрейдит тихо `h2` до `http/1.1`.

## Пример Конфигурации (блок `http2`)

```yaml
http2:
  settings:
    header_table_size: 65536
    enable_push: false
    max_concurrent_streams: null
    initial_window_size: 6291456
    max_frame_size: 16384
    max_header_list_size: null
    enable_connect_protocol: null
    no_rfc7540_priorities: null
  settings_order:
    - HEADER_TABLE_SIZE
    - ENABLE_PUSH
    - INITIAL_WINDOW_SIZE
    - MAX_FRAME_SIZE
    - MAX_HEADER_LIST_SIZE
    - ENABLE_CONNECT_PROTOCOL
    - NO_RFC7540_PRIORITIES
  connection_window_update: 15663105
  initial_stream_id: null
  priority_frames: null
  headers_priority:
    exclusive: true
    depends_on: 0
    weight: 255
  end_stream_on_headers: true
  pseudo_headers_order:
    - ":method"
    - ":authority"
    - ":scheme"
    - ":path"
  headers_order: 
    - user-agent
    - accept
    - accept-language
    - priority
  http_headers:
    user-agent: "Mozilla/5.0 (...)"
    accept-language: "en-US,en;q=0.6"
```

### `settings` — значения SETTINGS-фрейма

Значения, рекламируемые в апстрим SETTINGS-фрейме
(`set_settings_frame`). `null` полностью убирает параметр; `enable_push`
— обычный bool и отправляется всегда:

| Поле | Смысл |
|---|---|
| `header_table_size` | Размер динамической HPACK-таблицы. `null` = не слать. |
| `enable_push` | Server push вкл/выкл. Отправляется всегда. |
| `max_concurrent_streams` | Максимум одновременно активных стримов. `null` = не слать. |
| `initial_window_size` | Окно flow-control на стрим. |
| `max_frame_size` | Максимальный размер пейлоада фрейма. |
| `max_header_list_size` | Максимальный размер списка заголовков. `null` = не слать. |
| `enable_connect_protocol` | Расширенный CONNECT (RFC 8441). `null` = не слать. |
| `no_rfc7540_priorities` | Приоритеты по RFC 9113 вместо RFC 7540. `null` = не слать. |

Если объекта `settings` нет вообще — ничего не кастомизируется,
действуют дефолты клиента.

### `settings_order` — порядок параметров SETTINGS

Порядок параметров в исходящем SETTINGS-фрейме. Испускаются только
параметры из `settings`, ровно в этом порядке:

```
HEADER_TABLE_SIZE
ENABLE_PUSH
MAX_CONCURRENT_STREAMS
INITIAL_WINDOW_SIZE
MAX_FRAME_SIZE
MAX_HEADER_LIST_SIZE
ENABLE_CONNECT_PROTOCOL
NO_RFC7540_PRIORITIES
```

Имена регистронезависимы. Неизвестные имена — ошибка на этапе
хендшейка: список валидируется при создании билдера, так что опечатка
уронит первое же `h2`-соединение сразу, а не даст молча кривой
отпечаток.

Порядок держится даже для параметров без значения в `settings`:
`null`-запись не отправляется, но её место резервируется, так что
позднее включение встанет на свою позицию во фрейме, а не в конец.
Браузерные профили держат в списке все восемь имён, а значения задают
лишь части из них.

### `connection_window_update` — окно соединения

`initial_connection_window_size` для апстрим-соединения: окно
flow-control на уровне соединения, независимо от
постримового `initial_window_size`. `null` (или отсутствие) оставляет
дефолт клиента. Настоящие браузеры ставят тут характерные большие
значения (напр. `15663105` у Firefox), так что поле важнее, чем кажется.

### `initial_stream_id` — первый стрим запроса

Явный ID первого клиентского стрима. При `null` выводится сам:

- без priority-фреймов → `1`;
- с priority-фреймами → максимальный настроенный `stream_id` + 2
  (priority-фреймы занимают ID до первого настоящего запроса).

При ручной установке вместе с `priority_frames` бери свободный нечётный
ID за ними — коллизия ломает соединение.

### `priority_frames` — PRIORITY-фреймы до запросов

PRIORITY-фреймы, отправляемые до обычных стримов запросов (классический
сигнал дерева приоритетов Firefox/Chrome):

```yaml
priority_frames:
  - stream_id: 1
    exclusive: false
    depends_on: 0
    weight: 41
  - stream_id: 3
    exclusive: false
    depends_on: 0
    weight: 42
```

| Поле | Смысл |
|---|---|
| `stream_id` | Стрим, к которому привязано определение приоритета (клиентские стримы нечётные). |
| `exclusive` | Эксклюзивность зависимости. |
| `depends_on` | Родительский стрим (`0` = корень соединения). |
| `weight` | Вес приоритета (на проводе 1–256; в конфиге сырое значение). |

`null` или пусто = без priority-фреймов. В примере выше при
`initial_stream_id: null` первый стрим запроса автовыберется как `5`.

### `headers_priority` — зависимость HEADERS-стрима

Приоритет, цепляемый к каждому HEADERS-стриму запроса
(`headers_stream_dependency`):

```yaml
headers_priority:
  exclusive: true
  depends_on: 0
  weight: 255
```

Те же поля, что у priority-фреймов, минус `stream_id`. `null` = без
кастомной зависимости, HEADERS уходит с дефолтами.

### `end_stream_on_headers` — размещение END_STREAM

Куда ставится `END_STREAM` для запросов **без** тела:

- `true` → `HEADERS + END_STREAM` (стиль Firefox);
- `false` → `HEADERS`, затем `DATA(length=0) + END_STREAM` (стиль Chrome).

Запросы **с** телом всегда закрываются на финальном DATA-фрейме — флаг
это не двигает. Срабатывает только когда входящий запрос сам
end-of-stream, то есть перекраивает закрытие, а не выдумывает его.

### `pseudo_headers_order` — порядок псевдозаголовков

Порядок `:method`, `:path`, `:authority`, `:scheme` в исходящих
запросах. Неизвестные имена роняют билд (fail fast, как у настроек).
Браузеры тут характерно различаются — Firefox шлёт
`:method, :authority, :scheme, :path`:

```yaml
pseudo_headers_order:
  - ":method"
  - ":authority"
  - ":scheme"
  - ":path"
```

### `headers_order` + `http_headers` — заголовки

Двухстадийный конвейер (`apply_http_headers`):

1. Обход `headers_order`; для каждого имени значение берётся из
   `http_headers`, если задано (`"строка"` = заменить, `null` =
   удалить), иначе входящие значения копируются как есть.
2. В конец дописываются настроенные заголовки вне порядка (только
   замены — `null`-записи скипаются).
3. В конец дописываются все остальные входящие заголовки, которых ещё
   не видели.

```yaml
headers_order:
  - user-agent
  - accept
  - accept-language
  - priority
http_headers:
  user-agent: "Mozilla/5.0"
  accept-language: "en-US,en;q=0.6"
  priority: "u=0, i"
  referer: null
```

Итог: `user-agent` заменён, `accept-language` заменён, `priority`
добавлен (современный хинт-заголовок Chrome), `referer` удалён, `accept`
прошёл от браузера, всё в указанном порядке. Заголовки вне обоих
списков проходят в порядке прибытия в самом конце. `null` в обоих полях
= байт-прозрачный прогон.

### Стриминг и трейлеры

Тела в обе стороны стримятся — никакой буферизации целиком. Трейлеры
обрабатываются по фреймам: с трейлерами финальный DATA идёт без
`END_STREAM`, стрим закрывает trailing HEADERS:

```text
HEADERS → DATA → DATA + END_STREAM            (без трейлеров)
HEADERS → DATA → DATA → TRAILERS + END_STREAM (с трейлерами)
```

## Связка с ALPS

При `alps: true` те же `settings` + `settings_order` перекодируются
в TLS ALPS-пейлоад для `h2` (см. `TLS.ru.md`) — браузеры используют ровно
ту же кодировку, так что один конфиг едет в оба места на проводе. Это
касается и расширенных настроек (`enable_connect_protocol`,
`no_rfc7540_priorities` уходят под кодпоинтами 8 и 9). Держи
их в синхроне с целевым браузером: расхождение SETTINGS-фрейма и
ALPS-пейлоада само по себе сигнал для отпечатка.

## HTTP/2 по доменам (`-d domain.yaml`)

Любое поле `http2` переопределяется под паттерн домена; подполя
`settings` мерджатся поштучно, остальное — стандартное
наследовать-или-переопределить (`null` сбрасывает). Так как билд
создаётся на каждое апстрим-соединение из разрешённого профиля, разные
домены могут показывать совершенно разные Akamai-хэши через один инстанс
прокси — в паре с Multi-Account Containers на стороне браузера.

## Грабли

- Записи `settings_order`, `pseudo_headers_order` валидируются —
  неизвестные имена роняют соединение, а не деградируют тихо. Сверяй
  написание со словарями выше.
- Значения `settings` вне протокольного диапазона отвергаются сразу
  при создании билдера (`max_frame_size` обязан лежать в
  16384–16777215, окна — не превышать 2147483647), а `initial_stream_id`
  обязан быть нечётным — кривой профиль уронит соединение быстро,
  а не даст ломаный хендшейк.
- `initial_stream_id`, коллизящий с ID из `priority_frames`, убивает
  соединение — лучше `null` и автовывод.
- `end_stream_on_headers` перекраивает только пустые запросы; запросы с
  телом не затрагиваются по дизайну.
- Клиентский хендшейк дженерик — настроенный отпечаток видит
  **апстрим** (и чекер за ним). Валидируй через чекеры вида `tls.peet.ws`
  сквозь прокси, а не против локального порта прокси.
