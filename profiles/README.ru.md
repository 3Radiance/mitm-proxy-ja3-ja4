# Фингерпринт-профили → mitm YAML

[Read in english](README.md)

Готовые конфиги `mitm-proxy-ja3-ja4`: каждый пресет из дерева [Cray](https://github.com/3Radiance/Cray)
`conf/fingerprint/` (139 профилей: chrome/edge, firefox, safari, opera,
okhttp), разложенный как в cray: `profiles/<family>/<folder>.yaml`
(например, `profiles/chrome/v154.yaml`, `profiles/firefox/ff_private_136.yaml`).
Каждый файл — полноценный конфиг в обычной форме: профиль лежит под
единственным ключом `example:`, точно как в `config.yaml`.

## Использование

```sh
mitm-proxy-ja3-ja4 -c profiles/chrome/v154.yaml
```

или скопируйте секции `tls:` / `http2:` / `http1:` в свой `config.yaml`.
Пути `config.cert` / `config.key` относительные (`ca.crt` / `ca.key`) —
поправьте, если запускаете не из корня репозитория.

## Проверка по tls.peet.ws

```sh
cargo run --bin fingerprint_peet                    # 95 записей из expected-json
cargo run --bin fingerprint_peet -- --only safari/safari16
cargo run --bin fingerprint_peet -- --all           # все профили на диске
```

`fingerprint_peet` (порт `cray/src/bin/fingerprint_peet.rs`) строит
каждый профиль собственными TLS/HTTP2-билдерами mitm, снимает JA4 и
Akamai-хеш с `https://tls.peet.ws/api/all` и сравнивает с
`tools/wreq_expected.json`. Профили, которых нет в expected-json,
печатаются как `COLLECT`, а не проверяются. Бинарнику нужен сетевой
доступ, в CI он не запускается.

## Источник / регенерация

Сгенерировано `tools/gen_profiles.py` из пресетов cray в
`cray/conf/fingerprint/<family>/<folder>/{tls,http2,headers}.toml`
(те, в свою очередь, перенесены из wreq-util скриптом `cray/tools/gen.py`).
Три TOML-файла отображаются на один профиль mitm так:

- `tls.toml` → `tls:`
- `http2.toml` → `http2:` (часть с фингерпринтом)
- `headers.toml` → `http2.headers_order` / `http2.http_headers` и та же
  пара под `http1:`

```sh
python3 tools/gen_profiles.py [путь-к-чекауту-cray]   # по умолчанию ../cray
```

`end_stream_on_headers: true` — дефолт на стороне mitm, в пресетах cray
его нет. Не правьте YAML руками: пересобирайте скриптом, когда cray
обновится. В пресетах могут быть неточности, унаследованные от порта
wreq, поэтому проверяйте их по настоящему захвату браузера прежде,
чем на них полагаться (`fingerprint_peet` — инструмент для этого;
хеши в `tools/wreq_expected.json` получены тем же способом).

Тест `shipped_profiles_load_validate_and_build` в `src/tests.rs`
загружает каждый `profiles/**/*.yaml`, валидирует его и собирает и
TLS-коннектор, и HTTP/2-билдер, так что сломанный пресет роняет CI.
