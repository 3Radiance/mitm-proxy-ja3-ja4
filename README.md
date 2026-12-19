<p align="center">
  <img src="assets/logo.svg" alt="mitm-proxy-ja3-ja4" width="220">
</p>

<h1 align="center">mitm-proxy-ja3-ja4</h1>

<p align="center">
  <b>An MITM proxy where the fingerprint is not a preset — it's your config.</b>
</p>

<p align="center">
  English | <a href="README.ru.md">Русский</a>
</p>

Every byte of JA3/JA4, the Akamai HTTP/2 hash and the TCP handshake is
yours to set: order, presence, values.

## Why this exists

Everything that profiles clients — bot protection, antifraud, every
"browser checker" site — looks at the same three things: the TLS
ClientHello (JA3/JA4), the HTTP/2 handshake (Akamai hash) and the TCP
SYN. And every tool that claims to spoof them works the same way: it
hands you a dropdown — `chrome`, `firefox`, `safari` — take it or leave
it.

That breaks the moment you step outside the menu:

- you need one byte different from stock Chrome — a trimmed cipher
  list for a picky checker, no ECH for a hostile middlebox, a custom
  header order;
- the checker has learned your preset's exact hash and flags it;
- you need a hybrid that doesn't exist in nature — Firefox-style TLS
  with your own headers, Chrome ciphers with no ALPS;
- you need ten different fingerprints at once, per domain, through a
  single proxy instance.

A preset can't do any of that. A preset is someone else's fingerprint
frozen in time: you can't see what bytes it sends, you can't change
one of them, and when the checker moves on, you're stuck waiting for an
update. This proxy goes the opposite way: there is no "chrome mode".
There is a YAML profile where each knob of the ClientHello, the
SETTINGS frame, the header pipeline and the SYN packet is exposed —
and validated loudly instead of degrading silently. Copy a real
browser once, then change whatever you want, one field at a time, and
verify the result against the checker through the proxy itself.

## How it works

```
browser ──CONNECT──▶ proxy ──profile by SNI──▶ upstream TCP (L4-shaped)
                         │
                         ├──TLS handshake FIRST (your ClientHello)──▶ server
                         │       └── ALPS, key shares, ECH (live DoH) included
                         │
                         └──◀── server's ALPN ── forged cert + same ALPN ──▶ browser
                                 ├── h2 ──▶ reordered HEADERS, your SETTINGS ──▶ upstream
                                 └── h1 ──▶ reordered headers ──▶ upstream
```

The order matters. The proxy shakes hands with the upstream **first**,
with your ClientHello, and only then completes the handshake with the
browser — replaying the ALPN the server actually chose. The browser can
never negotiate a protocol the upstream connection doesn't speak, and
what the checker behind the upstream sees is your profile, byte for
byte. The browser-facing side is generic: a forged certificate (issued
on the fly, signed by your local CA) and the upstream's ALPN.

## What this does not spoof

The network fingerprint above can match another browser perfectly —
but that only covers what leaves the machine as packets. Everything
the **browser you actually run through the proxy** exposes from the
inside stays yours, and any page's JavaScript can read it directly:

- JS-visible environment: `navigator` properties (platform, cores,
  memory, `userAgentData`), WebGL renderer strings, canvas/audio
  fingerprints, installed fonts, screen size, color depth, touch;
- locale signals: timezone, languages, date/time formats;
- WebRTC ICE candidates and other APIs that leak local network details;
- behavior and state a fingerprint can't fake: timing, mouse/keyboard
  patterns, cookies and storage, extensions, browsing history patterns.

A checker that fingerprints the page's JS environment instead of (or
in addition to) the wire will see the real browser behind the perfect
ClientHello. Match the JS-visible surface to the spoofed profile too —
VM/browser profile separation, consistent timezone/locale, and
residential egress all matter as much as the bytes below.

## What's configurable

| Layer | Doc | In short |
|---|---|---|
| TLS (JA3/JA4) | [TLS](docs/eng/TLS.md) | Cipher order, curves + key shares, sigalgs, TLS version bounds, ALPN, extensions + exact order or Chrome-style permutation, GREASE + GREASE sigalgs, cert compression, OCSP/SCT/session ticket, PSK-DHE-KE mode, ALPS + codepoint, trust anchors, live ECH over DoH with GREASE fallback. |
| HTTP/2 (Akamai) | [HTTP/2](docs/eng/HTTP2.md) | SETTINGS values + exact order (incl. extended CONNECT / RFC 9113), connection window, priorities, stream IDs, pseudo-header and header order, header replace/add/remove, `END_STREAM` placement, trailers, streaming bodies. |
| HTTP/1.1 | [HTTP/2](docs/eng/HTTP2.md) | Same header order/override semantics for upstreams that don't negotiate `h2`. |
| TCP (L4) | [TCP](docs/eng/TCP.md) | SYN rewriting in NFQUEUE — TTL, window, MSS, window scale, DF, timestamps, exact option order — per-domain marks, automatic iptables that clean up after themselves. |

Any field can be overridden per domain (`-d domain.yaml`): only what
differs from the base profile, everything else inherited. Different
domains through one proxy instance can present completely different
fingerprints — pair with per-domain ALPN behavior and Firefox
Multi-Account Containers on the browser side.

Don't want to shape one from scratch? `profiles/` ships ready-made
configs for all 139 cray browser presets
(`profiles/<family>/<folder>.yaml`) — run the proxy with one directly
or copy its sections into yours. Verify what a profile really sends
with `cargo run --bin fingerprint_peet` (captures JA4/Akamai from
`tls.peet.ws` and compares with `tools/wreq_expected.json`). See
[`profiles/README.md`](profiles/README.md).

## Quick start

### 1. Build

```bash
git clone https://github.com/3Radiance/mitm-proxy-ja3-ja4.git
cd mitm-proxy-ja3-ja4
cargo build --release
```

### 2. Run

Everything — port, upstream proxy, CA paths, all fingerprints — lives
in one YAML file. There are no `--port` / `--upstream` CLI flags.

```yaml
config:
  port: 9090
  upstream_proxy: "127.0.0.1:10808"   # null = direct connection
  cert: "/path/to/ca.crt"
  key: "/path/to/ca.key"
```

```bash
cargo run --release -- -c profile.yaml
```

On the first run the proxy generates the CA at the configured paths.
Import `ca.crt` into your browser and trust it to identify websites —
without that the browser will (correctly) refuse the forged
certificates.

### 3. Shape the fingerprint

Start from `config.yaml`, then open the layer docs and change one thing
at a time: drop a cipher, reorder an extension, kill ECH, reshape the
SETTINGS frame. Every name is validated when the connection is built —
a typo fails loudly instead of silently skewing the hash. Verify
through a checker *through the proxy* (e.g. `tls.peet.ws`), not against
the proxy's local port: the browser-facing handshake is generic, the
fingerprint you configure is what the upstream sees.

### 4. Per-domain profiles (optional)

```bash
cargo run --release -- -c profile.yaml -d domain.yaml
```

```yaml
"browserleaks.com":
  tls:
    enable_ech: false

"tls.peet.ws":
  tcp:
    ttl: 100
    window_size: 64130
  tls:
    curves:
      - X25519
      - P-256
```

Match order per connection (by SNI, case-insensitive): exact →
`*.root` → `*.label.*` → `label.*` → base profile. Missing keys inherit
from the base; `null` resets a list. See `domain.yaml` and the
per-domain sections of the layer docs.

## Requirements

- Rust (edition 2021)
- Linux — required for the NFQUEUE L4 features
- Root or `cap_net_admin,cap_net_raw=+eip` file capabilities on the
  binary (for `SO_MARK`, NFQUEUE bind and automatic iptables — apply
  with `sudo setcap 'cap_net_admin,cap_net_raw=+eip' <binary>` and
  re-apply after every rebuild, `cargo build` drops file caps; without
  caps set `auto_iptables: false` and apply
  the mangle rules by hand, see [TCP](docs/eng/TCP.md))
- Firefox with [Multi-Account Containers](https://addons.mozilla.org/firefox/addon/multi-account-containers/) —
  recommended when you serve different fingerprints per domain

## Logging

`tracing` with per-module filtering via `RUST_LOG`:

```bash
RUST_LOG='H2=error' cargo run --release -- -c profile.yaml
RUST_LOG='TCP=debug,H2=error,TLS=warn' cargo run --release -- -c profile.yaml
```

Tags are the module names: `TCP`, `HTTP`, `H1`, `H2`, `TLS`, `CA`,
`ECH`, `CFG`, `IPT`, `NFQUEUE`, `Runtime`. Lines carry a timestamp by
default.

## Under the hood

```
src/
├── config.rs / domain.rs      # YAML profile model, parsers, per-domain overlays
├── lib.rs                     # library root: modules + shared Data/ProxyConfig
├── main.rs / logging.rs       # proxy binary
├── bin/fingerprint_peet.rs    # JA4/Akamai checker against tls.peet.ws (manual tool)
├── proxy/                     # CONNECT parsing, SNI routing, upstream-first handshake
│   ├── mod.rs
│   ├── tcp.rs
│   └── http.rs
├── tls_fingerprint/           # BoringSSL via btls/tokio-btls: connector builder,
│   ├── mod.rs
│   ├── tls.rs                 # forged-cert acceptor, client-side handshake
│   ├── builder.rs             # upstream connector builder (ported from cray), validated knobs
│   ├── helpers.rs             # inbound select-certificate callback (MITM CA)
│   ├── ech.rs                 # live ECH over DoH through the same fingerprint stack
│   ├── cert.rs                # on-the-fly certs (rcgen), cached in moka
│   └── compression.rs         # brotli / zlib / zstd decompressors
├── h2_fingerprint/           # profiled upstream h2: SETTINGS, priorities, headers
│   ├── mod.rs
│   ├── builder.rs             # upstream h2 client builder (ported from cray)
│   ├── h2.rs / upstream.rs
│   └── request.rs / request_body.rs / response.rs
├── h1_fingerprint/           # header order/content for non-h2 upstreams
│   ├── mod.rs
│   └── h1.rs
└── tcp_fingerprint/          # NFQUEUE: syn.rs (SYN rebuild), tcp.rs (TTL/DF),
    ├── mod.rs
    └── syn.rs / tcp.rs / iptables.rs   iptables.rs (auto mangle rules)
profiles/                      # 139 ready-made presets <family>/<folder>.yaml (from cray)
tools/                         # gen_profiles.py (preset generator), wreq_expected.json
```

Transport, L4, TLS and per-protocol fingerprinting stay in their own
layers but meet on every connection: one profile in, your bytes on the
wire out.

## License

MIT
