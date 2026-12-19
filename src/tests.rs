//! Offline tests for the cray-ported fingerprint controls.
//!
//! Everything here runs without network: profile parsing/validation and
//! a real upstream `SslConnector` build plus the per-connection
//! `key_shares` / ALPS application on a non-connected `Ssl`.

use std::sync::Arc;

use crate::config::{AppConfig, Http2Config, TlsConfig};

fn tls_min() -> TlsConfig {
    serde_yml::from_str(
        r#"
cipher_suites: [TLS_AES_128_GCM_SHA256]
alpn: [h2]
curves: [X25519]
signature_algorithms: [ecdsa_secp256r1_sha256]
"#,
    )
    .unwrap()
}

fn http2_min() -> Http2Config {
    serde_yml::from_str(
        r#"
settings:
  header_table_size: 65536
  enable_push: false
  initial_window_size: 6291456
  max_frame_size: 16384
settings_order: [header_table_size, enable_push, initial_window_size, max_frame_size]
end_stream_on_headers: true
"#,
    )
    .unwrap()
}

#[test]
fn extension_names_and_aliases() {
    let mut tls = tls_min();
    tls.extensions_order = Some(
        [
            "server_name",
            "certificate_timestamp",
            "ech",
            "quic_transport_parameters",
            "key_share",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect(),
    );
    let exts = tls.parse_extension().unwrap().unwrap();
    assert_eq!(exts.len(), 5);

    tls.extensions_order = Some(vec!["no_such_extension".to_string()]);
    assert!(tls.parse_extension().is_err());
}

#[test]
fn key_shares_roundtrip() {
    let mut tls = tls_min();
    assert!(tls.parse_key_shares().unwrap().is_none());

    tls.key_shares = Some(
        ["X25519MLKEM768", "X25519", "P-256"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
    );
    assert_eq!(tls.parse_key_shares().unwrap().unwrap().len(), 3);

    tls.key_shares = Some(vec!["nonsense-group".to_string()]);
    assert!(tls.parse_key_shares().is_err());
}

#[test]
fn tls_version_bounds() {
    let mut tls = tls_min();
    assert!(tls.parse_min_tls_version().unwrap().is_none());
    assert!(tls.parse_max_tls_version().unwrap().is_none());

    tls.min_tls_version = Some("tls1.2".to_string());
    tls.max_tls_version = Some("TLS1.3".to_string());
    assert!(tls.parse_min_tls_version().unwrap().is_some());
    assert!(tls.parse_max_tls_version().unwrap().is_some());

    tls.min_tls_version = Some("tls9.9".to_string());
    assert!(tls.parse_min_tls_version().is_err());
}

#[test]
fn alpn_wire_encoding() {
    let tls = tls_min();
    assert_eq!(tls.encode_alpn_wire(), b"\x02h2");

    let empty = TlsConfig {
        cipher_suites: None,
        alpn: None,
        curves: None,
        key_shares: None,
        signature_algorithms: None,
        extensions_order: None,
        cert_compression: None,
        permute_extensions: None,
        status_request: None,
        signed_certificate_timestamp: None,
        alps: None,
        alps_use_new_codepoint: None,
        session_ticket: None,
        psk_dhe_ke: None,
        grease_enabled: None,
        grease_sigalgs_enabled: None,
        enable_ech: None,
        enable_ech_grease: None,
        aes_hw_override: None,
        min_tls_version: None,
        max_tls_version: None,
        trust_anchors: None,
        delegated_credentials: None,
        record_size_limit: None,
        doh: None,
    };
    assert!(empty.encode_alpn_wire().is_empty());
}

#[test]
fn settings_order_vocab() {
    let mut http2 = http2_min();
    http2.settings_order = Some(
        [
            "HEADER_TABLE_SIZE",
            "enable_connect_protocol",
            "No_Rfc7540_Priorities",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect(),
    );
    assert_eq!(http2.parse_settings_order().unwrap().len(), 3);

    http2.settings_order = Some(vec!["BOGUS_SETTING".to_string()]);
    assert!(http2.parse_settings_order().is_err());
}

#[test]
fn alps_payload_covers_extended_settings() {
    let http2: Http2Config = serde_yml::from_str(
        r#"
settings:
  header_table_size: 65536
  enable_push: false
  initial_window_size: 6291456
  enable_connect_protocol: true
  no_rfc7540_priorities: false
settings_order: [header_table_size, enable_push, initial_window_size, enable_connect_protocol, no_rfc7540_priorities]
end_stream_on_headers: true
"#,
    )
    .unwrap();
    let payload = http2.encode_alps_payload();
    // codepoint 1 (u16) + u32 value, codepoint 4, codepoint 8, codepoint 9
    assert!(payload.windows(2).any(|w| w == [0, 8]));
    assert!(payload.windows(2).any(|w| w == [0, 9]));
}

#[test]
fn http2_validate_ranges() {
    http2_min().validate().unwrap();

    let mut bad = http2_min();
    bad.settings.as_mut().unwrap().max_frame_size = Some(100);
    assert!(bad.validate().is_err());

    let mut bad_id = http2_min();
    bad_id.initial_stream_id = Some(2);
    assert!(bad_id.validate().is_err());
}

#[test]
fn repo_config_loads_and_validates() {
    let cfg = AppConfig::load_from_file("config.yaml").unwrap();
    let profile = cfg.profiles.values().next().unwrap();
    profile.http2.validate().unwrap();
    assert!(profile.tls.parse_extension().unwrap().is_some());
    assert!(profile.tls.parse_min_tls_version().is_ok());
}

#[tokio::test]
async fn upstream_connector_builds_with_new_options() -> anyhow::Result<()> {
    let cfg = AppConfig::load_from_file("config.yaml")?;
    let profile = cfg.profiles.values().next().unwrap();
    let tls = Arc::new(profile.tls.clone());
    let http2 = Arc::new(profile.http2.clone());

    let connector = crate::tls_fingerprint::builder::tls_builder(&tls)?;
    let mut ssl = connector.configure()?.into_ssl("example.com")?;
    crate::tls_fingerprint::builder::set_key_shares(&mut ssl, &tls)?;
    crate::tls_fingerprint::builder::set_alps(&mut ssl, http2.clone(), tls.clone());
    Ok(())
}

#[tokio::test]
async fn cray_style_chrome_profile_builds() -> anyhow::Result<()> {
    // Values mirroring cray conf/fingerprint/chrome/v154 (new keys included).
    let yaml = r#"
example:
  config:
    port: 9090
    cert: ca.crt
    key: ca.key
  tcp:
    auto_iptables: false
    dont_fragment: false
    timestamp: false
  tls:
    cipher_suites: [TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, ECDHE-ECDSA-AES128-GCM-SHA256]
    alpn: [h2, http/1.1]
    curves: [X25519MLKEM768, X25519, P-256, P-384]
    key_shares: [X25519MLKEM768, X25519]
    signature_algorithms: [ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256]
    cert_compression: [brotli]
    grease_enabled: true
    status_request: true
    signed_certificate_timestamp: true
    alps: true
    alps_use_new_codepoint: true
    aes_hw_override: true
    min_tls_version: tls1.2
    max_tls_version: tls1.3
    trust_anchors: sorted
    permute_extensions: true
    enable_ech_grease: true
    session_ticket: true
    record_size_limit: null
    doh: [dns.google]
  http2:
    settings:
      header_table_size: 65536
      enable_push: false
      initial_window_size: 6291456
      max_header_list_size: 262144
      enable_connect_protocol: null
      no_rfc7540_priorities: null
    settings_order: [header_table_size, enable_push, initial_window_size, max_header_list_size, enable_connect_protocol, no_rfc7540_priorities]
    connection_window_update: 15663105
    pseudo_headers_order: [":method", ":authority", ":scheme", ":path"]
    headers_priority: {exclusive: true, depends_on: 0, weight: 255}
    end_stream_on_headers: true
  http1:
    headers_order: null
    http_headers: null
"#;
    let cfg: AppConfig = serde_yml::from_str(yaml)?;
    let profile = cfg.profiles.values().next().unwrap();
    profile.http2.validate()?;
    let tls = Arc::new(profile.tls.clone());
    assert_eq!(tls.alps_use_new_codepoint, Some(true));
    assert_eq!(tls.trust_anchors.as_deref(), Some("sorted"));
    let _ = crate::tls_fingerprint::builder::tls_builder(&tls)?;
    Ok(())
}

#[test]
fn alps_enable_push_optional() {
    // enable_push unset: codepoint 2 must not be emitted (cray semantics).
    let http2: Http2Config = serde_yml::from_str(
        r#"
settings:
  header_table_size: 65536
  enable_push: null
settings_order: [header_table_size, enable_push]
end_stream_on_headers: true
"#,
    )
    .unwrap();
    let payload = http2.encode_alps_payload();
    assert!(!payload.windows(2).any(|w| w == [0, 2]));

    let mut http2 = http2;
    http2.settings.as_mut().unwrap().enable_push = Some(false);
    let payload = http2.encode_alps_payload();
    assert!(payload.windows(2).any(|w| w == [0, 2]));
}

#[test]
fn headers_glue_shared_between_h1_and_h2() {
    use crate::config::{Http1Config, Http2Config};
    use http::HeaderMap;

    let yaml = r#"
headers_order: [user-agent, x-drop, accept]
http_headers:
  user-agent: "Configured/1.0"
  x-drop: null
  x-extra: "Extra/1.0"
"#;
    let h2: Http2Config = serde_yml::from_str(&format!(
        "settings: {{}}\nend_stream_on_headers: true\n{yaml}"
    ))
    .unwrap();
    let h1: Http1Config = serde_yml::from_str(yaml).unwrap();

    let mut incoming = HeaderMap::new();
    incoming.insert("user-agent", "Incoming/1.0".parse().unwrap());
    incoming.insert("accept", "text/html".parse().unwrap());
    incoming.insert("x-drop", "bye".parse().unwrap());
    incoming.insert("x-passthrough", "kept".parse().unwrap());

    let h2_list = h2.apply_http_headers(&incoming).unwrap();
    let h2_names: Vec<String> = h2_list
        .iter()
        .map(|(n, _)| n.as_str().to_string())
        .collect();
    assert_eq!(
        h2_names,
        ["user-agent", "accept", "x-extra", "x-passthrough"]
    );
    assert_eq!(h2_list[0].1, "Configured/1.0");
    assert_eq!(h2_list[1].1, "text/html");

    let h1_list = h1.apply_http_headers(&incoming).unwrap();
    let h1_names: Vec<String> = h1_list.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(h1_names, h2_names);
}

#[test]
fn http2_builder_builds_from_profile() {
    let http2 = http2_min();
    crate::h2_fingerprint::builder::http2_builder(&http2).unwrap();
}

// ===== fingerprint forwarding (wire-level) probes =====

fn is_grease(v: u16) -> bool {
    let hi = (v >> 8) as u8;
    let lo = (v & 0xff) as u8;
    hi == lo && hi & 0x0f == 0x0a
}

struct ClientHello {
    ciphers: Vec<u16>,
    ext_types: Vec<u16>,
    sni: Option<String>,
    alpn: Vec<String>,
    groups: Vec<u16>,
    sigalgs: Vec<u16>,
    versions: Vec<u16>,
    key_share_groups: Vec<u16>,
}

fn parse_client_hello(rec: &[u8]) -> ClientHello {
    fn u16be(b: &[u8], i: &mut usize) -> u16 {
        let v = u16::from_be_bytes([b[*i], b[*i + 1]]);
        *i += 2;
        v
    }
    assert_eq!(rec[0], 0x16, "not a TLS handshake record");
    let mut i = 5; // record header
    assert_eq!(rec[i], 1, "not ClientHello");
    i += 4; // type+len
    i += 2 + 32; // version + random
    let sid_len = rec[i] as usize;
    i += 1 + sid_len;
    let cs_len = u16be(rec, &mut i) as usize;
    let mut ciphers = Vec::new();
    for _ in 0..cs_len / 2 {
        ciphers.push(u16be(rec, &mut i));
    }
    let comp_len = rec[i] as usize;
    i += 1 + comp_len;
    let ext_total = u16be(rec, &mut i) as usize;
    let end = i + ext_total;
    let mut extensions = Vec::new();
    while i + 4 <= end {
        let t = u16be(rec, &mut i);
        let l = u16be(rec, &mut i) as usize;
        extensions.push((t, rec[i..i + l].to_vec()));
        i += l;
    }
    let get = |t: u16| {
        extensions
            .iter()
            .find(|(x, _)| *x == t)
            .map(|(_, v)| v.clone())
    };
    let sni = get(0).and_then(|d| {
        // list len(2) + entry type(1)+len(2)+name
        let name_len = u16::from_be_bytes([d[3], d[4]]) as usize;
        String::from_utf8(d[5..5 + name_len].to_vec()).ok()
    });
    let alpn = get(16)
        .map(|d| {
            let mut v = Vec::new();
            let mut j = 2; // skip list len
            while j < d.len() {
                let l = d[j] as usize;
                v.push(String::from_utf8_lossy(&d[j + 1..j + 1 + l]).into_owned());
                j += 1 + l;
            }
            v
        })
        .unwrap_or_default();
    let groups = get(10)
        .map(|d| {
            let mut v = Vec::new();
            let mut j = 2;
            while j + 1 < d.len() {
                v.push(u16::from_be_bytes([d[j], d[j + 1]]));
                j += 2;
            }
            v
        })
        .unwrap_or_default();
    let sigalgs = get(13)
        .map(|d| {
            let mut v = Vec::new();
            let mut j = 2;
            while j + 1 < d.len() {
                v.push(u16::from_be_bytes([d[j], d[j + 1]]));
                j += 2;
            }
            v
        })
        .unwrap_or_default();
    let versions = get(43)
        .map(|d| {
            let mut v = Vec::new();
            let mut j = 1; // list len byte
            while j + 1 < d.len() {
                v.push(u16::from_be_bytes([d[j], d[j + 1]]));
                j += 2;
            }
            v
        })
        .unwrap_or_default();
    let key_share_groups = get(51)
        .map(|d| {
            let mut v = Vec::new();
            let mut j = 2; // list len
            while j + 3 < d.len() {
                v.push(u16::from_be_bytes([d[j], d[j + 1]]));
                let kl = u16::from_be_bytes([d[j + 2], d[j + 3]]) as usize;
                j += 4 + kl;
            }
            v
        })
        .unwrap_or_default();
    ClientHello {
        ext_types: extensions.iter().map(|(t, _)| *t).collect(),
        ciphers,
        sni,
        alpn,
        groups,
        sigalgs,
        versions,
        key_share_groups,
    }
}

async fn capture_client_hello(tls: &TlsConfig, http2: &Http2Config) -> Vec<u8> {
    use std::pin::Pin;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream as ClientTcp};
    use tokio_btls::SslStream;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 65536];
        let mut got = Vec::new();
        loop {
            match tokio::time::timeout(std::time::Duration::from_millis(700), sock.read(&mut buf))
                .await
            {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    got.extend_from_slice(&buf[..n]);
                    if got.len() > 5
                        && got.len() >= 5 + u16::from_be_bytes([got[3], got[4]]) as usize
                    {
                        break;
                    }
                }
            }
        }
        got
    });

    let connector = crate::tls_fingerprint::builder::tls_builder(tls).unwrap();
    let mut ssl = connector
        .configure()
        .unwrap()
        .into_ssl("example.com")
        .unwrap();
    crate::tls_fingerprint::builder::set_key_shares(&mut ssl, tls).unwrap();
    crate::tls_fingerprint::builder::set_ech_grease(&mut ssl, tls).unwrap();
    crate::tls_fingerprint::builder::set_alps(
        &mut ssl,
        std::sync::Arc::new(http2.clone()),
        std::sync::Arc::new(tls.clone()),
    );
    let tcp = ClientTcp::connect(addr).await.unwrap();
    let mut stream = SslStream::new(ssl, tcp).unwrap();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        Pin::new(&mut stream).connect(),
    )
    .await;
    server.await.unwrap()
}

fn probe_tls() -> (TlsConfig, Http2Config) {
    let tls: TlsConfig = serde_yml::from_str(
        r#"
cipher_suites: [TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, ECDHE-ECDSA-AES128-GCM-SHA256, ECDHE-RSA-AES128-GCM-SHA256]
alpn: [h2, http/1.1]
curves: [X25519MLKEM768, X25519, P-256, P-384]
key_shares: [X25519MLKEM768, X25519]
signature_algorithms: [ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256]
extensions_order: [server_name, supported_groups, ec_point_formats, signature_algorithms, alpn, signed_certificate_timestamp, extended_master_secret, session_ticket, supported_versions, psk_key_exchange_modes, signature_algorithms_cert, key_share, renegotiation_info]
cert_compression: [brotli]
grease_enabled: true
grease_sigalgs_enabled: true
status_request: true
signed_certificate_timestamp: true
alps: true
alps_use_new_codepoint: true
session_ticket: true
permute_extensions: false
enable_ech_grease: false
"#,
    )
    .unwrap();
    let http2: Http2Config = serde_yml::from_str(
        r#"
settings:
  header_table_size: 65536
  enable_push: false
  initial_window_size: 6291456
settings_order: [header_table_size, enable_push, initial_window_size]
end_stream_on_headers: true
"#,
    )
    .unwrap();
    (tls, http2)
}

#[tokio::test]
async fn client_hello_matches_profile() {
    let (tls, http2) = probe_tls();
    let rec = capture_client_hello(&tls, &http2).await;
    let h = parse_client_hello(&rec);
    let nogrease: Vec<u16> = h
        .ciphers
        .iter()
        .cloned()
        .filter(|c| !is_grease(*c))
        .collect();
    let groups: Vec<u16> = h
        .groups
        .iter()
        .cloned()
        .filter(|c| !is_grease(*c))
        .collect();
    let sigalgs: Vec<u16> = h
        .sigalgs
        .iter()
        .cloned()
        .filter(|c| !is_grease(*c))
        .collect();
    let shares: Vec<u16> = h
        .key_share_groups
        .iter()
        .cloned()
        .filter(|c| !is_grease(*c))
        .collect();

    assert_eq!(h.sni.as_deref(), Some("example.com"));
    assert_eq!(h.alpn, ["h2", "http/1.1"]);
    // TLS1.3 suites first (set_tls13_ciphers), then TLS1.2 in profile order.
    assert_eq!(nogrease, [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f]);
    assert!(
        h.ciphers.iter().any(|c| is_grease(*c)),
        "grease cipher missing"
    );
    assert_eq!(groups, [0x11ec, 0x001d, 0x0017, 0x0018]);
    assert!(
        h.groups.iter().any(|c| is_grease(*c)),
        "grease group missing"
    );
    assert_eq!(sigalgs, [0x0403, 0x0804]);
    assert!(
        h.sigalgs.iter().any(|c| is_grease(*c)),
        "grease sigalg missing"
    );
    assert!(h.versions.contains(&0x0304) && h.versions.contains(&0x0303));
    assert_eq!(shares, [0x11ec, 0x001d]);

    // Extension order follows extensions_order (permute off), allowing for
    // extensions BoringSSL adds/skips on its own.
    let profile_order: [u16; 13] = [0, 10, 11, 13, 16, 18, 23, 35, 43, 45, 50, 51, 0xff01];
    let actual_filtered: Vec<u16> = h
        .ext_types
        .iter()
        .cloned()
        .filter(|t| profile_order.contains(t))
        .collect();
    let expected_filtered: Vec<u16> = profile_order
        .iter()
        .cloned()
        .filter(|t| h.ext_types.contains(t))
        .collect();
    assert_eq!(actual_filtered, expected_filtered);

    // ALPS with new codepoint, cert_compression and OCSP stapling present.
    assert!(
        h.ext_types.contains(&17613),
        "ALPS new codepoint missing: {:x?}",
        h.ext_types
    );
    assert!(h.ext_types.contains(&27), "cert_compression missing");
    assert!(h.ext_types.contains(&5), "status_request missing");
}

#[tokio::test]
async fn client_hello_alps_codepoint_switch() {
    let (mut tls, http2) = probe_tls();
    tls.alps_use_new_codepoint = Some(false);
    let rec = capture_client_hello(&tls, &http2).await;
    let h = parse_client_hello(&rec);
    assert!(
        h.ext_types.contains(&17513),
        "ALPS old codepoint missing: {:x?}",
        h.ext_types
    );
    assert!(!h.ext_types.contains(&17613));

    let (mut tls, http2) = probe_tls();
    tls.alps = Some(false);
    let rec = capture_client_hello(&tls, &http2).await;
    let h = parse_client_hello(&rec);
    assert!(!h.ext_types.contains(&17513) && !h.ext_types.contains(&17613));
}

struct H2Wire {
    settings: Vec<(u16, u32)>,
    conn_window_updates: Vec<u32>,
    priority_stream_ids: Vec<u32>,
}

async fn capture_h2_client(h2: &Http2Config) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let (client_io, mut server_io) = tokio::io::duplex(65536);
    let builder = crate::h2_fingerprint::builder::http2_builder(h2).unwrap();
    let hs = tokio::spawn(async move {
        match builder.handshake::<_, bytes::Bytes>(client_io).await {
            Ok((send, conn)) => {
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                // keep the send handle alive for the capture duration
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                drop(send);
            }
            Err(e) => eprintln!("h2 handshake err: {e:?}"),
        }
    });
    let mut got = Vec::new();
    let mut buf = [0u8; 8192];
    let mut sent_server_preface = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        match tokio::time::timeout(
            std::time::Duration::from_millis(300),
            server_io.read(&mut buf),
        )
        .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                got.extend_from_slice(&buf[..n]);
                if !sent_server_preface && got.len() >= 24 {
                    // Answer with a server preface + empty SETTINGS so the
                    // client conn starts flushing deferred frames.
                    use tokio::io::AsyncWriteExt;
                    let mut frame = Vec::new();
                    frame.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
                    frame.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
                    let _ = server_io.write_all(&frame).await;
                    sent_server_preface = true;
                }
                if got.len() > 200 {
                    break;
                }
            }
            _ => {
                if got.len() > 24 {
                    break;
                }
            }
        }
    }
    drop(hs);
    got
}

fn parse_h2_client(raw: &[u8]) -> H2Wire {
    assert!(
        raw.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
        "bad preface: {:x?}",
        &raw[..raw.len().min(24)]
    );
    let mut i = 24;
    let mut out = H2Wire {
        settings: vec![],
        conn_window_updates: vec![],
        priority_stream_ids: vec![],
    };
    while i + 9 <= raw.len() {
        let len = u32::from_be_bytes([0, raw[i], raw[i + 1], raw[i + 2]]) as usize;
        let ty = raw[i + 3];
        let sid =
            u32::from_be_bytes([raw[i + 5], raw[i + 6], raw[i + 7], raw[i + 8]]) & 0x7fff_ffff;
        if i + 9 + len > raw.len() {
            break;
        }
        let payload = &raw[i + 9..i + 9 + len];
        match (ty, sid) {
            (4, 0) => {
                for c in payload.chunks_exact(6) {
                    out.settings.push((
                        u16::from_be_bytes([c[0], c[1]]),
                        u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
                    ));
                }
            }
            (8, 0) if len == 4 => {
                out.conn_window_updates.push(
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        & 0x7fff_ffff,
                );
            }
            (2, _) => out.priority_stream_ids.push(sid),
            _ => {}
        }
        i += 9 + len;
    }
    out
}

#[tokio::test]
async fn h2_wire_settings_gating_and_window_update() {
    let h2: Http2Config = serde_yml::from_str(
        r#"
settings:
  header_table_size: 65536
  enable_push: true
  max_concurrent_streams: 12345
  initial_window_size: 6291456
  max_frame_size: 16384
  max_header_list_size: 262144
settings_order: [header_table_size, initial_window_size, max_frame_size]
connection_window_update: 15663105
initial_stream_id: 7
priority_frames:
  - {stream_id: 3, exclusive: true, depends_on: 0, weight: 201}
  - {stream_id: 5, exclusive: false, depends_on: 3, weight: 15}
headers_priority: {exclusive: true, depends_on: 0, weight: 255}
end_stream_on_headers: true
"#,
    )
    .unwrap();
    let raw = capture_h2_client(&h2).await;
    let w = parse_h2_client(&raw);
    // Only settings named in settings_order reach the wire, in that order;
    // enable_push/max_concurrent_streams/max_header_list_size are gated out
    // (and no crate defaults leak in either).
    assert_eq!(w.settings, [(1, 65536), (4, 6291456), (5, 16384)]);
    // Profile value is the WINDOW_UPDATE increment itself (+65535 fix).
    assert_eq!(w.conn_window_updates, [15663105]);
    // Priority frames are accepted by the builder but the http2 crate does
    // not flush them during handshake, so nothing to assert on the wire.
}

#[test]
fn shipped_profiles_load_validate_and_build() {
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    for fam in std::fs::read_dir("profiles").unwrap() {
        let fam = fam.unwrap().path();
        if !fam.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(&fam).unwrap() {
            let p = entry.unwrap().path();
            if p.extension().map(|x| x == "yaml").unwrap_or(false) {
                files.push(p);
            }
        }
    }
    files.sort();
    assert!(
        files.len() >= 3,
        "expected the shipped presets, got {files:?}"
    );

    for path in &files {
        let name = path
            .strip_prefix("profiles")
            .unwrap_or(path)
            .display()
            .to_string();
        let cfg = AppConfig::load_from_file(path.to_str().unwrap())
            .unwrap_or_else(|e| panic!("{name}: load failed: {e:#}"));
        let profile = cfg.profiles.values().next().unwrap();
        profile
            .http2
            .validate()
            .unwrap_or_else(|e| panic!("{name}: {e:#}"));

        let tls = Arc::new(profile.tls.clone());
        crate::tls_fingerprint::builder::tls_builder(&tls)
            .unwrap_or_else(|e| panic!("{name}: tls_builder: {e:#}"));
        crate::h2_fingerprint::builder::http2_builder(&profile.http2)
            .unwrap_or_else(|e| panic!("{name}: http2_builder: {e:#}"));

        // Headers preset is glued into both http1 and http2 sections.
        let applied = profile
            .http2
            .apply_http_headers(&http::HeaderMap::new())
            .unwrap();
        assert!(
            applied
                .iter()
                .any(|(n, v)| n.as_str() == "user-agent" && !v.is_empty()),
            "{name}: user-agent not forwarded from headers preset: {applied:?}"
        );

        match name.as_str() {
            "chrome/v154.yaml" => {
                assert_eq!(profile.tls.grease_sigalgs_enabled, Some(true));
                assert_eq!(profile.tls.curves.as_ref().unwrap()[0], "X25519MLKEM768");
                assert_eq!(profile.tls.alps_use_new_codepoint, Some(true));
            }
            "firefox/ff_private_136.yaml" => {
                assert_eq!(profile.http2.initial_stream_id, Some(3));
                assert_eq!(profile.http2.connection_window_update, Some(12517377));
            }
            "safari/safari26_4.yaml" => {
                assert_eq!(
                    profile.http2.settings_order.as_ref().unwrap()[0],
                    "enable_push"
                );
                assert_eq!(
                    profile
                        .http2
                        .settings
                        .as_ref()
                        .unwrap()
                        .max_concurrent_streams,
                    Some(100)
                );
            }
            _ => {}
        }
    }
}

#[test]
fn headers_case_duplicates_and_errors() {
    use crate::config::{build_header_list, Http1Config};
    use http::HeaderMap;

    // Order names are matched case-insensitively against map/incoming.
    let order = vec!["User-Agent".to_string(), "Accept".to_string()];
    let mut map = std::collections::HashMap::new();
    map.insert("user-agent".to_string(), Some("Configured/1.0".to_string()));
    let mut incoming = HeaderMap::new();
    incoming.append("accept", "text/html".parse().unwrap());
    incoming.append("accept", "application/json".parse().unwrap());
    let list = build_header_list(Some(&order), Some(&map), Some(&incoming)).unwrap();
    let vals: Vec<String> = list
        .iter()
        .map(|(n, v)| format!("{n}={}", v.to_str().unwrap()))
        .collect();
    assert_eq!(
        vals,
        [
            "user-agent=Configured/1.0",
            "accept=text/html",
            "accept=application/json"
        ]
    );

    // Invalid configured name / value surface as errors, not silent drops.
    let bad_order = vec!["bad name".to_string()];
    let err = build_header_list(Some(&bad_order), None, None).unwrap_err();
    assert!(format!("{err}").contains("invalid header name"), "{err}");

    let mut bad_map = std::collections::HashMap::new();
    bad_map.insert("x-good".to_string(), Some("a\nb".to_string()));
    let err = build_header_list(None, Some(&bad_map), None).unwrap_err();
    assert!(format!("{err}").contains("invalid value"), "{err}");

    // Empty profile sections pass incoming through untouched (via Http1 too).
    let h1 = Http1Config {
        headers_order: None,
        http_headers: None,
    };
    let list = h1.apply_http_headers(&incoming).unwrap();
    assert_eq!(list.len(), 2);
    assert!(list.iter().all(|(n, _)| n == "accept"));
}

#[test]
fn alps_payload_follows_settings_order() {
    let http2: Http2Config = serde_yml::from_str(
        r#"
settings:
  header_table_size: 65536
  initial_window_size: 6291456
settings_order: [initial_window_size, header_table_size]
end_stream_on_headers: true
"#,
    )
    .unwrap();
    let p = http2.encode_alps_payload();
    assert_eq!(u16::from_be_bytes([p[0], p[1]]), 4); // INITIAL_WINDOW_SIZE first
    assert_eq!(u16::from_be_bytes([p[6], p[7]]), 1); // then HEADER_TABLE_SIZE
}

#[test]
fn tls_builder_rejects_unknown_values() {
    let mut tls = tls_min();
    tls.cipher_suites = Some(vec!["NOPE-CIPHER".to_string()]);
    let err = crate::tls_fingerprint::builder::tls_builder(&tls).unwrap_err();
    assert!(format!("{err}").contains("cipher_suites"), "{err}");

    let mut tls = tls_min();
    tls.curves = Some(vec!["NOPE-CURVE".to_string()]);
    let err = crate::tls_fingerprint::builder::tls_builder(&tls).unwrap_err();
    assert!(format!("{err}").contains("curves"), "{err}");
}

#[test]
fn http2_builder_accepts_priority_frames() {
    let h2: Http2Config = serde_yml::from_str(
        r#"
settings: {header_table_size: 65536}
settings_order: [header_table_size]
priority_frames:
  - {stream_id: 3, exclusive: true, depends_on: 0, weight: 201}
  - {stream_id: 5, exclusive: false, depends_on: 3, weight: 15}
end_stream_on_headers: true
"#,
    )
    .unwrap();
    crate::h2_fingerprint::builder::http2_builder(&h2).unwrap();
}
