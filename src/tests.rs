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
        grease_enabled: None,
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

    let connector =
        crate::tls_fingerprint::tls::create_ssl_acceptor_upstream(tls.clone()).await?;
    let mut ssl = connector.configure()?.into_ssl("example.com")?;
    crate::tls_fingerprint::helpers::set_key_shares(&mut ssl, &tls)?;
    crate::tls_fingerprint::helpers::set_alps(&mut ssl, http2.clone(), tls.clone());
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
    let _ = crate::tls_fingerprint::tls::create_ssl_acceptor_upstream(tls).await?;
    Ok(())
}
