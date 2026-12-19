//! Upstream TLS connector builder, ported from cray
//! (`layers/src/fingerprint/tls/builder.rs`). cray loads the profile from a
//! TOML file by path; here the config is already parsed from YAML, so the
//! builder takes `&TlsConfig` directly.

use crate::config::{Http2Config, TlsConfig};
use crate::tls_fingerprint::compression::{BrotliCompressor, ZlibCompressor, ZstdCompressor};
use anyhow::Result;
use btls::error::ErrorStack;
use btls::ssl::{
    AlpnError, Ssl, SslConnector, SslContext, SslContextBuilder, SslMethod, SslOptions, Tls13Cipher,
};
use btls_sys::SSL_add_application_settings;
use foreign_types_shared::ForeignType;
use rand::Rng;
use std::sync::Arc;

pub fn tls_builder(tls: &TlsConfig) -> Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    let mut store_builder = btls::x509::store::X509StoreBuilder::new()?;

    for cert_der in chromium_roots::TLS_SERVER_ROOT_CERTS {
        if let Ok(cert) = btls::x509::X509::from_der(cert_der) {
            store_builder.add_cert(cert)?;
        }
    }

    let store = store_builder.build();
    builder.set_cert_store(store);

    set_cipher_suites(&mut builder, tls)?;
    set_tls_versions(&mut builder, tls)?;
    set_alpn_protos(&mut builder, tls.encode_alpn_wire())?;
    set_curves_list(&mut builder, tls)?;
    set_sigalgs_list(&mut builder, tls)?;
    set_record_size_limit(&mut builder, tls);
    set_cert_compression(&mut builder, tls)?;
    set_grease(&mut builder, tls);
    set_grease_sigalgs(&mut builder, tls);
    set_aes_hw_override(&mut builder, tls);
    set_permute_extensions(&mut builder, tls);
    set_status_request(&mut builder, tls);
    set_signed_certificate_timestamp(&mut builder, tls);
    set_session_ticket(&mut builder, tls);
    set_psk_dhe_ke(&mut builder, tls);
    set_delegated_credentials(&mut builder, tls)?;
    set_extensions_order(&mut builder, tls)?;
    set_trust_anchors(&mut builder, tls)?;
    // key_shares is only settable per-connection in btls (Ssl, not
    // SslContextBuilder); validate the profile here and apply per-Ssl in
    // set_key_shares next to set_alps.
    tls.parse_key_shares()?;

    let connector = builder.build();

    Ok(connector)
}

pub fn set_alpn_select_callback(builder: &mut SslContextBuilder, alpn_bytes: Vec<u8>) {
    builder.set_alpn_select_callback(move |_ssl, client_protos| {
        let mut client_cursor = client_protos;

        while !client_cursor.is_empty() {
            let len = client_cursor[0] as usize;
            if client_cursor.len() < 1 + len {
                break;
            }
            let client_proto = &client_cursor[1..1 + len];

            let mut server_cursor = &alpn_bytes[..];
            while !server_cursor.is_empty() {
                let s_len = server_cursor[0] as usize;
                let server_proto = &server_cursor[1..1 + s_len];

                if client_proto == server_proto {
                    return Ok(client_proto);
                }
                server_cursor = &server_cursor[1 + s_len..];
            }

            client_cursor = &client_cursor[1 + len..];
        }

        Err(AlpnError::NOACK)
    });
}

fn probe(
    what: &str,
    items: Option<&[String]>,
    mut f: impl FnMut(&mut SslContextBuilder, &str) -> Result<(), ErrorStack>,
) -> Result<()> {
    for item in items.unwrap_or_default() {
        let mut scratch = SslContext::builder(SslMethod::tls())?;
        f(&mut scratch, item)
            .map_err(|e| anyhow::anyhow!("[TLS] {what}: invalid value '{item}': {e}"))?;
    }
    Ok(())
}

pub fn set_cipher_suites(builder: &mut SslContextBuilder, tls: &TlsConfig) -> Result<()> {
    const TLS13: [(&str, Tls13Cipher); 3] = [
        ("TLS_AES_128_GCM_SHA256", Tls13Cipher::AES_128_GCM_SHA256),
        ("TLS_AES_256_GCM_SHA384", Tls13Cipher::AES_256_GCM_SHA384),
        (
            "TLS_CHACHA20_POLY1305_SHA256",
            Tls13Cipher::CHACHA20_POLY1305_SHA256,
        ),
    ];
    let all: Vec<String> = tls.cipher_suites.clone().unwrap_or_default();
    let tls12: Vec<String> = all
        .iter()
        .filter(|c| !TLS13.iter().any(|(name, _)| *name == c.as_str()))
        .cloned()
        .collect();
    probe("cipher_suites", Some(&tls12), |b, i| b.set_cipher_list(i))?;

    if !tls12.is_empty() {
        builder.set_cipher_list(&tls12.join(":")).map_err(|e| {
            anyhow::anyhow!("[TLS] cipher_suites: no usable cipher in the list: {e}")
        })?;
    }

    let tls13: Vec<Tls13Cipher> = all
        .iter()
        .filter_map(|c| {
            TLS13
                .iter()
                .find(|(name, _)| *name == c.as_str())
                .map(|(_, v)| *v)
        })
        .collect();
    if !tls13.is_empty() {
        builder.set_tls13_ciphers(&tls13).map_err(|e| {
            anyhow::anyhow!("[TLS] cipher_suites: failed to set TLS 1.3 ciphers: {e}")
        })?;
    }

    Ok(())
}

pub fn set_alpn_protos(builder: &mut SslContextBuilder, alpn_bytes: Vec<u8>) -> Result<()> {
    builder
        .set_alpn_protos(&alpn_bytes)
        .map_err(|e| anyhow::anyhow!("[TLS] Failed to set ALPN: {e}"))?;
    Ok(())
}

pub fn set_curves_list(builder: &mut SslContextBuilder, tls: &TlsConfig) -> Result<()> {
    probe("curves", tls.curves.as_deref(), |b, i| b.set_curves_list(i))?;
    let curve_list = tls.curves.as_ref().map(|v| v.join(":")).unwrap_or_default();
    builder
        .set_curves_list(&curve_list)
        .map_err(|e| anyhow::anyhow!("[TLS] Failed to set curves: {e}"))?;
    Ok(())
}

pub fn set_key_shares(ssl: &mut Ssl, tls: &TlsConfig) -> Result<()> {
    if let Some(shares) = tls.parse_key_shares()? {
        ssl.set_client_key_shares(&shares)
            .map_err(|e| anyhow::anyhow!("[TLS] Failed to set key shares: {e}"))?;
    }
    Ok(())
}

pub fn set_ech_grease(ssl: &mut Ssl, tls: &TlsConfig) -> Result<()> {
    if let Some(ech) = tls.enable_ech_grease {
        ssl.set_enable_ech_grease(ech);
    }
    Ok(())
}

pub fn set_tls_versions(builder: &mut SslContextBuilder, tls: &TlsConfig) -> Result<()> {
    if let Some(v) = tls.parse_min_tls_version()? {
        builder
            .set_min_proto_version(Some(v))
            .map_err(|e| anyhow::anyhow!("[TLS] Failed to set min TLS version: {e}"))?;
    }
    if let Some(v) = tls.parse_max_tls_version()? {
        builder
            .set_max_proto_version(Some(v))
            .map_err(|e| anyhow::anyhow!("[TLS] Failed to set max TLS version: {e}"))?;
    }
    Ok(())
}

pub fn set_grease_sigalgs(builder: &mut SslContextBuilder, tls: &TlsConfig) {
    if let Some(v) = tls.grease_sigalgs_enabled {
        builder.set_grease_sigalgs_enabled(v);
    }
}

pub fn set_aes_hw_override(_builder: &mut SslContextBuilder, _tls: &TlsConfig) {
    // Newer BoringSSL (btls git) removed SSL_CTX_set_aes_hw_override; the
    // profile field is retained for config compatibility but has no effect.
}

pub fn set_trust_anchors(builder: &mut SslContextBuilder, tls: &TlsConfig) -> Result<()> {
    let Some(mode) = &tls.trust_anchors else {
        return Ok(());
    };

    let mut ids: Vec<&'static [u8]> = chromium_roots::trust_anchor_ids().to_vec();
    match mode.to_ascii_lowercase().as_str() {
        "sorted" => ids.sort_unstable(),
        "shuffled" => {
            let mut rng = rand::rng();
            for i in (1..ids.len()).rev() {
                ids.swap(i, rng.random_range(0..=i));
            }
        }
        other => {
            anyhow::bail!("[TLS] invalid trust_anchors: '{other}' (expected sorted or shuffled)")
        }
    }

    let mut encoded = Vec::new();
    for id in &ids {
        if id.is_empty() || id.len() > 255 {
            anyhow::bail!("[TLS] trust anchor id has invalid length {}", id.len());
        }
        encoded.push(id.len() as u8);
        encoded.extend_from_slice(id);
    }

    let res = unsafe {
        btls_sys::SSL_CTX_set1_requested_trust_anchors(
            builder.as_ptr(),
            encoded.as_ptr(),
            encoded.len(),
        )
    };
    if res != 1 {
        anyhow::bail!("[TLS] SSL_CTX_set1_requested_trust_anchors failed");
    }
    Ok(())
}

pub fn set_sigalgs_list(builder: &mut SslContextBuilder, tls: &TlsConfig) -> Result<()> {
    probe(
        "signature_algorithms",
        tls.signature_algorithms.as_deref(),
        |b, i| b.set_sigalgs_list(i),
    )?;
    let sigalgs = tls
        .signature_algorithms
        .as_ref()
        .map(|v| v.join(":"))
        .unwrap_or_default();
    builder
        .set_sigalgs_list(&sigalgs)
        .map_err(|e| anyhow::anyhow!("[TLS] Failed to set signature algorithms: {e}"))?;
    Ok(())
}

pub fn set_extensions_order(builder: &mut SslContextBuilder, tls: &TlsConfig) -> Result<()> {
    if let Some(ext) = tls.parse_extension()? {
        builder
            .set_extension_permutation(&ext)
            .map_err(|e| anyhow::anyhow!("[TLS] Failed to set extension order: {e}"))?;
    }

    Ok(())
}

pub fn set_record_size_limit(builder: &mut SslContextBuilder, tls: &TlsConfig) {
    if let Some(limit) = tls.record_size_limit {
        builder.set_record_size_limit(limit);
    }
}

pub fn set_cert_compression(builder: &mut SslContextBuilder, tls: &TlsConfig) -> Result<()> {
    for algo in tls.cert_compression.as_deref().unwrap_or(&[]) {
        match algo.as_str() {
            "brotli" => builder
                .add_certificate_compression_algorithm(BrotliCompressor)
                .map_err(|e| anyhow::anyhow!("[TLS] Failed to add brotli compression: {e}"))?,
            "zlib" => builder
                .add_certificate_compression_algorithm(ZlibCompressor)
                .map_err(|e| anyhow::anyhow!("[TLS] Failed to add zlib compression: {e}"))?,
            "zstd" => builder
                .add_certificate_compression_algorithm(ZstdCompressor)
                .map_err(|e| anyhow::anyhow!("[TLS] Failed to add zstd compression: {e}"))?,
            other => {
                return Err(anyhow::anyhow!(
                    "[TLS] Unknown cert compression algorithm: {other}"
                ));
            }
        }
    }
    Ok(())
}

pub fn set_grease(builder: &mut SslContextBuilder, tls: &TlsConfig) {
    if let Some(grease) = &tls.grease_enabled {
        builder.set_grease_enabled(*grease);
    } else {
        builder.set_grease_enabled(false);
    }
}

pub fn set_permute_extensions(builder: &mut SslContextBuilder, tls: &TlsConfig) {
    if let Some(permute) = &tls.permute_extensions {
        builder.set_permute_extensions(*permute);
    } else {
        builder.set_permute_extensions(false);
    }
}

pub fn set_status_request(builder: &mut SslContextBuilder, tls: &TlsConfig) {
    if let Some(sts) = &tls.status_request {
        if *sts {
            builder.enable_ocsp_stapling();
        }
    }
}

pub fn set_signed_certificate_timestamp(builder: &mut SslContextBuilder, tls: &TlsConfig) {
    if let Some(sct) = &tls.signed_certificate_timestamp {
        if *sct {
            builder.enable_signed_cert_timestamps();
        }
    }
}

pub fn set_psk_dhe_ke(builder: &mut SslContextBuilder, tls: &TlsConfig) {
    if tls.psk_dhe_ke == Some(false) {
        builder.set_options(SslOptions::NO_PSK_DHE_KE);
    }
}

pub fn set_session_ticket(builder: &mut SslContextBuilder, tls: &TlsConfig) {
    if let Some(ticket) = &tls.session_ticket {
        if *ticket {
            builder.clear_options(SslOptions::NO_TICKET);
        } else {
            builder.set_options(SslOptions::NO_TICKET);
        }
    }
}

pub fn set_alps(ssl: &mut Ssl, http2: Arc<Http2Config>, tls: Arc<TlsConfig>) {
    if tls.alps == Some(true) {
        ssl.set_alps_use_new_codepoint(tls.alps_use_new_codepoint.unwrap_or(false));

        let alps_payload = http2.encode_alps_payload();
        let proto = b"h2";

        unsafe {
            let res = SSL_add_application_settings(
                ssl.as_ptr() as *mut _,
                proto.as_ptr(),
                proto.len(),
                alps_payload.as_ptr(),
                alps_payload.len(),
            );

            if res != 1 {
                crate::log_tag!(warn, "TLS", "Failed to set ALPS settings payload");
            }
        }
    }
}

pub fn set_delegated_credentials(builder: &mut SslContextBuilder, tls: &TlsConfig) -> Result<()> {
    probe(
        "delegated_credentials",
        tls.delegated_credentials.as_deref(),
        |b, i| b.set_delegated_credentials(i),
    )?;
    if let Some(algs) = &tls.delegated_credentials {
        let list = algs.join(":");
        builder
            .set_delegated_credentials(&list)
            .map_err(|e| anyhow::anyhow!("[TLS] Failed to set delegated credentials: {e}"))?;
    }
    Ok(())
}
