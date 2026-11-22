use crate::config::*;
use crate::tls_fingerprint::cert::MitmCa;
use crate::tls_fingerprint::compression::{BrotliCompressor, ZlibCompressor, ZstdCompressor};
use anyhow::Result;

use btls::error::ErrorStack;
use btls::ssl::{
    AlpnError, ClientHello, NameType, SelectCertError, Ssl, SslContext, SslContextBuilder,
    SslMethod, SslOptions,
};
use btls_sys::SSL_add_application_settings;
use foreign_types_shared::ForeignType;

use std::sync::Arc;

pub fn set_select_certificate_callback(ca: Arc<MitmCa>, builder: &mut SslContextBuilder) {
    builder.set_select_certificate_callback(move |mut client_hello: ClientHello<'_>| {
        let ssl = client_hello.ssl_mut();
        let domain = match ssl.servername(NameType::HOST_NAME) {
            Some(d) => d,
            None => {
                return Err(SelectCertError::ERROR);
            }
        };

        match ca.get_or_issue_cert(domain) {
            Ok(cert_pair) => {
                let (x509, pkey) = cert_pair.as_ref();
                if ssl.set_certificate(x509).is_err() || ssl.set_private_key(pkey).is_err() {
                    return Err(SelectCertError::ERROR);
                }
                Ok(())
            }
            Err(e) => {
                crate::log_tag!(error, "TLS", "Failed to issue cert for {}: {}", domain, e);
                Err(SelectCertError::ERROR)
            }
        }
    });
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
        scratch.set_preserve_tls13_cipher_list(true);
        f(&mut scratch, item)
            .map_err(|e| anyhow::anyhow!("[TLS] {what}: invalid value '{item}': {e}"))?;
    }
    Ok(())
}

pub fn set_cipher_suites(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) -> Result<()> {
    const TLS13: [&str; 3] = [
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    ];
    let tls12: Vec<String> = tls
        .cipher_suites
        .iter()
        .flatten()
        .filter(|c| !TLS13.contains(&c.as_str()))
        .cloned()
        .collect();
    probe("cipher_suites", Some(&tls12), |b, i| b.set_cipher_list(i))?;
    builder.set_preserve_tls13_cipher_list(true);

    let ciphers = tls
        .cipher_suites
        .as_ref()
        .map(|v| v.join(":"))
        .unwrap_or_default();

    builder
        .set_cipher_list(&ciphers)
        .map_err(|e| anyhow::anyhow!("[TLS] cipher_suites: no usable cipher in the list: {e}"))?;

    Ok(())
}

pub fn set_alpn_protos(builder: &mut SslContextBuilder, alpn_bytes: Vec<u8>) -> Result<()> {
    builder
        .set_alpn_protos(&alpn_bytes)
        .map_err(|e| anyhow::anyhow!("[TLS] Failed to set ALPN: {e}"))?;
    Ok(())
}

pub fn set_curves_list(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) -> Result<()> {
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

pub fn set_tls_versions(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) -> Result<()> {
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

pub fn set_aes_hw_override(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) {
    if let Some(v) = tls.aes_hw_override {
        builder.set_aes_hw_override(v);
    }
}

pub fn set_trust_anchors(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) -> Result<()> {
    let mode = match &tls.trust_anchors {
        Some(m) => m.clone(),
        None => return Ok(()),
    };

    let mut ids: Vec<&'static [u8]> = chromium_roots::trust_anchor_ids().to_vec();
    match mode.to_ascii_lowercase().as_str() {
        "sorted" => ids.sort_unstable(),
        "shuffled" => {
            use rand::seq::SliceRandom;
            ids.shuffle(&mut rand::thread_rng());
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

pub fn set_sigalgs_list(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) -> Result<()> {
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

pub fn set_extensions_order(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) -> Result<()> {
    if let Some(ext) = tls.parse_extension()? {
        builder
            .set_extension_permutation(&ext)
            .map_err(|e| anyhow::anyhow!("[TLS] Failed to set extension order: {e}"))?;
    }

    Ok(())
}

pub fn set_record_size_limit(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) {
    if let Some(limit) = tls.record_size_limit {
        builder.set_record_size_limit(limit);
    }
}

pub fn set_cert_compression(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) -> Result<()> {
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

pub fn set_grease(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) {
    if let Some(grease) = &tls.grease_enabled {
        builder.set_grease_enabled(*grease);
    } else {
        builder.set_grease_enabled(false);
    }
}

pub fn set_permute_extensions(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) {
    if let Some(permute) = &tls.permute_extensions {
        builder.set_permute_extensions(*permute);
    } else {
        builder.set_permute_extensions(false);
    }
}

pub fn set_status_request(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) {
    if tls.status_request == Some(true) {
        builder.enable_ocsp_stapling();
    }
}

pub fn set_signed_certificate_timestamp(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) {
    if tls.signed_certificate_timestamp == Some(true) {
        builder.enable_signed_cert_timestamps();
    }
}

pub fn set_session_ticket(builder: &mut SslContextBuilder, tls: Arc<TlsConfig>) {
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

pub fn set_delegated_credentials(
    builder: &mut SslContextBuilder,
    tls: Arc<TlsConfig>,
) -> Result<()> {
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
