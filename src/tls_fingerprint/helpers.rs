//! MITM-side (inbound) TLS callbacks. The outbound fingerprint setters live
//! in `builder.rs`, ported from cray.

use crate::tls_fingerprint::cert::MitmCa;
use btls::ssl::{ClientHello, NameType, SelectCertError, SslContextBuilder};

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
