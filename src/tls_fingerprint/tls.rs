use crate::tls_fingerprint::builder::set_alpn_select_callback;
use crate::tls_fingerprint::cert::MitmCa;
use crate::tls_fingerprint::helpers::set_select_certificate_callback;
use anyhow::Result;

use btls::ssl::{Ssl, SslAcceptor, SslMethod};
use std::pin::Pin;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::time::Duration;
use tokio_btls::SslStream;

pub fn create_ssl_acceptor(ca: Arc<MitmCa>, alpn: &Option<Vec<u8>>) -> Result<SslAcceptor> {
    let mut builder = SslAcceptor::mozilla_intermediate(SslMethod::tls())?;

    if let Some(alpn) = alpn {
        set_alpn_select_callback(&mut builder, alpn.clone());
    } else {
        set_alpn_select_callback(&mut builder, b"\x08http/1.1".to_vec());
    }
    set_select_certificate_callback(ca, &mut builder);
    Ok(builder.build())
}

pub async fn handle_tls(client: TcpStream, acceptor: SslAcceptor) -> Result<SslStream<TcpStream>> {
    let ssl = Ssl::new(acceptor.context())?;
    let mut tls_stream = SslStream::new(ssl, client)?;

    if let Err(e) =
        tokio::time::timeout(Duration::from_secs(5), Pin::new(&mut tls_stream).accept()).await?
    {
        crate::log_tag!(error, "TLS", "Handshake failed: {}", e);
        return Err(e.into());
    }

    Ok(tls_stream)
}
