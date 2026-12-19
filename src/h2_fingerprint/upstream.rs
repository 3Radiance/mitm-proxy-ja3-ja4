use crate::h2_fingerprint::h2::ConnectionData;
use crate::proxy;
use crate::tls_fingerprint;
use crate::tls_fingerprint::builder::{set_alps, set_key_shares, tls_builder};
use anyhow::Result;
use tokio::net::TcpStream;
use tokio_btls::SslStream;

use std::pin::Pin;
use tokio::time::Duration;

pub async fn upstream_reconnect(proxydata: ConnectionData) -> Result<SslStream<TcpStream>> {
    let host = match proxydata.packet.get_header("host") {
        Some(h) => h,
        None => {
            return Err(anyhow::anyhow!("Host header not found".to_string(),));
        }
    };

    let remote =
        match proxy::tcp::upstream_connect(host, proxydata.upstream.clone(), proxydata.tcp.clone())
            .await?
        {
            proxy::tcp::ConnectionStatus::Success(stream) => stream,
            proxy::tcp::ConnectionStatus::Failure(reason) => {
                crate::log_tag!(warn, "TCP", "Connection failure: {}", reason);
                return Err(anyhow::anyhow!(reason));
            }
        };

    remote.set_nodelay(true)?;

    let remote_ssl = tls_builder(&proxydata.tls)?;

    let mut ssl = remote_ssl.configure()?.into_ssl(&proxydata.sni)?;

    set_key_shares(&mut ssl, &proxydata.tls)?;
    set_alps(&mut ssl, proxydata.http2.clone(), proxydata.tls.clone());
    tls_fingerprint::ech::set_ech(
        &mut ssl,
        proxydata.tls.clone(),
        proxydata.tcp.clone(),
        proxydata.http2.clone(),
        &*proxydata.sni,
        proxydata.upstream.clone(),
        proxydata.cache.clone(),
    )
    .await?;

    let mut remote = SslStream::new(ssl, remote)?;

    tokio::time::timeout(Duration::from_secs(5), Pin::new(&mut remote).connect()).await??;

    let alpn = remote.ssl().selected_alpn_protocol().map(|p| {
        let mut wire = Vec::with_capacity(1 + p.len());
        wire.push(p.len() as u8);
        wire.extend_from_slice(p);
        wire
    });

    if let Some(selected_alpn) = &*proxydata.selected_alpn {
        if let Some(alpn) = alpn {
            if selected_alpn != &alpn {
                return Err(anyhow::anyhow!(
                    "ALPN mismatch on reconnect: expected {:?}, got {:?}",
                    selected_alpn,
                    alpn
                ));
            }
        }
    }

    Ok(remote)
}
