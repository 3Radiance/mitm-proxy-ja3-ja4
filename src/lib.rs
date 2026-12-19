pub mod config;
pub mod domain;
pub mod h1_fingerprint;
pub mod h2_fingerprint;
pub mod logging;
pub mod proxy;
#[cfg(target_os = "linux")]
pub mod tcp_fingerprint;
#[cfg(test)]
mod tests;
pub mod tls_fingerprint;

use crate::config::{Http1Config, Http2Config, ProfileConfig, TcpConfig, TlsConfig};
use crate::tls_fingerprint::cert::MitmCa;
use crate::tls_fingerprint::ech::EchCache;
use std::sync::Arc;

pub struct ProxyConfig {
    pub port: u16,
    pub router: Arc<crate::proxy::tcp::Router>,
}

#[derive(Clone)]
pub struct Data {
    pub ca: Arc<MitmCa>,
    pub tcp: Arc<TcpConfig>,
    pub tls: Arc<TlsConfig>,
    pub http2: Arc<Http2Config>,
    pub http1: Arc<Http1Config>,
    pub upstream: Arc<Option<String>>,
    pub cache: Arc<EchCache>,
}

impl Data {
    pub fn from_profile(profile: &ProfileConfig, ca: &Arc<MitmCa>, cache: &Arc<EchCache>) -> Self {
        Self {
            ca: Arc::clone(ca),
            tcp: Arc::new(profile.tcp.clone()),
            tls: Arc::new(profile.tls.clone()),
            http2: Arc::new(profile.http2.clone()),
            http1: Arc::new(profile.http1.clone()),
            upstream: Arc::new(profile.config.upstream_proxy.clone()),
            cache: Arc::clone(cache),
        }
    }
}
