use anyhow::Result;
use btls::ssl::{ExtensionType, KeyShare, SslVersion};
use http2::frame::PseudoId;
use http2::frame::SettingId;
use http2::frame::{Priority, StreamDependency};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct AppConfig {
    #[serde(flatten)]
    pub profiles: HashMap<String, ProfileConfig>,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct ProfileConfig {
    pub config: Config,
    pub tcp: TcpConfig,
    pub tls: TlsConfig,
    pub http2: Http2Config,
    pub http1: Http1Config,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct Config {
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub upstream_proxy: Option<String>,
    pub cert: String,
    pub key: String,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct TcpConfig {
    #[serde(default, deserialize_with = "parse_opt_hex_or_int")]
    pub mark: Option<u32>,
    #[serde(default)]
    pub qnum_syn: Option<u16>,
    #[serde(default)]
    pub qnum_tcp: Option<u16>,
    #[serde(default)]
    pub auto_iptables: bool,
    #[serde(default)]
    pub ttl: Option<u8>,
    #[serde(default)]
    pub window_size: Option<u32>,
    #[serde(default)]
    pub mss: Option<u16>,
    #[serde(default)]
    pub window_scale: Option<u8>,
    #[serde(default)]
    pub dont_fragment: bool,
    #[serde(default)]
    pub timestamp: bool,
    pub tcp_options_order: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct TlsConfig {
    pub cipher_suites: Option<Vec<String>>,
    pub alpn: Option<Vec<String>>,
    pub curves: Option<Vec<String>>,
    pub key_shares: Option<Vec<String>>,
    pub signature_algorithms: Option<Vec<String>>,
    pub extensions_order: Option<Vec<String>>,
    pub cert_compression: Option<Vec<String>>,
    pub permute_extensions: Option<bool>,
    pub status_request: Option<bool>,
    pub signed_certificate_timestamp: Option<bool>,
    pub alps: Option<bool>,
    pub alps_use_new_codepoint: Option<bool>,
    pub session_ticket: Option<bool>,
    pub grease_enabled: Option<bool>,
    pub enable_ech: Option<bool>,
    pub enable_ech_grease: Option<bool>,
    pub aes_hw_override: Option<bool>,
    pub min_tls_version: Option<String>,
    pub max_tls_version: Option<String>,
    pub trust_anchors: Option<String>,
    pub delegated_credentials: Option<Vec<String>>,
    pub record_size_limit: Option<u16>,
    pub doh: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct Http2Config {
    pub settings: Option<Settings>,
    pub settings_order: Option<Vec<String>>,
    pub connection_window_update: Option<u32>,
    #[serde(default)]
    pub initial_stream_id: Option<u32>,
    #[serde(default)]
    pub priority_frames: Option<Vec<H2PriorityFrame>>,
    #[serde(default)]
    pub headers_priority: Option<H2HeadersPriority>,
    pub end_stream_on_headers: bool,
    pub pseudo_headers_order: Option<Vec<String>>,
    pub headers_order: Option<Vec<String>>,
    pub http_headers: Option<HashMap<String, Option<String>>>,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct Http1Config {
    pub headers_order: Option<Vec<String>>,
    pub http_headers: Option<HashMap<String, Option<String>>>,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct H2PriorityFrame {
    pub stream_id: u32,
    pub exclusive: bool,
    pub depends_on: u32,
    pub weight: u8,
}

#[derive(Debug, Deserialize, Clone)]
pub struct H2HeadersPriority {
    pub exclusive: bool,
    pub depends_on: u32,
    pub weight: u8,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Settings {
    pub header_table_size: Option<u32>,
    pub enable_push: bool,
    pub max_concurrent_streams: Option<u32>,
    pub initial_window_size: Option<u32>,
    pub max_frame_size: Option<u32>,
    pub max_header_list_size: Option<u32>,
    pub enable_connect_protocol: Option<bool>,
    pub no_rfc7540_priorities: Option<bool>,
}

impl AppConfig {
    pub fn load_from_file(path: &str) -> Result<Self> {
        let content = fs::read_to_string(path)?;
        let config: Self = serde_yml::from_str(&content)?;
        Ok(config)
    }
}

impl TlsConfig {
    pub fn encode_alpn_wire(&self) -> Vec<u8> {
        if let Some(alpn) = &self.alpn {
            let total_len: usize = alpn.iter().map(|p| 1 + p.len()).sum();
            let mut bytes = Vec::with_capacity(total_len);

            for proto in alpn {
                let len = proto.len();
                if len > 0 && len <= 255 {
                    bytes.push(len as u8);
                    bytes.extend_from_slice(proto.as_bytes());
                }
            }
            bytes
        } else {
            Vec::new()
        }
    }

    pub fn parse_extension(&self) -> anyhow::Result<Option<Vec<ExtensionType>>> {
        self.extensions_order
            .as_ref()
            .map(|extensions| {
                extensions
                    .iter()
                    .map(|s| match s.as_str() {
                        "server_name" => Ok(ExtensionType::SERVER_NAME),
                        "status_request" => Ok(ExtensionType::STATUS_REQUEST),
                        "supported_groups" => Ok(ExtensionType::SUPPORTED_GROUPS),
                        "ec_point_formats" => Ok(ExtensionType::EC_POINT_FORMATS),
                        "signature_algorithms" => Ok(ExtensionType::SIGNATURE_ALGORITHMS),
                        "alpn" => Ok(ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION),
                        "padding" => Ok(ExtensionType::PADDING),
                        "signed_certificate_timestamp" | "certificate_timestamp" => {
                            Ok(ExtensionType::CERTIFICATE_TIMESTAMP)
                        }
                        "extended_master_secret" => Ok(ExtensionType::EXTENDED_MASTER_SECRET),
                        "session_ticket" => Ok(ExtensionType::SESSION_TICKET),
                        "supported_versions" => Ok(ExtensionType::SUPPORTED_VERSIONS),
                        "psk_key_exchange_modes" => Ok(ExtensionType::PSK_KEY_EXCHANGE_MODES),
                        "signature_algorithms_cert" => Ok(ExtensionType::SIGNATURE_ALGORITHMS_CERT),
                        "key_share" => Ok(ExtensionType::KEY_SHARE),
                        "renegotiation_info" => Ok(ExtensionType::RENEGOTIATE),
                        "delegated_credentials" => Ok(ExtensionType::DELEGATED_CREDENTIAL),
                        "application_settings" => Ok(ExtensionType::APPLICATION_SETTINGS),
                        "application_settings_old" => Ok(ExtensionType::APPLICATION_SETTINGS_OLD),
                        "encrypted_client_hello" | "ech" => {
                            Ok(ExtensionType::ENCRYPTED_CLIENT_HELLO)
                        }
                        "record_size_limit" => Ok(ExtensionType::RECORD_SIZE_LIMIT),
                        "cert_compression" => Ok(ExtensionType::CERT_COMPRESSION),
                        "pre_shared_key" => Ok(ExtensionType::PRE_SHARED_KEY),
                        "early_data" => Ok(ExtensionType::EARLY_DATA),
                        "cookie" => Ok(ExtensionType::COOKIE),
                        "certificate_authorities" => Ok(ExtensionType::CERTIFICATE_AUTHORITIES),
                        "next_proto_neg" | "npn" => Ok(ExtensionType::NEXT_PROTO_NEG),
                        "channel_id" => Ok(ExtensionType::CHANNEL_ID),
                        "quic_transport_parameters_legacy" => {
                            Ok(ExtensionType::QUIC_TRANSPORT_PARAMETERS_LEGACY)
                        }
                        "quic_transport_parameters" | "quic_transport_parameters_standard" => {
                            Ok(ExtensionType::QUIC_TRANSPORT_PARAMETERS_STANDARD)
                        }
                        _ => Err(anyhow::anyhow!("unknown extension: {s}")),
                    })
                    .collect()
            })
            .transpose()
    }

    pub fn parse_key_shares(&self) -> anyhow::Result<Option<Vec<KeyShare>>> {
        self.key_shares
            .as_ref()
            .map(|shares| {
                shares
                    .iter()
                    .map(|s| match s.as_str() {
                        "X25519" => Ok(KeyShare::X25519),
                        "X25519MLKEM768" => Ok(KeyShare::X25519_MLKEM768),
                        "X25519Kyber768Draft00" => Ok(KeyShare::X25519_KYBER768_DRAFT00),
                        "P256Kyber768Draft00" => Ok(KeyShare::P256_KYBER768_DRAFT00),
                        "P-256" => Ok(KeyShare::P256),
                        "P-384" => Ok(KeyShare::P384),
                        "P-521" => Ok(KeyShare::P521),
                        "MLKEM1024" => Ok(KeyShare::MLKEM1024),
                        "ffdhe2048" => Ok(KeyShare::FFDHE2048),
                        "ffdhe3072" => Ok(KeyShare::FFDHE3072),
                        _ => Err(anyhow::anyhow!("unknown key share: {s}")),
                    })
                    .collect()
            })
            .transpose()
    }

    pub fn parse_min_tls_version(&self) -> anyhow::Result<Option<SslVersion>> {
        parse_tls_version("min_tls_version", self.min_tls_version.as_deref())
    }

    pub fn parse_max_tls_version(&self) -> anyhow::Result<Option<SslVersion>> {
        parse_tls_version("max_tls_version", self.max_tls_version.as_deref())
    }
}

fn parse_tls_version(field: &str, v: Option<&str>) -> anyhow::Result<Option<SslVersion>> {
    let Some(v) = v else {
        return Ok(None);
    };
    let version = match v.to_ascii_lowercase().as_str() {
        "tls1" | "tls1.0" => SslVersion::TLS1,
        "tls1.1" => SslVersion::TLS1_1,
        "tls1.2" => SslVersion::TLS1_2,
        "tls1.3" => SslVersion::TLS1_3,
        _ => anyhow::bail!("invalid {field}: '{v}' (expected tls1.0, tls1.1, tls1.2 or tls1.3)"),
    };
    Ok(Some(version))
}

impl Http2Config {
    pub fn validate(&self) -> anyhow::Result<()> {
        use anyhow::bail;
        const MAX_WINDOW: u32 = (1 << 31) - 1;
        if let Some(s) = &self.settings {
            if let Some(v) = s.max_frame_size {
                if !(16_384..=16_777_215).contains(&v) {
                    bail!("settings.max_frame_size = {v}: must be in 16384..=16777215");
                }
            }
            if let Some(v) = s.initial_window_size {
                if v > MAX_WINDOW {
                    bail!("settings.initial_window_size = {v}: must be <= {MAX_WINDOW}");
                }
            }
        }
        if let Some(v) = self.connection_window_update {
            if v > MAX_WINDOW {
                bail!("connection_window_update = {v}: must be <= {MAX_WINDOW}");
            }
        }
        if let Some(id) = self.initial_stream_id {
            if id % 2 == 0 {
                bail!("initial_stream_id = {id}: client stream ids must be odd");
            }
        }
        self.parse_pseudo_headers()?;
        self.parse_settings_order()?;
        self.apply_http_headers(&http::HeaderMap::new())?;
        Ok(())
    }

    pub fn parse_pseudo_headers(&self) -> anyhow::Result<Vec<PseudoId>> {
        self.pseudo_headers_order
            .as_ref()
            .map(|order| {
                order
                    .iter()
                    .map(|name| match name.as_str() {
                        ":method" => Ok(PseudoId::Method),
                        ":path" => Ok(PseudoId::Path),
                        ":authority" => Ok(PseudoId::Authority),
                        ":scheme" => Ok(PseudoId::Scheme),
                        _ => Err(anyhow::anyhow!("unknown pseudo header: {name}")),
                    })
                    .collect()
            })
            .unwrap_or_else(|| Ok(Vec::new()))
    }

    pub fn parse_settings_order(&self) -> anyhow::Result<Vec<SettingId>> {
        self.settings_order
            .as_ref()
            .map(|order| {
                order
                    .iter()
                    .map(|name| match name.to_ascii_lowercase().as_str() {
                        "header_table_size" => Ok(SettingId::HeaderTableSize),
                        "enable_push" => Ok(SettingId::EnablePush),
                        "max_concurrent_streams" => Ok(SettingId::MaxConcurrentStreams),
                        "initial_window_size" => Ok(SettingId::InitialWindowSize),
                        "max_frame_size" => Ok(SettingId::MaxFrameSize),
                        "max_header_list_size" => Ok(SettingId::MaxHeaderListSize),
                        "enable_connect_protocol" => Ok(SettingId::EnableConnectProtocol),
                        "no_rfc7540_priorities" => Ok(SettingId::NoRfc7540Priorities),
                        _ => Err(anyhow::anyhow!("unknown setting: {name}")),
                    })
                    .collect()
            })
            .unwrap_or_else(|| Ok(Vec::new()))
    }

    pub fn parse_priority_frames(&self) -> Vec<Priority> {
        self.priority_frames
            .as_ref()
            .map(|frames| {
                frames
                    .iter()
                    .map(|frame| {
                        Priority::new(
                            frame.stream_id.into(),
                            StreamDependency::new(
                                frame.depends_on.into(),
                                frame.weight,
                                frame.exclusive,
                            ),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn parse_headers_priority(&self) -> Option<StreamDependency> {
        self.headers_priority
            .as_ref()
            .map(|p| StreamDependency::new(p.depends_on.into(), p.weight, p.exclusive))
    }

    pub fn apply_http_headers(
        &self,
        incoming: &http::HeaderMap,
    ) -> anyhow::Result<Vec<(http::header::HeaderName, http::header::HeaderValue)>> {
        use http::header::{HeaderName, HeaderValue};
        use std::collections::HashSet;

        let mut result = Vec::new();
        let mut processed = HashSet::new();

        if let Some(order) = &self.headers_order {
            for configured_name in order {
                let name_lower = configured_name.to_ascii_lowercase();

                let name = HeaderName::from_bytes(name_lower.as_bytes()).map_err(|err| {
                    anyhow::anyhow!("[H2] invalid header name '{configured_name}': {err}")
                })?;

                processed.insert(name.clone());

                let configured_val = self
                    .http_headers
                    .as_ref()
                    .and_then(|map| map.get(&name_lower));

                match configured_val {
                    Some(Some(value)) => {
                        let value = HeaderValue::from_str(value).map_err(|err| {
                            anyhow::anyhow!(
                                "[H2] invalid value for header '{configured_name}': {err}"
                            )
                        })?;
                        result.push((name, value));
                    }
                    Some(None) => {}
                    None => {
                        for value in incoming.get_all(&name).iter() {
                            result.push((name.clone(), value.clone()));
                        }
                    }
                }
            }
        }

        if let Some(map) = &self.http_headers {
            for (configured_name, configured_value) in map {
                let name_lower = configured_name.to_ascii_lowercase();

                let name = HeaderName::from_bytes(name_lower.as_bytes()).map_err(|err| {
                    anyhow::anyhow!("[H2] invalid header name '{configured_name}': {err}")
                })?;

                if processed.contains(&name) {
                    continue;
                }

                processed.insert(name.clone());

                if let Some(value) = configured_value {
                    let value = HeaderValue::from_str(value).map_err(|err| {
                        anyhow::anyhow!("[H2] invalid value for header '{configured_name}': {err}")
                    })?;
                    result.push((name, value));
                }
            }
        }

        for (name, value) in incoming.iter() {
            if processed.contains(name) {
                continue;
            }
            result.push((name.clone(), value.clone()));
        }

        Ok(result)
    }

    pub fn encode_alps_payload(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        if let Some(settings_order) = &self.settings_order {
            if let Some(settings) = &self.settings {
                for setting_name in settings_order {
                    match setting_name.to_ascii_lowercase().as_str() {
                        "header_table_size" => {
                            if let Some(val) = settings.header_table_size {
                                bytes.extend_from_slice(&1u16.to_be_bytes());
                                bytes.extend_from_slice(&val.to_be_bytes());
                            }
                        }
                        "enable_push" => {
                            let val = if settings.enable_push { 1u32 } else { 0u32 };
                            bytes.extend_from_slice(&2u16.to_be_bytes());
                            bytes.extend_from_slice(&val.to_be_bytes());
                        }
                        "max_concurrent_streams" => {
                            if let Some(val) = settings.max_concurrent_streams {
                                bytes.extend_from_slice(&3u16.to_be_bytes());
                                bytes.extend_from_slice(&val.to_be_bytes());
                            }
                        }
                        "initial_window_size" => {
                            if let Some(val) = settings.initial_window_size {
                                bytes.extend_from_slice(&4u16.to_be_bytes());
                                bytes.extend_from_slice(&val.to_be_bytes());
                            }
                        }
                        "max_frame_size" => {
                            if let Some(val) = settings.max_frame_size {
                                bytes.extend_from_slice(&5u16.to_be_bytes());
                                bytes.extend_from_slice(&val.to_be_bytes());
                            }
                        }
                        "max_header_list_size" => {
                            if let Some(val) = settings.max_header_list_size {
                                bytes.extend_from_slice(&6u16.to_be_bytes());
                                bytes.extend_from_slice(&val.to_be_bytes());
                            }
                        }
                        "enable_connect_protocol" => {
                            if let Some(val) = settings.enable_connect_protocol {
                                bytes.extend_from_slice(&8u16.to_be_bytes());
                                bytes.extend_from_slice(&(val as u32).to_be_bytes());
                            }
                        }
                        "no_rfc7540_priorities" => {
                            if let Some(val) = settings.no_rfc7540_priorities {
                                bytes.extend_from_slice(&9u16.to_be_bytes());
                                bytes.extend_from_slice(&(val as u32).to_be_bytes());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        bytes
    }
}

impl Http1Config {
    pub fn apply_http_headers(
        &self,
        incoming: &http::HeaderMap,
    ) -> anyhow::Result<Vec<(String, http::header::HeaderValue)>> {
        use http::header::{HeaderName, HeaderValue};
        use std::collections::HashSet;

        let mut result = Vec::new();
        let mut processed = HashSet::new();

        if let Some(order) = &self.headers_order {
            for configured_name in order {
                let name_lower = configured_name.to_ascii_lowercase();

                let header_name = HeaderName::from_bytes(name_lower.as_bytes()).map_err(|err| {
                    anyhow::anyhow!("[HTTP/1.1] invalid header name '{configured_name}': {err}")
                })?;

                processed.insert(header_name.clone());

                let configured_val = self
                    .http_headers
                    .as_ref()
                    .and_then(|map| map.get(&name_lower));

                match configured_val {
                    Some(Some(value)) => {
                        let value = HeaderValue::from_str(value).map_err(|err| {
                            anyhow::anyhow!(
                                "[HTTP/1.1] invalid value for header '{configured_name}': {err}"
                            )
                        })?;
                        result.push((configured_name.clone(), value));
                    }
                    Some(None) => {}
                    None => {
                        for value in incoming.get_all(&header_name).iter() {
                            result.push((configured_name.clone(), value.clone()));
                        }
                    }
                }
            }
        }
        if let Some(map) = &self.http_headers {
            for (configured_name, configured_value) in map {
                let name_lower = configured_name.to_ascii_lowercase();

                let header_name = HeaderName::from_bytes(name_lower.as_bytes()).map_err(|err| {
                    anyhow::anyhow!("[HTTP/1.1] invalid header name '{configured_name}': {err}")
                })?;

                if processed.contains(&header_name) {
                    continue;
                }

                processed.insert(header_name.clone());

                if let Some(value) = configured_value {
                    let value = HeaderValue::from_str(value).map_err(|err| {
                        anyhow::anyhow!(
                            "[HTTP/1.1] invalid value for header '{configured_name}': {err}"
                        )
                    })?;
                    result.push((configured_name.clone(), value));
                }
            }
        }
        for (name, value) in incoming.iter() {
            if processed.contains(name) {
                continue;
            }
            result.push((name.as_str().to_string(), value.clone()));
        }

        Ok(result)
    }
}

fn empty_string_as_none<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(opt.filter(|s| !s.trim().is_empty()))
}

fn default_port() -> u16 {
    9090
}

pub fn parse_opt_hex_or_int<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum HexOrInt {
        Hex(String),
        Int(u32),
    }

    let opt = Option::<HexOrInt>::deserialize(deserializer)?;

    match opt {
        None => Ok(None),
        Some(HexOrInt::Int(val)) => Ok(Some(val)),
        Some(HexOrInt::Hex(s)) => {
            let clean = s.trim().trim_start_matches("0x").trim_start_matches("0X");
            let parsed = u32::from_str_radix(clean, 16).map_err(serde::de::Error::custom)?;
            Ok(Some(parsed))
        }
    }
}
