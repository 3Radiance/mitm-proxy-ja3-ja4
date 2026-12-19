//! Fingerprint check against tls.peet.ws.
//!
//! Ported from cray (`cray/src/bin/fingerprint_peet.rs`), adapted to mitm:
//! profiles are the YAML presets in `profiles/` instead of cray's TOML
//! folders, and the request is driven directly with mitm's own TLS/HTTP2
//! builders instead of a cray chain.
//!
//! For every entry in the expected-hash JSON (`tools/wreq_expected.json`)
//! this builds the upstream connector + HTTP/2 builder from the matching
//! profile, sends one GET to `https://tls.peet.ws/api/all`, parses the JSON
//! answer and compares the JA4 / Akamai hashes with the expected ones.
//!
//! This is a manual tool, not a test: it needs network access, so CI never
//! runs it. Usage (from the repo root):
//!
//! ```text
//! cargo run --bin fingerprint_peet
//! cargo run --bin fingerprint_peet -- --only chrome/v154
//! cargo run --bin fingerprint_peet -- --all   # also capture profiles missing from the JSON
//! ```

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use clap::Parser;
use mitm_proxy_ja3_ja4::config::AppConfig;
use mitm_proxy_ja3_ja4::h2_fingerprint::builder::http2_builder;
use mitm_proxy_ja3_ja4::tls_fingerprint::builder::{
    set_alps, set_ech_grease, set_key_shares, tls_builder,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_btls::SslStream;

#[derive(Parser, Debug)]
#[command(
    about = "Capture JA4/Akamai hashes from tls.peet.ws per fingerprint profile and compare with expected JSON"
)]
struct Args {
    /// Folder with generated browser profiles (<family>/<folder>.yaml)
    #[arg(long, default_value = "profiles")]
    profiles_root: PathBuf,
    /// Expected hashes JSON (wreq_expected.json format)
    #[arg(long, default_value = "tools/wreq_expected.json")]
    expected: PathBuf,
    /// Only run profiles whose label contains this substring, e.g. chrome/v154
    #[arg(long)]
    only: Option<String>,
    /// Run every profile on disk; profiles missing from the expected JSON are collected (printed, not checked)
    #[arg(long)]
    all: bool,
    /// Per-profile timeout in seconds
    #[arg(long, default_value_t = 20)]
    timeout_secs: u64,
    /// Pause between profiles in milliseconds (politeness / rate limits on tls.peet.ws)
    #[arg(long, default_value_t = 1000)]
    delay_ms: u64,
    /// Print ClientHello extension names captured by peet for each profile
    #[arg(long)]
    dump_extensions: bool,
    /// Route through an HTTP CONNECT proxy at host:port (CONNECT tls.peet.ws:443)
    #[arg(long = "http-connect", alias = "proxy")]
    http_connect: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
struct Expected {
    family: String,
    emulation: String,
    ja4: Vec<String>,
    akamai_hash: String,
}

/// Map a wreq emulation name to its mitm profile (label, file path).
fn profile_for(root: &Path, family: &str, emulation: &str) -> Result<(String, PathBuf)> {
    let folder = match family {
        "chrome" => {
            if let Some(n) = emulation.strip_prefix("Chrome") {
                format!("v{n}")
            } else if let Some(n) = emulation.strip_prefix("Edge") {
                format!("edge{n}")
            } else {
                bail!("unknown chrome emulation {emulation}");
            }
        }
        "firefox" => {
            let n = emulation.strip_prefix("Firefox").unwrap_or(emulation);
            if let Some(rest) = n.strip_prefix("Private") {
                format!("ff_private_{}", rest.to_lowercase())
            } else if let Some(rest) = n.strip_prefix("Android") {
                format!("ff_android_{}", rest.to_lowercase())
            } else {
                format!("ff{}", n.to_lowercase())
            }
        }
        "safari" => {
            let rest = emulation.strip_prefix("Safari").unwrap_or(emulation);
            if let Some(n) = rest.strip_prefix("Ios") {
                format!("safari_ios_{n}")
            } else if let Some(n) = rest.strip_prefix("IPad") {
                format!("safari_ipad_{n}")
            } else {
                format!("safari{rest}")
            }
        }
        "opera" | "okhttp" => emulation.to_lowercase(),
        other => bail!("unknown family {other}"),
    };
    Ok((
        format!("{family}/{folder}"),
        root.join(family).join(format!("{folder}.yaml")),
    ))
}

struct Job {
    label: String,
    path: PathBuf,
    expected: Option<Expected>,
}

/// Re-render peet's Akamai fingerprint in browserleaks' priority format
/// (`stream:weight` instead of `stream:exclusive:depends:weight`) and hash it.
fn browserleaks_hash(fp: &str) -> String {
    let parts: Vec<&str> = fp.split('|').collect();
    if parts.len() != 4 {
        return String::new();
    }
    let prio = if parts[2] == "0" {
        "0".to_string()
    } else {
        parts[2]
            .split(',')
            .filter_map(|e| {
                let f: Vec<&str> = e.split(':').collect();
                if f.len() == 4 {
                    Some(format!("{}:{}", f[0], f[3]))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let rendered = format!("{}|{}|{}|{}", parts[0], parts[1], prio, parts[3]);
    md5_hex(&rendered)
}

fn md5_hex(s: &str) -> String {
    // tiny MD5 (no extra dependency for one hash)
    #[allow(clippy::all)]
    fn md5(input: &[u8]) -> [u8; 16] {
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        let (mut a0, mut b0, mut c0, mut d0): (u32, u32, u32, u32) =
            (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
        let mut msg = input.to_vec();
        let bitlen = (input.len() as u64).wrapping_mul(8);
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bitlen.to_le_bytes());
        for chunk in msg.chunks(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
            for i in 0..64 {
                let (f, g) = match i / 16 {
                    0 => ((b & c) | (!b & d), i),
                    1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                    2 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | !d), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b.wrapping_add(
                    a.wrapping_add(f)
                        .wrapping_add(K[i])
                        .wrapping_add(m[g])
                        .rotate_left(S[i]),
                );
                a = tmp;
            }
            a0 = a0.wrapping_add(a);
            b0 = b0.wrapping_add(b);
            c0 = c0.wrapping_add(c);
            d0 = d0.wrapping_add(d);
        }
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&a0.to_le_bytes());
        out[4..8].copy_from_slice(&b0.to_le_bytes());
        out[8..12].copy_from_slice(&c0.to_le_bytes());
        out[12..16].copy_from_slice(&d0.to_le_bytes());
        out
    }
    md5(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

async fn capture(
    profile_path: &Path,
    http_connect: Option<&str>,
) -> Result<(String, String, String, Vec<String>)> {
    let cfg = AppConfig::load_from_file(profile_path.to_str().context("profile path not utf-8")?)
        .with_context(|| format!("load profile '{}'", profile_path.display()))?;
    let profile = cfg
        .profiles
        .values()
        .next()
        .ok_or_else(|| anyhow!("no profile in '{}'", profile_path.display()))?
        .clone();

    // tcp dial (direct, or CONNECT through the proxy)
    let tcp = if let Some(proxy) = http_connect {
        let mut s = TcpStream::connect(proxy)
            .await
            .with_context(|| format!("connect to proxy {proxy}"))?;
        s.write_all(b"CONNECT tls.peet.ws:443 HTTP/1.1\r\nHost: tls.peet.ws:443\r\n\r\n")
            .await
            .context("send CONNECT")?;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && head.len() <= 8192 {
            s.read_exact(&mut byte)
                .await
                .context("read CONNECT response")?;
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head);
        if !head.starts_with("HTTP/1.1 200") {
            bail!(
                "proxy CONNECT refused: {}",
                head.lines().next().unwrap_or_default()
            );
        }
        s
    } else {
        TcpStream::connect("tls.peet.ws:443")
            .await
            .context("connect to tls.peet.ws:443")?
    };
    tcp.set_nodelay(true).ok();

    let connector = tls_builder(&profile.tls)?;
    let mut ssl = connector.configure()?.into_ssl("tls.peet.ws")?;
    set_key_shares(&mut ssl, &profile.tls)?;
    set_ech_grease(&mut ssl, &profile.tls)?;
    set_alps(
        &mut ssl,
        Arc::new(profile.http2.clone()),
        Arc::new(profile.tls.clone()),
    );

    let mut remote = SslStream::new(ssl, tcp)?;
    Pin::new(&mut remote)
        .connect()
        .await
        .context("TLS handshake with tls.peet.ws")?;

    let builder = http2_builder(&profile.http2)?;
    let (send, conn) = builder
        .handshake::<_, Bytes>(remote)
        .await
        .context("HTTP/2 handshake with tls.peet.ws")?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://tls.peet.ws/api/all");
    for (name, value) in profile.http2.apply_http_headers(&http::HeaderMap::new())? {
        req = req.header(name, value);
    }
    let req = req.body(()).context("build peet request")?;
    let (resp_fut, _stream) = send
        .ready()
        .await
        .context("h2 send ready")?
        .send_request(req, true)
        .context("send peet request")?;
    let resp = resp_fut.await.context("await peet response")?;
    let (_head, mut body) = resp.into_parts();
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.context("read peet body chunk")?;
        bytes.extend_from_slice(&chunk);
    }
    let text = std::str::from_utf8(&bytes).context("peet response is not utf-8")?;
    let v: serde_json::Value = serde_json::from_str(text).context("parse peet JSON")?;
    let ja4 = v["tls"]["ja4"]
        .as_str()
        .ok_or_else(|| anyhow!("no tls.ja4 in peet response"))?
        .to_string();
    let akamai = v["http2"]["akamai_fingerprint_hash"]
        .as_str()
        .ok_or_else(|| anyhow!("no http2.akamai_fingerprint_hash in peet response"))?
        .to_string();
    let akamai_fp = v["http2"]["akamai_fingerprint"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if std::env::var_os("PEET_DUMP_JA4R").is_some() {
        eprintln!("ja4_r: {}", v["tls"]["ja4_r"].as_str().unwrap_or_default());
    }
    let exts: Vec<String> = v["tls"]["extensions"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e["name"].as_str().map(|n| n.to_string()))
                .collect()
        })
        .unwrap_or_default();
    Ok((ja4, akamai, akamai_fp, exts))
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(failed) => {
            if failed == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<usize> {
    let args = Args::parse();
    let root = std::fs::canonicalize(&args.profiles_root)
        .with_context(|| format!("profiles root '{}'", args.profiles_root.display()))?;
    let expected_text = std::fs::read_to_string(&args.expected)
        .with_context(|| format!("expected '{}'", args.expected.display()))?;
    let expected: Vec<Expected> =
        serde_json::from_str(&expected_text).context("parse expected JSON")?;

    let by_file: HashMap<PathBuf, Expected> = expected
        .iter()
        .filter_map(|e| {
            profile_for(&root, &e.family, &e.emulation)
                .ok()
                .map(|(_, p)| (p, e.clone()))
        })
        .collect();

    let mut jobs: Vec<Job> = Vec::new();
    if args.all {
        let mut files: Vec<PathBuf> = Vec::new();
        for fam in std::fs::read_dir(&root)? {
            let fam = fam?.path();
            if !fam.is_dir() {
                continue;
            }
            for entry in std::fs::read_dir(&fam)? {
                let p = entry?.path();
                if p.extension().map(|x| x == "yaml").unwrap_or(false) {
                    files.push(p);
                }
            }
        }
        files.sort();
        for path in files {
            let folder = path.file_stem().unwrap().to_str().unwrap_or_default();
            let family = path
                .parent()
                .and_then(|d| d.file_name())
                .map(|d| d.to_string_lossy().into_owned())
                .unwrap_or_default();
            let label = format!("{family}/{folder}");
            jobs.push(Job {
                label,
                expected: by_file.get(&path).cloned(),
                path,
            });
        }
    } else {
        for e in &expected {
            let (label, path) = profile_for(&root, &e.family, &e.emulation)?;
            jobs.push(Job {
                label,
                path,
                expected: Some(e.clone()),
            });
        }
    }
    if let Some(only) = &args.only {
        jobs.retain(|j| j.label.contains(only.as_str()));
    }

    let timeout = Duration::from_secs(args.timeout_secs);
    let (mut passed, mut failed, mut collected) = (0usize, 0usize, 0usize);
    for (idx, job) in jobs.iter().enumerate() {
        if idx > 0 && args.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(args.delay_ms)).await;
        }
        let label = &job.label;
        eprintln!("[{}/{}] {label}", idx + 1, jobs.len());
        let result =
            tokio::time::timeout(timeout, capture(&job.path, args.http_connect.as_deref())).await;
        match result {
            Err(_) => {
                println!("ERROR {label} timeout after {:?}\n", args.timeout_secs);
                failed += 1;
            }
            Ok(Err(e)) => {
                println!("ERROR {label} {e:#}\n");
                failed += 1;
            }
            Ok(Ok((ja4, akamai, akamai_fp, exts))) => {
                if args.dump_extensions {
                    println!("        extensions ({}): {}", exts.len(), exts.join(", "));
                }
                match &job.expected {
                    Some(exp) => {
                        let ja4_ok = exp.ja4.iter().any(|j| j == &ja4);
                        // tls.peet.ws and tls.browserleaks.com (where the
                        // expected JSON was captured) format the priority
                        // segment differently: peet uses
                        // stream:exclusive:depends:weight, browserleaks uses
                        // stream:weight. Accept either rendering of the same
                        // wire string.
                        let akamai_ok = exp.akamai_hash == akamai
                            || browserleaks_hash(&akamai_fp) == exp.akamai_hash;
                        if ja4_ok && akamai_ok {
                            println!("PASS  {label} ja4={ja4} akamai={akamai}");
                            passed += 1;
                        } else {
                            println!("FAIL  {label}");
                            if !ja4_ok {
                                println!(
                                    "        ja4     got {ja4}\n        ja4 expected {:?}",
                                    exp.ja4
                                );
                            }
                            if !akamai_ok {
                                println!(
                                    "        akamai  got {akamai} ({akamai_fp})\n        akamai expected {}",
                                    exp.akamai_hash
                                );
                            }
                            failed += 1;
                        }
                    }
                    None => {
                        println!("COLLECT {label} ja4={ja4} akamai={akamai}");
                        collected += 1;
                    }
                }
            }
        }
    }
    println!(
        "\n{} passed, {} failed, {} collected ({} total)",
        passed,
        failed,
        collected,
        jobs.len()
    );
    Ok(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_and_browserleaks_vectors() {
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            browserleaks_hash("1:65536;2:0;4:6291456|1|3:1:0:201,5:0:3:15|15663105"),
            "626fabd317904f86b62cd0aa0a5e14de"
        );
        // no priority segment: rendered unchanged after the "0" substitution
        assert_eq!(browserleaks_hash("garbage"), "");
    }

    #[test]
    fn profile_for_mapping() {
        let root = Path::new("profiles");
        let (_, p) = profile_for(root, "chrome", "Chrome154").unwrap();
        assert_eq!(p, root.join("chrome").join("v154.yaml"));
        let (_, p) = profile_for(root, "chrome", "Edge101").unwrap();
        assert_eq!(p, root.join("chrome").join("edge101.yaml"));
        let (_, p) = profile_for(root, "firefox", "FirefoxPrivate136").unwrap();
        assert_eq!(p, root.join("firefox").join("ff_private_136.yaml"));
        let (_, p) = profile_for(root, "firefox", "FirefoxAndroid135").unwrap();
        assert_eq!(p, root.join("firefox").join("ff_android_135.yaml"));
        let (_, p) = profile_for(root, "safari", "Safari26_4").unwrap();
        assert_eq!(p, root.join("safari").join("safari26_4.yaml"));
        let (_, p) = profile_for(root, "safari", "SafariIos26_2").unwrap();
        assert_eq!(p, root.join("safari").join("safari_ios_26_2.yaml"));
        let (_, p) = profile_for(root, "opera", "Opera124").unwrap();
        assert_eq!(p, root.join("opera").join("opera124.yaml"));
        let (_, p) = profile_for(root, "okhttp", "OkHttp4_10").unwrap();
        assert_eq!(p, root.join("okhttp").join("okhttp4_10.yaml"));
        assert!(profile_for(root, "lynx", "Lynx1").is_err());
    }
}
