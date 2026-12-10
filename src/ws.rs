use crate::config::*;
use crate::crypto::xor_mask_in_place;
use base64::Engine;
use byteorder::{BigEndian, ByteOrder};
use rand::RngCore;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------
// WS opcodes
// ---------------------------------------------------------------------------

pub const OP_CONTINUATION: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;


// ---------------------------------------------------------------------------
// TLS config: Secure WebPKI Root CA Verification + Browser Fingerprint Emulation
// ---------------------------------------------------------------------------

use once_cell::sync::Lazy;

/// Physical TCP/TLS attempts, dynamically throttled within [2 .. 8] based on radio quality.
static ACTIVE_MOBILE_DIALS: AtomicUsize = AtomicUsize::new(0);
static MOBILE_DIAL_NOTIFY: Lazy<tokio::sync::Notify> = Lazy::new(tokio::sync::Notify::new);

pub struct MobileDialPermit;
impl Drop for MobileDialPermit {
    fn drop(&mut self) {
        ACTIVE_MOBILE_DIALS.fetch_sub(1, Ordering::SeqCst);
        MOBILE_DIAL_NOTIFY.notify_waiters();
    }
}

async fn acquire_mobile_dial_permit(cancel: &CancellationToken) -> Result<MobileDialPermit, WsError> {
    let limit = crate::config::adaptive_parallel_socket_limit();
    loop {
        if cancel.is_cancelled() {
            return Err(WsError::Canceled);
        }
        let current = ACTIVE_MOBILE_DIALS.load(Ordering::SeqCst);
        if current < limit {
            if ACTIVE_MOBILE_DIALS.compare_exchange_weak(current, current + 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return Ok(MobileDialPermit);
            }
            continue;
        }
        tokio::select! {
            _ = cancel.cancelled() => return Err(WsError::Canceled),
            _ = MOBILE_DIAL_NOTIFY.notified() => {},
        }
    }
}

pub(crate) fn order_cipher_suites_for_profile(
    suites: &[rustls::SupportedCipherSuite],
    fp: &str,
) -> Vec<rustls::SupportedCipherSuite> {
    use rustls::CipherSuite;
    let is_firefox = fp.eq_ignore_ascii_case("firefox");
    let is_safari = fp.eq_ignore_ascii_case("safari") || fp.eq_ignore_ascii_case("ios");

    let priority_order: &[CipherSuite] = if is_firefox {
        &[
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        ]
    } else if is_safari {
        &[
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ]
    } else {
        // Chrome & Default profile
        &[
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ]
    };

    let mut ordered = Vec::with_capacity(suites.len());
    for &target in priority_order {
        if let Some(&suite) = suites.iter().find(|s| s.suite() == target) {
            if !ordered
                .iter()
                .any(|s: &rustls::SupportedCipherSuite| s.suite() == target)
            {
                ordered.push(suite);
            }
        }
    }
    for &suite in suites {
        if !ordered
            .iter()
            .any(|s: &rustls::SupportedCipherSuite| s.suite() == suite.suite())
        {
            ordered.push(suite);
        }
    }
    ordered
}

#[inline]
fn max_tls13_record_pad(payload_len: usize) -> usize {
    255usize.min(16384usize.saturating_sub(payload_len))
}

#[inline]
fn choose_tls13_record_pad(payload_len: usize) -> usize {
    let max_pad = max_tls13_record_pad(payload_len);
    if max_pad == 0 {
        return 0;
    }
    let min_pad = 16usize.min(max_pad);
    let span = max_pad - min_pad + 1;
    min_pad + (rand::RngCore::next_u32(&mut rand::thread_rng()) as usize % span)
}

struct PaddedTls13AeadAlgorithm {
    inner: &'static dyn rustls::crypto::cipher::Tls13AeadAlgorithm,
    ring_alg: &'static ring::aead::Algorithm,
    force_padding: Option<bool>,
}

impl rustls::crypto::cipher::Tls13AeadAlgorithm for PaddedTls13AeadAlgorithm {
    fn encrypter(
        &self,
        key: rustls::crypto::cipher::AeadKey,
        iv: rustls::crypto::cipher::Iv,
    ) -> Box<dyn rustls::crypto::cipher::MessageEncrypter> {
        let use_pad = self
            .force_padding
            .unwrap_or_else(is_tls_record_padding_enabled);
        if !use_pad {
            return self.inner.encrypter(key, iv);
        }
        let unbound = ring::aead::UnboundKey::new(self.ring_alg, key.as_ref())
            .expect("valid TLS 1.3 AEAD key length");
        let enc_key = ring::aead::LessSafeKey::new(unbound);
        let iv_bytes: [u8; 12] = iv.as_ref().try_into().expect("12-byte TLS 1.3 IV");
        Box::new(PaddedTls13MessageEncrypter {
            enc_key,
            iv: rustls::crypto::cipher::Iv::from(iv_bytes),
        })
    }

    fn decrypter(
        &self,
        key: rustls::crypto::cipher::AeadKey,
        iv: rustls::crypto::cipher::Iv,
    ) -> Box<dyn rustls::crypto::cipher::MessageDecrypter> {
        self.inner.decrypter(key, iv)
    }

    fn key_len(&self) -> usize {
        self.inner.key_len()
    }

    fn extract_keys(
        &self,
        key: rustls::crypto::cipher::AeadKey,
        iv: rustls::crypto::cipher::Iv,
    ) -> Result<rustls::ConnectionTrafficSecrets, rustls::crypto::cipher::UnsupportedOperationError> {
        self.inner.extract_keys(key, iv)
    }

    fn fips(&self) -> bool {
        self.inner.fips()
    }
}

struct PaddedTls13MessageEncrypter {
    enc_key: ring::aead::LessSafeKey,
    iv: rustls::crypto::cipher::Iv,
}

impl rustls::crypto::cipher::MessageEncrypter for PaddedTls13MessageEncrypter {
    fn encrypt(
        &mut self,
        msg: rustls::crypto::cipher::OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<rustls::crypto::cipher::OutboundOpaqueMessage, rustls::Error> {
        let payload_len = msg.payload.len();
        // Pad only the initial 8 TLS 1.3 application records (HTTP 101 WebSocket Upgrade +
        // MTProto Obfuscated2 handshake + initial RPC frames) to defeat DPI length fingerprinting
        // without burning CSPRNG syscalls and AEAD overhead on multi-megabyte media streams.
        let pad_len = if seq < 8 {
            choose_tls13_record_pad(payload_len)
        } else {
            0
        };
        let inner_len = payload_len + 1 + pad_len;
        let total_len = inner_len + self.enc_key.algorithm().tag_len();
        let mut payload = rustls::crypto::cipher::PrefixedPayload::with_capacity(total_len);

        let nonce = ring::aead::Nonce::assume_unique_for_key(
            rustls::crypto::cipher::Nonce::new(&self.iv, seq).0,
        );
        let aad = ring::aead::Aad::from(rustls::crypto::cipher::make_tls13_aad(total_len));
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());
        if pad_len > 0 {
            let zeros = [0u8; 255];
            payload.extend_from_slice(&zeros[..pad_len]);
        }

        self.enc_key
            .seal_in_place_append_tag(nonce, aad, &mut payload)
            .map_err(|_| rustls::Error::EncryptError)?;

        Ok(rustls::crypto::cipher::OutboundOpaqueMessage::new(
            rustls::ContentType::ApplicationData,
            rustls::ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + max_tls13_record_pad(payload_len) + self.enc_key.algorithm().tag_len()
    }
}

fn wrap_padded_tls13_suite(
    base: rustls::SupportedCipherSuite,
    ring_alg: &'static ring::aead::Algorithm,
    force_padding: Option<bool>,
) -> rustls::SupportedCipherSuite {
    let inner = base.tls13().expect("TLS 1.3 cipher suite");
    let aead_alg: &'static dyn rustls::crypto::cipher::Tls13AeadAlgorithm =
        Box::leak(Box::new(PaddedTls13AeadAlgorithm {
            inner: inner.aead_alg,
            ring_alg,
            force_padding,
        }));
    let suite: &'static rustls::Tls13CipherSuite = Box::leak(Box::new(rustls::Tls13CipherSuite {
        common: rustls::CipherSuiteCommon {
            suite: inner.common.suite,
            hash_provider: inner.common.hash_provider,
            confidentiality_limit: inner.common.confidentiality_limit,
        },
        hkdf_provider: inner.hkdf_provider,
        aead_alg,
        quic: inner.quic,
    }));
    rustls::SupportedCipherSuite::Tls13(suite)
}

static PADDED_TLS13_SUITES: Lazy<[rustls::SupportedCipherSuite; 3]> = Lazy::new(|| {
    use rustls::crypto::ring::cipher_suite;
    [
        wrap_padded_tls13_suite(
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            &ring::aead::AES_256_GCM,
            None,
        ),
        wrap_padded_tls13_suite(
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            &ring::aead::AES_128_GCM,
            None,
        ),
        wrap_padded_tls13_suite(
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            &ring::aead::CHACHA20_POLY1305,
            None,
        ),
    ]
});

#[cfg(feature = "bench-runner")]
static FORCE_PADDED_TLS13_SUITES: Lazy<[rustls::SupportedCipherSuite; 3]> = Lazy::new(|| {
    use rustls::crypto::ring::cipher_suite;
    [
        wrap_padded_tls13_suite(
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            &ring::aead::AES_256_GCM,
            Some(true),
        ),
        wrap_padded_tls13_suite(
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            &ring::aead::AES_128_GCM,
            Some(true),
        ),
        wrap_padded_tls13_suite(
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            &ring::aead::CHACHA20_POLY1305,
            Some(true),
        ),
    ]
});

fn provider_with_suites(padded: &[rustls::SupportedCipherSuite; 3]) -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = provider
        .cipher_suites
        .into_iter()
        .map(|s| match s.suite() {
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => padded[0],
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => padded[1],
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => padded[2],
            _ => s,
        })
        .collect();
    provider
}

fn padded_ring_provider() -> rustls::crypto::CryptoProvider {
    provider_with_suites(&PADDED_TLS13_SUITES)
}

#[cfg(feature = "bench-runner")]
pub(crate) fn build_isolated_tls_config(
    fp: &str,
    root_store: RootCertStore,
    padding_enabled: bool,
) -> Arc<ClientConfig> {
    let mut provider = if padding_enabled {
        provider_with_suites(&FORCE_PADDED_TLS13_SUITES)
    } else {
        rustls::crypto::ring::default_provider()
    };
    provider.cipher_suites = order_cipher_suites_for_profile(&provider.cipher_suites, fp);

    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("Safe TLS protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.resumption = rustls::client::Resumption::in_memory_sessions(256);
    Arc::new(cfg)
}

fn build_tls_config_for_fingerprint_alpn(fp: &str, alpn: Vec<Vec<u8>>, use_padding_provider: bool) -> Arc<ClientConfig> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let mut provider = if use_padding_provider {
        padded_ring_provider()
    } else {
        rustls::crypto::ring::default_provider()
    };
    provider.cipher_suites = order_cipher_suites_for_profile(&provider.cipher_suites, fp);

    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("Safe TLS protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();

    cfg.alpn_protocols = alpn;
    cfg.resumption = rustls::client::Resumption::in_memory_sessions(256);

    Arc::new(cfg)
}

pub fn build_tls_config_for_fingerprint(fp: &str) -> Arc<ClientConfig> {
    // Emulate modern browser ALPN: HTTP/1.1 for WebSocket RFC 6455
    build_tls_config_for_fingerprint_alpn(fp, vec![b"http/1.1".to_vec()], true)
}

pub static TLS_CONFIG_CHROME: Lazy<Arc<ClientConfig>> =
    Lazy::new(|| build_tls_config_for_fingerprint("chrome"));
pub static TLS_CONFIG_FIREFOX: Lazy<Arc<ClientConfig>> =
    Lazy::new(|| build_tls_config_for_fingerprint("firefox"));
pub static TLS_CONFIG_SAFARI: Lazy<Arc<ClientConfig>> =
    Lazy::new(|| build_tls_config_for_fingerprint("safari"));

pub static TLS_H2_CONFIG_CHROME: Lazy<Arc<ClientConfig>> =
    Lazy::new(|| build_tls_config_for_fingerprint_alpn("chrome", vec![b"h2".to_vec()], false));
pub static TLS_H2_CONFIG_FIREFOX: Lazy<Arc<ClientConfig>> =
    Lazy::new(|| build_tls_config_for_fingerprint_alpn("firefox", vec![b"h2".to_vec()], false));
pub static TLS_H2_CONFIG_SAFARI: Lazy<Arc<ClientConfig>> =
    Lazy::new(|| build_tls_config_for_fingerprint_alpn("safari", vec![b"h2".to_vec()], false));

pub fn get_h2_tls_config_for_fingerprint(fp: &str) -> Arc<ClientConfig> {
    let (canonical, _) = classify_fingerprint(fp.trim());
    match canonical {
        "firefox" => TLS_H2_CONFIG_FIREFOX.clone(),
        "safari" | "ios" => TLS_H2_CONFIG_SAFARI.clone(),
        "randomized" => {
            let mut rng = rand::thread_rng();
            match rand::RngCore::next_u32(&mut rng) % 3 {
                0 => TLS_H2_CONFIG_CHROME.clone(),
                1 => TLS_H2_CONFIG_FIREFOX.clone(),
                _ => TLS_H2_CONFIG_SAFARI.clone(),
            }
        }
        _ => TLS_H2_CONFIG_CHROME.clone(),
    }
}

// SOCKS5 relay transport uses ordinary TLS, independently of camouflage settings.
static TLS_CONFIG_RELAY: Lazy<Arc<ClientConfig>> = Lazy::new(|| {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder_with_provider(Arc::new(padded_ring_provider()))
    .with_safe_default_protocol_versions()
    .expect("Safe TLS protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::in_memory_sessions(256);
    Arc::new(config)
});

fn is_tcp_relay_path(path: &str) -> bool {
    let Some((route, query)) = path.split_once('?') else { return false; };
    matches!(route, "/tcp" | "/tcp-v2")
        && url::form_urlencoded::parse(query.as_bytes())
            .any(|(key, value)| key == "target" && !value.is_empty())
}

fn tls_config_for_ws_path(path: &str, fingerprint: &str) -> Arc<ClientConfig> {
    if is_tcp_relay_path(path) {
        TLS_CONFIG_RELAY.clone()
    } else {
        get_effective_tls_config(fingerprint)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerprintCapability {
    /// Native cipher suite ordering and TLS record profile (chrome, firefox, safari, ios, randomized)
    Supported,
    /// Known browser alias mapped to a supported cipher suite profile
    Mapped,
    /// Unrecognized string safely falling back to Chrome profile without weakening security
    UnsupportedFallback,
}

pub fn classify_fingerprint(fp: &str) -> (&'static str, FingerprintCapability) {
    let lower = fp.trim().to_ascii_lowercase();
    match lower.as_str() {
        "firefox" => ("firefox", FingerprintCapability::Supported),
        "safari" => ("safari", FingerprintCapability::Supported),
        "ios" => ("ios", FingerprintCapability::Supported),
        "randomized" => ("randomized", FingerprintCapability::Supported),
        "chrome" | "" => ("chrome", FingerprintCapability::Supported),
        "edge" | "360" | "qq" | "android" => ("chrome", FingerprintCapability::Mapped),
        s if s.starts_with("chrome")
            && s.len() > 6
            && s[6..].chars().all(|c| c.is_ascii_digit()) =>
        {
            ("chrome", FingerprintCapability::Mapped)
        }
        _ => ("chrome", FingerprintCapability::UnsupportedFallback),
    }
}

pub fn get_tls_config_for_fingerprint(fp: &str) -> Arc<ClientConfig> {
    let trimmed = fp.trim();
    let (canonical, capability) = classify_fingerprint(trimmed);
    match canonical {
        "firefox" => TLS_CONFIG_FIREFOX.clone(),
        "safari" | "ios" => TLS_CONFIG_SAFARI.clone(),
        "randomized" => {
            let mut rng = rand::thread_rng();
            match rand::RngCore::next_u32(&mut rng) % 3 {
                0 => TLS_CONFIG_CHROME.clone(),
                1 => TLS_CONFIG_FIREFOX.clone(),
                _ => TLS_CONFIG_SAFARI.clone(),
            }
        }
        _ => {
            match capability {
                FingerprintCapability::Mapped => {
                    crate::ldebug!(
                        "TLS fingerprint '{}' mapped to rustls Chrome cipher suites",
                        trimmed.to_ascii_lowercase()
                    );
                }
                FingerprintCapability::UnsupportedFallback => {
                    crate::lwarn!(
                        "Unsupported TLS fingerprint '{}'; falling back to Chrome profile without altering security (uTLS Parrot extension simulation not supported)",
                        trimmed.to_ascii_lowercase()
                    );
                }
                FingerprintCapability::Supported => {}
            }
            TLS_CONFIG_CHROME.clone()
        }
    }
}

pub static TLS_ENABLED: AtomicBool = AtomicBool::new(false);

pub fn is_tls_enabled() -> bool {
    TLS_ENABLED.load(Ordering::Acquire)
}

pub fn set_tls_enabled(enabled: bool) {
    TLS_ENABLED.store(enabled, Ordering::Release);
    crate::linfo!("Transport TLS enabled: {}", enabled);
}

#[inline]
pub fn default_ws_port() -> u16 {
    if is_tls_enabled() {
        443
    } else {
        80
    }
}

pub static TLS_RECORD_PADDING_ENABLED: AtomicBool = AtomicBool::new(false);

pub fn is_tls_record_padding_enabled() -> bool {
    TLS_RECORD_PADDING_ENABLED.load(Ordering::Relaxed)
}

pub fn set_tls_record_padding_enabled(enabled: bool) {
    TLS_RECORD_PADDING_ENABLED.store(enabled, Ordering::Relaxed);
    crate::linfo!("TLS record padding & packet size randomization enabled: {}", enabled);
}

pub static TLS_CLIENT_HELLO_SPLIT_ENABLED: AtomicBool = AtomicBool::new(true);

pub fn is_tls_client_hello_split_enabled() -> bool {
    TLS_CLIENT_HELLO_SPLIT_ENABLED.load(Ordering::Relaxed)
}

pub fn set_tls_client_hello_split_enabled(enabled: bool) {
    TLS_CLIENT_HELLO_SPLIT_ENABLED.store(enabled, Ordering::Relaxed);
    crate::linfo!("TLS ClientHello TCP segmentation (split) enabled: {}", enabled);
}

#[inline]
pub fn should_split_tls_sni(tls_sni: &str) -> bool {
    crate::config::is_tls_split_all_domains_enabled()
        || (is_tls_client_hello_split_enabled()
            && (tls_sni.contains("workers.dev") || tls_sni.contains("pages.dev")))
}

pub fn get_effective_tls_config(fp: &str) -> Arc<ClientConfig> {
    get_tls_config_for_fingerprint(fp)
}

// ---------------------------------------------------------------------------
// WsHandshakeError
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct WsHandshakeError {
    pub status_code: i32,
    pub status_line: String,
    pub headers: HashMap<String, String>,
    pub location: String,
}

#[derive(Debug)]
pub enum WsError {
    Io(std::io::Error),
    Handshake(WsHandshakeError),
    Timeout,
    Canceled,
    Other(String),
}

impl WsError {
    pub fn compact(&self) -> String {
        match self {
            WsError::Canceled => "canceled".to_string(),
            WsError::Timeout => "timeout".to_string(),
            WsError::Handshake(h) => format!("http {}", h.status_code),
            WsError::Io(e) => {
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
                {
                    "timeout".to_string()
                } else {
                    e.to_string()
                }
            }
            WsError::Other(s) => s.clone(),
        }
    }
    pub fn handshake_status(&self) -> Option<i32> {
        if let WsError::Handshake(h) = self {
            Some(h.status_code)
        } else {
            None
        }
    }
    pub fn handshake(&self) -> Option<&WsHandshakeError> {
        if let WsError::Handshake(h) = self {
            Some(h)
        } else {
            None
        }
    }
}

pub fn is_http_status_error(err: &WsError, code: i32) -> bool {
    err.handshake_status() == Some(code)
}

pub fn is_cooldown_error(err: &WsError) -> bool {
    if let Some(code) = err.handshake_status() {
        matches!(
            code,
            429 | 500 | 502 | 503 | 504 | 520 | 521 | 522 | 523 | 524
        )
    } else {
        false
    }
}

pub fn is_network_unreachable_error(err: &WsError) -> bool {
    match err {
        WsError::Io(e) => {
            if matches!(
                e.kind(),
                std::io::ErrorKind::NetworkUnreachable
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::PermissionDenied
            ) {
                return true;
            }
            #[cfg(unix)]
            if matches!(
                e.raw_os_error(),
                Some(libc::ENETUNREACH) | Some(libc::EHOSTUNREACH) | Some(libc::ENETDOWN)
            ) {
                return true;
            }
            #[cfg(windows)]
            if matches!(e.raw_os_error(), Some(10050) | Some(10051) | Some(10065)) {
                return true;
            }
            false
        }
        _ => false,
    }
}

impl From<std::io::Error> for WsError {
    fn from(e: std::io::Error) -> Self {
        WsError::Io(e)
    }
}

// ---------------------------------------------------------------------------
// TlsClientHelloSplitStream: TCP Segmentation of TLS ClientHello (Anti-DPI / TSPU)
// ---------------------------------------------------------------------------

/// Finds the byte offset inside a TLS ClientHello where the SNI hostname should be split to bypass DPI.
/// If an SNI hostname is found, returns an offset inside the hostname (cutting the domain name in half).
/// If no SNI is found, returns None.
pub fn find_sni_split_pos(buf: &[u8]) -> Option<usize> {
    if buf.len() < 9 || buf[0] != 0x16 {
        return None;
    }
    if buf[5] != 0x01 {
        // Not a ClientHello handshake
        return None;
    }
    // Record header: 5 bytes
    // Handshake header: 4 bytes (Type 1, Length 3)
    // ClientVersion: 2 bytes
    // Random: 32 bytes
    let mut offset = 5 + 4 + 2 + 32;
    if offset >= buf.len() {
        return None;
    }

    // Session ID (1 byte length + data)
    let session_id_len = buf[offset] as usize;
    offset += 1 + session_id_len;

    // Cipher Suites (2 bytes length + data)
    if offset + 2 > buf.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([buf[offset], buf[offset + 1]]) as usize;
    offset += 2 + cs_len;

    // Compression Methods (1 byte length + data)
    if offset >= buf.len() {
        return None;
    }
    let comp_len = buf[offset] as usize;
    offset += 1 + comp_len;

    // Extensions Length (2 bytes)
    if offset + 2 > buf.len() {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([buf[offset], buf[offset + 1]]) as usize;
    offset += 2;

    let ext_end = (offset + ext_total_len).min(buf.len());
    while offset + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let ext_len = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
        offset += 4;

        if ext_type == 0 {
            // Extension 0: server_name (SNI)
            // ServerNameList length: 2 bytes
            // ServerNameType: 1 byte (0 = host_name)
            // HostName length: 2 bytes
            if offset + 5 <= ext_end {
                let name_type = buf[offset + 2];
                if name_type == 0 {
                    let host_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
                    let host_start = offset + 5;
                    if host_start + host_len <= ext_end && host_len > 4 {
                        let host_bytes = &buf[host_start..host_start + host_len];
                        if let Ok(host_str) = std::str::from_utf8(host_bytes) {
                            if let Some(idx) = host_str.find("workers.dev") {
                                // Split right in the middle of "workers.dev": after "work" ("work" | "ers.dev")
                                // Neither packet contains the full "workers.dev" keyword.
                                let split_inside = host_start + idx + 4;
                                return Some(split_inside);
                            }
                        }
                        // Default for other hosts: split in the middle of the hostname
                        let split_inside = host_start + host_len / 2;
                        return Some(split_inside);
                    }
                }
            }
        }
        offset += ext_len;
    }
    None
}

#[derive(Debug)]
struct PendingRecordWrite {
    data: Vec<u8>,
    offset: usize,
    tcp_split_at: Option<usize>,
    flushed_split: bool,
    orig_consumed: usize,
}

#[derive(Debug)]
enum SplitStreamState {
    Init,
    /// Draining rewritten two-record ClientHello (optionally split across TCP segments).
    RecordPending(PendingRecordWrite),
    /// Delaying between the first and second TLS record when TCP split delay is non-zero.
    RecordDelaying {
        pending: PendingRecordWrite,
        sleep: Pin<Box<tokio::time::Sleep>>,
    },
    /// Flushing a segment before sending the next one.
    Flushing,
    /// Delaying after sending a segment before sending the next one.
    Delaying {
        sleep: Pin<Box<tokio::time::Sleep>>,
    },
    WritingRest,
    Done,
}

/// Finds the byte offset(s) inside a TLS ClientHello according to `mode`:
/// - `"sni_mid"`: single split inside the SNI hostname
/// - `"byte_2"`: split after 2 bytes of ClientHello payload (byte 7 of wire stream)
/// - `"byte_5"`: split after 5 bytes of ClientHello payload (byte 10 of wire stream)
/// - `"multisplit"`: multi-point split across header + inside SNI hostname
pub fn find_tls_split_points(buf: &[u8], mode: &str) -> Vec<usize> {
    if buf.len() < 12 || buf[0] != 0x16 {
        return Vec::new();
    }
    let sni_opt = find_sni_split_pos(buf);
    let mut points = Vec::with_capacity(3);
    match mode.trim().to_ascii_lowercase().as_str() {
        "byte_2" => {
            if buf.len() > 7 {
                points.push(7);
            }
        }
        "byte_5" => {
            if buf.len() > 10 {
                points.push(10);
            }
        }
        "multisplit" => {
            if buf.len() > 10 {
                points.push(7);
            }
            if let Some(sni) = sni_opt {
                if sni > 8 && sni < buf.len() {
                    points.push(sni);
                    if sni + 6 < buf.len() {
                        points.push(sni + 6);
                    }
                }
            }
        }
        _ => {
            if let Some(sni) = sni_opt {
                if sni > 5 && sni < buf.len() {
                    points.push(sni);
                }
            }
        }
    }
    if points.is_empty() {
        if let Some(sni) = sni_opt {
            if sni > 5 && sni < buf.len() {
                points.push(sni);
            }
        }
    }
    points
}

pub struct TlsClientHelloSplitStream<S> {
    inner: S,
    enabled: bool,
    record_fragment: bool,
    split_mode: String,
    splits: Vec<usize>,
    global_written: usize,
    delay: Duration,
    state: SplitStreamState,
}

impl<S> TlsClientHelloSplitStream<S> {
    pub fn new(inner: S, split_pos: usize, delay: Duration) -> Self {
        Self::new_with_options(inner, split_pos > 0, delay, false)
    }

    pub fn new_with_options(
        inner: S,
        tcp_split: bool,
        delay: Duration,
        record_fragment: bool,
    ) -> Self {
        Self::new_with_strategy(inner, tcp_split, "sni_mid", delay, record_fragment)
    }

    pub fn new_with_strategy(
        inner: S,
        tcp_split: bool,
        split_mode: &str,
        delay: Duration,
        record_fragment: bool,
    ) -> Self {
        Self {
            inner,
            enabled: tcp_split,
            record_fragment,
            split_mode: split_mode.trim().to_string(),
            splits: Vec::new(),
            global_written: 0,
            delay,
            state: SplitStreamState::Init,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TlsClientHelloSplitStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsClientHelloSplitStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        loop {
            let this = self.as_mut().get_mut();
            match &mut this.state {
                SplitStreamState::Init => {
                    if this.record_fragment
                        && buf.len() >= 9
                        && buf[0] == 0x16
                        && buf[1] == 0x03
                        && (1..=4).contains(&buf[2])
                        && buf[5] == 0x01
                    {
                        let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                        if rec_len >= 2 && rec_len <= 16384 && 5 + rec_len <= buf.len() {
                            let split_payload_pos = match find_sni_split_pos(&buf[..5 + rec_len]) {
                                Some(sni_wire) if sni_wire > 5 && sni_wire < 5 + rec_len => {
                                    sni_wire - 5
                                }
                                _ => (rec_len / 2).clamp(1, rec_len - 1),
                            };
                            let p1_len = split_payload_pos;
                            let p2_len = rec_len - split_payload_pos;
                            let mut rewritten = Vec::with_capacity(10 + rec_len);
                            rewritten.extend_from_slice(&[
                                0x16,
                                buf[1],
                                buf[2],
                                (p1_len >> 8) as u8,
                                p1_len as u8,
                            ]);
                            rewritten.extend_from_slice(&buf[5..5 + split_payload_pos]);
                            rewritten.extend_from_slice(&[
                                0x16,
                                buf[1],
                                buf[2],
                                (p2_len >> 8) as u8,
                                p2_len as u8,
                            ]);
                            rewritten.extend_from_slice(&buf[5 + split_payload_pos..5 + rec_len]);

                            let tcp_split_at = if this.enabled {
                                Some(5 + split_payload_pos)
                            } else {
                                None
                            };
                            crate::ldebug!(
                                "TLS ClientHello 0x16 record fragmentation applied: orig_rec_len={}, p1_len={}, p2_len={}, tcp_split={}",
                                rec_len,
                                p1_len,
                                p2_len,
                                this.enabled
                            );
                            this.state = SplitStreamState::RecordPending(PendingRecordWrite {
                                data: rewritten,
                                offset: 0,
                                tcp_split_at,
                                flushed_split: false,
                                orig_consumed: 5 + rec_len,
                            });
                            continue;
                        }
                    }

                    if !this.enabled || buf.len() < 9 || buf.first() != Some(&0x16) {
                        this.state = SplitStreamState::Done;
                        return Pin::new(&mut this.inner).poll_write(cx, buf);
                    }

                    if this.splits.is_empty() {
                        let splits = find_tls_split_points(buf, &this.split_mode);

                        if splits.is_empty() {
                            this.state = SplitStreamState::Done;
                            return Pin::new(&mut this.inner).poll_write(cx, buf);
                        }

                        crate::ldebug!(
                            "TLS ClientHello anti-DPI split applied ({}): total_len={}, splits={:?}, delay={:?}",
                            this.split_mode,
                            buf.len(),
                            splits,
                            this.delay
                        );

                        this.splits = splits;
                        this.global_written = 0;
                    }
                }
                SplitStreamState::RecordPending(pending) => {
                    if let Some(split_at) = pending.tcp_split_at {
                        if !pending.flushed_split {
                            if pending.offset < split_at {
                                let chunk = &pending.data[pending.offset..split_at];
                                match Pin::new(&mut this.inner).poll_write(cx, chunk) {
                                    Poll::Ready(Ok(0)) => return Poll::Ready(Ok(0)),
                                    Poll::Ready(Ok(n)) => {
                                        pending.offset += n;
                                        continue;
                                    }
                                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                    Poll::Pending => return Poll::Pending,
                                }
                            } else {
                                match Pin::new(&mut this.inner).poll_flush(cx) {
                                    Poll::Ready(Ok(())) => {
                                        pending.flushed_split = true;
                                        if this.delay > Duration::ZERO {
                                            let prev = std::mem::replace(
                                                &mut this.state,
                                                SplitStreamState::Done,
                                            );
                                            if let SplitStreamState::RecordPending(pending) = prev {
                                                this.state = SplitStreamState::RecordDelaying {
                                                    pending,
                                                    sleep: Box::pin(tokio::time::sleep(this.delay)),
                                                };
                                            }
                                        }
                                        continue;
                                    }
                                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                    Poll::Pending => return Poll::Pending,
                                }
                            }
                        }
                    }

                    if pending.offset < pending.data.len() {
                        let chunk = &pending.data[pending.offset..];
                        match Pin::new(&mut this.inner).poll_write(cx, chunk) {
                            Poll::Ready(Ok(0)) => return Poll::Ready(Ok(0)),
                            Poll::Ready(Ok(n)) => {
                                pending.offset += n;
                                continue;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    } else {
                        let consumed = pending.orig_consumed;
                        this.state = SplitStreamState::Done;
                        return Poll::Ready(Ok(consumed));
                    }
                }
                SplitStreamState::RecordDelaying { sleep, .. } => {
                    match sleep.as_mut().poll(cx) {
                        Poll::Ready(()) => {
                            let prev = std::mem::replace(&mut this.state, SplitStreamState::Done);
                            if let SplitStreamState::RecordDelaying { pending, .. } = prev {
                                this.state = SplitStreamState::RecordPending(pending);
                            }
                            continue;
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                SplitStreamState::Flushing => {
                    match Pin::new(&mut this.inner).poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            if this.delay > Duration::ZERO {
                                this.state = SplitStreamState::Delaying {
                                    sleep: Box::pin(tokio::time::sleep(this.delay)),
                                };
                                continue;
                            } else {
                                this.state = SplitStreamState::WritingRest;
                                continue;
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                SplitStreamState::Delaying { sleep } => {
                    match sleep.as_mut().poll(cx) {
                        Poll::Ready(()) => {
                            this.state = SplitStreamState::WritingRest;
                            continue;
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                SplitStreamState::WritingRest | SplitStreamState::Done => {
                    return Pin::new(&mut this.inner).poll_write(cx, buf);
                }
            }

            let this = self.as_mut().get_mut();
            if let Some(&next_split) = this.splits.iter().find(|&&s| s > this.global_written) {
                let bytes_needed = next_split - this.global_written;
                let chunk_len = bytes_needed.min(buf.len());
                let chunk = &buf[..chunk_len];

                let n = match Pin::new(&mut this.inner).poll_write(cx, chunk) {
                    Poll::Ready(Ok(n)) => n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                };

                if n == 0 {
                    return Poll::Ready(Ok(0));
                }

                this.global_written += n;
                if this.global_written >= next_split {
                    this.state = SplitStreamState::Flushing;
                }
                return Poll::Ready(Ok(n));
            } else {
                let n = match Pin::new(&mut this.inner).poll_write(cx, buf) {
                    Poll::Ready(Ok(n)) => n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                };
                if n == 0 {
                    return Poll::Ready(Ok(0));
                }
                this.global_written += n;
                this.state = SplitStreamState::Done;
                return Poll::Ready(Ok(n));
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// WsStream: Unified transport wrapper for TLS and plain TCP WebSocket
// ---------------------------------------------------------------------------

pub enum WsStream {
    Tls(TlsStream<TlsClientHelloSplitStream<TcpStream>>),
    Plain(TcpStream),
}

impl WsStream {
    #[inline]
    fn tcp_stream(&self) -> &TcpStream {
        match self {
            WsStream::Tls(s) => s.get_ref().0.get_ref(),
            WsStream::Plain(s) => s,
        }
    }
}

#[cfg(unix)]
#[inline]
fn extract_raw_sock(stream: &TcpStream) -> std::os::fd::RawFd {
    use std::os::fd::AsRawFd;
    stream.as_raw_fd()
}

#[cfg(windows)]
#[inline]
fn extract_raw_sock(stream: &TcpStream) -> std::os::windows::io::RawSocket {
    use std::os::windows::io::AsRawSocket;
    stream.as_raw_socket()
}

impl AsyncRead for WsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
            WsStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            WsStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
            WsStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsStream::Tls(s) => Pin::new(s).poll_flush(cx),
            WsStream::Plain(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
            WsStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

// ---------------------------------------------------------------------------
// RawWebSocket
// ---------------------------------------------------------------------------

struct WriterState {
    half: tokio::io::WriteHalf<WsStream>,
    scratch: Vec<u8>,
}

pub struct RawWebSocket {
    reader: tokio::sync::Mutex<BufReader<tokio::io::ReadHalf<WsStream>>>,
    writer: tokio::sync::Mutex<WriterState>,
    #[cfg(unix)]
    raw_sock: std::os::fd::RawFd,
    #[cfg(windows)]
    raw_sock: std::os::windows::io::RawSocket,
    pub closed: AtomicBool,
    closed_token: CancellationToken,
    buffered_payload: tokio::sync::Mutex<Option<Vec<u8>>>,
    pub early_data_sent: bool,
    pub flow_controlled: bool,
    last_frame_activity_ms: AtomicU64,
    last_send_activity_ms: AtomicU64,
    ping_sending: AtomicBool,
    awaiting_pong_active: AtomicBool,
    awaiting_pong: parking_lot::Mutex<Option<(u64, Instant)>>,
    heartbeat_nonce: AtomicU64,
    recovery_scope: String,
    pub peer_ip: parking_lot::RwLock<Option<std::net::IpAddr>>,
    pub colo: String,
    pub asn: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatPolicy {
    pub idle_before_ping: Duration,
    pub pong_deadline: Duration,
}

impl HeartbeatPolicy {
    pub fn effective() -> Self {
        let profile = crate::network_profile::get_profile();
        if profile.websocket_keep_alive_seconds > 0 {
            let base = profile.websocket_keep_alive_seconds.clamp(15, 120);
            let effective_secs = crate::config::effective_keep_alive_secs_with_qos(
                if !profile.screen_on || profile.power_save_mode {
                    base.max(60)
                } else {
                    base
                },
            );
            let idle = Duration::from_secs(effective_secs);
            return Self {
                idle_before_ping: idle,
                pong_deadline: Duration::from_secs((idle.as_secs() / 2).clamp(10, 25)),
            };
        }
        match (profile.power_save_mode, profile.screen_on, profile.cellular) {
            (true, _, _) => Self {
                idle_before_ping: Duration::from_secs(60),
                pong_deadline: Duration::from_secs(20),
            },
            (false, false, _) => Self {
                idle_before_ping: Duration::from_secs(60),
                pong_deadline: Duration::from_secs(20),
            },
            (false, true, true) => Self {
                idle_before_ping: Duration::from_secs(45),
                pong_deadline: Duration::from_secs(20),
            },
            (false, true, false) => Self {
                idle_before_ping: Duration::from_secs(60),
                pong_deadline: Duration::from_secs(20),
            },
        }
    }
}

static HEARTBEAT_EPOCH: Lazy<Instant> = Lazy::new(Instant::now);

#[inline]
fn heartbeat_now_ms() -> u64 {
    HEARTBEAT_EPOCH.elapsed().as_millis() as u64
}

impl RawWebSocket {
    #[inline]
    pub fn closed_token(&self) -> CancellationToken {
        self.closed_token.clone()
    }

    fn refresh_tcp_keepalive(&self) {
        if self.is_closed() {
            return;
        }
        // SAFETY: `self.reader` and `self.writer` own both halves of `tokio::io::split(WsStream)`
        // for the entire lifetime of `Self`, so `self.raw_sock` refers to a live open socket.
        #[cfg(unix)]
        unsafe {
            let borrowed = std::os::fd::BorrowedFd::borrow_raw(self.raw_sock);
            let sock_ref = socket2::SockRef::from(&borrowed);
            apply_tcp_keepalive(&sock_ref);
        }
        #[cfg(windows)]
        unsafe {
            let borrowed = std::os::windows::io::BorrowedSocket::borrow_raw(self.raw_sock);
            let sock_ref = socket2::SockRef::from(&borrowed);
            apply_tcp_keepalive(&sock_ref);
        }
    }

    #[inline]
    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        self.closed_token.cancel();
    }

    pub fn colo(&self) -> &str {
        &self.colo
    }

    pub fn set_peer_ip(&self, ip: std::net::IpAddr) {
        *self.peer_ip.write() = Some(ip);
    }

    pub fn peer_ip(&self) -> Option<std::net::IpAddr> {
        *self.peer_ip.read()
    }

    pub fn recovery_scope(&self) -> &str {
        &self.recovery_scope
    }

    fn record_frame_activity(&self) {
        self.last_frame_activity_ms
            .store(heartbeat_now_ms(), Ordering::Relaxed);
        // Any received data/control frame proves the return path is alive.
        if self.awaiting_pong_active.swap(false, Ordering::AcqRel) {
            *self.awaiting_pong.lock() = None;
        }
    }

    fn record_pong(&self, _payload: &[u8]) {
        self.record_frame_activity();
    }

    pub fn record_send_activity(&self) {
        self.last_send_activity_ms
            .store(heartbeat_now_ms(), Ordering::Relaxed);
    }

    pub fn heartbeat_is_waiting_for_pong(&self) -> bool {
        self.awaiting_pong_active.load(Ordering::Acquire)
    }

    pub fn heartbeat_idle_for(&self) -> Duration {
        let last_ms = self.last_frame_activity_ms.load(Ordering::Relaxed);
        Duration::from_millis(heartbeat_now_ms().saturating_sub(last_ms))
    }

    /// Runs the sole heartbeat policy for this physical WebSocket connection.
    /// The receive loop observes PONG frames; this task only schedules PING and
    /// enforces its deadline, so heartbeat always uses the connection's 5-tuple.
    pub async fn run_heartbeat(&self, cancel: CancellationToken) -> Result<(), WsError> {
        self.run_heartbeat_loop(cancel, None, WS_HEARTBEAT_CHECK_INTERVAL, true)
            .await
    }

    async fn run_heartbeat_loop(
        &self,
        cancel: CancellationToken,
        policy_override: Option<HeartbeatPolicy>,
        check_interval: Duration,
        jitter: bool,
    ) -> Result<(), WsError> {
        if policy_override.is_none() {
            self.refresh_tcp_keepalive();
        }
        loop {
            if self.is_closed() {
                self.closed_token.cancel();
                return Err(WsError::Other("WebSocket closed".to_string()));
            }

            let policy = policy_override.unwrap_or_else(HeartbeatPolicy::effective);
            let now = Instant::now();
            let now_epoch_ms = heartbeat_now_ms();
            let last_rx_ms = self.last_frame_activity_ms.load(Ordering::Relaxed);
            let elapsed_rx = Duration::from_millis(now_epoch_ms.saturating_sub(last_rx_ms));

            let (action, next_wait) = {
                let pending = if self.awaiting_pong_active.load(Ordering::Acquire) {
                    *self.awaiting_pong.lock()
                } else {
                    None
                };
                match pending {
                    Some((_, sent_at)) => {
                        if self.ping_sending.load(Ordering::Acquire) {
                            (0, Duration::from_secs(1).min(policy.pong_deadline))
                        } else {
                            let elapsed_sent = now.saturating_duration_since(sent_at);
                            if elapsed_sent >= policy.pong_deadline
                                && elapsed_rx >= policy.pong_deadline
                            {
                                (2, Duration::ZERO)
                            } else {
                                let rem_sent = policy.pong_deadline.saturating_sub(elapsed_sent);
                                let rem_rx = policy.pong_deadline.saturating_sub(elapsed_rx);
                                (0, rem_sent.max(rem_rx))
                            }
                        }
                    }
                    None => {
                        if elapsed_rx >= policy.idle_before_ping {
                            (1, Duration::ZERO)
                        } else {
                            (0, policy.idle_before_ping.saturating_sub(elapsed_rx))
                        }
                    }
                }
            };

            match action {
                1 => {
                    tokio::select! {
                        _ = cancel.cancelled() => return Ok(()),
                        result = self.send_heartbeat_ping() => result?,
                    }
                    continue;
                }
                2 => {
                    crate::recovery::record(
                        &self.recovery_scope,
                        crate::recovery::RecoveryCause::EstablishedStall,
                    );
                    crate::autopilot::record_idle_nat_drop();
                    self.mark_closed();
                    return Err(WsError::Other(
                        "WebSocket heartbeat pong deadline exceeded".to_string(),
                    ));
                }
                _ => {}
            }

            let delay = if policy_override.is_some() {
                next_wait
                    .min(check_interval.max(Duration::from_millis(1)))
                    .max(Duration::from_millis(1))
            } else if jitter {
                let base_ms = next_wait.as_millis().max(100) as u64;
                if base_ms >= 5_000 {
                    // Align heartbeats onto a shared 5-second monotonic grid (both screen-on
                    // and screen-off) so idle WebSockets coalesce into one radio tail window.
                    let target_epoch_ms = now_epoch_ms.saturating_add(base_ms);
                    let aligned_epoch_ms = target_epoch_ms.div_ceil(5_000) * 5_000;
                    Duration::from_millis(aligned_epoch_ms.saturating_sub(now_epoch_ms).max(100))
                } else {
                    let spread_ms = (base_ms / 20).clamp(1, 1_500);
                    let offset = rand::random::<u64>() % (spread_ms + 1);
                    Duration::from_millis(base_ms + offset)
                }
            } else {
                next_wait.max(Duration::from_millis(1))
            };

            if policy_override.is_some() {
                tokio::select! {
                    _ = cancel.cancelled() => return Ok(()),
                    _ = self.closed_token.cancelled() => {
                        return Err(WsError::Other("WebSocket closed".to_string()));
                    }
                    _ = tokio::time::sleep(delay) => {}
                }
            } else {
                tokio::select! {
                    _ = cancel.cancelled() => return Ok(()),
                    _ = self.closed_token.cancelled() => {
                        return Err(WsError::Other("WebSocket closed".to_string()));
                    }
                    _ = crate::config::POWER_STATE_NOTIFY.notified() => {
                        self.refresh_tcp_keepalive();
                    }
                    _ = crate::config::SCREEN_WAKE_NOTIFY.notified() => {
                        self.refresh_tcp_keepalive();
                    }
                    _ = tokio::time::sleep(delay) => {}
                }
            }
        }
    }

    #[cfg(any(test, feature = "heartbeat-test-utils"))]
    #[doc(hidden)]
    pub fn from_plain_stream_for_heartbeat_test(stream: TcpStream) -> Self {
        #[cfg(any(unix, windows))]
        let raw_sock = extract_raw_sock(&stream);
        let (read_half, write_half) = tokio::io::split(WsStream::Plain(stream));
        let now_ms = heartbeat_now_ms();
        Self {
            reader: tokio::sync::Mutex::new(BufReader::with_capacity(32 * 1024, read_half)),
            writer: tokio::sync::Mutex::new(WriterState {
                half: write_half,
                scratch: Vec::with_capacity(4096),
            }),
            #[cfg(any(unix, windows))]
            raw_sock,
            closed: AtomicBool::new(false),
            closed_token: CancellationToken::new(),
            buffered_payload: tokio::sync::Mutex::new(None),
            early_data_sent: false,
            flow_controlled: false,
            last_frame_activity_ms: AtomicU64::new(now_ms),
            last_send_activity_ms: AtomicU64::new(now_ms),
            ping_sending: AtomicBool::new(false),
            awaiting_pong_active: AtomicBool::new(false),
            awaiting_pong: parking_lot::Mutex::new(None),
            heartbeat_nonce: AtomicU64::new(0),
            recovery_scope: "heartbeat-test".to_string(),
            peer_ip: parking_lot::RwLock::new(None),
            colo: String::new(),
            asn: String::new(),
        }
    }

    #[cfg(any(test, feature = "heartbeat-test-utils"))]
    #[doc(hidden)]
    pub async fn run_heartbeat_for_test(
        &self,
        cancel: CancellationToken,
        idle_before_ping: Duration,
        pong_deadline: Duration,
        check_interval: Duration,
    ) -> Result<(), WsError> {
        self.run_heartbeat_loop(
            cancel,
            Some(HeartbeatPolicy {
                idle_before_ping,
                pong_deadline,
            }),
            check_interval,
            false,
        )
        .await
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// Non-blocking liveness probe for idle pooled WebSocket sockets.
    /// Polls `BufReader::poll_fill_buf` with a no-op waker: `Poll::Pending` proves the
    /// underlying socket is quiet and open (including transparent TLS 1.3 session ticket drain),
    /// while EOF, IO/TLS error, or unexpected early data marks it closed and returns `false`.
    pub fn is_idle_alive(&self) -> bool {
        if self.is_closed() {
            return false;
        }
        let Ok(mut reader) = self.reader.try_lock() else {
            return false;
        };
        let waker = futures_util::task::noop_waker_ref();
        let mut cx = Context::from_waker(waker);
        match Pin::new(&mut *reader).poll_fill_buf(&mut cx) {
            Poll::Pending => true,
            Poll::Ready(Ok(&[])) | Poll::Ready(Ok(_)) | Poll::Ready(Err(_)) => {
                self.mark_closed();
                false
            }
        }
    }

    pub async fn send_chunked(&self, data: &[u8], max_chunk_len: usize) -> Result<(), WsError> {
        if data.is_empty() {
            return Ok(());
        }
        let limit = max_chunk_len.max(1024);
        if data.len() <= limit {
            return self.send(data).await;
        }
        for chunk in data.chunks(limit) {
            self.send(chunk).await?;
        }
        Ok(())
    }

    pub async fn send(&self, data: &[u8]) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Other("WebSocket closed".to_string()));
        }
        self.record_send_activity();
        let mut writer = self.writer.lock().await;
        if data.len() <= MAX_FRAME_PAYLOAD as usize {
            writer.scratch.clear();
            append_frame_ext(&mut writer.scratch, OP_BINARY, data, true, true);
            let WriterState { half, scratch } = &mut *writer;
            let res = self.write_buf_locked(half, scratch, WS_WRITE_TIMEOUT).await;
            if scratch.capacity() > 256 * 1024 {
                *scratch = Vec::with_capacity(64 * 1024);
            }
            res
        } else {
            // RFC 6455 Fragmented message if payload exceeds max frame limit
            let max_frame = MAX_FRAME_PAYLOAD as usize;
            let total_chunks = data.len().div_ceil(max_frame);
            let WriterState { half, scratch } = &mut *writer;
            let write_fut = async {
                for (i, chunk) in data.chunks(max_frame).enumerate() {
                    let opcode = if i == 0 { OP_BINARY } else { OP_CONTINUATION };
                    let fin = i == total_chunks - 1;
                    scratch.clear();
                    append_frame_ext(scratch, opcode, chunk, true, fin);
                    half.write_all(scratch).await?;
                }
                half.flush().await
            };
            let res = match tokio::time::timeout(WS_WRITE_TIMEOUT, write_fut).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => {
                    self.mark_closed();
                    Err(WsError::Io(e))
                }
                Err(_) => {
                    self.mark_closed();
                    Err(WsError::Timeout)
                }
            };
            if scratch.capacity() > 256 * 1024 {
                *scratch = Vec::with_capacity(64 * 1024);
            }
            res
        }
    }

    pub async fn send_batch(&self, parts: &[Vec<u8>]) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Other("WebSocket closed".to_string()));
        }
        if parts.is_empty() {
            return Ok(());
        }
        self.record_send_activity();

        let total_payload: usize = parts.iter().map(|p| p.len()).sum();
        let mut writer = self.writer.lock().await;
        let WriterState { half, scratch } = &mut *writer;
        if total_payload <= 256 * 1024 {
            scratch.clear();
            let max_frame = MAX_FRAME_PAYLOAD as usize;
            for part in parts {
                if part.len() <= max_frame {
                    append_frame_ext(scratch, OP_BINARY, part, true, true);
                } else {
                    let total_chunks = part.len().div_ceil(max_frame);
                    for (i, chunk) in part.chunks(max_frame).enumerate() {
                        let opcode = if i == 0 { OP_BINARY } else { OP_CONTINUATION };
                        let fin = i == total_chunks - 1;
                        append_frame_ext(scratch, opcode, chunk, true, fin);
                    }
                }
            }
            let res = self.write_buf_locked(half, scratch, WS_WRITE_TIMEOUT).await;
            if scratch.capacity() > 256 * 1024 {
                *scratch = Vec::with_capacity(64 * 1024);
            }
            return res;
        }

        let max_frame = MAX_FRAME_PAYLOAD as usize;
        let write_fut = async {
            for part in parts {
                if part.len() <= max_frame {
                    scratch.clear();
                    append_frame_ext(scratch, OP_BINARY, part, true, true);
                    half.write_all(scratch).await?;
                } else {
                    let total_chunks = part.len().div_ceil(max_frame);
                    for (i, chunk) in part.chunks(max_frame).enumerate() {
                        let opcode = if i == 0 { OP_BINARY } else { OP_CONTINUATION };
                        let fin = i == total_chunks - 1;
                        scratch.clear();
                        append_frame_ext(scratch, opcode, chunk, true, fin);
                        half.write_all(scratch).await?;
                    }
                }
            }
            half.flush().await
        };
        let res = match tokio::time::timeout(WS_WRITE_TIMEOUT, write_fut).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.mark_closed();
                Err(WsError::Io(e))
            }
            Err(_) => {
                self.mark_closed();
                Err(WsError::Timeout)
            }
        };
        if scratch.capacity() > 256 * 1024 {
            *scratch = Vec::with_capacity(64 * 1024);
        }
        res
    }

    /// Zero-allocation batch send from `chunk` and `scratch_buf` indexed by `(from_chunk, start, end)`.
    pub async fn send_ranges(
        &self,
        chunk: &[u8],
        scratch_buf: &[u8],
        ranges: &[(bool, usize, usize)],
    ) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Other("WebSocket closed".to_string()));
        }
        if ranges.is_empty() {
            return Ok(());
        }
        self.record_send_activity();

        let total_payload: usize = ranges.iter().map(|&(_, s, e)| e - s).sum();
        let mut writer = self.writer.lock().await;
        let WriterState { half, scratch } = &mut *writer;
        let max_frame = MAX_FRAME_PAYLOAD as usize;
        if total_payload <= 256 * 1024 {
            scratch.clear();
            for &(from_chunk, s, e) in ranges {
                let part = if from_chunk { &chunk[s..e] } else { &scratch_buf[s..e] };
                if part.len() <= max_frame {
                    append_frame_ext(scratch, OP_BINARY, part, true, true);
                } else {
                    let total_chunks = part.len().div_ceil(max_frame);
                    for (i, sub) in part.chunks(max_frame).enumerate() {
                        let opcode = if i == 0 { OP_BINARY } else { OP_CONTINUATION };
                        let fin = i == total_chunks - 1;
                        append_frame_ext(scratch, opcode, sub, true, fin);
                    }
                }
            }
            let res = self.write_buf_locked(half, scratch, WS_WRITE_TIMEOUT).await;
            if scratch.capacity() > 256 * 1024 {
                *scratch = Vec::with_capacity(64 * 1024);
            }
            return res;
        }

        let write_fut = async {
            for &(from_chunk, s, e) in ranges {
                let part = if from_chunk { &chunk[s..e] } else { &scratch_buf[s..e] };
                if part.len() <= max_frame {
                    scratch.clear();
                    append_frame_ext(scratch, OP_BINARY, part, true, true);
                    half.write_all(scratch).await?;
                } else {
                    let total_chunks = part.len().div_ceil(max_frame);
                    for (i, sub) in part.chunks(max_frame).enumerate() {
                        let opcode = if i == 0 { OP_BINARY } else { OP_CONTINUATION };
                        let fin = i == total_chunks - 1;
                        scratch.clear();
                        append_frame_ext(scratch, opcode, sub, true, fin);
                        half.write_all(scratch).await?;
                    }
                }
            }
            half.flush().await
        };
        let res = match tokio::time::timeout(WS_WRITE_TIMEOUT, write_fut).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.mark_closed();
                Err(WsError::Io(e))
            }
            Err(_) => {
                self.mark_closed();
                Err(WsError::Timeout)
            }
        };
        if scratch.capacity() > 256 * 1024 {
            *scratch = Vec::with_capacity(64 * 1024);
        }
        res
    }

    async fn send_heartbeat_ping(&self) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Other("WebSocket closed".to_string()));
        }
        // Queue fairly behind the current frame. Lock contention is neither a
        // failed heartbeat nor evidence that the peer is receiving our traffic.
        let mut writer = self.writer.lock().await;
        if self.is_closed() {
            return Err(WsError::Other("WebSocket closed".to_string()));
        }
        let nonce = self
            .heartbeat_nonce
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        struct PingSendingGuard<'a>(&'a AtomicBool);
        impl Drop for PingSendingGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        self.ping_sending.store(true, Ordering::Release);
        let _sending_guard = PingSendingGuard(&self.ping_sending);
        {
            let mut state = self.awaiting_pong.lock();
            if state.is_some() {
                return Ok(());
            }
            *state = Some((nonce, Instant::now()));
            self.awaiting_pong_active.store(true, Ordering::Release);
        }
        writer.scratch.clear();
        append_frame_ext(&mut writer.scratch, OP_PING, &nonce.to_be_bytes(), true, true);
        let WriterState { half, scratch } = &mut *writer;
        if let Err(error) = self.write_buf_locked(half, scratch, WS_CONTROL_TIMEOUT).await {
            let mut state = self.awaiting_pong.lock();
            *state = None;
            self.awaiting_pong_active.store(false, Ordering::Release);
            return Err(error);
        }
        let mut state = self.awaiting_pong.lock();
        if state.map(|pending| pending.0) == Some(nonce) {
            *state = Some((nonce, Instant::now()));
        }
        Ok(())
    }

    async fn write_buf_locked(
        &self,
        half: &mut tokio::io::WriteHalf<WsStream>,
        buf: &[u8],
        timeout: Duration,
    ) -> Result<(), WsError> {
        let io_fut = async {
            half.write_all(buf).await?;
            half.flush().await
        };
        match tokio::time::timeout(timeout, io_fut).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.mark_closed();
                Err(WsError::Io(e))
            }
            Err(_) => {
                self.mark_closed();
                Err(WsError::Timeout)
            }
        }
    }

    pub async fn recv(&self) -> Result<Vec<u8>, WsError> {
        let mut out = Vec::new();
        self.recv_inner_into(None, &mut out).await?;
        Ok(out)
    }

    pub async fn recv_into(&self, out: &mut Vec<u8>) -> Result<(), WsError> {
        self.recv_inner_into(None, out).await
    }

    /// Sends an RFC 6455 CLOSE control frame without locally cancelling `closed_token`,
    /// allowing half-closed download drains to complete until the peer echoes CLOSE.
    pub async fn send_close_frame(&self) {
        if self.is_closed() {
            return;
        }
        let mut writer = self.writer.lock().await;
        if self.is_closed() {
            return;
        }
        writer.scratch.clear();
        append_frame_ext(&mut writer.scratch, OP_CLOSE, &[], true, true);
        let WriterState { half, scratch } = &mut *writer;
        let _ = self
            .write_buf_locked(half, scratch, WS_CONTROL_TIMEOUT.min(Duration::from_secs(5)))
            .await;
    }

    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            self.closed_token.cancel();
            return;
        }
        self.closed_token.cancel();
        let mut writer = self.writer.lock().await;
        writer.scratch.clear();
        append_frame_ext(&mut writer.scratch, OP_CLOSE, &[], true, true);
        let WriterState { half, scratch } = &mut *writer;
        let _ = self.write_buf_locked(half, scratch, WS_CONTROL_TIMEOUT).await;
    }

    pub async fn recv_with_timeout(&self, dur: Duration) -> Result<Vec<u8>, WsError> {
        let deadline = tokio::time::Instant::now() + dur;
        let mut out = Vec::new();
        self.recv_inner_into(Some(deadline), &mut out).await?;
        Ok(out)
    }

    async fn recv_inner_into(
        &self,
        deadline: Option<tokio::time::Instant>,
        out: &mut Vec<u8>,
    ) -> Result<(), WsError> {
        if let Some(buf) = self.buffered_payload.lock().await.take() {
            self.record_frame_activity();
            *out = buf;
            return Ok(());
        }
        let mut assembling_buf: Option<Vec<u8>> = None;
        loop {
            if self.is_closed() {
                return Err(WsError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF",
                )));
            }

            let (fin, opcode) = {
                let mut reader = self.reader.lock().await;
                let frame_fut = read_frame_locked_into(
                    &mut reader,
                    &self.last_frame_activity_ms,
                    &self.awaiting_pong_active,
                    &self.awaiting_pong,
                    out,
                );
                if let Some(dl) = deadline {
                    match tokio::time::timeout_at(dl, frame_fut).await {
                        Ok(Ok(meta)) => meta,
                        Ok(Err(e)) => {
                            self.mark_closed();
                            return Err(e);
                        }
                        Err(_) => {
                            self.mark_closed();
                            return Err(WsError::Timeout);
                        }
                    }
                } else {
                    match frame_fut.await {
                        Ok(meta) => meta,
                        Err(e) => {
                            self.mark_closed();
                            return Err(e);
                        }
                    }
                }
            };

            match opcode {
                OP_CLOSE => {
                    self.mark_closed();
                    if out.len() == 1 {
                        return Err(WsError::Other(
                            "WebSocket protocol error: invalid 1-byte close payload".to_string(),
                        ));
                    }
                    let code = if out.len() >= 2 {
                        u16::from_be_bytes([out[0], out[1]])
                    } else {
                        1005
                    };
                    let reason = if out.len() > 2 {
                        String::from_utf8_lossy(&out[2..]).to_string()
                    } else {
                        String::new()
                    };
                    ldebug!("WebSocket remote OP_CLOSE code={} reason='{}'", code, reason);
                    let close_len = out.len().min(2);
                    let reply_timeout = deadline
                        .map(|dl| {
                            WS_CONTROL_TIMEOUT
                                .min(dl.saturating_duration_since(tokio::time::Instant::now()))
                        })
                        .unwrap_or(WS_CONTROL_TIMEOUT);
                    if !reply_timeout.is_zero() {
                        let mut writer = self.writer.lock().await;
                        writer.scratch.clear();
                        append_frame_ext(&mut writer.scratch, OP_CLOSE, &out[..close_len], true, true);
                        let WriterState { half, scratch } = &mut *writer;
                        let _ = self.write_buf_locked(half, scratch, reply_timeout).await;
                    }
                    return Err(WsError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        if reason.is_empty() {
                            format!("EOF (code {})", code)
                        } else {
                            format!("EOF (code {}: {})", code, reason)
                        },
                    )));
                }
                OP_PING => {
                    self.record_frame_activity();
                    let pong_timeout = match deadline {
                        Some(dl) => {
                            let rem = dl.saturating_duration_since(tokio::time::Instant::now());
                            if rem.is_zero() {
                                self.mark_closed();
                                return Err(WsError::Timeout);
                            }
                            WS_CONTROL_TIMEOUT.min(rem)
                        }
                        None => WS_CONTROL_TIMEOUT,
                    };
                    {
                        let mut writer = self.writer.lock().await;
                        writer.scratch.clear();
                        append_frame_ext(&mut writer.scratch, OP_PONG, out, true, true);
                        let WriterState { half, scratch } = &mut *writer;
                        self.write_buf_locked(half, scratch, pong_timeout).await?;
                    }
                    continue;
                }
                OP_PONG => {
                    self.record_pong(out);
                    continue;
                }
                OP_TEXT | OP_BINARY => {
                    self.record_frame_activity();
                    if assembling_buf.is_some() {
                        self.mark_closed();
                        return Err(WsError::Other(
                            "WebSocket protocol error: unexpected data frame while fragmented message in progress"
                                .to_string(),
                        ));
                    }
                    if fin {
                        return Ok(());
                    } else {
                        assembling_buf = Some(std::mem::take(out));
                    }
                }
                OP_CONTINUATION => {
                    self.record_frame_activity();
                    if let Some(mut buf) = assembling_buf.take() {
                        if (buf.len() as u64) + (out.len() as u64) > MAX_FRAME_PAYLOAD {
                            self.mark_closed();
                            return Err(WsError::Other(format!(
                                "reassembled frame too large: {} bytes",
                                buf.len() + out.len()
                            )));
                        }
                        buf.extend_from_slice(out);
                        if fin {
                            *out = buf;
                            return Ok(());
                        } else {
                            assembling_buf = Some(buf);
                        }
                    } else {
                        self.mark_closed();
                        return Err(WsError::Other(
                            "WebSocket protocol error: unexpected continuation frame without initial data frame"
                                .to_string(),
                        ));
                    }
                }
                other => {
                    self.mark_closed();
                    return Err(WsError::Other(format!(
                        "WebSocket protocol error: unsupported opcode 0x{:x}",
                        other
                    )));
                }
            }
        }
    }
}

pub const MAX_FRAME_PAYLOAD: u64 = 4 * 1024 * 1024;

async fn read_frame_locked_into(
    reader: &mut BufReader<tokio::io::ReadHalf<WsStream>>,
    last_frame_activity_ms: &AtomicU64,
    awaiting_pong_active: &AtomicBool,
    awaiting_pong: &parking_lot::Mutex<Option<(u64, Instant)>>,
    out: &mut Vec<u8>,
) -> Result<(bool, u8), WsError> {
    let mut hdr = [0u8; 2];
    read_exact_active(
        reader,
        &mut hdr,
        last_frame_activity_ms,
        awaiting_pong_active,
        awaiting_pong,
    )
    .await?;

    let fin = (hdr[0] & 0x80) != 0;
    let rsv = hdr[0] & 0x70;
    if rsv != 0 {
        return Err(WsError::Other(format!(
            "WebSocket protocol error: non-zero RSV bits (0x{:02x})",
            rsv
        )));
    }
    let opcode = hdr[0] & 0x0F;
    if !matches!(
        opcode,
        OP_CONTINUATION | OP_TEXT | OP_BINARY | OP_CLOSE | OP_PING | OP_PONG
    ) {
        return Err(WsError::Other(format!(
            "WebSocket protocol error: unknown opcode 0x{:x}",
            opcode
        )));
    }

    let has_mask = (hdr[1] & 0x80) != 0;
    if has_mask {
        return Err(WsError::Other(
            "WebSocket protocol error: masked server frame".to_string(),
        ));
    }

    let mut length = (hdr[1] & 0x7F) as u64;
    if opcode >= 0x8 {
        if !fin {
            return Err(WsError::Other(format!(
                "WebSocket protocol error: fragmented control frame (opcode=0x{:x})",
                opcode
            )));
        }
        if length > 125 {
            return Err(WsError::Other(format!(
                "WebSocket protocol error: control frame too large (len_code={}, opcode=0x{:x})",
                length, opcode
            )));
        }
    }

    if length == 126 {
        let mut buf = [0u8; 2];
        read_exact_active(
            reader,
            &mut buf,
            last_frame_activity_ms,
            awaiting_pong_active,
            awaiting_pong,
        )
        .await?;
        length = BigEndian::read_u16(&buf) as u64;
    } else if length == 127 {
        let mut buf = [0u8; 8];
        read_exact_active(
            reader,
            &mut buf,
            last_frame_activity_ms,
            awaiting_pong_active,
            awaiting_pong,
        )
        .await?;
        length = BigEndian::read_u64(&buf);
    }

    if length > MAX_FRAME_PAYLOAD {
        return Err(WsError::Other(format!(
            "frame too large: {} bytes (max {})",
            length, MAX_FRAME_PAYLOAD
        )));
    }
    let len = length as usize;
    out.resize(len, 0);
    if len > 0 {
        read_exact_active(
            reader,
            out,
            last_frame_activity_ms,
            awaiting_pong_active,
            awaiting_pong,
        )
        .await?;
    }
    Ok((fin, opcode))
}

async fn read_exact_active(
    reader: &mut BufReader<tokio::io::ReadHalf<WsStream>>,
    mut remaining: &mut [u8],
    last_frame_activity_ms: &AtomicU64,
    awaiting_pong_active: &AtomicBool,
    awaiting_pong: &parking_lot::Mutex<Option<(u64, Instant)>>,
) -> Result<(), WsError> {
    let mut reads = 0u32;
    while !remaining.is_empty() {
        let n = reader.read(remaining).await?;
        if n == 0 {
            return Err(WsError::Io(std::io::ErrorKind::UnexpectedEof.into()));
        }
        reads += 1;
        if reads > 1 {
            last_frame_activity_ms.store(heartbeat_now_ms(), Ordering::Relaxed);
            if awaiting_pong_active.swap(false, Ordering::AcqRel) {
                *awaiting_pong.lock() = None;
            }
        }
        remaining = &mut remaining[n..];
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Frame builder
// ---------------------------------------------------------------------------

#[inline]
fn fast_ws_mask_key() -> [u8; 4] {
    std::thread_local! {
        static STATE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    STATE.with(|cell| {
        let mut x = cell.get();
        if x == 0 {
            x = rand::random::<u64>() | 1;
        }
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        cell.set(x);
        (x.wrapping_mul(0x2545_F491_4F6C_DD1D) as u32).to_ne_bytes()
    })
}

pub fn append_frame_ext(out: &mut Vec<u8>, opcode: u8, data: &[u8], mask: bool, fin: bool) {
    let length = data.len();
    let fb = if fin {
        0x80 | (opcode & 0x0F)
    } else {
        opcode & 0x0F
    };

    let mut header_size = 2;
    if mask {
        header_size += 4;
    }
    if (126..65536).contains(&length) {
        header_size += 2;
    } else if length >= 65536 {
        header_size += 8;
    }

    out.reserve(header_size + length);
    out.push(fb);

    let mask_bit = if mask { 0x80 } else { 0 };
    if length < 126 {
        out.push((length as u8) | mask_bit);
    } else if length < 65536 {
        out.push(126u8 | mask_bit);
        let mut len_bytes = [0u8; 2];
        BigEndian::write_u16(&mut len_bytes, length as u16);
        out.extend_from_slice(&len_bytes);
    } else {
        out.push(127u8 | mask_bit);
        let mut len_bytes = [0u8; 8];
        BigEndian::write_u64(&mut len_bytes, length as u64);
        out.extend_from_slice(&len_bytes);
    }

    if mask {
        let mask_key = fast_ws_mask_key();
        out.extend_from_slice(&mask_key);
        let payload_start = out.len();
        out.extend_from_slice(data);
        xor_mask_in_place(&mut out[payload_start..], &mask_key);
    } else {
        out.extend_from_slice(data);
    }
}

pub fn build_frame_ext(opcode: u8, data: &[u8], mask: bool, fin: bool) -> Vec<u8> {
    let mut result = Vec::with_capacity(14 + data.len());
    append_frame_ext(&mut result, opcode, data, mask, fin);
    result
}

pub fn build_frame(opcode: u8, data: &[u8], mask: bool) -> Vec<u8> {
    build_frame_ext(opcode, data, mask, true)
}

// ---------------------------------------------------------------------------
// Connection helpers
// ---------------------------------------------------------------------------

fn apply_tcp_keepalive(socket: &socket2::Socket) {
    let (idle_secs, intvl_secs) = if !crate::config::is_screen_on() || crate::config::is_power_save_mode() {
        // Screen off / power saver: relax kernel TCP keepalive to 180s so LTE/5G modems
        // can stay in RRC_IDLE (~5 mW), while userspace WebSocket PINGs coalesce at >= 60s.
        (180, 30)
    } else if crate::config::MOBILE_NETWORK.load(Ordering::Relaxed) {
        // Active screen + cellular: userspace WS PING probes at 45s (20s pong deadline),
        // so kernel SO_KEEPALIVE stays strictly above (75s) to prevent duplicate radio tail wakeups.
        (75, 15)
    } else {
        // Active screen + broadband Wi-Fi / Ethernet: 90s stays strictly above 60s+20s WS heartbeat.
        (90, 15)
    };
    #[allow(unused_mut)]
    let mut ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(idle_secs))
        .with_interval(Duration::from_secs(intvl_secs));
    #[cfg(any(
        target_os = "android",
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        ka = ka.with_retries(3);
    }
    let _ = socket.set_tcp_keepalive(&ka);
}

fn apply_socket_buffer_bounds(sock: &socket2::Socket) {
    let ceiling = crate::config::max_socket_buffer();
    let target_recv = RECV_BUF.load(Ordering::Relaxed);
    let target_send = SEND_BUF.load(Ordering::Relaxed);
    let qos = crate::config::get_battery_qos_level();

    if target_recv > 0 {
        let recv_size = target_recv.clamp(MIN_SOCKET_BUFFER, ceiling) as usize;
        let _ = sock.set_recv_buffer_size(recv_size);
    } else if qos >= 1 {
        let _ = sock.set_recv_buffer_size(ceiling.max(MIN_SOCKET_BUFFER) as usize);
    }
    if target_send > 0 {
        let send_size = target_send.clamp(MIN_SOCKET_BUFFER, ceiling) as usize;
        let _ = sock.set_send_buffer_size(send_size);
    } else if qos >= 1 {
        let _ = sock.set_send_buffer_size(ceiling.max(MIN_SOCKET_BUFFER) as usize);
    }
}

pub fn set_client_sock_opts(stream: &TcpStream) {
    let _ = stream.set_nodelay(TCP_NODELAY.load(Ordering::Relaxed));
    let sock = socket2::SockRef::from(stream);
    crate::platform::configure_socket_platform(&sock);
    // Note: Do NOT enable 15s TCP keepalive or clamp TCP_MAXSEG on 127.0.0.1 loopback sockets.
    // Both endpoints live on local loopback (MTU 65536), so loopback keepalive timers only
    // generate unnecessary kernel softirqs without traversing any NAT.
}

pub fn set_sock_opts(stream: &TcpStream) {
    let _ = stream.set_nodelay(TCP_NODELAY.load(Ordering::Relaxed));
    let sock = socket2::SockRef::from(stream);
    crate::platform::configure_socket_platform(&sock);

    let target_recv = RECV_BUF.load(Ordering::Relaxed);
    let target_send = SEND_BUF.load(Ordering::Relaxed);
    apply_socket_buffer_bounds(&sock);

    let actual_recv = sock.recv_buffer_size().unwrap_or(0) as i32;
    let actual_send = sock.send_buffer_size().unwrap_or(0) as i32;
    LAST_OS_RECV_BUF.store(actual_recv, Ordering::Relaxed);
    LAST_OS_SEND_BUF.store(actual_send, Ordering::Relaxed);
    SOCKETS_CONFIGURED_TOTAL.fetch_add(1, Ordering::Relaxed);
    let actual_pair = ((actual_recv as u32 as u64) << 32) | actual_send as u32 as u64;
    if LAST_LOGGED_OS_BUFFER_PAIR.swap(actual_pair, Ordering::Relaxed) != actual_pair {
        crate::linfo!(
            "Socket buffers applied to new socket: target_recv={} target_send={} os_recv={} os_send={}",
            target_recv,
            target_send,
            actual_recv,
            actual_send
        );
    }

    apply_tcp_keepalive(&sock);
    crate::platform::apply_mobile_mss_clamp(&sock);
}

pub async fn connect_outbound_tcp(
    addr: &SocketAddr,
    timeout: Duration,
) -> Result<TcpStream, WsError> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };

    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(WsError::Io)?;

    crate::platform::configure_socket_platform(&socket);
    let _ = socket.set_nonblocking(true);
    let _ = socket.set_nodelay(TCP_NODELAY.load(Ordering::Relaxed));

    apply_tcp_keepalive(&socket);
    crate::platform::apply_mobile_mss_clamp(&socket);
    apply_socket_buffer_bounds(&socket);

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = socket.as_raw_fd();
        if !crate::protect_socket_fd(fd) {
            crate::lwarn!(
                "protect_socket_fd(fd={}) returned false; aborting outbound TCP connect",
                fd
            );
            return Err(WsError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "socket protection callback failed",
            )));
        }
    }

    let target_sockaddr = socket2::SockAddr::from(*addr);
    match socket.connect(&target_sockaddr) {
        Ok(()) => {
            let std_stream: std::net::TcpStream = socket.into();
            let tokio_stream = TcpStream::from_std(std_stream).map_err(WsError::Io)?;
            Ok(tokio_stream)
        }
        Err(e) => {
            #[cfg(unix)]
            let is_in_progress = e.raw_os_error() == Some(libc::EINPROGRESS)
                || e.kind() == std::io::ErrorKind::WouldBlock;
            #[cfg(windows)]
            let is_in_progress = e.raw_os_error() == Some(10035)
                || e.kind() == std::io::ErrorKind::WouldBlock;
            #[cfg(not(any(unix, windows)))]
            let is_in_progress = e.kind() == std::io::ErrorKind::WouldBlock;

            if is_in_progress {
                let std_stream: std::net::TcpStream = socket.into();
                let tokio_stream = TcpStream::from_std(std_stream).map_err(WsError::Io)?;
                match tokio::time::timeout(timeout, tokio_stream.writable()).await {
                    Ok(Ok(())) => match tokio_stream.take_error() {
                        Ok(None) => Ok(tokio_stream),
                        Ok(Some(err)) => Err(WsError::Io(err)),
                        Err(err) => Err(WsError::Io(err)),
                    },
                    Ok(Err(io_err)) => Err(WsError::Io(io_err)),
                    Err(_) => Err(WsError::Timeout),
                }
            } else {
                Err(WsError::Io(e))
            }
        }
    }
}

pub fn ws_connect_timeout(timeout: f64) -> Duration {
    if timeout <= 0.0 {
        Duration::from_secs(5)
    } else {
        Duration::from_secs_f64(timeout)
    }
}

pub fn ws_handshake_timeout(total: Duration) -> Duration {
    if total <= Duration::ZERO || total > Duration::from_secs(10) {
        Duration::from_secs(10)
    } else {
        total
    }
}

pub fn compute_sec_websocket_accept(key: &str) -> String {
    const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut data = Vec::with_capacity(key.len() + WS_GUID.len());
    data.extend_from_slice(key.as_bytes());
    data.extend_from_slice(WS_GUID);
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &data);
    base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
}

/// Encodes raw binary data as a URL-safe unpadded Base64 string for RFC 8441 / Xray Sec-WebSocket-Protocol Early Data.
pub fn encode_ws_early_data(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Parses the early data maximum byte length from a WebSocket path (e.g., "/apiws?ed=2048" -> Some(2048)).
pub fn parse_early_data_header_len(path: &str) -> Option<usize> {
    if let Some(pos) = path.find("ed=") {
        let after = &path[pos + 3..];
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(limit) = digits.parse::<usize>() {
            if limit > 0 {
                return Some(limit);
            }
        }
    }
    None
}

pub fn server_name(domain: &str) -> ServerName<'static> {
    ServerName::try_from(domain.to_string())
        .unwrap_or_else(|_| ServerName::IpAddress("127.0.0.1".parse::<IpAddr>().unwrap().into()))
}

/// Connection Attempt Delay for Happy Eyeballs (RFC 8305 Section 5).
/// Uses the committed FSM profile, so RTT samples cannot bypass its dwell/cooldown.
pub fn compute_happy_eyeballs_delay() -> Duration {
    committed_happy_eyeballs_delay(
        crate::network_profile::get_profile().happy_eyeballs_delay_ms,
        MOBILE_NETWORK.load(Ordering::Relaxed),
    )
}

fn committed_happy_eyeballs_delay(committed_ms: u64, is_mobile: bool) -> Duration {
    let delay = if committed_ms == 0 {
        let profile = crate::network_profile::get_profile();
        let rtt = profile.transport_sli.smoothed_rtt_ms;
        if rtt > 0 {
            crate::config::HAPPY_EYEBALLS_RANGE_MS.clamp(rtt as u64)
        } else if is_mobile {
            180
        } else {
            150
        }
    } else {
        // Bounds are independent of the live transport: a handover cannot
        // silently change a committed timer while the policy is cooling down.
        ((committed_ms.clamp(50, 2000) + 25) / 50) * 50
    };
    Duration::from_millis(delay)
}

pub async fn ws_upgrade_stream(
    stream: WsStream,
    host_header: &str,
    path: &str,
    early_data: Option<&[u8]>,
    timeout: Duration,
) -> Result<RawWebSocket, WsError> {
    let relay = is_tcp_relay_path(path);
    if relay && early_data.is_some_and(|data| !data.is_empty()) {
        return Err(WsError::Other("TCP relay requires binary frames after readiness ACK".to_string()));
    }
    #[cfg(any(unix, windows))]
    let raw_sock = extract_raw_sock(stream.tcp_stream());
    let (read_half, mut write_half) = tokio::io::split(stream);

    let mut ws_key_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut ws_key_bytes);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(ws_key_bytes);

    let effective_path = if path.is_empty() { "/apiws" } else { path };
    let is_worker_path = effective_path.contains("dst=");

    let (sec_ws_proto_header, early_data_applied) = match early_data {
        Some(ed) if !ed.is_empty() => {
            let encoded = encode_ws_early_data(ed);
            (format!("Sec-WebSocket-Protocol: {}\r\n", encoded), true)
        }
        _ if relay || is_worker_path => (String::new(), false),
        _ => ("Sec-WebSocket-Protocol: binary\r\n".to_string(), false),
    };

    let browser_headers = if relay {
        String::new()
    } else {
        "Origin: https://web.telegram.org\r\n\
         User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n"
            .to_string()
    };

    let req = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         {}{}\r\n",
        effective_path,
        host_header,
        ws_key,
        browser_headers,
        sec_ws_proto_header
    );

    match tokio::time::timeout(timeout, write_half.write_all(req.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(WsError::Io(e)),
        Err(_) => return Err(WsError::Timeout),
    }

    let mut bufreader = BufReader::with_capacity(32 * 1024, read_half);

    let mut response_lines: Vec<String> = Vec::new();
    let read_result = tokio::time::timeout(timeout, async {
        loop {
            let line = read_line(&mut bufreader).await?;
            let line = line.trim_end_matches(['\r', '\n']).to_string();
            if line.is_empty() {
                break;
            }
            response_lines.push(line);
            if response_lines.len() > 100 {
                return Err(WsError::Other("too many HTTP headers".to_string()));
            }
        }
        Ok::<(), WsError>(())
    })
    .await;

    match read_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(WsError::Timeout),
    }

    if response_lines.is_empty() {
        return Err(WsError::Handshake(WsHandshakeError {
            status_code: 0,
            status_line: "empty response".to_string(),
            headers: HashMap::new(),
            location: String::new(),
        }));
    }

    let first_line = response_lines[0].clone();
    let parts: Vec<&str> = first_line.splitn(3, ' ').collect();
    let mut status_code = 0;
    if parts.len() >= 2 {
        status_code = parts[1].parse::<i32>().unwrap_or(0);
    }

    let mut headers = HashMap::new();
    for hl in &response_lines[1..] {
        if let Some(idx) = hl.find(':') {
            headers.insert(
                hl[..idx].trim().to_lowercase(),
                hl[idx + 1..].trim().to_string(),
            );
        }
    }

    if status_code == 101 {
        // RFC 6455: Upgrade header must be "websocket"
        let upgrade = headers
            .get("upgrade")
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        if upgrade != "websocket" {
            return Err(WsError::Handshake(WsHandshakeError {
                status_code,
                status_line: "Invalid Upgrade Header".to_string(),
                headers,
                location: String::new(),
            }));
        }

        // RFC 6455 Section 4.2.2: Sec-WebSocket-Accept = Base64(SHA1(Key + GUID))
        let expected_accept = compute_sec_websocket_accept(&ws_key);
        let actual_accept = headers
            .get("sec-websocket-accept")
            .cloned()
            .unwrap_or_default();

        if actual_accept != expected_accept {
            ldebug!(
                " ws handshake invalid Sec-WebSocket-Accept: expected={}, got={}",
                expected_accept,
                actual_accept
            );
            return Err(WsError::Handshake(WsHandshakeError {
                status_code,
                status_line: "Invalid Sec-WebSocket-Accept Header".to_string(),
                headers,
                location: String::new(),
            }));
        }

        let colo = crate::node_independence::extract_cf_colo(&headers);
        let cf_ray = headers.get("cf-ray").cloned().unwrap_or_else(|| "-".to_string());
        ldebug!("WebSocket upgrade 101: colo={} cf-ray={}", colo, cf_ray);
        let now_ms = heartbeat_now_ms();
        return Ok(RawWebSocket {
            reader: tokio::sync::Mutex::new(bufreader),
            writer: tokio::sync::Mutex::new(WriterState {
                half: write_half,
                scratch: Vec::with_capacity(4096),
            }),
            #[cfg(any(unix, windows))]
            raw_sock,
            closed: AtomicBool::new(false),
            closed_token: CancellationToken::new(),
            buffered_payload: tokio::sync::Mutex::new(None),
            early_data_sent: early_data_applied,
            flow_controlled: false,
            last_frame_activity_ms: AtomicU64::new(now_ms),
            last_send_activity_ms: AtomicU64::new(now_ms),
            ping_sending: AtomicBool::new(false),
            awaiting_pong_active: AtomicBool::new(false),
            awaiting_pong: parking_lot::Mutex::new(None),
            heartbeat_nonce: AtomicU64::new(0),
            recovery_scope: host_header.to_string(),
            peer_ip: parking_lot::RwLock::new(None),
            colo,
            asn: "UNKNOWN".to_string(),
        });
    }

    let location = headers.get("location").cloned().unwrap_or_default();
    let cf_ray = headers.get("cf-ray").cloned().unwrap_or_else(|| "-".to_string());
    lwarn!(
        "WebSocket handshake rejected HTTP {}: {} (cf-ray={})",
        status_code,
        first_line,
        cf_ray
    );
    Err(WsError::Handshake(WsHandshakeError {
        status_code,
        status_line: first_line,
        headers,
        location,
    }))
}

pub async fn ws_handshake_plain_ext(
    raw_conn: TcpStream,
    host_header: &str,
    path: &str,
    early_data: Option<&[u8]>,
    timeout: Duration,
) -> Result<RawWebSocket, WsError> {
    set_sock_opts(&raw_conn);
    ws_upgrade_stream(
        WsStream::Plain(raw_conn),
        host_header,
        path,
        early_data,
        timeout,
    )
    .await
}

#[derive(Debug, Clone)]
pub struct EdgeByteProbeReport {
    pub rtt_ms: u64,
    pub bytes_received: usize,
    pub goodput_kbps: u64,
    pub tspu_16kb_suspected: bool,
    pub server_closed_cleanly: bool,
}

/// Probes an edge (`addr`, `tls_sni`, `host_header`) with explicit DPI options using HTTP/1.1 Keep-Alive
/// multi-request transfer to detect post-handshake 16 KB TSPU cutoffs and measure real goodput.
#[allow(clippy::too_many_arguments)]
pub async fn probe_edge_byte_payload(
    addr: SocketAddr,
    tls_sni: &str,
    host_header: &str,
    use_tls: bool,
    split_sni: bool,
    split_mode: &str,
    split_delay_ms: u64,
    record_fragment: bool,
    fingerprint: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<EdgeByteProbeReport, WsError> {
    if cancel.is_cancelled() {
        return Err(WsError::Canceled);
    }
    let started = Instant::now();
    let tcp = tokio::select! {
        _ = cancel.cancelled() => return Err(WsError::Canceled),
        res = connect_outbound_tcp(&addr, timeout.min(Duration::from_millis(2500))) => res?,
    };
    set_sock_opts(&tcp);

    let mut stream = if use_tls {
        let rem = timeout.saturating_sub(started.elapsed());
        if rem.is_zero() {
            return Err(WsError::Timeout);
        }
        let tls_config = tls_config_for_ws_path("/", fingerprint);
        let connector = TlsConnector::from(tls_config);
        let sni = server_name(tls_sni);
        let split_stream = TlsClientHelloSplitStream::new_with_strategy(
            tcp,
            split_sni,
            split_mode,
            Duration::from_millis(split_delay_ms),
            record_fragment,
        );
        let tls_stream = tokio::select! {
            _ = cancel.cancelled() => return Err(WsError::Canceled),
            res = tokio::time::timeout(rem, connector.connect(sni, split_stream)) => {
                match res {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => return Err(WsError::Io(e)),
                    Err(_) => return Err(WsError::Timeout),
                }
            }
        };
        WsStream::Tls(tls_stream)
    } else {
        WsStream::Plain(tcp)
    };

    // Issue up to 80 pipelined/batched Keep-Alive HTTP requests against `/cdn-cgi/trace`
    // (or `/`) in batches so total downlink crosses the ~16 KB TSPU inspection cutoff (> 24 KB).
    let req = format!(
        "GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n"
    );
    let mut batch = Vec::with_capacity(req.len() * 16);
    for _ in 0..16 {
        batch.extend_from_slice(req.as_bytes());
    }

    let mut total_rx: usize = 0;
    let mut clean_close = false;
    let mut stall_or_reset = false;
    let target_bytes = 28 * 1024;
    let mut buf = vec![0u8; 8192];

    for _round in 0..5 {
        if cancel.is_cancelled() {
            return Err(WsError::Canceled);
        }
        let rem = timeout.saturating_sub(started.elapsed());
        if rem.is_zero() {
            stall_or_reset = total_rx > 0 && total_rx < 24 * 1024;
            break;
        }
        if tokio::time::timeout(rem, stream.write_all(&batch)).await.is_err() {
            stall_or_reset = total_rx > 0 && total_rx < 24 * 1024;
            break;
        }
        let _ = stream.flush().await;

        let read_deadline = Instant::now() + rem.min(Duration::from_millis(1200));
        loop {
            let step_rem = read_deadline.saturating_duration_since(Instant::now());
            if step_rem.is_zero() || total_rx >= target_bytes {
                break;
            }
            match tokio::time::timeout(step_rem, stream.read(&mut buf)).await {
                Ok(Ok(0)) => {
                    if total_rx == 0 || (!clean_close && total_rx < target_bytes) {
                        stall_or_reset = true;
                    }
                    break;
                }
                Ok(Ok(n)) => {
                    let prev_total = total_rx;
                    total_rx = total_rx.saturating_add(n);
                    if prev_total == 0 {
                        let head = String::from_utf8_lossy(&buf[..n.min(2048)]).to_ascii_lowercase();
                        if head.contains("connection: close") {
                            clean_close = true;
                        }
                    }
                    if total_rx >= target_bytes {
                        break;
                    }
                }
                Ok(Err(_)) => {
                    stall_or_reset = true;
                    break;
                }
                Err(_) => {
                    break;
                }
            }
        }
        if total_rx >= target_bytes || clean_close || stall_or_reset {
            break;
        }
    }

    let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
    let goodput_kbps = if elapsed_ms > 0 {
        ((total_rx as u64).saturating_mul(8)) / elapsed_ms
    } else {
        0
    };
    let tspu_16kb_suspected = (stall_or_reset && (8 * 1024..=24 * 1024).contains(&total_rx))
        || (!clean_close && stall_or_reset && total_rx > 0 && total_rx < 24 * 1024);

    if total_rx == 0 {
        return Err(if stall_or_reset {
            WsError::Other("empty response / reset".to_string())
        } else {
            WsError::Timeout
        });
    }

    Ok(EdgeByteProbeReport {
        rtt_ms: elapsed_ms,
        bytes_received: total_rx,
        goodput_kbps,
        tspu_16kb_suspected,
        server_closed_cleanly: clean_close,
    })
}

/// Probes a single `SocketAddr` with explicit TLS/SNI-split/padding/fingerprint flags
/// without mutating global transport configuration.
#[allow(clippy::too_many_arguments)]
pub async fn ws_probe_endpoint_with_options(
    addr: SocketAddr,
    tls_sni: &str,
    host_header: &str,
    path: &str,
    use_tls: bool,
    split_sni: bool,
    tls_padding: bool,
    fingerprint: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<(RawWebSocket, u64), WsError> {
    ws_probe_endpoint_detailed(
        addr,
        tls_sni,
        host_header,
        path,
        use_tls,
        split_sni,
        "sni_mid",
        0,
        tls_padding,
        fingerprint,
        timeout,
        cancel,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn ws_probe_endpoint_detailed(
    addr: SocketAddr,
    tls_sni: &str,
    host_header: &str,
    path: &str,
    use_tls: bool,
    split_sni: bool,
    split_mode: &str,
    split_delay_ms: u64,
    record_fragment: bool,
    fingerprint: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<(RawWebSocket, u64), WsError> {
    if cancel.is_cancelled() {
        return Err(WsError::Canceled);
    }
    let started = Instant::now();
    let tcp = tokio::select! {
        _ = cancel.cancelled() => return Err(WsError::Canceled),
        res = connect_outbound_tcp(&addr, timeout) => res?,
    };
    set_sock_opts(&tcp);

    let ws_stream = if use_tls {
        let rem = timeout.saturating_sub(started.elapsed());
        if rem.is_zero() {
            return Err(WsError::Timeout);
        }
        let tls_config = tls_config_for_ws_path(path, fingerprint);
        let connector = TlsConnector::from(tls_config);
        let sni = server_name(tls_sni);
        let split_stream = TlsClientHelloSplitStream::new_with_strategy(
            tcp,
            split_sni,
            split_mode,
            Duration::from_millis(split_delay_ms),
            record_fragment,
        );
        let tls_stream = tokio::select! {
            _ = cancel.cancelled() => return Err(WsError::Canceled),
            res = tokio::time::timeout(rem, connector.connect(sni, split_stream)) => {
                match res {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => return Err(WsError::Io(e)),
                    Err(_) => return Err(WsError::Timeout),
                }
            }
        };
        WsStream::Tls(tls_stream)
    } else {
        WsStream::Plain(tcp)
    };

    let rem = timeout.saturating_sub(started.elapsed());
    if rem.is_zero() {
        return Err(WsError::Timeout);
    }
    let ws = tokio::select! {
        _ = cancel.cancelled() => return Err(WsError::Canceled),
        res = ws_upgrade_stream(ws_stream, host_header, path, None, rem) => res?,
    };
    let rtt_ms = started.elapsed().as_millis().max(1) as u64;
    Ok((ws, rtt_ms))
}

pub async fn ws_connect_happy_eyeballs_split_ext(
    tls_sni: &str,
    host_header: &str,
    path: &str,
    early_data: Option<&[u8]>,
    addrs: &[SocketAddr],
    timeout: Duration,
) -> Result<(RawWebSocket, SocketAddr), WsError> {
    ws_connect_happy_eyeballs_split_with_tls(
        tls_sni,
        host_header,
        path,
        early_data,
        addrs,
        timeout,
        is_tls_enabled(),
    )
    .await
}

pub async fn ws_connect_happy_eyeballs_split_with_tls(
    tls_sni: &str,
    host_header: &str,
    path: &str,
    early_data: Option<&[u8]>,
    addrs: &[SocketAddr],
    timeout: Duration,
    use_tls: bool,
) -> Result<(RawWebSocket, SocketAddr), WsError> {
    let expected = crate::generation_guard::snapshot();
    if crate::network_profile::is_network_offline() {
        return Err(WsError::Io(std::io::Error::new(
            std::io::ErrorKind::NetworkUnreachable,
            "network offline",
        )));
    }
    if addrs.is_empty() {
        return Err(WsError::Other(
            "no candidate addresses provided".to_string(),
        ));
    }

    let ordered_addrs = crate::recovery::order_socket_addrs_for_host(
        expected.network,
        host_header,
        addrs,
    );
    let is_mobile = MOBILE_NETWORK.load(Ordering::Relaxed);
    let max_cands = if is_mobile { 4 } else { 6 };
    let addrs = &ordered_addrs[..ordered_addrs.len().min(max_cands)];
    let max_concurrent_he = if is_mobile { 2 } else { 3 };

    let stagger_delay = compute_happy_eyeballs_delay();
    let num_addrs = addrs.len();

    let (winner_tx, mut winner_rx) = tokio::sync::mpsc::channel::<(RawWebSocket, SocketAddr)>(1);
    let (err_tx, mut err_rx) = tokio::sync::mpsc::channel::<(usize, bool, WsError)>(num_addrs);
    let cancel_token = CancellationToken::new();
    let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::with_capacity(num_addrs);

    let start_time = Instant::now();
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    let mut stagger_timer = tokio::time::interval(stagger_delay);
    // In Tokio, interval ticks immediately on the first call, so consume it for Candidate 0
    stagger_timer.tick().await;

    let early_data_holder = early_data.map(|d| Arc::new(tokio::sync::Mutex::new(Some(d.to_vec()))));
    let mut next_idx = 0;
    let mut remaining_active: usize = 0;
    let mut v4_unreachable = false;
    let mut v6_unreachable = false;
    let mut last_error = WsError::Other("all connection candidates failed".to_string());

    let spawn_candidate = |idx: usize,
                           addr: SocketAddr,
                           winner_tx: tokio::sync::mpsc::Sender<(RawWebSocket, SocketAddr)>,
                           err_tx: tokio::sync::mpsc::Sender<(usize, bool, WsError)>,
                           cancel: CancellationToken,
                           early_data_holder: Option<Arc<tokio::sync::Mutex<Option<Vec<u8>>>>>,
                           tls_sni: String,
                           host_header: String,
                           path: String|
     -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let is_v6 = addr.is_ipv6();
            if cancel.is_cancelled() {
                return;
            }

            let elapsed = start_time.elapsed();
            let mut remaining = timeout.saturating_sub(elapsed);
            if remaining.is_zero() {
                crate::recovery::record_if_current(
                    expected,
                    &host_header,
                    crate::recovery::RecoveryCause::TcpTimeout,
                );
                let _ = err_tx.send((idx, is_v6, WsError::Timeout)).await;
                return;
            }

            let candidate_res = async {
                // Throttle parallel candidate dials on mobile OR when thermal/battery QoS is active
                let _mobile_dial_permit = if crate::config::is_dial_throttling_effective(MOBILE_NETWORK.load(Ordering::Relaxed)) {
                    Some(acquire_mobile_dial_permit(&cancel).await?)
                } else {
                    None
                };

                // 1. TCP Connect
                let tcp_budget = remaining
                    .saturating_sub(Duration::from_millis(50))
                    .min(Duration::from_secs(10));
                let tcp_start = Instant::now();
                let stream = tokio::select! {
                    _ = cancel.cancelled() => return Err(WsError::Canceled),
                    res = connect_outbound_tcp(&addr, tcp_budget) => match res {
                        Ok(stream) => {
                            let tcp_rtt = tcp_start.elapsed().as_millis().max(1) as u64;
                            crate::recovery::record_stage_success(
                                expected.network,
                                &host_header,
                                addr.ip(),
                                crate::recovery::EstablishmentStage::Tcp,
                                tcp_rtt,
                            );
                            stream
                        }
                        Err(e) => {
                            crate::recovery::record_stage_failure(
                                expected.network,
                                &host_header,
                                addr.ip(),
                                crate::recovery::EstablishmentStage::Tcp,
                            );
                            crate::recovery::record_if_current(
                                expected,
                                &host_header,
                                crate::recovery::RecoveryCause::TcpTimeout,
                            );
                            return Err(e);
                        }
                    },
                };

                // Free mobile dial permit immediately after TCP SYN-ACK completes.
                // Subsequent stages (TLS 1.3 handshake and HTTP WebSocket upgrade) are
                // established payload traffic, not SYN connection attempts. Releasing the permit
                // here allows concurrent parallel workers to dial without waiting for full WS upgrade.
                drop(_mobile_dial_permit);

                if cancel.is_cancelled() {
                    return Err(WsError::Canceled);
                }

                // 2. TLS Handshake (skipped when transport TLS is disabled)
                let ws_stream = if use_tls {
                    remaining = timeout.saturating_sub(start_time.elapsed());
                    let dial_ip = addr.ip().to_string();
                    let tls_config =
                        tls_config_for_ws_path(&path, crate::recovery::effective_tls_fingerprint());
                    let connector = TlsConnector::from(tls_config);
                    let sni = server_name(&tls_sni);
                    let handshake_timeout = ws_handshake_timeout(
                        remaining.saturating_sub(Duration::from_millis(50)),
                    );

                    let should_split = should_split_tls_sni(&tls_sni);
                    let split_stream = TlsClientHelloSplitStream::new_with_strategy(
                        stream,
                        should_split,
                        crate::config::get_tls_split_mode_str(),
                        Duration::from_millis(crate::config::get_tls_split_delay_ms()),
                        crate::config::is_tls_record_fragment_enabled()
                            || is_tls_record_padding_enabled(),
                    );

                    let tls_start = Instant::now();
                    let tls_stream = tokio::select! {
                        _ = cancel.cancelled() => return Err(WsError::Canceled),
                        res = tokio::time::timeout(handshake_timeout, connector.connect(sni, split_stream)) => {
                            match res {
                                Ok(Ok(c)) => {
                                    let duration_ms = tls_start.elapsed().as_millis() as u64;
                                    let kind = c.get_ref().1.handshake_kind();
                                    crate::tls_observability::TLS_TRACKER.write().record_success(
                                        &host_header,
                                        expected.network,
                                        kind,
                                        duration_ms,
                                    );
                                    c
                                }
                                Ok(Err(e)) => {
                                    let duration_ms = tls_start.elapsed().as_millis() as u64;
                                    crate::tls_observability::TLS_TRACKER.write().record_failure(
                                        &host_header,
                                        expected.network,
                                        duration_ms,
                                        &e.to_string(),
                                    );
                                    crate::recovery::record_stage_failure(
                                        expected.network,
                                        &host_header,
                                        addr.ip(),
                                        crate::recovery::EstablishmentStage::Tls,
                                    );
                                    crate::recovery::record_if_current(
                                        expected,
                                        &host_header,
                                        crate::recovery::RecoveryCause::TlsReset,
                                    );
                                    if e.kind() != std::io::ErrorKind::ConnectionReset {
                                        ldebug!("HE cand {} via {} tls fail: {}", tls_sni, dial_ip, e);
                                    }
                                    return Err(WsError::Io(e));
                                }
                                Err(_) => {
                                    let duration_ms = tls_start.elapsed().as_millis() as u64;
                                    crate::tls_observability::TLS_TRACKER.write().record_failure(
                                        &host_header,
                                        expected.network,
                                        duration_ms,
                                        "handshake_timeout",
                                    );
                                    crate::recovery::record_stage_failure(
                                        expected.network,
                                        &host_header,
                                        addr.ip(),
                                        crate::recovery::EstablishmentStage::Tls,
                                    );
                                    crate::recovery::record_if_current(
                                        expected,
                                        &host_header,
                                        crate::recovery::RecoveryCause::TlsReset,
                                    );
                                    ldebug!("HE cand {} via {} tls fail: timeout", tls_sni, dial_ip);
                                    return Err(WsError::Timeout);
                                }
                            }
                        }
                    };
                    WsStream::Tls(tls_stream)
                } else {
                    set_sock_opts(&stream);
                    WsStream::Plain(stream)
                };

                if cancel.is_cancelled() {
                    return Err(WsError::Canceled);
                }

                // 3. Early Data check & WebSocket Upgrade (HTTP 101)
                remaining = timeout.saturating_sub(start_time.elapsed());
                let maybe_ed = if let Some(ref holder) = early_data_holder {
                    let mut guard = holder.lock().await;
                    guard.take()
                } else {
                    None
                };

                let upgrade_res = tokio::select! {
                    _ = cancel.cancelled() => {
                        if let (Some(ref holder), Some(ed)) = (&early_data_holder, maybe_ed) {
                            *holder.lock().await = Some(ed);
                        }
                        return Err(WsError::Canceled);
                    }
                    res = ws_upgrade_stream(
                        ws_stream,
                        &host_header,
                        &path,
                        maybe_ed.as_deref(),
                        remaining.saturating_sub(Duration::from_millis(50)),
                    ) => res,
                };

                let ws = match upgrade_res {
                    Ok(w) => {
                        w.set_peer_ip(addr.ip());
                        let colo = w.colo().to_string();
                        crate::node_independence::NODE_INDEPENDENCE_TRACKER
                            .write()
                            .record_node_handshake_success(&host_header, addr.ip(), &colo);
                        w
                    }
                    Err(e) => {
                        crate::node_independence::NODE_INDEPENDENCE_TRACKER
                            .write()
                            .record_node_failure(&host_header, Some(addr.ip()), None);
                        crate::recovery::record_stage_failure(
                            expected.network,
                            &host_header,
                            addr.ip(),
                            crate::recovery::EstablishmentStage::Wss,
                        );
                        let cause = if is_http_status_error(&e, 429) {
                            crate::recovery::RecoveryCause::RateLimited429
                        } else {
                            crate::recovery::RecoveryCause::HttpUpgradeRejected
                        };
                        crate::recovery::record_if_current(expected, &host_header, cause);
                        if let (Some(ref holder), Some(ed)) = (&early_data_holder, maybe_ed) {
                            *holder.lock().await = Some(ed);
                        }
                        return Err(e);
                    }
                };

                if cancel.is_cancelled() {
                    let _ = ws.close().await;
                    return Err(WsError::Canceled);
                }


                if cancel.is_cancelled() {
                    let _ = ws.close().await;
                    return Err(WsError::Canceled);
                }

                let total_rtt = start_time.elapsed().as_millis().max(1) as u64;
                crate::recovery::record_stage_success(
                    expected.network,
                    &host_header,
                    addr.ip(),
                    crate::recovery::EstablishmentStage::Ready,
                    total_rtt,
                );

                if !crate::recovery::mark_success_if_current(expected, &host_header) {
                    let _ = ws.close().await;
                    return Err(WsError::Canceled);
                }
                Ok((ws, addr))
            }.await;

            match candidate_res {
                Ok((ws, addr)) => {
                    let _ = winner_tx.send((ws, addr)).await;
                }
                Err(WsError::Canceled) => {}
                Err(e) => {
                    let _ = err_tx.send((idx, is_v6, e)).await;
                }
            }
        })
    };

    // Launch Candidate 0 immediately at t = 0
    let target_addr = addrs[next_idx];
    let cand_idx = next_idx;
    next_idx += 1;
    remaining_active += 1;
    tasks.push(spawn_candidate(
        cand_idx,
        target_addr,
        winner_tx.clone(),
        err_tx.clone(),
        cancel_token.clone(),
        early_data_holder.clone(),
        tls_sni.to_string(),
        host_header.to_string(),
        path.to_string(),
    ));

    let mut winner: Option<(RawWebSocket, SocketAddr)> = None;

    loop {
        tokio::select! {
            _ = &mut deadline => {
                last_error = WsError::Timeout;
                break;
            }
            res = winner_rx.recv() => {
                if let Some((ws, winning_addr)) = res {
                    winner = Some((ws, winning_addr));
                    break;
                }
            }
            err_msg = err_rx.recv() => {
                if let Some((_idx, failed_v6, e)) = err_msg {
                    let fatal_all = matches!(
                        &e,
                        WsError::Io(io_e)
                            if io_e.kind() == std::io::ErrorKind::PermissionDenied
                                || {
                                    #[cfg(unix)]
                                    { io_e.raw_os_error() == Some(libc::ENETDOWN) }
                                    #[cfg(windows)]
                                    { io_e.raw_os_error() == Some(10050) }
                                    #[cfg(not(any(unix, windows)))]
                                    { false }
                                }
                    );
                    if fatal_all {
                        v4_unreachable = true;
                        v6_unreachable = true;
                    } else if is_network_unreachable_error(&e) {
                        if failed_v6 {
                            v6_unreachable = true;
                        } else {
                            v4_unreachable = true;
                        }
                    }

                    last_error = e;
                    remaining_active = remaining_active.saturating_sub(1);

                    while next_idx < num_addrs {
                        let cand_v6 = addrs[next_idx].is_ipv6();
                        if (cand_v6 && v6_unreachable) || (!cand_v6 && v4_unreachable) {
                            next_idx += 1;
                        } else {
                            break;
                        }
                    }

                    if fatal_all || (v4_unreachable && v6_unreachable) {
                        break;
                    }

                    // Fast Failover: immediately launch next reachable candidate if available
                    if next_idx < num_addrs {
                        let target_addr = addrs[next_idx];
                        let cand_idx = next_idx;
                        next_idx += 1;
                        remaining_active += 1;

                        tasks.push(spawn_candidate(
                            cand_idx,
                            target_addr,
                            winner_tx.clone(),
                            err_tx.clone(),
                            cancel_token.clone(),
                            early_data_holder.clone(),
                            tls_sni.to_string(),
                            host_header.to_string(),
                            path.to_string(),
                        ));
                    } else if remaining_active == 0 {
                        // All launched candidates failed and no more queued
                        break;
                    }
                }
            }
            _ = stagger_timer.tick(), if next_idx < num_addrs && remaining_active < max_concurrent_he => {
                while next_idx < num_addrs {
                    let cand_v6 = addrs[next_idx].is_ipv6();
                    if (cand_v6 && v6_unreachable) || (!cand_v6 && v4_unreachable) {
                        next_idx += 1;
                    } else {
                        break;
                    }
                }
                if next_idx < num_addrs {
                    let target_addr = addrs[next_idx];
                    let cand_idx = next_idx;
                    next_idx += 1;
                    remaining_active += 1;

                    tasks.push(spawn_candidate(
                        cand_idx,
                        target_addr,
                        winner_tx.clone(),
                        err_tx.clone(),
                        cancel_token.clone(),
                        early_data_holder.clone(),
                        tls_sni.to_string(),
                        host_header.to_string(),
                        path.to_string(),
                    ));
                } else if remaining_active == 0 {
                    break;
                }
            }
        }
    }

    // Deterministic Loser Cancellation (Structured Concurrency)
    cancel_token.cancel();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = tokio::time::timeout(Duration::from_millis(500), t).await;
    }

    // Drain and close any runner-up websockets that completed around the same time
    while let Ok((extra_ws, _)) = winner_rx.try_recv() {
        let _ = extra_ws.close().await;
    }

    winner.ok_or(last_error)
}

pub async fn ws_connect_happy_eyeballs_ext(
    domain: &str,
    path: &str,
    early_data: Option<&[u8]>,
    addrs: &[SocketAddr],
    timeout: Duration,
) -> Result<(RawWebSocket, SocketAddr), WsError> {
    ws_connect_happy_eyeballs_split_ext(domain, domain, path, early_data, addrs, timeout).await
}

pub async fn ws_connect_happy_eyeballs(
    domain: &str,
    path: &str,
    addrs: &[SocketAddr],
    timeout: Duration,
) -> Result<(RawWebSocket, SocketAddr), WsError> {
    ws_connect_happy_eyeballs_ext(domain, path, None, addrs, timeout).await
}

async fn read_line<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Result<String, WsError> {
    use tokio::io::AsyncBufReadExt;
    let mut buf = Vec::with_capacity(128);
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Err(WsError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF",
                )));
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > 16384 {
                return Err(WsError::Other("header line too long".to_string()));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if buf.len() + len > 16384 {
            return Err(WsError::Other("header line too long".to_string()));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_tls_does_not_use_fingerprint_profiles() {
        for path in ["/tcp?target=149.154.167.50%3A443", "/tcp-v2?target=x&flow=1"] {
            for fp in ["chrome", "firefox", "randomized"] {
                assert!(Arc::ptr_eq(&tls_config_for_ws_path(path, fp), &TLS_CONFIG_RELAY));
            }
        }
        for path in ["/apiws", "/ws-relay", "/tcp-v20", "/tcp/other", "/tcp", "/tcp-v2?ed=2048"] {
            assert!(!is_tcp_relay_path(path));
        }
    }

    #[test]
    fn test_build_frame_unfragmented() {
        let payload = b"hello telegram ws";
        let frame = build_frame(OP_BINARY, payload, false);

        assert_eq!(frame[0], 0x82); // FIN=1 (0x80) | OP_BINARY (0x02)
        assert_eq!(frame[1], payload.len() as u8); // Unmasked
        assert_eq!(&frame[2..], payload);
    }

    #[test]
    fn test_build_frame_fragmented_rfc6455() {
        let chunk1 = b"fragment 1";
        let chunk2 = b"fragment 2";
        let chunk3 = b"fragment 3";

        // Frame 1: OP_BINARY, FIN=0
        let f1 = build_frame_ext(OP_BINARY, chunk1, false, false);
        assert_eq!(f1[0], 0x02); // FIN=0, opcode=2
        assert_eq!(f1[1], chunk1.len() as u8);
        assert_eq!(&f1[2..], chunk1);

        // Frame 2: OP_CONTINUATION, FIN=0
        let f2 = build_frame_ext(OP_CONTINUATION, chunk2, false, false);
        assert_eq!(f2[0], 0x00); // FIN=0, opcode=0
        assert_eq!(f2[1], chunk2.len() as u8);
        assert_eq!(&f2[2..], chunk2);

        // Frame 3: OP_CONTINUATION, FIN=1
        let f3 = build_frame_ext(OP_CONTINUATION, chunk3, false, true);
        assert_eq!(f3[0], 0x80); // FIN=1, opcode=0
        assert_eq!(f3[1], chunk3.len() as u8);
        assert_eq!(&f3[2..], chunk3);
    }

    #[test]
    fn test_build_frame_large_payload() {
        let payload = vec![0x42u8; 70000]; // > 65535 bytes -> 8-byte length
        let frame = build_frame(OP_BINARY, &payload, false);

        assert_eq!(frame[0], 0x82);
        assert_eq!(frame[1], 127);
        let len = BigEndian::read_u64(&frame[2..10]);
        assert_eq!(len, 70000);
        assert_eq!(&frame[10..], &payload[..]);
    }

    #[test]
    fn test_max_frame_payload_limit() {
        assert_eq!(MAX_FRAME_PAYLOAD, 4 * 1024 * 1024);
    }

    #[test]
    fn test_tls_config_alpn_and_profiles() {
        let chrome_cfg = get_tls_config_for_fingerprint("chrome");
        assert_eq!(chrome_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);

        let ff_cfg = get_tls_config_for_fingerprint("firefox");
        assert_eq!(ff_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);

        let safari_cfg = get_tls_config_for_fingerprint("safari");
        assert_eq!(safari_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);

        let rand_cfg = get_tls_config_for_fingerprint("randomized");
        assert_eq!(rand_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn test_early_data_encoding_and_path_parsing() {
        let sample = b"hello websocket early data";
        let encoded = encode_ws_early_data(sample);
        assert!(!encoded.contains('='));
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));

        assert_eq!(parse_early_data_header_len("/tcp-v2?ed=2048"), Some(2048));
        assert_eq!(
            parse_early_data_header_len("/tcp-v2?foo=bar&ed=4096&baz=1"),
            Some(4096)
        );
        assert_eq!(parse_early_data_header_len("/tcp-v2"), None);
        assert_eq!(parse_early_data_header_len("/apiws"), None);
        assert_eq!(parse_early_data_header_len("/tcp-v2?ed=0"), None);
    }

    #[test]
    fn test_fingerprint_classification_and_capability_matrix() {
        assert_eq!(
            classify_fingerprint("chrome"),
            ("chrome", FingerprintCapability::Supported)
        );
        assert_eq!(
            classify_fingerprint("firefox"),
            ("firefox", FingerprintCapability::Supported)
        );
        assert_eq!(
            classify_fingerprint("safari"),
            ("safari", FingerprintCapability::Supported)
        );
        assert_eq!(
            classify_fingerprint("ios"),
            ("ios", FingerprintCapability::Supported)
        );
        assert_eq!(
            classify_fingerprint("randomized"),
            ("randomized", FingerprintCapability::Supported)
        );
        assert_eq!(
            classify_fingerprint(""),
            ("chrome", FingerprintCapability::Supported)
        );

        assert_eq!(
            classify_fingerprint("edge"),
            ("chrome", FingerprintCapability::Mapped)
        );
        assert_eq!(
            classify_fingerprint("360"),
            ("chrome", FingerprintCapability::Mapped)
        );
        assert_eq!(
            classify_fingerprint("qq"),
            ("chrome", FingerprintCapability::Mapped)
        );
        assert_eq!(
            classify_fingerprint("android"),
            ("chrome", FingerprintCapability::Mapped)
        );
        assert_eq!(
            classify_fingerprint("chrome124"),
            ("chrome", FingerprintCapability::Mapped)
        );

        assert_eq!(
            classify_fingerprint("unknown_parrot"),
            ("chrome", FingerprintCapability::UnsupportedFallback)
        );
        assert_eq!(
            classify_fingerprint("bot-agent"),
            ("chrome", FingerprintCapability::UnsupportedFallback)
        );

        // Ensure get_tls_config_for_fingerprint works reliably across all categories
        let cfg_supported = get_tls_config_for_fingerprint("firefox");
        assert_eq!(cfg_supported.alpn_protocols, vec![b"http/1.1".to_vec()]);

        let cfg_mapped = get_tls_config_for_fingerprint("edge");
        assert_eq!(cfg_mapped.alpn_protocols, vec![b"http/1.1".to_vec()]);

        let cfg_unsupported = get_tls_config_for_fingerprint("nonexistent_fp");
        assert_eq!(cfg_unsupported.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn test_happy_eyeballs_delay_calculation() {
        let _mobile_guard = crate::config::MobileNetworkTestGuard::set(false);
        let wifi_delay = compute_happy_eyeballs_delay();
        assert!(wifi_delay >= Duration::from_millis(100));
        assert!(wifi_delay <= Duration::from_millis(1000));

        MOBILE_NETWORK.store(true, Ordering::SeqCst);
        let mobile_delay = compute_happy_eyeballs_delay();
        assert!(mobile_delay >= Duration::from_millis(180));
        assert!(mobile_delay <= Duration::from_millis(2000));
    }

    #[tokio::test]
    async fn test_tls_client_hello_split_stream_fragmentation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client, mut server) = tokio::io::duplex(1024);
        let mut split = TlsClientHelloSplitStream::new(client, 2, Duration::from_millis(5));

        // Simulated TLS 1.3 ClientHello (starts with 0x16 0x03 0x01, length 2 bytes, then handshake body)
        let mut fake_client_hello = vec![0x16, 0x03, 0x01, 0x00, 0x20];
        fake_client_hello.extend_from_slice(&[0x01, 0x00, 0x00, 0x1C]); // ClientHello handshake header
        fake_client_hello.extend_from_slice(&[0xAA; 28]); // Body

        let write_task = tokio::spawn(async move {
            split.write_all(&fake_client_hello).await.unwrap();
            split.flush().await.unwrap();
            split.write_all(b"subsequent_data").await.unwrap();
            split.flush().await.unwrap();
        });

        // Server reads first segment (exactly 2 bytes for the header split)
        let mut seg1 = [0u8; 2];
        server.read_exact(&mut seg1).await.unwrap();
        assert_eq!(&seg1, &[0x16, 0x03], "First segment must contain exactly 2-byte TLS record prefix");

        // Server reads second segment (remainder of ClientHello, 35 bytes)
        let mut seg2 = [0u8; 35];
        server.read_exact(&mut seg2).await.unwrap();
        assert_eq!(seg2[0], 0x01, "Second segment must start with minor version 0x01");
        assert_eq!(&seg2[7..], &[0xAA; 28]);

        // Server reads subsequent data
        let mut seg3 = [0u8; 15];
        server.read_exact(&mut seg3).await.unwrap();
        assert_eq!(&seg3, b"subsequent_data");

        write_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_tls_client_hello_split_stream_passthrough_non_tls() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client, mut server) = tokio::io::duplex(1024);
        let mut split = TlsClientHelloSplitStream::new(client, 5, Duration::from_millis(5));

        let data = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let write_task = tokio::spawn(async move {
            split.write_all(data).await.unwrap();
            split.flush().await.unwrap();
        });

        let mut buf = vec![0u8; data.len()];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, data);

        write_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_tls_client_hello_split_stream_disabled_when_zero() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client, mut server) = tokio::io::duplex(1024);
        let mut split = TlsClientHelloSplitStream::new(client, 0, Duration::ZERO);

        let fake_client_hello = vec![0x16, 0x03, 0x01, 0x00, 0x05, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let payload = fake_client_hello.clone();
        let write_task = tokio::spawn(async move {
            split.write_all(&payload).await.unwrap();
            split.flush().await.unwrap();
        });

        let mut buf = vec![0u8; fake_client_hello.len()];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, &fake_client_hello);

        write_task.await.unwrap();
    }

    #[cfg(feature = "heartbeat-test-utils")]
    async fn ws_test_pair() -> (RawWebSocket, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        (RawWebSocket::from_plain_stream_for_heartbeat_test(client), peer)
    }

    #[cfg(feature = "heartbeat-test-utils")]
    #[tokio::test]
    async fn ws_rejects_masked_rsv_bad_control_and_fragmentation_violations() {
        use tokio::io::AsyncWriteExt;

        let bad_frames: &[&[u8]] = &[
            // Masked server frame (mask bit set + 4-byte key + payload)
            &[0x82, 0x81, 1, 2, 3, 4, b'x' ^ 1],
            // Non-zero RSV1 bit
            &[0x92, 0x01, b'x'],
            // Fragmented control frame (OP_PING with FIN=0)
            &[0x09, 0x00],
            // Oversized control frame (OP_PING len code 126)
            &[0x89, 126, 0, 126],
            // Unknown opcode 0x3
            &[0x83, 0x00],
            // Orphan OP_CONTINUATION without initial data frame
            &[0x80, 0x02, b'a', b'b'],
            // 1-byte OP_CLOSE payload (invalid per RFC 6455)
            &[0x88, 0x01, 0x00],
            // Data frame sent while fragmented message is still incomplete
            &[0x02, 0x01, b'a', 0x82, 0x01, b'b'],
        ];

        for frame_bytes in bad_frames {
            let (ws, mut peer) = ws_test_pair().await;
            peer.write_all(frame_bytes).await.unwrap();
            peer.flush().await.unwrap();
            let err = ws.recv().await.unwrap_err();
            assert!(
                matches!(err, WsError::Other(_)),
                "expected protocol error for {:?}, got {:?}",
                frame_bytes,
                err
            );
            assert!(ws.is_closed(), "stream must close on invalid frame {:?}", frame_bytes);
        }
    }

    #[cfg(feature = "heartbeat-test-utils")]
    #[tokio::test]
    async fn ws_recv_with_timeout_enforces_single_deadline_and_closes_on_timeout() {
        use tokio::io::AsyncWriteExt;

        // 1. Mid-frame timeout marks stream closed so subsequent recv cannot desync.
        let (ws, mut peer) = ws_test_pair().await;
        // Write only partial 2-byte header (claims 4-byte payload, none sent).
        peer.write_all(&[0x82, 0x04]).await.unwrap();
        let err = ws.recv_with_timeout(Duration::from_millis(30)).await.unwrap_err();
        assert!(matches!(err, WsError::Timeout), "got {:?}", err);
        assert!(ws.is_closed(), "mid-frame timeout must close WebSocket");
        assert!(ws.recv().await.is_err());

        // 2. Repeated OP_PING frames must not extend overall recv_with_timeout deadline forever.
        let (ws2, mut peer2) = ws_test_pair().await;
        let ping_sender = tokio::spawn(async move {
            for _ in 0..8 {
                if peer2.write_all(&[0x89, 0x00]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });
        let started = std::time::Instant::now();
        let err2 = ws2.recv_with_timeout(Duration::from_millis(80)).await.unwrap_err();
        assert!(matches!(err2, WsError::Timeout), "got {:?}", err2);
        assert!(
            started.elapsed() < Duration::from_millis(180),
            "total deadline must cap repeated control frames, elapsed={:?}",
            started.elapsed()
        );
        assert!(ws2.is_closed());
        ping_sender.abort();
    }

    #[cfg(feature = "heartbeat-test-utils")]
    #[tokio::test]
    async fn ws_is_idle_alive_detects_peer_eof_and_send_chunked_caps_worker_frames() {
        use tokio::io::AsyncReadExt;

        // 1. Live socket returns is_idle_alive() == true; peer EOF or shutdown flips it to false.
        let (ws, peer) = ws_test_pair().await;
        assert!(ws.is_idle_alive(), "fresh idle WS must report alive");
        drop(peer);
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !ws.is_idle_alive(),
            "peer EOF must immediately mark idle WS non-reusable without blocking"
        );
        assert!(ws.is_closed(), "EOF probe must also latch is_closed()");

        // 2. Worker tunnel send_chunked splits >64 KiB payloads into distinct <=64 KiB WS messages
        //    so Cloudflare Workers' <1 MiB per-message limit is never exceeded even across fragments.
        let (ws2, mut peer2) = ws_test_pair().await;
        let payload = vec![0x5Bu8; 150 * 1024]; // 150 KiB -> 64 + 64 + 22 KiB WS messages
        let reader_task = tokio::spawn(async move {
            let mut msg_lengths = Vec::new();
            let mut total = 0usize;
            while total < 150 * 1024 {
                let mut current_msg_len = 0usize;
                let mut first_fragment = true;
                loop {
                    let mut hdr = [0u8; 2];
                    peer2.read_exact(&mut hdr).await.unwrap();
                    let fin = (hdr[0] & 0x80) != 0;
                    let opcode = hdr[0] & 0x0F;
                    if first_fragment {
                        assert_eq!(opcode, OP_BINARY, "first fragment must be OP_BINARY");
                        first_fragment = false;
                    } else {
                        assert_eq!(opcode, OP_CONTINUATION, "subsequent fragments must be OP_CONTINUATION");
                    }
                    let b1 = hdr[1];
                    assert!((b1 & 0x80) != 0, "client WS frame must be masked");
                    let len = match b1 & 0x7F {
                        126 => {
                            let mut ext = [0u8; 2];
                            peer2.read_exact(&mut ext).await.unwrap();
                            u16::from_be_bytes(ext) as usize
                        }
                        127 => {
                            let mut ext = [0u8; 8];
                            peer2.read_exact(&mut ext).await.unwrap();
                            u64::from_be_bytes(ext) as usize
                        }
                        other => other as usize,
                    };
                    let mut mask = [0u8; 4];
                    peer2.read_exact(&mut mask).await.unwrap();
                    let mut body = vec![0u8; len];
                    peer2.read_exact(&mut body).await.unwrap();
                    current_msg_len += len;
                    if fin {
                        break;
                    }
                }
                assert!(
                    current_msg_len <= 64 * 1024,
                    "WS message len {} exceeded 64 KiB cap",
                    current_msg_len
                );
                msg_lengths.push(current_msg_len);
                total += current_msg_len;
            }
            msg_lengths
        });

        ws2.send_chunked(&payload, 64 * 1024).await.unwrap();
        let msg_lengths = reader_task.await.unwrap();
        assert_eq!(msg_lengths, vec![64 * 1024, 64 * 1024, 22 * 1024]);
    }
}