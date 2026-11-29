use hmac::{Hmac, Mac};
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use rand::RngCore;
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type HmacSha256 = Hmac<Sha256>;

pub const FAKETLS_MAX_TIME_SKEW_SECS: u64 = 600;
const FAKETLS_REPLAY_CACHE_MAX: usize = 2048;
const FAKETLS_CLIENT_HELLO_MIN_LEN: usize = 43;

#[derive(Default)]
struct FakeTlsReplayCache {
    seen: HashMap<[u8; 32], u64>,
    order: VecDeque<([u8; 32], u64)>,
}

impl FakeTlsReplayCache {
    fn check_and_insert(&mut self, client_random: [u8; 32], now_secs: u64) -> bool {
        while let Some(&(front_key, front_ts)) = self.order.front() {
            if now_secs.saturating_sub(front_ts) > FAKETLS_MAX_TIME_SKEW_SECS
                || self.seen.len() >= FAKETLS_REPLAY_CACHE_MAX
            {
                self.order.pop_front();
                if self.seen.get(&front_key).copied() == Some(front_ts) {
                    self.seen.remove(&front_key);
                }
            } else {
                break;
            }
        }
        if let Some(&prev_ts) = self.seen.get(&client_random) {
            if now_secs.saturating_sub(prev_ts) <= FAKETLS_MAX_TIME_SKEW_SECS {
                return false;
            }
        }
        self.seen.insert(client_random, now_secs);
        self.order.push_back((client_random, now_secs));
        true
    }
}

static FAKETLS_REPLAY_CACHE: Lazy<Mutex<FakeTlsReplayCache>> =
    Lazy::new(|| Mutex::new(FakeTlsReplayCache::default()));

pub const TLS_RECORD_HEADER_LEN: usize = 5;
pub const MAX_TLS_RECORD_PAYLOAD: usize = 16384;

pub const CONTENT_TYPE_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub const CONTENT_TYPE_ALERT: u8 = 0x15;
pub const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
pub const CONTENT_TYPE_APPLICATION_DATA: u8 = 0x17;

/// Проверяет, является ли начальный буфер заголовком TLS Handshake (ClientHello).
pub fn is_tls_handshake(buf: &[u8]) -> bool {
    if buf.len() < 3 {
        return false;
    }
    buf[0] == CONTENT_TYPE_HANDSHAKE && buf[1] == 0x03 && (buf[2] >= 0x01 && buf[2] <= 0x04)
}

/// Формирует стандартную последовательность ответа Fake-TLS:
/// 1. ServerHello (TLS 1.3 с эхом session_id клиента, supported_versions и key_share)
/// 2. ChangeCipherSpec (0x14 0x03 0x03 0x00 0x01 0x01)
/// 3. ApplicationData (эмуляция Finished/EncryptedExtensions)
pub fn build_fake_tls_server_hello(session_id: &[u8; 32], client_random: &[u8; 32], secret: &[u8]) -> Vec<u8> {
    let mut rng = rand::thread_rng();

    // 32 байта случайного публичного ключа x25519 для key_share
    let mut key_share_pub = [0u8; 32];
    rng.fill_bytes(&mut key_share_pub);

    let mut resp = Vec::with_capacity(256);

    // ── 1. TLS Record Header для ServerHello ───────────────────────────────
    // Record Header: 0x16 (Handshake), 0x03, 0x03 (TLS 1.2 legacy), 2 байта длины (122 = 0x00, 0x7a)
    resp.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x7a]);

    // Handshake Type: 0x02 (ServerHello), 3 байта длины (118 = 0x00, 0x00, 0x76)
    resp.extend_from_slice(&[0x02, 0x00, 0x00, 0x76]);

    // Legacy Version: 0x03, 0x03
    resp.extend_from_slice(&[0x03, 0x03]);

    // Server Random (32 байта) - первоначально нули для HMAC-SHA256
    let random_offset = resp.len();
    resp.extend_from_slice(&[0u8; 32]);

    // Session ID length (32) + Session ID (эхо от клиента)
    resp.push(0x20);
    resp.extend_from_slice(session_id);

    // Cipher Suite: TLS_AES_128_GCM_SHA256 (0x13, 0x01)
    resp.extend_from_slice(&[0x13, 0x01]);

    // Compression Method: null (0x00)
    resp.push(0x00);

    // Extensions Length: 46 байт (0x00, 0x2e)
    resp.extend_from_slice(&[0x00, 0x2e]);

    // Extension 1: supported_versions (type 43 = 0x00, 0x2b, len = 2, TLS 1.3 = 0x03, 0x04)
    resp.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);

    // Extension 2: key_share (type 51 = 0x00, 0x33, len = 36, group x25519 = 0x00, 0x1d, key_len = 32)
    resp.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    resp.extend_from_slice(&key_share_pub);

    // ── 2. ChangeCipherSpec Record ─────────────────────────────────────────
    // 0x14, 0x03, 0x03, 0x00, 0x01, 0x01
    resp.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

    // ── 3. Dummy ApplicationData (Encrypted Handshake / Finished) ──────────
    // 0x17, 0x03, 0x03, 0x00, 0x35 (53 байта фиктивных зашифрованных данных)
    let mut dummy_app_data = [0u8; 53];
    rng.fill_bytes(&mut dummy_app_data);
    resp.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x35]);
    resp.extend_from_slice(&dummy_app_data);

    // Compute Telegram Fake-TLS server_random:
    // HMAC-SHA256(key = secret, data = client_random + resp[with server_random=0])
    if !secret.is_empty() {
        if let Ok(mut mac) = HmacSha256::new_from_slice(secret) {
            mac.update(client_random);
            mac.update(&resp);
            let digest = mac.finalize().into_bytes();
            resp[random_offset..random_offset + 32].copy_from_slice(&digest);
        }
    }

    resp
}

/// Verifies a FakeTLS ClientHello record using Telegram MTProxy HMAC-SHA256 + timestamp
/// anti-replay validation, returning `(client_random, session_id)` on success.
pub(crate) fn verify_fake_tls_client_hello_at(
    initial_5: &[u8],
    client_hello_body: &[u8],
    secret: &[u8],
    now_secs: u64,
    check_replay: bool,
) -> io::Result<([u8; 32], [u8; 32])> {
    if initial_5.len() < TLS_RECORD_HEADER_LEN || !is_tls_handshake(initial_5) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid FakeTLS record header",
        ));
    }
    if secret.len() != 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid FakeTLS secret length",
        ));
    }
    if client_hello_body.len() < FAKETLS_CLIENT_HELLO_MIN_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Truncated FakeTLS ClientHello",
        ));
    }
    if client_hello_body[0] != 0x01 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Expected TLS ClientHello handshake message",
        ));
    }
    let handshake_len = ((client_hello_body[1] as usize) << 16)
        | ((client_hello_body[2] as usize) << 8)
        | (client_hello_body[3] as usize);
    if handshake_len + 4 != client_hello_body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "FakeTLS ClientHello length mismatch",
        ));
    }
    let session_id_len = client_hello_body[38] as usize;
    if 39 + session_id_len > client_hello_body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "FakeTLS ClientHello session_id out of bounds",
        ));
    }

    let mut verify_buf = Vec::with_capacity(TLS_RECORD_HEADER_LEN + client_hello_body.len());
    verify_buf.extend_from_slice(&initial_5[..TLS_RECORD_HEADER_LEN]);
    verify_buf.extend_from_slice(client_hello_body);

    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&verify_buf[11..43]);
    verify_buf[11..43].fill(0);

    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid HMAC key"))?;
    mac.update(&verify_buf);
    let digest = mac.finalize().into_bytes();

    // Constant-time comparison of the 28-byte HMAC prefix.
    let mut diff = 0u8;
    for i in 0..28 {
        diff |= client_random[i] ^ digest[i];
    }
    if diff != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "FakeTLS ClientHello HMAC verification failed",
        ));
    }

    // Last 4 bytes encode little-endian Unix timestamp XORed with digest[28..32].
    let ts_bytes = [
        client_random[28] ^ digest[28],
        client_random[29] ^ digest[29],
        client_random[30] ^ digest[30],
        client_random[31] ^ digest[31],
    ];
    let client_ts = u32::from_le_bytes(ts_bytes) as u64;
    if now_secs.abs_diff(client_ts) > FAKETLS_MAX_TIME_SKEW_SECS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "FakeTLS ClientHello timestamp outside allowed replay window",
        ));
    }

    if check_replay && !FAKETLS_REPLAY_CACHE.lock().check_and_insert(client_random, now_secs) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "FakeTLS ClientHello replay detected",
        ));
    }

    let mut session_id = [0u8; 32];
    if session_id_len == 32 {
        session_id.copy_from_slice(&client_hello_body[39..71]);
    } else {
        rand::thread_rng().fill_bytes(&mut session_id);
    }

    Ok((client_random, session_id))
}

/// Выполняет рукопожатие Fake-TLS: проверяет ClientHello по HMAC-SHA256 и времени, извлекает session_id и отправляет ServerHello.
pub async fn handle_fake_tls_handshake<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    initial_5: &[u8],
    secret: &[u8],
) -> io::Result<()> {
    if initial_5.len() < TLS_RECORD_HEADER_LEN || !is_tls_handshake(initial_5) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid TLS header prefix",
        ));
    }

    let record_len = u16::from_be_bytes([initial_5[3], initial_5[4]]) as usize;
    if !(FAKETLS_CLIENT_HELLO_MIN_LEN..=MAX_TLS_RECORD_PAYLOAD + 2048).contains(&record_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid FakeTLS ClientHello record length: {}", record_len),
        ));
    }

    let mut client_hello_body = vec![0u8; record_len];
    stream.read_exact(&mut client_hello_body).await?;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (client_random, session_id) =
        verify_fake_tls_client_hello_at(initial_5, &client_hello_body, secret, now_secs, true)?;

    let response = build_fake_tls_server_hello(&session_id, &client_random, secret);
    stream.write_all(&response).await?;
    stream.flush().await?;

    Ok(())
}

/// Читает следующую запись TLS Application Data (0x17), пропуская промежуточные ChangeCipherSpec (0x14).
pub async fn read_tls_app_data<R: AsyncReadExt + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    loop {
        let mut hdr = [0u8; TLS_RECORD_HEADER_LEN];
        // EOF is graceful only at a record boundary, never halfway through a header.
        if reader.read(&mut hdr[..1]).await? == 0 {
            return Ok(Vec::new());
        }
        reader.read_exact(&mut hdr[1..]).await?;

        let content_type = hdr[0];
        let record_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;

        if record_len > MAX_TLS_RECORD_PAYLOAD + 2048 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("TLS record too large: {}", record_len),
            ));
        }

        let mut payload = vec![0u8; record_len];
        reader.read_exact(&mut payload).await?;

        if content_type == CONTENT_TYPE_APPLICATION_DATA {
            return Ok(payload);
        } else if content_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC
            || content_type == CONTENT_TYPE_HANDSHAKE
        {
            // Пропускаем клиентский ChangeCipherSpec или Finished
            continue;
        } else if content_type == CONTENT_TYPE_ALERT {
            return Ok(Vec::new());
        }
    }
}

/// Записывает данные в сокет клиента, оборачивая их в TLS Application Data записи (0x17 0x03 0x03).
pub async fn write_tls_app_data<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let chunk_count = data.len().div_ceil(MAX_TLS_RECORD_PAYLOAD);
    let mut framed = Vec::with_capacity(data.len() + chunk_count * 5);
    for chunk in data.chunks(MAX_TLS_RECORD_PAYLOAD) {
        let len = chunk.len() as u16;
        framed.extend_from_slice(&[
            CONTENT_TYPE_APPLICATION_DATA,
            0x03,
            0x03,
            (len >> 8) as u8,
            (len & 0xff) as u8,
        ]);
        framed.extend_from_slice(chunk);
    }
    writer.write_all(&framed).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_tls_handshake() {
        assert!(is_tls_handshake(&[0x16, 0x03, 0x01, 0x02, 0x00]));
        assert!(is_tls_handshake(&[0x16, 0x03, 0x03, 0x01, 0x00]));
        assert!(!is_tls_handshake(&[0xef, 0xef, 0xef, 0xef]));
        assert!(!is_tls_handshake(&[0x17, 0x03, 0x03]));
    }

    #[test]
    fn test_build_fake_tls_server_hello() {
        let session_id = [0x42u8; 32];
        let resp = build_fake_tls_server_hello(&session_id, &[0u8; 32], &[0u8; 16]);

        // ServerHello (127) + CCS (6) + AppData (58) = 191 bytes
        assert_eq!(resp.len(), 191);

        // Check ServerHello header
        assert_eq!(&resp[0..3], &[0x16, 0x03, 0x03]);
        assert_eq!(u16::from_be_bytes([resp[3], resp[4]]), 122);

        // Check Session ID in ServerHello at offset 44
        assert_eq!(&resp[44..76], &session_id);

        // Check ChangeCipherSpec at offset 127
        assert_eq!(&resp[127..133], &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

        // Check ApplicationData at offset 133
        assert_eq!(&resp[133..136], &[0x17, 0x03, 0x03]);
    }

    fn build_signed_client_hello(
        session_id: &[u8; 32],
        secret: &[u8],
        timestamp_secs: u32,
    ) -> Vec<u8> {
        let mut client_hello_body = Vec::new();
        client_hello_body.push(0x01); // HandshakeType: ClientHello
        client_hello_body.extend_from_slice(&[0x00, 0x00, 0x4b]); // Length: 75 bytes body
        client_hello_body.extend_from_slice(&[0x03, 0x03]); // Version
        client_hello_body.extend_from_slice(&[0u8; 32]); // Client Random placeholder
        client_hello_body.push(32); // Session ID len = 32
        client_hello_body.extend_from_slice(session_id); // Session ID
        client_hello_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher suite
        client_hello_body.extend_from_slice(&[0x01, 0x00]); // 1 compression method
        client_hello_body.extend_from_slice(&[0x00, 0x00]); // 0 extensions

        let body_len = client_hello_body.len() as u16;
        let mut record = vec![
            0x16,
            0x03,
            0x01,
            (body_len >> 8) as u8,
            (body_len & 0xff) as u8,
        ];
        record.extend_from_slice(&client_hello_body);

        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(&record);
        let mut random = mac.finalize().into_bytes();
        let ts_le = timestamp_secs.to_le_bytes();
        for i in 0..4 {
            random[28 + i] ^= ts_le[i];
        }
        record[11..43].copy_from_slice(&random);
        record
    }

    #[tokio::test]
    async fn test_fake_tls_handshake_and_framing() {
        let (mut client_sock, mut server_sock) = tokio::io::duplex(4096);
        let secret = [0x2a; 16];
        let expected_session_id = [0x55u8; 32];
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let client_hello = build_signed_client_hello(&expected_session_id, &secret, now_secs);
        let initial_5 = client_hello[..5].to_vec();

        let client_task = tokio::spawn(async move {
            // Client sends remaining ClientHello body (beyond the first 5 bytes)
            client_sock.write_all(&client_hello[5..]).await.unwrap();
            client_sock.flush().await.unwrap();

            // Client receives Server response (191 bytes)
            let mut srv_resp = vec![0u8; 191];
            client_sock.read_exact(&mut srv_resp).await.unwrap();
            assert_eq!(&srv_resp[0..3], &[0x16, 0x03, 0x03]);
            assert_eq!(&srv_resp[44..76], &expected_session_id);

            // Client sends ApplicationData
            let test_payload = b"Hello MTProto via FakeTLS";
            write_tls_app_data(&mut client_sock, test_payload)
                .await
                .unwrap();

            // Client receives ApplicationData response
            let response = read_tls_app_data(&mut client_sock).await.unwrap();
            assert_eq!(&response[..], b"MTProto Response from DC");
        });

        // Server handles handshake
        handle_fake_tls_handshake(&mut server_sock, &initial_5, &secret)
            .await
            .unwrap();

        // Server reads client's ApplicationData
        let received = read_tls_app_data(&mut server_sock).await.unwrap();
        assert_eq!(&received[..], b"Hello MTProto via FakeTLS");

        // Server replies with ApplicationData
        write_tls_app_data(&mut server_sock, b"MTProto Response from DC")
            .await
            .unwrap();

        client_task.await.unwrap();
    }

    #[test]
    fn test_fake_tls_rejects_bad_hmac_skew_and_replay() {
        let secret = [0x77u8; 16];
        let other_secret = [0x88u8; 16];
        let sid = [0x11u8; 32];
        let now = 1_700_000_000u64;

        let valid = build_signed_client_hello(&sid, &secret, now as u32);
        assert!(verify_fake_tls_client_hello_at(&valid[..5], &valid[5..], &secret, now, false).is_ok());

        // Wrong secret
        assert!(
            verify_fake_tls_client_hello_at(&valid[..5], &valid[5..], &other_secret, now, false)
                .is_err()
        );

        // Tampered body byte
        let mut tampered = valid.clone();
        tampered[8] ^= 0x01;
        assert!(
            verify_fake_tls_client_hello_at(&tampered[..5], &tampered[5..], &secret, now, false)
                .is_err()
        );

        // Stale / future timestamps outside +/- 600s window
        let stale = build_signed_client_hello(&sid, &secret, (now - 601) as u32);
        assert!(verify_fake_tls_client_hello_at(&stale[..5], &stale[5..], &secret, now, false).is_err());

        let future = build_signed_client_hello(&sid, &secret, (now + 601) as u32);
        assert!(verify_fake_tls_client_hello_at(&future[..5], &future[5..], &secret, now, false).is_err());

        // Boundary inside window (599s) succeeds
        let boundary = build_signed_client_hello(&sid, &secret, (now - 599) as u32);
        assert!(
            verify_fake_tls_client_hello_at(&boundary[..5], &boundary[5..], &secret, now, false)
                .is_ok()
        );

        // Replay check rejects identical ClientHello twice
        let mut unique_sid = [0x33u8; 32];
        rand::thread_rng().fill_bytes(&mut unique_sid);
        let replay = build_signed_client_hello(&unique_sid, &secret, now as u32);
        assert!(
            verify_fake_tls_client_hello_at(&replay[..5], &replay[5..], &secret, now, true)
                .is_ok()
        );
        assert!(
            verify_fake_tls_client_hello_at(&replay[..5], &replay[5..], &secret, now, true)
                .is_err()
        );
    }
}
