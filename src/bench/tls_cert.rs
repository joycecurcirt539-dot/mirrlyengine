use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::Arc;

/// Isolated ephemeral TLS material generated at runtime using `ring` so local
/// loopback benchmarks run real TLS 1.3 + `PaddedTls13AeadAlgorithm` without
/// embedding static private keys in the repository or loosening production roots.
pub struct IsolatedTlsMaterial {
    pub server_config: Arc<rustls::ServerConfig>,
    pub client_config_padded: Arc<rustls::ClientConfig>,
    pub client_config_plain: Arc<rustls::ClientConfig>,
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(item: &[u8]) -> Vec<u8> {
    der_tlv(0x31, item)
}

fn der_int_bytes(val: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(val.len() + 1);
    if val.is_empty() || (val[0] & 0x80) != 0 {
        body.push(0);
    }
    body.extend_from_slice(val);
    der_tlv(0x02, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0); // unused bits = 0
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    // OID 2.5.4.3 (commonName)
    let oid = [0x06, 0x03, 0x55, 0x04, 0x03];
    let val = der_tlv(0x0c, cn.as_bytes());
    let atv = der_seq(&[&oid, &val]);
    let rdn = der_set(&atv);
    der_seq(&[&rdn])
}

fn der_extension(oid_bytes: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid = der_tlv(0x06, oid_bytes);
    let oct = der_tlv(0x04, value_der);
    if critical {
        let crit = [0x01, 0x01, 0xff];
        der_seq(&[&oid, &crit, &oct])
    } else {
        der_seq(&[&oid, &oct])
    }
}

fn sign_cert(
    tbs_der: &[u8],
    issuer_key: &EcdsaKeyPair,
    rng: &SystemRandom,
) -> Result<Vec<u8>, String> {
    let sig = issuer_key
        .sign(rng, tbs_der)
        .map_err(|_| "ring ECDSA sign failed".to_string())?;
    // OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
    let sig_alg = der_seq(&[&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]]);
    let sig_bits = der_bit_string(sig.as_ref());
    Ok(der_seq(&[tbs_der, &sig_alg, &sig_bits]))
}

fn build_spki_p256(pub_key: &[u8]) -> Vec<u8> {
    // OID 1.2.840.10045.2.1 (ecPublicKey) + OID 1.2.840.10045.3.1.7 (prime256v1)
    let ec_oid = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let p256_oid = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let alg = der_seq(&[&ec_oid, &p256_oid]);
    let bits = der_bit_string(pub_key);
    der_seq(&[&alg, &bits])
}

fn build_ca_cert(rng: &SystemRandom) -> Result<(Vec<u8>, EcdsaKeyPair, Vec<u8>), String> {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
        .map_err(|_| "failed to generate CA P-256 keypair".to_string())?;
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), rng)
        .map_err(|_| "failed to parse CA P-256 keypair".to_string())?;

    let version = [0xa0, 0x03, 0x02, 0x01, 0x02];
    let serial = der_int_bytes(&[0x01]);
    let sig_alg = der_seq(&[&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]]);
    let name = der_cn_name("MirrlyBench Root CA");
    let not_before = der_tlv(0x17, b"200101000000Z");
    let not_after = der_tlv(0x17, b"491231235959Z");
    let validity = der_seq(&[&not_before, &not_after]);
    let spki = build_spki_p256(key.public_key().as_ref());

    // BasicConstraints (2.5.29.19): SEQUENCE { BOOLEAN TRUE }
    let bc_val = der_seq(&[&[0x01, 0x01, 0xff]]);
    let bc_ext = der_extension(&[0x55, 0x1d, 0x13], true, &bc_val);
    // KeyUsage (2.5.29.15): BIT STRING keyCertSign (bit 5 = 0x04 with 1 unused bit)
    let ku_val = [0x03, 0x02, 0x01, 0x04];
    let ku_ext = der_extension(&[0x55, 0x1d, 0x0f], true, &ku_val);

    let exts_seq = der_seq(&[&bc_ext, &ku_ext]);
    let exts_tagged = der_tlv(0xa3, &exts_seq);

    let tbs = der_seq(&[
        &version,
        &serial,
        &sig_alg,
        &name,
        &validity,
        &name,
        &spki,
        &exts_tagged,
    ]);
    let cert_der = sign_cert(&tbs, &key, rng)?;
    Ok((cert_der, key, name))
}

fn build_leaf_cert(
    ca_key: &EcdsaKeyPair,
    ca_name_der: &[u8],
    rng: &SystemRandom,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
        .map_err(|_| "failed to generate leaf P-256 keypair".to_string())?;
    let leaf_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), rng)
        .map_err(|_| "failed to parse leaf P-256 keypair".to_string())?;

    let version = [0xa0, 0x03, 0x02, 0x01, 0x02];
    let serial = der_int_bytes(&[0x02]);
    let sig_alg = der_seq(&[&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]]);
    let subject = der_cn_name("localhost");
    let not_before = der_tlv(0x17, b"200101000000Z");
    let not_after = der_tlv(0x17, b"491231235959Z");
    let validity = der_seq(&[&not_before, &not_after]);
    let spki = build_spki_p256(leaf_key.public_key().as_ref());

    // BasicConstraints (2.5.29.19): cA = FALSE (empty sequence)
    let bc_val = der_seq(&[]);
    let bc_ext = der_extension(&[0x55, 0x1d, 0x13], true, &bc_val);
    // KeyUsage (2.5.29.15): digitalSignature (bit 0 = 0x80 with 7 unused bits)
    let ku_val = [0x03, 0x02, 0x07, 0x80];
    let ku_ext = der_extension(&[0x55, 0x1d, 0x0f], true, &ku_val);
    // ExtendedKeyUsage (2.5.29.37): id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
    let eku_oid = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    let eku_val = der_seq(&[&eku_oid]);
    let eku_ext = der_extension(&[0x55, 0x1d, 0x25], false, &eku_val);
    // SubjectAltName (2.5.29.17): DNS localhost, DNS bench.mirrly.local, IP 127.0.0.1
    let san_dns_1 = der_tlv(0x82, b"localhost");
    let san_dns_2 = der_tlv(0x82, b"bench.mirrly.local");
    let san_ip = der_tlv(0x87, &[127, 0, 0, 1]);
    let san_val = der_seq(&[&san_dns_1, &san_dns_2, &san_ip]);
    let san_ext = der_extension(&[0x55, 0x1d, 0x11], false, &san_val);

    let exts_seq = der_seq(&[&bc_ext, &ku_ext, &eku_ext, &san_ext]);
    let exts_tagged = der_tlv(0xa3, &exts_seq);

    let tbs = der_seq(&[
        &version,
        &serial,
        &sig_alg,
        ca_name_der,
        &validity,
        &subject,
        &spki,
        &exts_tagged,
    ]);
    let cert_der = sign_cert(&tbs, ca_key, rng)?;
    Ok((cert_der, pkcs8.as_ref().to_vec()))
}

impl IsolatedTlsMaterial {
    pub fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let (ca_der, ca_key, ca_name_der) = build_ca_cert(&rng)?;
        let (leaf_der, leaf_pkcs8) = build_leaf_cert(&ca_key, &ca_name_der, &rng)?;

        let mut root_store = RootCertStore::empty();
        root_store
            .add(CertificateDer::from(ca_der))
            .map_err(|e| format!("failed to add ephemeral bench CA: {e}"))?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("server TLS version err: {e}"))?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8)),
            )
            .map_err(|e| format!("server TLS cert err: {e}"))?;

        let client_config_padded =
            crate::ws::build_isolated_tls_config("chrome", root_store.clone(), true);
        let client_config_plain =
            crate::ws::build_isolated_tls_config("chrome", root_store, false);

        Ok(Self {
            server_config: Arc::new(server_cfg),
            client_config_padded,
            client_config_plain,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[tokio::test]
    async fn isolated_ephemeral_tls_handshake_passes_with_padded_provider() {
        let mat = IsolatedTlsMaterial::generate().expect("generate ephemeral TLS certs");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let acceptor = TlsAcceptor::from(mat.server_config.clone());
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            tls.write_all(b"pong").await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector = TlsConnector::from(mat.client_config_padded.clone());
        let sni = crate::ws::server_name("bench.mirrly.local");
        let mut tls = connector.connect(sni, tcp).await.unwrap();
        tls.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        srv.await.unwrap();
    }
}
