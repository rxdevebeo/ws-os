//! Проверка ядра рукопожатием TLS 1.2 (`wsos_manifest::tls::probe`,
//! `kernel/src/tls.rs`) против rustls с настройками терминатора
//! (`src/main.rs`): ClientHello ядра принимается, и из ответа читается
//! именно сертификат сервера.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::Arc;
use wsos_manifest::tls::probe::{
    ALERT_PROTOCOL_VERSION, Answer, probe_client_hello, probe_response,
};

const CERT: &str = include_str!("../../../manifest/tests/fixtures/tls-cert.pem");
const KEY: &str = include_str!("../../../manifest/tests/fixtures/tls-key.pem");
const CN_CERT: &str = include_str!("../../../manifest/tests/fixtures/cn-cert.pem");
const CN_KEY: &str = include_str!("../../../manifest/tests/fixtures/cn-key.pem");

fn server(
    cert: &str,
    key: &str,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> rustls::ServerConnection {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert.as_bytes())
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    rustls::ServerConnection::new(Arc::new(cfg)).unwrap()
}

/// Ответ сервера на ClientHello ядра. Сервер может вернуть ошибку
/// (alert уже в выходном буфере).
fn answer(mut s: rustls::ServerConnection, sni: Option<&str>) -> Vec<u8> {
    let hello = probe_client_hello(&[7; 32], sni);
    let mut input = hello.as_slice();
    s.read_tls(&mut input).unwrap();
    let _ = s.process_new_packets();
    let mut out = Vec::new();
    while s.wants_write() {
        s.write_tls(&mut out).unwrap();
    }
    out
}

fn leaf(pem: &str) -> Vec<u8> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .unwrap()
        .unwrap()
        .to_vec()
}

#[test]
fn reads_the_served_certificate() {
    for (cert, key, sni) in [(CERT, KEY, Some("wsos.test")), (CN_CERT, CN_KEY, None)] {
        let out = answer(server(cert, key, rustls::ALL_VERSIONS), sni);
        assert_eq!(
            probe_response(&out).unwrap(),
            Some(Answer::Certificate(leaf(cert)))
        );
        // Ответ по частям: до сертификата — «нужно больше».
        for cut in [0, 3, 5, 40, out.len() / 2] {
            assert_eq!(probe_response(&out[..cut]).unwrap(), None, "cut {cut}");
        }
    }
    // Другой сертификат виден как другой.
    let out = answer(server(CN_CERT, CN_KEY, rustls::ALL_VERSIONS), None);
    assert_ne!(
        probe_response(&out).unwrap(),
        Some(Answer::Certificate(leaf(CERT)))
    );
}

#[test]
fn tls13_only_server_answers_protocol_version() {
    let out = answer(server(CERT, KEY, &[&rustls::version::TLS13]), None);
    assert_eq!(
        probe_response(&out).unwrap(),
        Some(Answer::Alert(ALERT_PROTOCOL_VERSION))
    );
}

#[test]
fn garbage_is_not_tls() {
    assert!(probe_response(b"HTTP/1.1 400 Bad Request\r\n\r\n").is_err());
}
