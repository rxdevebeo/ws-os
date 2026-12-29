//! Сайты, закрытые клиентским сертификатом (`ssl_client_keys` манифеста).
//!
//! Список — SHA-256 открытых ключей, а не УЦ: сертификат может быть
//! самоподписанным, а отзыв — это убранная строка, без CRL и OCSP. Сроки и
//! имена в сертификате клиента не проверяются, важен только ключ.
//!
//! Сертификат запрашивается только у закрытых сайтов: иначе браузер спрашивал
//! бы его и на открытых. Сессии закрытых сайтов не возобновляются: rustls
//! берёт из билета и сертификат клиента, мимо проверки. Входная точка сверяет
//! ключ со списком ещё раз на каждом запросе: SNI и `Host` клиент выбирает сам.

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{NoServerSessionStorage, ParsedCertificate, ProducesTickets};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    ServerConnection, SignatureScheme,
};
use std::sync::Arc;
use wsos_manifest::server::Names;
use wsos_manifest::tls::set::{parse_access, pick};

type Key = [u8; 32];

/// Настройки рукопожатия по имени сайта.
pub struct Access {
    names: Names,
    /// Списки ключей; пустой — сайт открыт.
    lists: Vec<Vec<Key>>,
    closed: Vec<Option<Arc<ServerConfig>>>,
    open: Arc<ServerConfig>,
}

impl Access {
    pub fn new(text: &str, open: &Arc<ServerConfig>) -> Access {
        let (names, lists) = parse_access(text);
        let closed = lists
            .iter()
            .map(|keys| (!keys.is_empty()).then(|| Arc::new(closed(open, keys.clone()))))
            .collect();
        Access { names, lists, closed, open: open.clone() }
    }

    /// Есть ли закрытые сайты.
    pub fn any(&self) -> bool {
        self.closed.iter().any(Option::is_some)
    }

    pub fn config(&self, sni: Option<&str>) -> Arc<ServerConfig> {
        let closed = pick(&self.names, sni).and_then(|i| self.closed[i].as_ref());
        closed.unwrap_or(&self.open).clone()
    }

    /// Законно ли открытое соединение и после смены списков.
    pub fn permits(&self, tls: &ServerConnection) -> bool {
        match pick(&self.names, tls.server_name()).map(|i| &self.lists[i]) {
            Some(keys) if !keys.is_empty() => client_key(tls).is_some_and(|k| keys.contains(&k)),
            _ => true,
        }
    }
}

fn closed(open: &ServerConfig, keys: Vec<Key>) -> ServerConfig {
    let algorithms = open.crypto_provider().signature_verification_algorithms;
    let verifier = Arc::new(Keys { keys, algorithms });
    let mut config = ServerConfig::builder_with_provider(open.crypto_provider().clone())
        .with_safe_default_protocol_versions()
        .expect("the same versions as in the open configuration")
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(open.cert_resolver.clone());
    config.alpn_protocols = open.alpn_protocols.clone();
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.ticketer = Arc::new(NoTickets);
    config.send_tls13_tickets = 0;
    config
}

#[derive(Debug)]
struct NoTickets;

impl ProducesTickets for NoTickets {
    fn enabled(&self) -> bool {
        false
    }
    fn lifetime(&self) -> u32 {
        0
    }
    fn encrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn decrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// SHA-256 открытого ключа (SubjectPublicKeyInfo целиком, DER).
fn sum(cert: &CertificateDer<'_>) -> Result<Key, Error> {
    let spki = ParsedCertificate::try_from(cert)?.subject_public_key_info();
    let sum = ring::digest::digest(&ring::digest::SHA256, &spki);
    Ok(sum.as_ref().try_into().expect("SHA-256"))
}

/// Ключ клиента законченного рукопожатия.
pub fn client_key(tls: &ServerConnection) -> Option<Key> {
    if tls.is_handshaking() {
        return None;
    }
    sum(tls.peer_certificates()?.first()?).ok()
}

#[derive(Debug)]
struct Keys {
    keys: Vec<Key>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for Keys {
    /// Подсказок нет: сертификаты самоподписанные, браузер покажет все свои.
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if self.keys.contains(&sum(end_entity)?) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    // Подпись рукопожатия — доказательство, что закрытый ключ у клиента: сам
    // сертификат не секрет.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{PrivateKeyDer, ServerName};
    use rustls::server::Acceptor;
    use rustls::{ClientConfig, ClientConnection, RootCertStore, SupportedProtocolVersion};
    use wsos_manifest::tls::probe::{probe_client_hello, probe_response};
    use wsos_manifest::tls::set::Entry;

    const SITE_CERT: &str = include_str!("../../../manifest/tests/fixtures/tls-cert.pem");
    const SITE_KEY: &str = include_str!("../../../manifest/tests/fixtures/tls-key.pem");
    const USER_CERT: &str = include_str!("../../../manifest/tests/fixtures/cn-cert.pem");
    const USER_KEY: &str = include_str!("../../../manifest/tests/fixtures/cn-key.pem");
    /// `openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256`.
    const USER_SUM: &str = "745c1153acb69bc678581cfe82b87bcb763ef9a81653830df026e91f7e9b6a6d";
    const VERSIONS: [&[&SupportedProtocolVersion]; 2] =
        [&[&rustls::version::TLS12], &[&rustls::version::TLS13]];

    fn open() -> Arc<ServerConfig> {
        let entry = Entry {
            server: String::new(),
            default: true,
            names: Vec::new(),
            cert_pem: SITE_CERT.into(),
            key_pem: SITE_KEY.into(),
        };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        crate::build_server(&provider, vec![entry], true).unwrap()
    }

    fn access(keys: &str) -> Access {
        let text = format!("# access open.test -\n# access - -\n# access shut.test {keys}\n");
        Access::new(&text, &open())
    }

    /// Любой сертификат сервера годен: проверяется другая сторона.
    #[derive(Debug)]
    struct AnyServer(WebPkiSupportedAlgorithms);

    impl rustls::client::danger::ServerCertVerifier for AnyServer {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_schemes()
        }
    }

    fn client(pair: Option<(&str, &str)>, versions: &[&'static SupportedProtocolVersion]) -> Arc<ClientConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let any = AnyServer(provider.signature_verification_algorithms);
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(RootCertStore::empty());
        let mut config = match pair {
            Some((cert, key)) => builder
                .with_client_auth_cert(
                    vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
                    PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.dangerous().set_certificate_verifier(Arc::new(any));
        Arc::new(config)
    }

    /// Рукопожатие тем же путём, что у терминатора: имя, настройки, проверка.
    fn shake(access: &Access, config: &Arc<ClientConfig>, name: &str) -> Result<ServerConnection, Error> {
        let name = ServerName::try_from(name.to_string()).unwrap();
        let mut client = ClientConnection::new(config.clone(), name).unwrap();
        let mut hello = Acceptor::default();
        let mut server: Option<ServerConnection> = None;
        for _ in 0..8 {
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            let mut input = wire.as_slice();
            while !input.is_empty() {
                match server.as_mut() {
                    Some(server) => {
                        server.read_tls(&mut input).unwrap();
                        server.process_new_packets()?;
                    }
                    None => {
                        hello.read_tls(&mut input).unwrap();
                        if let Some(accepted) = hello.accept().map_err(|e| e.0)? {
                            let config = access.config(accepted.client_hello().server_name());
                            server = Some(accepted.into_connection(config).map_err(|e| e.0)?);
                        }
                    }
                }
            }
            let Some(server) = server.as_mut() else { continue };
            let mut wire = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
            let mut input = wire.as_slice();
            while !input.is_empty() {
                client.read_tls(&mut input).unwrap();
                client.process_new_packets()?;
            }
        }
        let server = server.unwrap();
        assert!(!server.is_handshaking() && !client.is_handshaking());
        Ok(server)
    }

    #[test]
    fn only_a_listed_key_enters() {
        let access = access(USER_SUM);
        let user = Some((USER_CERT, USER_KEY));
        for versions in VERSIONS {
            let tls = shake(&access, &client(user, versions), "shut.test").unwrap();
            assert_eq!(client_key(&tls), wsos_manifest::tls::set::key_sum(USER_SUM));
            assert!(access.permits(&tls));
            assert!(shake(&access, &client(None, versions), "shut.test").is_err());
            let stranger = Some((SITE_CERT, SITE_KEY));
            assert!(shake(&access, &client(stranger, versions), "shut.test").is_err());
            // Открытые сайты сертификат не спрашивают.
            let tls = shake(&access, &client(user, versions), "open.test").unwrap();
            assert_eq!(client_key(&tls), None);
            assert!(access.permits(&tls));
        }
    }

    /// Чужой сертификат без его закрытого ключа: подпись не сойдётся.
    #[test]
    fn a_certificate_without_its_key_is_not_enough() {
        let access = access(USER_SUM);
        let signer = rustls::crypto::ring::sign::any_supported_type(
            &PrivateKeyDer::from_pem_slice(SITE_KEY.as_bytes()).unwrap(),
        )
        .unwrap();
        #[derive(Debug)]
        struct Thief(Arc<rustls::sign::CertifiedKey>);
        impl rustls::client::ResolvesClientCert for Thief {
            fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(self.0.clone())
            }
            fn has_certs(&self) -> bool {
                true
            }
        }
        let cert = CertificateDer::from_pem_slice(USER_CERT.as_bytes()).unwrap();
        let key = Arc::new(rustls::sign::CertifiedKey::new(vec![cert], signer));
        for versions in VERSIONS {
            let mut config = Arc::unwrap_or_clone(client(None, versions));
            config.client_auth_cert_resolver = Arc::new(Thief(key.clone()));
            assert!(shake(&access, &Arc::new(config), "shut.test").is_err());
        }
    }

    /// Убранный ключ: ни новых соединений, ни открытых, ни возобновления.
    #[test]
    fn a_removed_key_loses_open_connections_and_sessions() {
        let other = "a1".repeat(32);
        for versions in VERSIONS {
            let before = access(USER_SUM);
            let config = client(Some((USER_CERT, USER_KEY)), versions);
            let tls = shake(&before, &config, "shut.test").unwrap();
            let again = shake(&before, &config, "shut.test").unwrap();
            assert_eq!(again.handshake_kind(), Some(rustls::HandshakeKind::Full));
            let after = access(&other);
            assert!(!after.permits(&tls));
            assert!(shake(&after, &config, "shut.test").is_err());
            // Сайт был открыт, стал закрытым: прежняя сессия не помогает.
            let opened = access("-");
            assert!(!opened.any());
            let tls = shake(&opened, &config, "shut.test").unwrap();
            assert!(!after.permits(&tls));
            assert!(shake(&after, &config, "shut.test").is_err());
        }
    }

    /// Проверка ядра читает сертификат сайта и там, где терминатор просит
    /// сертификат клиента.
    #[test]
    fn the_kernel_probe_sees_the_certificate_of_a_closed_site() {
        let access = access(USER_SUM);
        let answer = |name| {
            let mut tls = ServerConnection::new(access.config(Some(name))).unwrap();
            let hello = probe_client_hello(&[7; 32], Some(name));
            tls.read_tls(&mut hello.as_slice()).unwrap();
            tls.process_new_packets().unwrap();
            let mut wire = Vec::new();
            while tls.wants_write() {
                tls.write_tls(&mut wire).unwrap();
            }
            format!("{:?}", probe_response(&wire).unwrap().unwrap())
        };
        assert_eq!(answer("shut.test"), answer("open.test"));
    }
}
