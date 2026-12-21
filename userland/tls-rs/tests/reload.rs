#![cfg(unix)]

use rustls::crypto::ring::default_provider;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, RootCertStore, StreamOwned,
    SupportedProtocolVersion, version,
};
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wsos_http1::{MAX_PROXY_V2, ProxyHeader, parse_proxy_v2};
use wsos_manifest::tls::set::{Entry, render};
use wsos_manifest::tls::tickets;

const SERVER_NAME: &str = "wsos.test";
const OTHER_NAME: &str = "other.test";
const TIMEOUT: Duration = Duration::from_secs(5);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("wsos-tls-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Terminator {
    child: Child,
    output: mpsc::Receiver<String>,
}

impl Terminator {
    fn start(path: &Path, upstream_port: u16) -> Self {
        Self::start_with(path, upstream_port, None)
    }

    fn start_with(path: &Path, upstream_port: u16, tickets: Option<&Path>) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_wsos-tls"));
        if std::env::var_os("WSOS_TLS_CONTINUOUS_COVERAGE").is_some()
            && let Some(mut profile) = std::env::var_os("LLVM_PROFILE_FILE")
        {
            profile.push("%c");
            command.env("LLVM_PROFILE_FILE", profile);
        }
        match tickets {
            Some(file) => command.env("TLS_TICKETS", file),
            None => command.env_remove("TLS_TICKETS"),
        };
        let mut child = command
            .env("TLS_SET", path)
            .env("TLS_PORT", "0")
            .env("HTTP2", "0")
            .env("UPSTREAM_HOST", Ipv4Addr::LOCALHOST.to_string())
            .env("UPSTREAM_PORT", upstream_port.to_string())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, output) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Self { child, output }
    }

    fn wait_for(&self, prefix: &str) -> String {
        let deadline = Instant::now() + TIMEOUT;
        let mut seen = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let line = self.output.recv_timeout(remaining).unwrap_or_else(|error| {
                panic!("waiting for {prefix:?}: {error}; terminator output: {seen:?}")
            });
            if let Some(rest) = line.strip_prefix(prefix) {
                return rest.to_owned();
            }
            seen.push(line);
        }
    }

    fn reload(&self) {
        // SAFETY: sends SIGHUP to the owned child before it has been reaped.
        assert_eq!(
            unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGHUP) },
            0
        );
    }
}

impl Drop for Terminator {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn certificate(dir: &Path, label: &str, name: &str, default: bool) -> Entry {
    let cert = dir.join(format!("{label}.pem"));
    let key = dir.join(format!("{label}.key"));
    let result = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            &format!("/CN={name}"),
            "-addext",
            &format!("subjectAltName=DNS:{name}"),
            "-addext",
            "basicConstraints=critical,CA:FALSE",
        ])
        .arg("-out")
        .arg(&cert)
        .arg("-keyout")
        .arg(&key)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    Entry {
        server: label.into(),
        default,
        names: vec![name.into()],
        cert_pem: fs::read_to_string(cert).unwrap(),
        key_pem: fs::read_to_string(key).unwrap(),
    }
}

fn leaf(entry: &Entry) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(entry.cert_pem.as_bytes()).unwrap()
}

struct Connection {
    tls: StreamOwned<ClientConnection, TcpStream>,
    backend: TcpStream,
    name: String,
}

impl Connection {
    fn get(&mut self, path: &str) {
        let request = format!("GET {path} HTTP/1.1\r\nHost: {}\r\n\r\n", self.name);
        self.tls.write_all(request.as_bytes()).unwrap();
        let mut received = vec![0; request.len()];
        self.backend.read_exact(&mut received).unwrap();
        assert_eq!(received, request.as_bytes());

        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{path}",
            path.len()
        );
        self.backend.write_all(response.as_bytes()).unwrap();
        // Reading application data also processes TLS 1.3 session tickets.
        let mut received = vec![0; response.len()];
        self.tls.read_exact(&mut received).unwrap();
        assert_eq!(received, response.as_bytes());
    }
}

fn exchange(
    client: &Arc<ClientConfig>,
    port: u16,
    upstream: &TcpListener,
    kind: HandshakeKind,
    expected: &Entry,
) -> Connection {
    let name = &expected.names[0];
    let addr = (Ipv4Addr::LOCALHOST, port).into();
    let mut socket = TcpStream::connect_timeout(&addr, TIMEOUT).unwrap();
    socket.set_read_timeout(Some(TIMEOUT)).unwrap();
    socket.set_write_timeout(Some(TIMEOUT)).unwrap();
    let mut tls =
        ClientConnection::new(client.clone(), ServerName::try_from(name.clone()).unwrap()).unwrap();
    tls.complete_io(&mut socket).unwrap();
    assert_eq!(tls.handshake_kind(), Some(kind));
    assert_eq!(tls.peer_certificates().unwrap(), [leaf(expected)]);
    assert_eq!(tls.alpn_protocol(), Some(b"http/1.1".as_slice()));
    let source = socket.local_addr().unwrap();
    let deadline = Instant::now() + TIMEOUT;
    let (mut backend, _) = loop {
        match upstream.accept() {
            Ok(conn) => break conn,
            Err(err) if err.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => panic!("terminator did not connect to the backend: {err}"),
        }
    };
    backend.set_read_timeout(Some(TIMEOUT)).unwrap();
    backend.set_write_timeout(Some(TIMEOUT)).unwrap();
    let mut proxy = [0; MAX_PROXY_V2];
    backend.read_exact(&mut proxy[..16]).unwrap();
    let total = 16 + usize::from(u16::from_be_bytes([proxy[14], proxy[15]]));
    backend.read_exact(&mut proxy[16..total]).unwrap();
    let (_, peer, sni) = parse_proxy_v2(&proxy[..total]).unwrap().unwrap();
    assert_eq!(
        peer,
        ProxyHeader::Tcp {
            addr: source.ip(),
            port: source.port()
        }
    );
    assert_eq!(&proxy[sni.unwrap()], name.as_bytes());
    let mut connection = Connection {
        tls: StreamOwned::new(tls, socket),
        backend,
        name: name.clone(),
    };
    connection.get("/");
    connection
}

#[test]
fn reload_and_session_resumption_tls12() {
    check_reload(&version::TLS12);
}

#[test]
fn reload_and_session_resumption_tls13() {
    check_reload(&version::TLS13);
}

/// Сессии по билетам: ключи в файле ядра, терминатор — новый процесс.
#[test]
fn sessions_survive_a_restart() {
    for version in [&version::TLS12, &version::TLS13] {
        let dir = TestDir::new();
        let site = certificate(&dir.0, "site", SERVER_NAME, true);
        let other = certificate(&dir.0, "other", OTHER_NAME, false);
        let path = dir.0.join("tls-set");
        let keys = dir.0.join("tls-tickets");
        fs::write(&path, render(&[site.clone(), other.clone()])).unwrap();
        fs::write(&keys, tickets::render(&[[1; tickets::KEY]])).unwrap();
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        upstream.set_nonblocking(true).unwrap();
        let start = || {
            let server = Terminator::start_with(
                &path,
                upstream.local_addr().unwrap().port(),
                Some(&keys),
            );
            let listening = server.wait_for("tls listening on ");
            let port: u16 = listening.split_once(',').unwrap().0.parse().unwrap();
            (server, port)
        };
        let client = client(version, &[&site, &other]);

        let (first, port) = start();
        exchange(&client, port, &upstream, HandshakeKind::Full, &site);
        exchange(&client, port, &upstream, HandshakeKind::Resumed, &site);
        drop(first);
        let (second, port) = start();
        exchange(&client, port, &upstream, HandshakeKind::Resumed, &site);
        // Билет — только для своего имени.
        exchange(&client, port, &upstream, HandshakeKind::Full, &other);
        // Перечитывание набора и смена ключа билетов сессий не теряют.
        fs::write(&keys, tickets::render(&[[2; tickets::KEY], [1; tickets::KEY]])).unwrap();
        second.reload();
        second.wait_for("tls: certificates: site, other");
        exchange(&client, port, &upstream, HandshakeKind::Resumed, &site);
        // Ключи сброшены (`tls set`): полное рукопожатие.
        fs::write(&keys, tickets::render(&[[3; tickets::KEY]])).unwrap();
        second.reload();
        second.wait_for("tls: certificates: site, other");
        exchange(&client, port, &upstream, HandshakeKind::Full, &site);
    }
}

fn client(version: &'static SupportedProtocolVersion, trusted: &[&Entry]) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for e in trusted {
        roots.add(leaf(e)).unwrap();
    }
    let mut client = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(client)
}

fn check_reload(version: &'static SupportedProtocolVersion) {
    let dir = TestDir::new();
    let initial = certificate(&dir.0, "initial", SERVER_NAME, true);
    let renewed = certificate(&dir.0, "renewed", SERVER_NAME, true);
    let other = certificate(&dir.0, "other", OTHER_NAME, false);
    let path = dir.0.join("tls-set");
    fs::write(&path, render(&[initial.clone(), other.clone()])).unwrap();

    // The terminator opens a backend TCP connection after the TLS handshake.
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let server = Terminator::start(&path, upstream.local_addr().unwrap().port());
    let listening = server.wait_for("tls listening on ");
    let port = listening.split_once(',').unwrap().0.parse().unwrap();

    let client = client(version, &[&initial, &renewed, &other]);

    exchange(&client, port, &upstream, HandshakeKind::Full, &initial);
    exchange(&client, port, &upstream, HandshakeKind::Full, &other);
    let mut active = exchange(&client, port, &upstream, HandshakeKind::Resumed, &initial);
    exchange(&client, port, &upstream, HandshakeKind::Resumed, &other);

    fs::write(&path, render(&[renewed.clone(), other.clone()])).unwrap();
    server.reload();
    server.wait_for("tls: certificates: renewed, other");
    exchange(&client, port, &upstream, HandshakeKind::Full, &renewed);
    active.get("/after-rotation");
    exchange(&client, port, &upstream, HandshakeKind::Resumed, &renewed);
    exchange(&client, port, &upstream, HandshakeKind::Full, &other);

    let invalid = Entry {
        key_pem: initial.key_pem.clone(),
        ..renewed.clone()
    };
    fs::write(&path, render(&[invalid])).unwrap();
    server.reload();
    server.wait_for("tls: reload: no usable certificate: the previous certificates stay");
    exchange(&client, port, &upstream, HandshakeKind::Resumed, &renewed);
    exchange(&client, port, &upstream, HandshakeKind::Resumed, &other);
    active.get("/after-rejected-update");
}
