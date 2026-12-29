//! Хостовые сценарии терминатора TLS: запуск и ошибки конфигурации, HTTP/1.1
//! с PROXY v2 и полузакрытием, лимиты и тайм-ауты, HTTP/2 с переиспользованием
//! соединений, сбросом потока и ошибками протокола.

#![cfg(unix)]

use rustls::crypto::ring::default_provider;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wsos_h2::PREFACE;
use wsos_h2::hpack::{Decoder, encode_field};
use wsos_http1::{
    PP2_SUBTYPE_SSL_VERSION, PP2_TYPE_ALPN, PP2_TYPE_UNIQUE_ID, ProxyHeader, parse_proxy_v2,
    proxy_v2_tlv,
};

const SERVER_NAME: &str = "wsos.test";
const TIMEOUT: Duration = Duration::from_secs(5);

/// Самоподписанный сертификат-лист (CA:FALSE) и ключ к нему: фикстура
/// `tls-cert.pem` — корневой CA, rustls не принимает его как сертификат сервера.
fn cert_pair() -> &'static (String, String) {
    static PAIR: OnceLock<(String, String)> = OnceLock::new();
    PAIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!(
            "wsos-tls-terminator-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let output = Command::new("openssl")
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
                &format!("/CN={SERVER_NAME}"),
                "-addext",
                &format!("subjectAltName=DNS:{SERVER_NAME}"),
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-out",
            ])
            .arg(&cert)
            .arg("-keyout")
            .arg(&key)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let pair = (
            fs::read_to_string(&cert).unwrap(),
            fs::read_to_string(&key).unwrap(),
        );
        let _ = fs::remove_dir_all(&dir);
        pair
    })
}

const ENV_KEYS: &[&str] = &[
    "TLS_SET",
    "TLS_TICKETS",
    "TLS_CERT",
    "TLS_KEY",
    "TLS_PORT",
    "TLS_TRACE_CONNECTIONS",
    "HTTP2",
    "H2_REUSE",
    "UPSTREAM_HOST",
    "UPSTREAM_PORT",
    "MAX_HANDSHAKES",
    "MAX_HANDSHAKES_PER_IP",
    "MAX_CONNS_PER_IP",
    "MAX_CONNS",
    "H2_QUEUED_KIB",
    "TLS_SOCKETS",
    "HANDSHAKE_S",
    "IDLE_S",
];

fn base_command(use_cert: bool, extra: &[(&str, &str)], stdout: Stdio) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wsos-tls"));
    for key in ENV_KEYS {
        cmd.env_remove(key);
    }
    cmd.env("TLS_PORT", "0")
        .env("UPSTREAM_HOST", "127.0.0.1")
        .env("UPSTREAM_PORT", "3000");
    if use_cert {
        let (cert, key) = cert_pair();
        cmd.env("TLS_CERT", cert).env("TLS_KEY", key);
    }
    cmd.envs(extra.iter().copied());
    // The child is stopped with SIGKILL in some tests; keep its counters on disk.
    if std::env::var_os("WSOS_TLS_CONTINUOUS_COVERAGE").is_some()
        && let Some(mut profile) = std::env::var_os("LLVM_PROFILE_FILE")
    {
        profile.push("%c");
        cmd.env("LLVM_PROFILE_FILE", profile);
    }
    cmd.stdout(stdout);
    cmd
}

struct Terminator {
    child: Child,
    output: mpsc::Receiver<String>,
    seen: Vec<String>,
}

impl Terminator {
    fn start(upstream_port: u16, extra: &[(&str, &str)]) -> Self {
        let port = upstream_port.to_string();
        let mut envs = vec![("UPSTREAM_PORT", port.as_str())];
        envs.extend_from_slice(extra);
        let mut child = base_command(true, &envs, Stdio::piped())
            .stderr(Stdio::inherit())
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
        Self {
            child,
            output,
            seen: Vec::new(),
        }
    }

    fn wait_for(&mut self, prefix: &str) -> String {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let line = self.output.recv_timeout(remaining).unwrap_or_else(|error| {
                panic!("waiting for {prefix:?}: {error}; seen: {:?}", self.seen)
            });
            let rest = line.strip_prefix(prefix).map(str::to_owned);
            self.seen.push(line);
            if let Some(rest) = rest {
                return rest;
            }
        }
    }
}

impl Drop for Terminator {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run_exit(use_cert: bool, extra: &[(&str, &str)]) -> (ExitStatus, String) {
    let mut child = base_command(use_cert, extra, Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("terminator did not exit in time; env {extra:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    (status, format!("{out}{err}"))
}

fn listening_port(server: &mut Terminator) -> u16 {
    let line = server.wait_for("tls listening on ");
    line.split_once(',').unwrap().0.parse().unwrap()
}

fn client_config(alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(cert_pair().0.as_bytes()).unwrap())
        .unwrap();
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|alpn| alpn.to_vec()).collect();
    Arc::new(config)
}

type TlsStream = StreamOwned<ClientConnection, TcpStream>;

fn tcp_to(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect_timeout(&addr, TIMEOUT).unwrap();
    stream.set_nodelay(true).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
    stream
}

fn connect_tls(addr: SocketAddr, config: &Arc<ClientConfig>) -> TlsStream {
    let socket = tcp_to(addr);
    let connection =
        ClientConnection::new(config.clone(), ServerName::try_from(SERVER_NAME).unwrap()).unwrap();
    let mut stream = StreamOwned::new(connection, socket);
    let StreamOwned { conn, sock } = &mut stream;
    conn.complete_io(sock).unwrap();
    stream
}

fn send_close_notify(stream: &mut TlsStream) {
    let StreamOwned { conn, sock } = stream;
    conn.send_close_notify();
    while conn.wants_write() {
        conn.write_tls(sock).unwrap();
    }
}

fn accept_backend(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nodelay(true).unwrap();
                stream.set_read_timeout(Some(TIMEOUT)).unwrap();
                stream.set_write_timeout(Some(TIMEOUT)).unwrap();
                return stream;
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("backend accept: {error}"),
        }
    }
}

fn expect_no_backend(listener: &TcpListener) {
    match listener.accept() {
        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
        Ok(_) => panic!("unexpected backend connection"),
        Err(error) => panic!("backend accept: {error}"),
    }
}

fn read_proxy_header(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = [0u8; 16];
    stream.read_exact(&mut head).unwrap();
    let len = usize::from(u16::from_be_bytes([head[14], head[15]]));
    let mut header = vec![0u8; 16 + len];
    header[..16].copy_from_slice(&head);
    stream.read_exact(&mut header[16..]).unwrap();
    header
}

fn tlv_value(header: &[u8], kind: u8) -> Option<&[u8]> {
    proxy_v2_tlv(header, header.len(), kind).map(|range| &header[range])
}

fn read_http1_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            assert_eq!(
                buf.len(),
                pos + 4,
                "unexpected bytes after request headers: {:?}",
                String::from_utf8_lossy(&buf[pos + 4..])
            );
            return buf;
        }
        let n = stream.read(&mut chunk).unwrap_or_else(|error| {
            panic!(
                "read request: {error}; got {:?}",
                String::from_utf8_lossy(&buf)
            )
        });
        assert!(
            n > 0,
            "backend closed before request: {:?}",
            String::from_utf8_lossy(&buf)
        );
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn expect_raw_eof(stream: &mut TcpStream) {
    let mut buf = [0u8; 64];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return,
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionReset
                        | ErrorKind::BrokenPipe
                        | ErrorKind::ConnectionAborted
                ) =>
            {
                return;
            }
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                panic!("connection still open after {TIMEOUT:?}");
            }
            Err(error) => panic!("read while waiting for EOF: {error}"),
        }
    }
}

fn expect_tls_eof(stream: &mut TlsStream, clean: bool) {
    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Ok(0) => {}
        Ok(n) => panic!("unexpected {n} application bytes before close"),
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            panic!("TLS connection still open: {error}");
        }
        Err(error) if clean => panic!("expected clean close_notify, got {error}"),
        Err(_) => {}
    }
}

fn assert_tls_open(stream: &mut TlsStream) {
    stream
        .sock
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            stream.sock.set_read_timeout(Some(TIMEOUT)).unwrap();
        }
        Ok(0) => panic!("connection closed unexpectedly"),
        Ok(n) => panic!("unexpected {n} bytes on idle connection"),
        Err(error) => panic!("connection closed unexpectedly: {error}"),
    }
}

fn h2_frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(9 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    frame.push(kind);
    frame.push(flags);
    frame.extend_from_slice(&id.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn h2_client_start() -> Vec<u8> {
    let mut out = PREFACE.to_vec();
    out.extend_from_slice(&h2_frame(4, 0, 0, &[]));
    out
}

fn h2_get(id: u32, path: &str) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", SERVER_NAME),
        (":path", path),
    ] {
        encode_field(name.as_bytes(), value.as_bytes(), &mut block);
    }
    h2_frame(1, 0x5, id, &block)
}

fn h2_post(id: u32, len: usize) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", SERVER_NAME),
        (":path", "/upload"),
        ("content-length", &len.to_string()),
    ] {
        encode_field(name.as_bytes(), value.as_bytes(), &mut block);
    }
    h2_frame(1, 0x4, id, &block)
}

fn h2_rst(id: u32, code: u32) -> Vec<u8> {
    h2_frame(3, 0, id, &code.to_be_bytes())
}

fn h2_goaway() -> Vec<u8> {
    h2_frame(7, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 0])
}

struct H2Frame {
    kind: u8,
    flags: u8,
    id: u32,
    payload: Vec<u8>,
}

fn read_h2_frame(stream: &mut TlsStream) -> H2Frame {
    let mut head = [0u8; 9];
    stream.read_exact(&mut head).unwrap();
    let len = ((usize::from(head[0])) << 16) | ((usize::from(head[1])) << 8) | usize::from(head[2]);
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).unwrap();
    H2Frame {
        kind: head[3],
        flags: head[4],
        id: u32::from_be_bytes([head[5], head[6], head[7], head[8]]),
        payload,
    }
}

fn h2_response(stream: &mut TlsStream, id: u32) -> (u16, Vec<u8>) {
    let mut status = None;
    let mut body = Vec::new();
    let mut done = false;
    while !done {
        let frame = read_h2_frame(stream);
        if frame.kind == 7 {
            panic!("GOAWAY while waiting for stream {id}: {:?}", frame.payload);
        }
        if frame.id != id {
            continue;
        }
        match frame.kind {
            1 => {
                let mut decoder = Decoder::new();
                let mut fields = Vec::new();
                decoder
                    .decode(&frame.payload, 1 << 20, &mut fields)
                    .unwrap();
                for (name, value) in fields {
                    if name == b":status" {
                        status = Some(std::str::from_utf8(&value).unwrap().parse::<u16>().unwrap());
                    }
                }
                done = frame.flags & 1 != 0;
            }
            0 => {
                body.extend_from_slice(&frame.payload);
                done = frame.flags & 1 != 0;
            }
            3 => panic!("stream {id} reset: {:?}", frame.payload),
            _ => {}
        }
    }
    (
        status.unwrap_or_else(|| panic!("no :status for stream {id}")),
        body,
    )
}

fn read_tls_to_end(stream: &mut TlsStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return out,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(error) => panic!("TLS read error: {error}"),
        }
    }
}

#[test]
fn startup_errors_report_missing_certificate_and_busy_port() {
    let (status, out) = run_exit(false, &[]);
    assert_eq!(status.code(), Some(2), "{out}");
    assert!(out.contains("tls: no TLS_SET or TLS_CERT/TLS_KEY"), "{out}");

    let (status, out) = run_exit(false, &[("TLS_SET", "/nonexistent/wsos-tls-set")]);
    assert_eq!(status.code(), Some(2), "{out}");
    assert!(out.contains("tls: /nonexistent/wsos-tls-set:"), "{out}");

    let busy = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let port = busy.local_addr().unwrap().port().to_string();
    let (status, out) = run_exit(true, &[("TLS_PORT", &port)]);
    assert_eq!(status.code(), Some(1), "{out}");
    assert!(out.contains(&format!("tls: listen on {port}:")), "{out}");
    drop(busy);
}

#[test]
fn legacy_certificate_serves_http1_with_proxy_metadata_and_half_close() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let mut server = Terminator::start(
        upstream.local_addr().unwrap().port(),
        &[("HTTP2", "0"), ("TLS_TRACE_CONNECTIONS", "1")],
    );
    let port = listening_port(&mut server);
    let config = client_config(&[b"http/1.1"]);
    let mut client = connect_tls((Ipv4Addr::LOCALHOST, port).into(), &config);
    assert_eq!(client.conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
    let source = client.sock.local_addr().unwrap();

    let mut backend = accept_backend(&upstream);
    let header = read_proxy_header(&mut backend);
    let (total, peer, sni) = parse_proxy_v2(&header).unwrap().unwrap();
    assert_eq!(total, header.len());
    assert_eq!(
        peer,
        ProxyHeader::Tcp {
            addr: source.ip(),
            port: source.port(),
        }
    );
    assert_eq!(&header[sni.unwrap()], SERVER_NAME.as_bytes());
    assert_eq!(
        tlv_value(&header, PP2_TYPE_ALPN),
        Some(b"http/1.1".as_slice())
    );
    assert_eq!(
        tlv_value(&header, PP2_SUBTYPE_SSL_VERSION),
        Some(b"TLSv1.3".as_slice())
    );
    let unique = tlv_value(&header, PP2_TYPE_UNIQUE_ID).unwrap();
    let number = u64::from_be_bytes(unique.try_into().unwrap());
    assert_ne!(number & (1 << 63), 0);

    let request = b"GET /hello HTTP/1.1\r\nHost: wsos.test\r\n\r\n";
    client.write_all(request).unwrap();
    let mut got = vec![0u8; request.len()];
    backend.read_exact(&mut got).unwrap();
    assert_eq!(got, request);

    send_close_notify(&mut client);
    let mut one = [0u8; 1];
    assert_eq!(
        backend.read(&mut one).unwrap(),
        0,
        "client close_notify did not half-close upstream"
    );

    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    backend.write_all(response).unwrap();
    let mut received = vec![0u8; response.len()];
    client.read_exact(&mut received).unwrap();
    assert_eq!(received, response);
    drop(backend);
    expect_tls_eof(&mut client, true);

    let trace = server.wait_for("tls connection ");
    let mut parts = trace.split_whitespace();
    let expected = format!("{number:016x}");
    assert_eq!(parts.next(), Some(expected.as_str()));
    assert_eq!(parts.next(), Some("accepted"));
    assert_eq!(parts.next(), Some("http1"));
}

fn start_partial_handshake(
    addr: SocketAddr,
    config: &Arc<ClientConfig>,
) -> (TcpStream, ClientConnection) {
    let mut socket = tcp_to(addr);
    let mut conn =
        ClientConnection::new(config.clone(), ServerName::try_from(SERVER_NAME).unwrap()).unwrap();
    while conn.wants_write() {
        conn.write_tls(&mut socket).unwrap();
    }
    let mut byte = [0u8; 1];
    let n = socket.read(&mut byte).unwrap();
    assert!(n > 0, "server did not answer ClientHello");
    (socket, conn)
}

#[test]
fn enforces_handshake_and_connection_limits() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let config = client_config(&[b"http/1.1"]);

    let mut server = Terminator::start(
        upstream.local_addr().unwrap().port(),
        &[
            ("HTTP2", "0"),
            ("MAX_HANDSHAKES_PER_IP", "1"),
            ("MAX_CONNS_PER_IP", "1"),
            ("TLS_TRACE_CONNECTIONS", "1"),
        ],
    );
    let port = listening_port(&mut server);
    let addr: SocketAddr = (Ipv4Addr::LOCALHOST, port).into();

    // One connection is mid-handshake: a second one from the same address is dropped.
    let (partial, _client) = start_partial_handshake(addr, &config);
    let mut rejected = tcp_to(addr);
    expect_raw_eof(&mut rejected);
    drop(partial);
    let trace = server.wait_for("tls connection ");
    assert!(trace.contains(" failed -"), "{trace:?}");

    // A completed handshake opens the upstream connection and holds the per-IP slot.
    let _established = connect_tls(addr, &config);
    let _backend = accept_backend(&upstream);
    let trace = server.wait_for("tls connection ");
    assert!(trace.contains(" accepted http1"), "{trace:?}");
    let mut second = tcp_to(addr);
    expect_raw_eof(&mut second);

    // Global handshake budget: the oldest handshake gives way to the next client,
    // so unfinished ones do not close the port (audit of 21 December 2026, Т-2).
    let upstream2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream2.set_nonblocking(true).unwrap();
    let mut global = Terminator::start(
        upstream2.local_addr().unwrap().port(),
        &[
            ("HTTP2", "0"),
            ("MAX_HANDSHAKES", "1"),
            ("MAX_HANDSHAKES_PER_IP", "8"),
            ("MAX_CONNS_PER_IP", "8"),
            ("TLS_TRACE_CONNECTIONS", "1"),
        ],
    );
    let port2 = listening_port(&mut global);
    let addr2: SocketAddr = (Ipv4Addr::LOCALHOST, port2).into();
    let (mut partial, _client) = start_partial_handshake(addr2, &config);
    let _established = connect_tls(addr2, &config);
    let _backend = accept_backend(&upstream2);
    expect_raw_eof(&mut partial);
    let trace = global.wait_for("tls connection ");
    assert!(trace.contains(" evicted -") || trace.contains(" accepted http1"), "{trace:?}");
}

#[test]
fn evicts_oldest_connection_from_heaviest_address_when_full() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let mut server = Terminator::start(
        upstream.local_addr().unwrap().port(),
        &[
            ("HTTP2", "0"),
            ("MAX_CONNS", "2"),
            ("MAX_CONNS_PER_IP", "4"),
            ("MAX_HANDSHAKES_PER_IP", "4"),
        ],
    );
    let port = listening_port(&mut server);
    let config = client_config(&[b"http/1.1"]);
    let addr4: SocketAddr = (Ipv4Addr::LOCALHOST, port).into();
    let mut first = connect_tls(addr4, &config);
    let _backend1 = accept_backend(&upstream);
    let mut second = connect_tls(addr4, &config);
    let _backend2 = accept_backend(&upstream);

    // A client from another address (its own /64) makes the table full and evicts
    // the oldest connection of the heaviest address.
    let addr6: SocketAddr = (Ipv6Addr::LOCALHOST, port).into();
    let _third = connect_tls(addr6, &config);
    let _backend3 = accept_backend(&upstream);

    expect_tls_eof(&mut first, false);
    assert_tls_open(&mut second);
}

#[test]
fn garbage_is_rejected_and_handshake_and_idle_timeouts_fire() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let mut server = Terminator::start(
        upstream.local_addr().unwrap().port(),
        &[
            ("HTTP2", "0"),
            ("HANDSHAKE_S", "1"),
            ("IDLE_S", "1"),
            ("TLS_TRACE_CONNECTIONS", "1"),
        ],
    );
    let port = listening_port(&mut server);
    let addr: SocketAddr = (Ipv4Addr::LOCALHOST, port).into();

    let mut bad = tcp_to(addr);
    bad.write_all(b"GET / HTTP/1.1\r\nHost: wsos.test\r\n\r\n")
        .unwrap();
    expect_raw_eof(&mut bad);
    let trace = server.wait_for("tls connection ");
    assert!(trace.contains(" failed -"), "{trace:?}");

    let started = Instant::now();
    let mut silent = tcp_to(addr);
    expect_raw_eof(&mut silent);
    assert!(
        started.elapsed() >= Duration::from_millis(700),
        "handshake timeout too early: {:?}",
        started.elapsed()
    );
    let trace = server.wait_for("tls connection ");
    assert!(trace.contains(" timeout -"), "{trace:?}");

    let config = client_config(&[b"http/1.1"]);
    let mut client = connect_tls(addr, &config);
    let mut backend = accept_backend(&upstream);
    let trace = server.wait_for("tls connection ");
    assert!(trace.contains(" accepted http1"), "{trace:?}");
    let started = Instant::now();
    expect_tls_eof(&mut client, false);
    assert!(
        started.elapsed() >= Duration::from_millis(700),
        "idle timeout too early: {:?}",
        started.elapsed()
    );
    expect_raw_eof(&mut backend);
}

/// The gateway decides how long a program may think: the idle limit of the
/// terminator does not cut a request that waits for its answer.
#[test]
fn slow_answers_outlive_the_idle_timeout() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    for h2 in [false, true] {
        let mut server = Terminator::start(
            upstream.local_addr().unwrap().port(),
            &[("HTTP2", if h2 { "1" } else { "0" }), ("IDLE_S", "1")],
        );
        let port = listening_port(&mut server);
        let config = client_config(&[if h2 { b"h2".as_slice() } else { b"http/1.1" }]);
        let mut client = connect_tls((Ipv4Addr::LOCALHOST, port).into(), &config);
        if h2 {
            client.write_all(&h2_client_start()).unwrap();
            client.write_all(&h2_get(1, "/slow")).unwrap();
        } else {
            client
                .write_all(b"GET /slow HTTP/1.1\r\nHost: wsos.test\r\n\r\n")
                .unwrap();
        }
        let mut backend = accept_backend(&upstream);
        read_proxy_header(&mut backend);
        read_http1_request(&mut backend);
        std::thread::sleep(Duration::from_millis(3_000));
        backend
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nslow")
            .unwrap();
        if h2 {
            assert_eq!(h2_response(&mut client, 1), (200, b"slow".to_vec()));
        } else {
            let mut answer = [0u8; 42];
            client.read_exact(&mut answer).unwrap();
            assert!(answer.ends_with(b"\r\n\r\nslow"), "{answer:?}");
            // The gateway closes an idle connection, the terminator follows.
            drop(backend);
            expect_tls_eof(&mut client, true);
        }
    }
}

/// A connection that waits for its next request gives its place to a new
/// client, although the gateway, not the terminator, times it.
#[test]
fn answered_connection_gives_its_place_to_a_new_client() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let mut server = Terminator::start(
        upstream.local_addr().unwrap().port(),
        &[("HTTP2", "0"), ("MAX_CONNS", "1")],
    );
    let addr: SocketAddr = (Ipv4Addr::LOCALHOST, listening_port(&mut server)).into();
    let config = client_config(&[b"http/1.1"]);
    let mut first = connect_tls(addr, &config);
    first
        .write_all(b"GET / HTTP/1.1\r\nHost: wsos.test\r\n\r\n")
        .unwrap();
    let mut backend = accept_backend(&upstream);
    read_proxy_header(&mut backend);
    read_http1_request(&mut backend);
    backend
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .unwrap();
    let mut answer = [0u8; 40];
    first.read_exact(&mut answer).unwrap();
    // A seat is given up only after a short quiet time.
    std::thread::sleep(Duration::from_millis(1_500));
    let mut second = connect_tls(addr, &config);
    expect_tls_eof(&mut first, false);
    assert_tls_open(&mut second);
}

/// The last frames of an answer may still wait for the client when its stream is
/// closed: such a connection keeps its place in a full table.
#[test]
fn h2_answer_not_yet_taken_keeps_its_place() {
    const BODY: usize = 16 << 20;
    let mut server = Terminator::start(blob_upstream(BODY), &[("HTTP2", "1"), ("MAX_CONNS", "4")]);
    let addr: SocketAddr = (Ipv4Addr::LOCALHOST, listening_port(&mut server)).into();
    let config = client_config(&[b"h2"]);
    let mut client = connect_tls(addr, &config);
    let mut start = PREFACE.to_vec();
    // SETTINGS_INITIAL_WINDOW_SIZE and the window of the connection: 1 GiB.
    start.extend_from_slice(&h2_frame(4, 0, 0, &[0, 4, 0x40, 0, 0, 0]));
    start.extend_from_slice(&h2_frame(8, 0, 0, &(1u32 << 29).to_be_bytes()));
    start.extend_from_slice(&h2_get(1, "/blob"));
    client.write_all(&start).unwrap();
    // Three more take the other places, with answers they do not read.
    let _busy: Vec<_> = (0..3)
        .map(|_| {
            let mut other = connect_tls(addr, &config);
            other.write_all(&h2_client_start()).unwrap();
            other.write_all(&h2_get(1, "/blob")).unwrap();
            other
        })
        .collect();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done = stop.clone();
    // New clients ask for a place all the time; who gets it keeps it busy.
    let others = std::thread::spawn(move || {
        let mut held = Vec::new();
        while !done.load(std::sync::atomic::Ordering::Relaxed) {
            let name = ServerName::try_from(SERVER_NAME).unwrap();
            let conn = ClientConnection::new(config.clone(), name).unwrap();
            let mut other = StreamOwned::new(conn, tcp_to(addr));
            let ask = [h2_client_start(), h2_get(1, "/blob")].concat();
            if other.write_all(&ask).and_then(|()| other.flush()).is_ok() {
                held.push(other);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    let mut got = 0;
    loop {
        let frame = read_h2_frame(&mut client);
        assert!(frame.kind != 7 && frame.kind != 3, "frame {} after {got} bytes", frame.kind);
        if frame.kind != 0 {
            continue;
        }
        let before = got / (64 << 10);
        got += frame.payload.len();
        if frame.flags & 1 != 0 {
            break;
        }
        // More than the sockets hold is read slowly.
        if got > BODY - (10 << 20) && got / (64 << 10) != before {
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    others.join().unwrap();
    assert_eq!(got, BODY);
}

/// A client at its limit cancels a stream and opens another in one write: the
/// new stream gets the place of the cancelled one.
#[test]
fn h2_stream_opened_with_a_cancel_is_not_refused() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let mut server = Terminator::start(
        upstream.local_addr().unwrap().port(),
        &[("HTTP2", "1"), ("TLS_SOCKETS", "64")],
    );
    let addr: SocketAddr = (Ipv4Addr::LOCALHOST, listening_port(&mut server)).into();
    let mut client = connect_tls(addr, &client_config(&[b"h2"]));
    client.write_all(&h2_client_start()).unwrap();
    // Whether a stream is refused once everything sent so far is handled: the
    // refusal may follow the answer to the first PING, but not to the second.
    let refused = |client: &mut TlsStream| {
        let mut any = false;
        for _ in 0..2 {
            client.write_all(&h2_frame(6, 0, 0, &[0; 8])).unwrap();
            loop {
                let frame = read_h2_frame(client);
                any |= frame.kind == 3;
                if frame.kind == 6 {
                    break;
                }
            }
        }
        any
    };
    let mut held = Vec::new();
    let mut id = 1;
    loop {
        client.write_all(&h2_get(id, "/held")).unwrap();
        if refused(&mut client) {
            break;
        }
        held.push((id, accept_backend(&upstream)));
        id += 2;
        assert!(held.len() < 64, "nothing is refused");
    }
    assert!(held.len() > 2);
    for (old, _) in std::mem::take(&mut held) {
        id += 2;
        let mut both = h2_rst(old, 8);
        both.extend_from_slice(&h2_get(id, "/next"));
        client.write_all(&both).unwrap();
        assert!(!refused(&mut client), "stream {id} is refused");
        held.push((id, accept_backend(&upstream)));
    }
}

#[test]
fn refused_upstream_closes_client() {
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dead_port = probe.local_addr().unwrap().port();
    drop(probe);
    let mut server = Terminator::start(dead_port, &[("HTTP2", "0")]);
    let port = listening_port(&mut server);
    let config = client_config(&[b"http/1.1"]);
    let mut stream = StreamOwned::new(
        ClientConnection::new(config, ServerName::try_from(SERVER_NAME).unwrap()).unwrap(),
        tcp_to((Ipv4Addr::LOCALHOST, port).into()),
    );
    let StreamOwned { conn, sock } = &mut stream;
    match conn.complete_io(sock) {
        Ok(_) => {
            let _ = stream.write_all(b"GET / HTTP/1.1\r\nHost: wsos.test\r\n\r\n");
            expect_tls_eof(&mut stream, false);
        }
        Err(error) => assert!(
            !matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            "upstream failure left the client hanging: {error}"
        ),
    }
}

#[test]
fn h2_reuses_quiet_upstream_reaps_idle_and_resets_cancelled_streams() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let mut server = Terminator::start(upstream.local_addr().unwrap().port(), &[("HTTP2", "1")]);
    let port = listening_port(&mut server);
    let config = client_config(&[b"h2"]);
    let mut client = connect_tls((Ipv4Addr::LOCALHOST, port).into(), &config);
    assert_eq!(client.conn.alpn_protocol(), Some(b"h2".as_slice()));
    client.write_all(&h2_client_start()).unwrap();

    client.write_all(&h2_get(1, "/one")).unwrap();
    let mut first = accept_backend(&upstream);
    let header = read_proxy_header(&mut first);
    let (_, _, sni) = parse_proxy_v2(&header).unwrap().unwrap();
    assert_eq!(&header[sni.unwrap()], SERVER_NAME.as_bytes());
    assert_eq!(tlv_value(&header, PP2_TYPE_ALPN), Some(b"h2".as_slice()));
    assert_eq!(
        tlv_value(&header, PP2_SUBTYPE_SSL_VERSION),
        Some(b"TLSv1.3".as_slice())
    );
    assert!(tlv_value(&header, PP2_TYPE_UNIQUE_ID).is_some());
    assert_eq!(
        read_http1_request(&mut first),
        b"GET /one HTTP/1.1\r\nhost: wsos.test\r\n\r\n"
    );
    first
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
        .unwrap();
    assert_eq!(h2_response(&mut client, 1), (200, b"one".to_vec()));

    // Next stream reuses the idle connection: no second backend connection.
    client.write_all(&h2_get(3, "/two")).unwrap();
    assert_eq!(
        read_http1_request(&mut first),
        b"GET /two HTTP/1.1\r\nhost: wsos.test\r\n\r\n"
    );
    expect_no_backend(&upstream);
    first
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
        .unwrap();
    assert_eq!(h2_response(&mut client, 3), (200, b"two".to_vec()));

    // The idle connection is reaped after H2_IDLE (2 s).
    expect_raw_eof(&mut first);

    // A reset stream resets its upstream connection (SO_LINGER 0).
    client.write_all(&h2_get(5, "/cancel")).unwrap();
    let mut second = accept_backend(&upstream);
    let _ = read_proxy_header(&mut second);
    let request = read_http1_request(&mut second);
    assert!(
        request.starts_with(b"GET /cancel HTTP/1.1\r\n"),
        "{:?}",
        String::from_utf8_lossy(&request)
    );
    client.write_all(&h2_rst(5, 8)).unwrap();
    let mut probe = [0u8; 16];
    match second.read(&mut probe) {
        Ok(0) => panic!("cancelled stream closed upstream cleanly instead of reset"),
        Ok(n) => panic!(
            "unexpected {n} bytes from reset upstream: {:?}",
            String::from_utf8_lossy(&probe[..n])
        ),
        Err(error) => assert!(
            matches!(
                error.kind(),
                ErrorKind::ConnectionReset | ErrorKind::BrokenPipe | ErrorKind::ConnectionAborted
            ),
            "unexpected reset error: {error}"
        ),
    }

    // A new stream gets a fresh upstream connection after the reset.
    client.write_all(&h2_get(7, "/after")).unwrap();
    let mut third = accept_backend(&upstream);
    let _ = read_proxy_header(&mut third);
    assert_eq!(
        read_http1_request(&mut third),
        b"GET /after HTTP/1.1\r\nhost: wsos.test\r\n\r\n"
    );
    third
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nafter")
        .unwrap();
    assert_eq!(h2_response(&mut client, 7), (200, b"after".to_vec()));

    // A client GOAWAY finishes the connection cleanly and drops idle upstreams.
    client.write_all(&h2_goaway()).unwrap();
    assert!(read_tls_to_end(&mut client).is_empty());
    expect_raw_eof(&mut third);
}

/// Входная точка отказала в большом теле и закрыла соединение, пока тело ещё
/// шло: клиент получает её 413, а не 502 и не обрыв.
#[test]
fn an_early_refusal_reaches_a_client_still_sending() {
    use std::os::fd::AsRawFd;
    const BODY: usize = 100_000;
    let refusal = b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbig";
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    // Маленькие буферы: тело застревает в терминаторе, и он ждёт записи.
    for (level, name, value) in [
        (libc::SOL_SOCKET, libc::SO_RCVBUF, 1i32),
        (libc::IPPROTO_TCP, libc::TCP_MAXSEG, 536),
    ] {
        // SAFETY: дескриптор открыт, значение — int на стеке.
        let r = unsafe {
            libc::setsockopt(
                upstream.as_raw_fd(),
                level,
                name,
                (&raw const value).cast(),
                size_of::<i32>() as libc::socklen_t,
            )
        };
        assert_eq!(r, 0);
    }
    let mut server = Terminator::start(upstream.local_addr().unwrap().port(), &[("HTTP2", "1")]);
    let port = listening_port(&mut server);
    let pid = server.child.id().to_string();
    let signal = |name: &str| {
        assert!(Command::new("kill").args([name, &pid]).status().unwrap().success());
    };
    for h2 in [true, false] {
        let config = client_config(if h2 { &[b"h2"] } else { &[b"http/1.1"] });
        let mut client = connect_tls((Ipv4Addr::LOCALHOST, port).into(), &config);
        // Меньше окна потока HTTP/2 по умолчанию (65 535).
        let part = vec![b'x'; 15_000];
        let mut start = Vec::new();
        if h2 {
            start.extend_from_slice(&h2_client_start());
            start.extend_from_slice(&h2_post(1, BODY));
        } else {
            start.extend_from_slice(
                format!("POST /upload HTTP/1.1\r\nHost: {SERVER_NAME}\r\nContent-Length: {BODY}\r\n\r\n").as_bytes(),
            );
        }
        for _ in 0..4 {
            start.extend_from_slice(&if h2 { h2_frame(0, 0, 1, &part) } else { part.clone() });
        }
        client.write_all(&start).unwrap();
        let mut backend = accept_backend(&upstream);
        let _ = read_proxy_header(&mut backend);
        std::thread::sleep(Duration::from_millis(200));
        // Непрочитанное тело: закрытие шлёт RST вслед за ответом. Оба — к одному
        // пробуждению терминатора: запись он пробует раньше чтения.
        signal("-STOP");
        backend.write_all(refusal).unwrap();
        drop(backend);
        std::thread::sleep(Duration::from_millis(50));
        signal("-CONT");
        if h2 {
            assert_eq!(h2_response(&mut client, 1), (413, b"big".to_vec()));
        } else {
            let answer = read_tls_to_end(&mut client);
            assert_eq!(answer, refusal, "{}", String::from_utf8_lossy(&answer));
        }
    }
}

#[test]
fn h2_second_wave_of_parallel_streams_opens_no_connections() {
    const STREAMS: u32 = 12;
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let mut server = Terminator::start(upstream.local_addr().unwrap().port(), &[("HTTP2", "1")]);
    let port = listening_port(&mut server);
    let config = client_config(&[b"h2"]);
    let mut client = connect_tls((Ipv4Addr::LOCALHOST, port).into(), &config);
    client.write_all(&h2_client_start()).unwrap();

    for i in 0..STREAMS {
        client.write_all(&h2_get(1 + i * 2, "/wave")).unwrap();
    }
    let mut backends: Vec<_> = (0..STREAMS).map(|_| accept_backend(&upstream)).collect();
    for b in &mut backends {
        let _ = read_proxy_header(b);
        let _ = read_http1_request(b);
    }
    for b in &mut backends {
        b.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
    }
    // Соединения первой волны должны успеть вернуться в пул.
    std::thread::sleep(Duration::from_millis(300));
    for i in STREAMS..STREAMS * 2 {
        client.write_all(&h2_get(1 + i * 2, "/wave")).unwrap();
    }
    for b in &mut backends {
        assert!(read_http1_request(b).starts_with(b"GET /wave HTTP/1.1\r\n"));
    }
    expect_no_backend(&upstream);
}

/// Память процесса, КиБ.
fn resident(server: &Terminator) -> usize {
    let status = fs::read_to_string(format!("/proc/{}/status", server.child.id())).unwrap();
    let line = status.lines().find(|l| l.starts_with("VmRSS:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// Клиенты, закрывшие окна потоков, не занимают ответами память терминатора,
/// а остальные в это время получают свои ответы целиком.
#[test]
fn h2_answers_nobody_takes_stay_within_the_shared_memory() {
    const CLIENTS: usize = 6;
    const STREAMS: u32 = 40;
    const BODY: usize = 100_000;
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let up_port = upstream.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for sock in upstream.incoming() {
            let mut sock = sock.unwrap();
            std::thread::spawn(move || {
                sock.set_read_timeout(Some(TIMEOUT)).unwrap();
                let _ = read_proxy_header(&mut sock);
                let _ = read_http1_request(&mut sock);
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {BODY}\r\n\r\n");
                let _ = sock.write_all(head.as_bytes());
                let _ = sock.write_all(&vec![b'x'; BODY]);
                let _ = sock.read(&mut [0; 1]);
            });
        }
    });
    let grown = |limit: &str| {
        let mut server = Terminator::start(up_port, &[("HTTP2", "1"), ("H2_QUEUED_KIB", limit)]);
        let port = listening_port(&mut server);
        let addr: SocketAddr = (Ipv4Addr::LOCALHOST, port).into();
        let config = client_config(&[b"h2"]);
        let mut held: Vec<_> = (0..CLIENTS).map(|_| connect_tls(addr, &config)).collect();
        let before = resident(&server);
        for client in &mut held {
            let mut start = PREFACE.to_vec();
            // SETTINGS_INITIAL_WINDOW_SIZE = 0.
            start.extend_from_slice(&h2_frame(4, 0, 0, &[0, 4, 0, 0, 0, 0]));
            for i in 0..STREAMS {
                start.extend_from_slice(&h2_get(1 + i * 2, "/held"));
            }
            client.write_all(&start).unwrap();
        }
        std::thread::sleep(Duration::from_millis(1500));
        let grown = resident(&server).saturating_sub(before);
        // Обычный клиент: окно потока открыто на 65535 байт, дальше — по мере
        // чтения.
        let mut client = connect_tls(addr, &config);
        client.write_all(&h2_client_start()).unwrap();
        client
            .write_all(&h2_frame(8, 0, 0, &1_000_000u32.to_be_bytes()))
            .unwrap();
        client.write_all(&h2_get(1, "/taken")).unwrap();
        client
            .write_all(&h2_frame(8, 0, 1, &1_000_000u32.to_be_bytes()))
            .unwrap();
        assert_eq!(h2_response(&mut client, 1), (200, vec![b'x'; BODY]));
        grown
    };
    // 6 соединений по 40 потоков по 64 КиБ — 15 МиБ.
    let (free, bounded) = (grown("65536"), grown("1024"));
    assert!(free > 12 * 1024, "the test no longer fills the memory: {free} KiB");
    assert!(bounded < 5 * 1024, "{bounded} KiB with a limit of 1 MiB");
}

#[test]
fn h2_without_reuse_opens_a_connection_per_stream_and_reports_protocol_errors() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let mut server = Terminator::start(
        upstream.local_addr().unwrap().port(),
        &[("HTTP2", "1"), ("H2_REUSE", "0")],
    );
    let port = listening_port(&mut server);
    let config = client_config(&[b"h2"]);
    let mut client = connect_tls((Ipv4Addr::LOCALHOST, port).into(), &config);
    client.write_all(&h2_client_start()).unwrap();

    for (id, path, body) in [(1u32, "/one", "one"), (3, "/two", "two")] {
        let (id, path, body) = (id, path, body.to_owned());
        client.write_all(&h2_get(id, path)).unwrap();
        let mut backend = accept_backend(&upstream);
        let _ = read_proxy_header(&mut backend);
        assert_eq!(
            read_http1_request(&mut backend),
            format!("GET {path} HTTP/1.1\r\nhost: wsos.test\r\nconnection: close\r\n\r\n")
                .into_bytes()
        );
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        backend.write_all(response.as_bytes()).unwrap();
        assert_eq!(
            h2_response(&mut client, id),
            (200, body.as_bytes().to_vec())
        );
        expect_raw_eof(&mut backend);
    }

    // SETTINGS with a bad length: protocol error -> GOAWAY and clean TLS close.
    client.write_all(&h2_frame(4, 0, 0, &[0, 0, 0])).unwrap();
    let bytes = read_tls_to_end(&mut client);
    let mut kinds = Vec::new();
    let mut i = 0;
    while i + 9 <= bytes.len() {
        let len = ((usize::from(bytes[i])) << 16)
            | ((usize::from(bytes[i + 1])) << 8)
            | usize::from(bytes[i + 2]);
        assert!(i + 9 + len <= bytes.len(), "truncated frame");
        kinds.push(bytes[i + 3]);
        i += 9 + len;
    }
    assert_eq!(i, bytes.len(), "trailing bytes");
    assert!(kinds.contains(&7), "no GOAWAY in {kinds:?}");
}

/// Входная точка, которая на любой запрос отвечает телом в `body` байт.
fn blob_upstream(body: usize) -> u16 {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = upstream.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for sock in upstream.incoming() {
            let mut sock = sock.unwrap();
            std::thread::spawn(move || {
                sock.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
                let _ = read_proxy_header(&mut sock);
                let _ = read_http1_request(&mut sock);
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {body}\r\n\r\n");
                let _ = sock.write_all(head.as_bytes());
                let _ = sock.write_all(&vec![b'x'; body]);
                let _ = sock.read(&mut [0; 1]);
            });
        }
    });
    port
}

fn read_blob(stream: &mut TlsStream, body: usize) {
    let mut left = body + format!("HTTP/1.1 200 OK\r\nContent-Length: {body}\r\n\r\n").len();
    let mut buf = vec![0; 64 * 1024];
    while left > 0 {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "{left} bytes of the answer are missing");
        left -= n;
    }
}

const GET: &[u8] = b"GET /blob HTTP/1.1\r\nHost: wsos.test\r\n\r\n";
const MANY: &[(&str, &str)] =
    &[("MAX_CONNS", "400"), ("MAX_CONNS_PER_IP", "400"), ("MAX_HANDSHAKES_PER_IP", "64")];

/// Клиент, который получил большой ответ и молчит, буферов за собой не держит.
#[test]
fn quiet_http1_clients_give_their_buffers_back() {
    const CLIENTS: usize = 150;
    const BODY: usize = 1 << 20;
    let mut server = Terminator::start(blob_upstream(BODY), MANY);
    let addr: SocketAddr = (Ipv4Addr::LOCALHOST, listening_port(&mut server)).into();
    let config = client_config(&[b"http/1.1"]);
    let mut held: Vec<_> = (0..CLIENTS).map(|_| connect_tls(addr, &config)).collect();
    let before = resident(&server);
    for client in &mut held {
        client.write_all(GET).unwrap();
        read_blob(client, BODY);
    }
    std::thread::sleep(Duration::from_millis(300));
    let kept = resident(&server).saturating_sub(before) / CLIENTS;
    assert!(kept < 40, "{kept} KiB per quiet client");
}

/// Клиенты HTTP/1.1, которые не забирают ответы, делят общую память, а обычный
/// клиент в это время получает свой ответ целиком.
#[test]
fn http1_answers_nobody_takes_stay_within_the_shared_memory() {
    const CLIENTS: usize = 100;
    const BODY: usize = 16 << 20;
    let upstream = blob_upstream(BODY);
    let grown = |limit: &'static str| {
        let mut envs = MANY.to_vec();
        envs.push(("H2_QUEUED_KIB", limit));
        let mut server = Terminator::start(upstream, &envs);
        let addr: SocketAddr = (Ipv4Addr::LOCALHOST, listening_port(&mut server)).into();
        let config = client_config(&[b"http/1.1"]);
        let mut held: Vec<_> = (0..CLIENTS).map(|_| connect_tls(addr, &config)).collect();
        let before = resident(&server);
        for client in &mut held {
            client.write_all(GET).unwrap();
        }
        std::thread::sleep(Duration::from_millis(1500));
        let grown = resident(&server).saturating_sub(before);
        let mut client = connect_tls(addr, &config);
        client.write_all(GET).unwrap();
        read_blob(&mut client, BODY);
        grown / CLIENTS
    };
    let (free, bounded) = (grown("65536"), grown("1024"));
    assert!(free > 110, "the test no longer fills the memory: {free} KiB per client");
    assert!(bounded < 75, "{bounded} KiB per client with a limit of 1 MiB");
}

/// Свободное соединение закрыто входной точкой в тот миг, когда в него ушёл
/// запрос: GET повторяется в новом, POST — 502.
#[test]
fn h2_request_lost_with_an_idle_upstream_is_sent_again() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let mut server = Terminator::start(upstream.local_addr().unwrap().port(), &[("HTTP2", "1")]);
    let port = listening_port(&mut server);
    let mut client = connect_tls((Ipv4Addr::LOCALHOST, port).into(), &client_config(&[b"h2"]));
    client.write_all(&h2_client_start()).unwrap();
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let mut first_stream = 1;
    for lost in [h2_get(3, "/again"), h2_post(7, 0)] {
        client.write_all(&h2_get(first_stream, "/one")).unwrap();
        let mut old = accept_backend(&upstream);
        let _ = read_proxy_header(&mut old);
        let _ = read_http1_request(&mut old);
        old.write_all(ok).unwrap();
        assert_eq!(h2_response(&mut client, first_stream), (200, b"ok".to_vec()));
        let id = first_stream + 2;
        client.write_all(&lost).unwrap();
        // Запрос взят из свободного соединения, и оно закрыто без ответа.
        let _ = read_http1_request(&mut old);
        drop(old);
        if id == 3 {
            let mut fresh = accept_backend(&upstream);
            let _ = read_proxy_header(&mut fresh);
            assert!(read_http1_request(&mut fresh).starts_with(b"GET /again HTTP/1.1\r\n"));
            // Второй раз не повторяется.
            fresh.write_all(ok).unwrap();
            assert_eq!(h2_response(&mut client, id), (200, b"ok".to_vec()));
            expect_raw_eof(&mut fresh);
        } else {
            assert_eq!(h2_response(&mut client, id).0, 502);
            expect_no_backend(&upstream);
        }
        first_stream += 4;
    }
}
