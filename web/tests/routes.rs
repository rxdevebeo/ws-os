use core::convert::Infallible;
use core::future::{Future, pending};
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use picoserve::io::{BaseWrite, ErrorType, Socket, Write};
use picoserve::mem::{BorrowedBuffer, BorrowedCursor};
use picoserve::time::{Duration, Timer};
use picoserve::{Config, Server, Timeouts};
use wsos_web::admission::Admission;
use wsos_web::conditional::HttpDate;
use wsos_web::latency::{Clock, RequestStats};
use wsos_web::site::{ShortName, Site, SiteFile, StorageError};
use wsos_web::stream::{CHUNK, MAX_LEN, byte_at};
use wsos_web::{Metrics, router};

struct NoTimeouts;

impl Timer<()> for NoTimeouts {
    fn delay(&self, _: Duration) -> impl Future<Output = ()> {
        pending()
    }
}

struct ResponseBytes(Vec<u8>);

impl ErrorType for ResponseBytes {
    type Error = Infallible;
}

impl BaseWrite for ResponseBytes {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl Write for ResponseBytes {
    async fn write_with<F: FnOnce(BorrowedCursor<'_>) -> R, R>(
        &mut self,
        f: F,
    ) -> Result<R, Self::Error> {
        let mut bytes = [0; 512];
        let mut buf = BorrowedBuffer::new(&mut bytes);
        let result = f(buf.unfilled());
        self.0.extend_from_slice(buf.filled());
        Ok(result)
    }
}

struct MemorySocket<'a>(&'a [u8], &'a mut ResponseBytes);

impl Socket<()> for MemorySocket<'_> {
    type Error = Infallible;
    type ReadHalf<'a>
        = &'a [u8]
    where
        Self: 'a;
    type WriteHalf<'a>
        = &'a mut ResponseBytes
    where
        Self: 'a;

    fn split(&mut self) -> (Self::ReadHalf<'_>, Self::WriteHalf<'_>) {
        (self.0, self.1)
    }

    async fn abort<T: Timer<()>>(
        self,
        _: &Timeouts,
        _: &T,
    ) -> Result<(), picoserve::Error<Self::Error>> {
        Ok(())
    }

    async fn shutdown<T: Timer<()>>(
        self,
        _: &Timeouts,
        _: &T,
    ) -> Result<(), picoserve::Error<Self::Error>> {
        Ok(())
    }
}

struct Fixture;

impl Clock for Fixture {
    fn now_us(&self) -> u64 {
        0
    }
}

impl Admission for Fixture {
    fn admit(&self) -> Result<(), u32> {
        Ok(())
    }
}

struct TestMetrics(bool);

impl Metrics for TestMetrics {
    fn render(&self, out: &mut String) {
        out.push_str("test_requests 1\n");
    }

    fn allowed(&self) -> bool {
        self.0
    }
}

const CSS: ShortName = *b"STYLE   CSS";
const TXT: ShortName = *b"README  TXT";
const SVG: ShortName = *b"LOGO    SVG";
const PNG: ShortName = *b"PIC     PNG";
const JPG: ShortName = *b"PHOTO   JPG";
const GIF: ShortName = *b"ANIM    GIF";
const ICO: ShortName = *b"ICON    ICO";
const ERR: ShortName = *b"ERR     TXT";
const SHORT: ShortName = *b"SHORT   TXT";
const BROKEN: ShortName = *b"BROKEN  TXT";

impl Site for Fixture {
    type File = File;

    async fn open(&'static self, path: &[ShortName]) -> Result<Option<File>, StorageError> {
        const INDEX: ShortName = *b"INDEX   HTM";
        const DOCS: ShortName = *b"DOCS       ";
        Ok(match path {
            [INDEX] => Some(File::new(b"home")),
            [DOCS, INDEX] => Some(File::new(b"docs")),
            [CSS] => Some(File::new(b"body{}")),
            [TXT] => Some(File::new(b"readme")),
            [SVG] => Some(File::new(b"<svg/>")),
            [PNG] => Some(File::new(b"\x89PNG")),
            [JPG] => Some(File::new(b"\xff\xd8")),
            [GIF] => Some(File::new(b"GIF89a")),
            [ICO] => Some(File::new(b"\x00\x00\x01\x00")),
            [SHORT] => Some(File {
                data: b"ab",
                size: 5,
                error: false,
            }),
            [BROKEN] => Some(File {
                data: b"",
                size: 5,
                // Ошибка чтения: ответ обрывается после заголовков.
                error: true,
            }),
            [ERR] => return Err(StorageError),
            _ => None,
        })
    }
}

struct File {
    data: &'static [u8],
    size: u64,
    error: bool,
}

impl File {
    fn new(data: &'static [u8]) -> Self {
        Self {
            data,
            size: data.len() as u64,
            error: false,
        }
    }
}

impl SiteFile for File {
    fn size(&self) -> u64 {
        self.size
    }

    fn modified(&self) -> Option<HttpDate> {
        None
    }

    fn id(&self) -> u64 {
        1
    }

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, StorageError> {
        if self.error {
            return Err(StorageError);
        }
        let n = buf.len().min(self.data.len());
        let (bytes, rest) = self.data.split_at(n);
        buf[..n].copy_from_slice(bytes);
        self.data = rest;
        Ok(n)
    }
}

fn request(method: &str, path: &str, metrics_allowed: bool, test_routes: bool) -> Vec<u8> {
    request_with(method, path, metrics_allowed, test_routes, "")
}

fn request_with(
    method: &str,
    path: &str,
    metrics_allowed: bool,
    test_routes: bool,
    headers: &str,
) -> Vec<u8> {
    static STATS: RequestStats = RequestStats::new();
    static METRICS: [TestMetrics; 2] = [TestMetrics(false), TestMetrics(true)];
    let app = router(
        &METRICS[usize::from(metrics_allowed)],
        &Fixture,
        &STATS,
        &Fixture,
        &Fixture,
        test_routes,
    );
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: example.test\r\n{headers}Connection: close\r\n\r\n"
    );
    let mut response = ResponseBytes(Vec::new());
    let mut buffer = [0; 1024];
    let config = Config::default();
    let future = Server::custom(&app, NoTimeouts, &config, &mut buffer)
        .serve(MemorySocket(request.as_bytes(), &mut response));
    let Poll::Ready(result) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("in-memory request did not complete");
    };
    result.unwrap();
    response.0
}

fn response(bytes: &[u8], status: u16) -> (&str, &[u8]) {
    let separator = bytes.windows(4).position(|b| b == b"\r\n\r\n").unwrap();
    let head = core::str::from_utf8(&bytes[..separator]).unwrap();
    assert!(head.starts_with(&format!("HTTP/1.1 {status} ")), "{head}");
    (head, &bytes[separator + 4..])
}

#[test]
fn health_and_metrics_routes() {
    assert_eq!(
        response(&request("GET", "/healthz", false, false), 200).1,
        b"ok\n"
    );
    assert_eq!(
        response(&request("GET", "/metrics", true, false), 200).1,
        b"test_requests 1\n"
    );
    response(&request("GET", "/metrics", false, false), 404);
}

#[test]
fn stream_checks_enablement_and_length() {
    response(&request("GET", "/test/stream", false, false), 404);
    response(&request("GET", "/test/stream/1", false, false), 404);
    let oversized = format!("/test/stream/{}", MAX_LEN + 1);
    response(&request("GET", &oversized, false, true), 400);

    let len = CHUNK + 7;
    let bytes = request("GET", &format!("/test/stream/{len}"), false, true);
    let (_, body) = response(&bytes, 200);
    assert_eq!(body.len(), len);
    assert!(body.iter().copied().eq((0..len as u64).map(byte_at)));
}

#[test]
fn site_serves_files_and_directory_indexes() {
    assert_eq!(response(&request("GET", "/", false, false), 200).1, b"home");
    assert_eq!(
        response(&request("GET", "/docs/", false, false), 200).1,
        b"docs"
    );
    let bytes = request("HEAD", "/docs/", false, false);
    let (head, body) = response(&bytes, 200);
    let head = head.to_ascii_lowercase();
    assert!(
        head.lines().any(|line| line == "content-length: 4"),
        "{head}"
    );
    assert!(
        head.lines()
            .any(|line| line == "content-type: text/html; charset=utf-8"),
        "{head}"
    );
    assert!(body.is_empty());
    response(&request("GET", "/missing", false, false), 404);
    response(&request("POST", "/", false, false), 405);
}

#[test]
fn site_content_types_conditionals_and_storage_errors() {
    for (path, kind, body) in [
        ("/style.css", "text/css; charset=utf-8", &b"body{}"[..]),
        ("/readme.txt", "text/plain; charset=utf-8", b"readme"),
        ("/logo.svg", "image/svg+xml", b"<svg/>"),
        ("/pic.png", "image/png", b"\x89PNG"),
        ("/photo.jpg", "image/jpeg", b"\xff\xd8"),
        ("/anim.gif", "image/gif", b"GIF89a"),
        ("/icon.ico", "image/x-icon", b"\x00\x00\x01\x00"),
    ] {
        let bytes = request("GET", path, false, false);
        let (head, got) = response(&bytes, 200);
        assert_eq!(got, body, "{path}");
        let head = head.to_ascii_lowercase();
        assert!(
            head.lines().any(|line| line == format!("content-type: {kind}")),
            "{path}: {head}"
        );
    }

    let first = request("GET", "/", false, false);
    let (head, _) = response(&first, 200);
    let head = head.to_ascii_lowercase();
    let etag = head
        .lines()
        .find_map(|line| line.strip_prefix("etag: "))
        .expect("ETag header")
        .to_string();
    let conditional = request_with(
        "GET",
        "/",
        false,
        false,
        &format!("If-None-Match: {etag}\r\n"),
    );
    let (head, body) = response(&conditional, 304);
    assert!(body.is_empty());
    let head = head.to_ascii_lowercase();
    assert!(head.lines().any(|line| line == format!("etag: {etag}")), "{head}");
    assert!(
        head.lines().any(|line| line == "cache-control: no-cache"),
        "{head}"
    );

    response(&request("GET", "/bad%20name", false, false), 400);
    response(&request("GET", "/longername.htm", false, false), 404);
    let err = request("GET", "/err.txt", false, false);
    let (_, body) = response(&err, 500);
    assert_eq!(body, b"storage error\n");

    let short = request("GET", "/short.txt", false, false);
    let (_, body) = response(&short, 200);
    assert_eq!(body, b"ab");
    let broken = request("GET", "/broken.txt", false, false);
    let (_, body) = response(&broken, 200);
    assert!(body.is_empty());
}
