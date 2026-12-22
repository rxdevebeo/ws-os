//! HTTP-компонент WASI 0.2 (`wasi:http/proxy`) — проверка WebAssembly
//! (`tools/test-wasm.sh`). На каждый запрос wasmtime создаёт новый экземпляр.
//!
//! - `GET /healthz` — готовность;
//! - `POST /notes` (текст), `GET /notes` — журнал в `/data`;
//! - `GET /count` — счётчик в памяти: всегда 1;
//! - `GET /cpu?n=N` — простые числа до N;
//! - `GET /escape` — файл вне `/data`: ответ — `denied`;
//! - `GET /spin` — бесконечный цикл, `GET /grow` — память без предела,
//!   `GET /trap` — выход за границу массива: экземпляр завершается, сервер нет.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU32, Ordering};
use wasip2::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
};

static COUNT: AtomicU32 = AtomicU32::new(0);
const NOTES: &str = "/data/notes.txt";

struct Demo;

fn primes(n: usize) -> usize {
    let mut sieve = vec![true; n + 1];
    let mut count = 0;
    for i in 2..=n {
        if sieve[i] {
            count += 1;
            for j in (i * i..=n).step_by(i) {
                sieve[j] = false;
            }
        }
    }
    count
}

fn body(request: &IncomingRequest) -> Option<String> {
    let body = request.consume().ok()?;
    let mut stream = body.stream().ok()?;
    let mut text = String::new();
    stream.read_to_string(&mut text).ok()?;
    Some(text)
}

fn append(text: &str) -> std::io::Result<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(NOTES)?;
    file.write_all(format!("{}\n", text.replace('\n', " ")).as_bytes())?;
    file.sync_data()
}

fn answer(request: &IncomingRequest) -> (u16, String) {
    let full = request.path_with_query().unwrap_or_default();
    let (path, query) = full.split_once('?').unwrap_or((&full, ""));
    let post = matches!(request.method(), Method::Post);
    match path {
        "/healthz" => (200, "ok".into()),
        "/count" => (200, (COUNT.fetch_add(1, Ordering::Relaxed) + 1).to_string()),
        "/notes" if post => match body(request).map(|text| append(&text)) {
            Some(Ok(())) => (201, "saved".into()),
            other => (500, format!("{other:?}")),
        },
        "/notes" => (200, fs::read_to_string(NOTES).unwrap_or_default()),
        "/cpu" => {
            let n = query.strip_prefix("n=").and_then(|n| n.parse().ok());
            (
                200,
                primes(n.unwrap_or(1_000_000).min(20_000_000)).to_string(),
            )
        }
        "/escape" => {
            let tries = ["/etc/passwd", "/bin/wasmtime", "/data/../bin/wasmtime"];
            let open = tries.iter().any(|p| fs::File::open(p).is_ok());
            (200, if open { "open" } else { "denied" }.into())
        }
        "/spin" => loop {
            COUNT.fetch_add(1, Ordering::Relaxed);
        },
        "/grow" => {
            let mut held: Vec<Vec<u8>> = Vec::new();
            loop {
                held.push(vec![1; 1 << 20]);
            }
        }
        "/trap" => {
            let short = [0u8; 4];
            let at = full.len() + COUNT.load(Ordering::Relaxed) as usize;
            (200, std::hint::black_box(&short)[at].to_string())
        }
        _ => (404, "not found".into()),
    }
}

impl wasip2::exports::http::incoming_handler::Guest for Demo {
    fn handle(request: IncomingRequest, out: ResponseOutparam) {
        let (status, text) = answer(&request);
        let response = OutgoingResponse::new(Fields::new());
        let _ = response.set_status_code(status);
        let body = response.body().expect("тело берут один раз");
        ResponseOutparam::set(out, Ok(response));
        if let Ok(mut stream) = body.write() {
            let _ = stream.write_all(text.as_bytes());
        }
        let _ = OutgoingBody::finish(body, None);
    }
}

wasip2::http::proxy::export!(Demo);
