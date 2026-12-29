//! Сжатые копии файлов сайта: рядом с `app.js` в выпуск ложатся `app.js.br` и
//! `app.js.gz`, а входная точка отдаёт ту, которую берёт браузер
//! (`gateway/src/files.rs`). Один и тот же файл сжимается одинаково на любой
//! машине: от этого зависит хеш приложения ([`crate::tested`]).

use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Что сжимать: остальное (картинки, видео, `woff2`, архивы) уже сжато.
const KINDS: &[&str] = &[
    "html", "htm", "css", "js", "mjs", "json", "svg", "xml", "txt", "wasm", "webmanifest", "rss", "atom", "ttf",
    "otf", "eot", "ico", "md", "csv", "geojson",
];
/// Короче — экономить нечего: ответ и так уходит одним пакетом.
const LEAST: usize = 1024;
/// Длиннее — отдаётся как есть: такое в сайте — выгрузка, а не страница.
const MOST: usize = 16 << 20;
/// До этой длины Brotli жмёт в полную силу (около 1 МБ/с на ядро); длиннее —
/// вчетверо быстрее и на десятую часть хуже.
const FULL: usize = 512 << 10;

/// Подходит ли файл `name` длиной `len`.
pub fn wanted(name: &[u8], len: usize) -> bool {
    let end = name.rsplit(|&b| b == b'/').next().unwrap_or(name);
    let Some(dot) = end.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    (LEAST..=MOST).contains(&len) && KINDS.iter().any(|k| end[dot + 1..].eq_ignore_ascii_case(k.as_bytes()))
}

fn brotli(data: &[u8]) -> Vec<u8> {
    let params = brotli::enc::BrotliEncoderParams {
        quality: if data.len() <= FULL { 11 } else { 9 },
        lgwin: 22,
        size_hint: data.len(),
        ..Default::default()
    };
    let mut out = Vec::new();
    // В память запись не отказывает; короткий итог отбросит сравнение длин.
    match brotli::BrotliCompress(&mut &data[..], &mut out, &params) {
        Ok(_) => out,
        Err(_) => data.to_vec(),
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(9));
    match e.write_all(data).and_then(|()| e.finish()) {
        Ok(out) => out,
        Err(_) => data.to_vec(),
    }
}

/// Копии файлов `files`: `[.br, .gz]` по порядку; `None` — копия экономит
/// меньше двадцатой части.
pub fn pack(files: &[&[u8]]) -> Vec<[Option<Vec<u8>>; 2]> {
    let next = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        while let Some((i, data)) = Some(next.fetch_add(1, Ordering::Relaxed)).and_then(|i| Some((i, *files.get(i)?))) {
            let worth = |out: Vec<u8>| (out.len() < data.len() - data.len() / 20).then_some(out);
            done.push((i, [worth(brotli(data)), worth(gzip(data))]));
        }
        done
    };
    let threads = std::thread::available_parallelism().map_or(1, usize::from).min(files.len());
    let mut done: Vec<_> = std::thread::scope(|s| {
        let all: Vec<_> = (0..threads).map(|_| s.spawn(work)).collect();
        all.into_iter().flat_map(|t| t.join().expect("a compressing thread does not panic")).collect()
    });
    done.sort_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, copies)| copies).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    #[test]
    fn what_is_compressed() {
        assert!(wanted(b"app/public/a.JS", 1024) && wanted(b"app/public/x.min.css", 5000));
        assert!(!wanted(b"app/public/a.js", 1023) && !wanted(b"app/public/a.js", MOST + 1));
        for name in ["a.png", "a.js.br", "a.woff2", "js", "a.php", "css.d/file"] {
            assert!(!wanted(name.as_bytes(), 5000), "{name}");
        }
    }

    #[test]
    fn copies_unpack_to_the_file() {
        let text: Vec<u8> = (0..9000).flat_map(|n| format!("line {n}\n").into_bytes()).collect();
        let long = text.repeat(FULL / text.len() + 2);
        let mut state = 1u64;
        let noise: Vec<u8> = std::iter::repeat_with(|| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .take(5000)
        .collect();
        let files = [&text[..], &noise, &long];
        let got = pack(&files);
        assert_eq!(got, pack(&files), "the same every time");
        assert_eq!(got[1], [None, None]);
        for i in [0, 2] {
            let [br, gz] = &got[i];
            let mut out = Vec::new();
            brotli::BrotliDecompress(&mut &br.as_ref().unwrap()[..], &mut out).unwrap();
            assert!(out == files[i]);
            out.clear();
            flate2::read::GzDecoder::new(&gz.as_ref().unwrap()[..]).read_to_end(&mut out).unwrap();
            assert!(out == files[i]);
        }
    }
}
