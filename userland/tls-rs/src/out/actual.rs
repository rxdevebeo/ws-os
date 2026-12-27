//! Сколько поставщик потратил на самом деле (`day_actual`). До отправки со
//! счёта списано наибольшее, что запрос мог потратить (`day_total`); ответ
//! называет настоящее число, и счёт поправляется. Не назвал, ответ оборван
//! или не разобран — списанное остаётся: иначе программа обходила бы предел,
//! закрывая соединение раньше последней части.

use super::rules::{Amount, amount, json};

/// Больше этого в поиске числа не держим.
const MAX_TEXT: usize = 4 << 20;

/// Читает ответ по частям: JSON — целиком, поток событий (SSE) — по строкам
/// `data:`.
pub struct Reader<'a> {
    fields: Vec<&'a str>,
    found: Vec<Option<Amount>>,
    events: bool,
    text: Vec<u8>,
    failed: bool,
}

impl<'a> Reader<'a> {
    pub fn new(fields: impl Iterator<Item = &'a str>, content_type: &str) -> Reader<'a> {
        let fields: Vec<&str> = fields.collect();
        let kind = content_type.split(';').next().unwrap_or("").trim();
        Reader {
            found: vec![None; fields.len()],
            fields,
            events: kind.eq_ignore_ascii_case("text/event-stream"),
            text: Vec::new(),
            failed: false,
        }
    }

    /// Сколько байт ответа ждут разбора.
    pub fn held(&self) -> usize {
        self.text.len()
    }

    /// Ответ не разобрать: списанное остаётся.
    pub fn fail(&mut self) {
        self.failed = true;
        self.text = Vec::new();
    }

    pub fn feed(&mut self, part: &[u8]) {
        if self.failed || self.fields.is_empty() {
            return;
        }
        self.text.extend_from_slice(part);
        if self.events {
            while let Some(end) = self.text.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.text.drain(..=end).collect();
                self.line(&line);
            }
            self.text.shrink_to(64 << 10);
        }
        if self.text.len() > MAX_TEXT {
            self.fail();
        }
    }

    fn line(&mut self, line: &[u8]) {
        if let Some(data) = line.strip_prefix(b"data:") {
            self.read(data.trim_ascii());
        }
    }

    /// Поток называет расход несколько раз, нарастающим итогом: верно
    /// наибольшее.
    fn read(&mut self, text: &[u8]) {
        for (name, value) in json(text).unwrap_or_default() {
            for (wanted, found) in self.fields.iter().zip(&mut self.found) {
                if name == *wanted {
                    *found = (*found).max(amount(&value));
                }
            }
        }
    }

    /// Ответ пришёл целиком: числа в порядке полей.
    pub fn done(mut self) -> Vec<Option<Amount>> {
        let rest = std::mem::take(&mut self.text);
        if self.events {
            self.line(&rest);
        } else {
            self.read(&rest);
        }
        if self.failed {
            self.found.fill(None);
        }
        self.found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(kind: &str, parts: &[&str]) -> Vec<Option<Amount>> {
        let mut r = Reader::new(["usage.output_tokens"].into_iter(), kind);
        for p in parts {
            r.feed(p.as_bytes());
        }
        r.done()
    }

    #[test]
    fn the_amount_is_read_from_json_and_from_events() {
        let n = |n: u64| vec![Some(n * 1_000_000)];
        let json = "application/json; charset=utf-8";
        assert_eq!(
            read(json, &["{\n\"usage\":{\"output_", "tokens\":12}}"]),
            n(12)
        );
        let sse = "text/event-stream";
        let start = "event: message_start\ndata: {\"usage\":{\"output_tokens\":1}}\n\nda";
        let end = "ta: {\"usage\":{\"output_tokens\":40}}\r\n\ndata: [DONE]\n\n";
        assert_eq!(read(sse, &[start, end]), n(40));
        assert_eq!(
            read(sse, &["data: {\"usage\":{\"output_tokens\":7}}"]),
            n(7)
        );
        for (kind, text) in [
            (json, "{\"usage\":{\"output_tokens\":-5}}"),
            (json, "{\"usage\":null}"),
            (json, "not json"),
            (sse, "data: {\"usage\":{\"output_tok"),
        ] {
            assert_eq!(read(kind, &[text]), [None], "{text}");
        }
        // Длиннее, чем держим: списанное остаётся.
        let long = "x".repeat(MAX_TEXT + 1);
        assert_eq!(
            read(sse, &["data: {\"usage\":{\"output_tokens\":7}}\n", &long]),
            [None]
        );
    }
}
