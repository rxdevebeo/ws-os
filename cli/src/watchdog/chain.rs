//! Лог последовательного порта глазами наблюдателя: защищённый журнал
//! (`kernel/src/audit.rs`) с проверкой цепочки и рядом — запросы, соединения
//! TLS и потери самого лога.
//!
//! Строку в лог может написать и программа, поэтому верить можно только
//! записи с верным тегом. После обрыва цепочки записи не проверить, но они
//! показываются с пометкой: иначе один лишний байт ослепил бы наблюдателя до
//! перезагрузки.

use super::Val;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

const MAX_LINE: usize = 64 * 1024;
/// Эпоха начала загрузки не больше: каждая — один SHA-256 на ключ.
const MAX_BOOT_EPOCH: u64 = 1_000_000;

pub type Key = [u8; 32];
type Fields = Vec<(&'static str, Val)>;

pub struct Found {
    pub kind: &'static str,
    pub offset: u64,
    pub fields: Fields,
}

fn mac(key: &Key, parts: &[&[u8]]) -> Hmac<Sha256> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("a key of any length");
    parts.iter().for_each(|p| m.update(p));
    m
}

fn evolve(key: &Key) -> Key {
    Sha256::new().chain_update(b"wsos-audit-evolve").chain_update(key).finalize().into()
}

pub fn key_id(key: &Key) -> String {
    crate::bundle::hex(&mac(key, &[b"wsos-audit-id"]).finalize().into_bytes()[..8])
}

/// Тег записи: по тегу прежней и её телу.
pub fn matches(key: &Key, previous: &Key, body: &[u8], tag: &Key) -> bool {
    mac(key, &[previous, body]).verify_slice(tag).is_ok()
}

fn hex32(s: &[u8]) -> Option<Key> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0; 32];
    if s.len() != 64 {
        return None;
    }
    for (o, x) in out.iter_mut().zip(s.as_chunks::<2>().0) {
        *o = digit(x[0])? << 4 | digit(x[1])?;
    }
    Some(out)
}

/// Файл начального ключа: 64 шестнадцатеричных знака.
pub fn read_key(text: &str) -> Option<Key> {
    hex32(text.trim().to_ascii_lowercase().as_bytes())
}

/// Целое не длиннее 20 знаков, как их пишет ядро.
fn number(s: &[u8]) -> Option<u64> {
    let ok = (1..=20).contains(&s.len()) && s.iter().all(u8::is_ascii_digit);
    ok.then(|| std::str::from_utf8(s).ok()?.parse().ok()).flatten()
}

fn num(s: &str) -> Option<Val> {
    number(s.as_bytes()).map(Val::Num)
}

fn word(s: &str, extra: &str) -> bool {
    s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

fn name(s: &str) -> Option<Val> {
    (!s.is_empty() && s.len() <= 128 && word(s, "_.-")).then(|| Val::Str(s.into()))
}

fn hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `ключ=значение …` ровно с этими ключами по порядку.
fn pairs<'a, const N: usize>(text: &'a str, keys: [&str; N]) -> Option<[&'a str; N]> {
    let mut words = text.split(' ');
    let mut out = [""; N];
    for (o, key) in out.iter_mut().zip(keys) {
        *o = words.next()?.strip_prefix(key)?.strip_prefix('=')?;
    }
    words.next().is_none().then_some(out)
}

/// `[  123] ` в начале строки ядра.
fn uptime(line: &[u8]) -> Option<(u64, &[u8])> {
    let line = line.strip_prefix(b"[")?.trim_ascii_start();
    let end = line.iter().position(|b| *b == b']')?;
    Some((number(&line[..end])?, line[end..].strip_prefix(b"] ")?))
}

pub struct Chain {
    keys: BTreeMap<String, Key>,
    timeout: Duration,
    deadline: Instant,
    stale: bool,
    seen: HashSet<Key>,
    /// Эпоха, с которой началась последняя загрузка с этим ключом.
    starts: BTreeMap<String, u64>,
    /// Идентификатор начального ключа нынешней цепочки.
    current: String,
    /// Ключи, которые сменила `audit rekey`: они остались в образе, и цепочка
    /// от такого — подделка или сервер, потерявший том.
    retired: HashSet<String>,
    boot: u64,
    key: Option<Key>,
    epoch: u64,
    previous: Key,
    expected: u64,
    broken: bool,
    out: Vec<Found>,
}

impl Chain {
    pub fn new(keys: &[Key], timeout: Duration) -> Chain {
        Chain {
            keys: keys.iter().map(|k| (key_id(k), *k)).collect(),
            timeout,
            deadline: Instant::now() + timeout,
            stale: false,
            seen: HashSet::new(),
            starts: BTreeMap::new(),
            current: String::new(),
            retired: HashSet::new(),
            boot: 0,
            key: None,
            epoch: 0,
            previous: [0; 32],
            expected: 0,
            broken: false,
            out: Vec::new(),
        }
    }

    /// Найденное с прошлого раза.
    pub fn take(&mut self) -> Vec<Found> {
        std::mem::take(&mut self.out)
    }

    fn emit(&mut self, kind: &'static str, offset: u64, fields: Fields) {
        self.out.push(Found { kind, offset, fields });
    }

    fn alive(&mut self, offset: u64) {
        self.deadline = Instant::now() + self.timeout;
        if std::mem::take(&mut self.stale) {
            self.emit("audit_liveness_restored", offset, vec![("boot", Val::Num(self.boot))]);
        }
    }

    pub fn check_deadline(&mut self, offset: u64) {
        if !self.stale && Instant::now() >= self.deadline {
            self.stale = true;
            let seconds = Val::Num(self.timeout.as_secs());
            self.emit(
                "audit_heartbeat_timeout",
                offset,
                vec![("boot", Val::Num(self.boot)), ("timeout_s", seconds)],
            );
        }
    }

    fn fail(&mut self, reason: &str, offset: u64, more: Fields) {
        if !std::mem::replace(&mut self.broken, true) {
            let mut fields = vec![("boot", Val::Num(self.boot)), ("reason", Val::Str(reason.into()))];
            fields.extend(more);
            self.emit("audit_integrity_error", offset, fields);
        }
    }

    /// Строка вместе с концом; `offset` — её место в логе.
    pub fn line(&mut self, raw: &[u8], offset: u64) {
        let Some(line) = raw.strip_suffix(b"\n") else {
            return;
        };
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some((up, rest)) = uptime(line) else {
            return;
        };
        match rest.strip_prefix(b"audit: ") {
            // Под тем же словом ядро пишет и сообщения без подписи.
            Some(record) if record.first().is_some_and(u8::is_ascii_digit) => self.record(record, up, offset),
            _ => {
                if let Some((kind, fields)) = std::str::from_utf8(rest).ok().and_then(|r| self.plain(r, up)) {
                    self.emit(kind, offset, fields);
                }
            }
        }
    }

    /// Строки без подписи.
    fn plain(&self, rest: &str, up: u64) -> Option<(&'static str, Fields)> {
        if let Some(lines) = rest.strip_prefix("log: dropped ") {
            let lines = num(lines.strip_suffix(" lines (buffer full)")?)?;
            return Some(("guest_log_dropped", vec![("lines", lines)]));
        }
        let mut fields = vec![
            ("boot", if self.boot == 0 { Val::Null } else { Val::Num(self.boot) }),
            ("signed", Val::Bool(false)),
            ("guest_uptime_ms", Val::Num(up)),
        ];
        if let Some(request) = rest.strip_prefix("trace: request ") {
            let w: Vec<&str> = request.split(' ').collect();
            let (&[id, method, port, flags, status, took], tail) = w.split_first_chunk::<6>()?;
            let flags = number(flags.as_bytes()).filter(|f| *f < 8)?;
            let connection = match tail {
                [] => None,
                [c] if hex(c, 16) => Some(*c).filter(|c| c.bytes().any(|b| b != b'0')),
                _ => return None,
            };
            if !hex(id, 32) || method.is_empty() || !word(method, "") {
                return None;
            }
            let status = number(status.as_bytes())?;
            fields.extend([
                ("trace_id", Val::Str(id.into())),
                ("method", Val::Str(method.into())),
                ("port", num(port)?),
                ("h2", Val::Bool(flags & 1 != 0)),
                ("status", if status == 0 { Val::Null } else { Val::Num(status) }),
                ("completed", Val::Bool(flags & 2 != 0)),
                ("background", Val::Bool(flags & 4 != 0)),
                ("duration_us", num(took)?),
                ("tls_connection_id", connection.map_or(Val::Null, |c| Val::Str(c.into()))),
            ]);
            return Some(("guest_request", fields));
        }
        let (program, said) = rest.strip_prefix("user: ")?.split_once("]: ")?;
        let (program, pid) = program.split_once('[')?;
        fields.extend([("program", name(program)?), ("pid", num(pid)?)]);
        if let Some(tls) = said.strip_prefix("tls connection ") {
            let w: Vec<&str> = tls.split(' ').collect();
            let [id, result @ ("accepted" | "failed" | "timeout"), alpn @ ("http1" | "h2" | "-")] = w[..] else {
                return None;
            };
            fields.extend([
                ("tls_connection_id", hex(id, 16).then(|| Val::Str(id.into()))?),
                ("result", Val::Str(result.into())),
                ("alpn", Val::Str(alpn.into())),
            ]);
            return Some(("tls_connection", fields));
        }
        let (id, phase @ ("begin" | "end")) = said.strip_prefix("app request ")?.split_once(' ')? else {
            return None;
        };
        fields.extend([
            ("trace_id", hex(id, 32).then(|| Val::Str(id.into()))?),
            ("phase", Val::Str(phase.into())),
        ]);
        Some(("app_request", fields))
    }

    fn record(&mut self, record: &[u8], up: u64, offset: u64) {
        // SEQ UNIX_MS EPOCH KIND TEXT TAG; тег — последние 64 знака.
        let parsed = record.len().checked_sub(65).and_then(|at| {
            let (body, tag) = record.split_at(at);
            let tag = hex32(tag.strip_prefix(b" ")?)?;
            let text = std::str::from_utf8(body).ok().filter(|t| !t.contains('\r'))?;
            let mut w = text.splitn(5, ' ');
            let mut next = || number(w.next()?.as_bytes());
            let (seq, ms, epoch) = (next()?, next()?, next()?);
            let kind = w.next().filter(|k| !k.is_empty() && word(k, "_-"))?;
            Some((body, tag, seq, ms, epoch, kind, w.next()?))
        });
        let Some((body, tag, seq, ms, epoch, kind, text)) = parsed else {
            self.fail("malformed_record", offset, vec![]);
            return;
        };
        let timing = vec![("guest_unix_ms", Val::Num(ms)), ("guest_uptime_ms", Val::Num(up))];
        if seq == 0 && kind == "boot" {
            self.start(body, tag, epoch, text, timing, offset);
            return;
        }
        let bad = |c: &mut Chain, reason: &str, more: Fields| {
            c.fail(reason, offset, more);
            c.content(kind, text, seq, offset, &timing, false);
        };
        let seq_field = ("seq", Val::Num(seq));
        if self.broken {
            self.content(kind, text, seq, offset, &timing, false);
            return;
        }
        let Some(current) = self.key.filter(|_| seq == self.expected) else {
            let expected = Val::Num(self.expected);
            bad(self, "sequence_gap", vec![("expected", expected), ("received", Val::Num(seq))]);
            return;
        };
        // Эпоха растёт по одной: скачок — подделка.
        if epoch < self.epoch || epoch > self.epoch.saturating_add(1) {
            bad(self, "invalid_epoch", vec![seq_field, ("epoch", Val::Num(epoch))]);
            return;
        }
        let key = if epoch > self.epoch { evolve(&current) } else { current };
        if !matches(&key, &self.previous, body, &tag) {
            bad(self, "hmac_mismatch", vec![seq_field]);
            return;
        }
        let mut after = (key, epoch);
        let boot = ("boot", Val::Num(self.boot));
        match kind {
            "audit-rekey" => {
                let id = text.strip_prefix("next key ").filter(|id| hex(id, 16));
                let Some((id, next)) = id.and_then(|id| Some((id, *self.keys.get(id)?))) else {
                    let id = id.map_or(Val::Null, |id| Val::Str(id.into()));
                    self.fail("unknown_rekey", offset, vec![seq_field, ("key_id", id)]);
                    return;
                };
                after = (next, 0);
                self.retired.insert(std::mem::replace(&mut self.current, id.into()));
                self.retired.remove(id);
                self.emit("audit_rekey", offset, vec![boot, seq_field, ("key_id", Val::Str(id.into()))]);
            }
            "heartbeat" => {
                let mut fields = vec![boot, seq_field];
                fields.extend(timing.clone());
                if let Some([vault, audit]) = pairs(text, ["vault_suppressed", "audit_dropped"])
                    && let (Some(vault), Some(audit)) = (num(vault), num(audit))
                {
                    fields.extend([("vault_suppressed", vault), ("audit_dropped", audit)]);
                }
                self.emit("audit_heartbeat", offset, fields);
                self.alive(offset);
            }
            _ => self.content(kind, text, seq, offset, &timing, true),
        }
        (self.key, self.epoch) = (Some(after.0), after.1);
        (self.previous, self.expected) = (tag, seq.saturating_add(1));
    }

    fn start(&mut self, body: &[u8], tag: Key, epoch: u64, text: &str, mut timing: Fields, offset: u64) {
        // После `audit rekey` загрузка продолжает эпохи ключа с тома.
        if epoch > MAX_BOOT_EPOCH {
            self.fail("invalid_boot_epoch", offset, vec![("epoch", Val::Num(epoch))]);
            return;
        }
        let found = self.keys.iter().find_map(|(id, initial)| {
            let key = (0..epoch).fold(*initial, |key, _| evolve(&key));
            matches(&key, &[0; 32], body, &tag).then(|| (id.clone(), key))
        });
        let Some((id, key)) = found else {
            self.fail("boot_hmac_mismatch", offset, vec![]);
            return;
        };
        if self.retired.contains(&id) {
            self.fail("retired_key", offset, vec![("key_id", Val::Str(id))]);
            return;
        }
        // Эпохи ключа от загрузки к загрузке не убывают: меньшая —
        // копия старого журнала или ключ, взятый со старого диска.
        let last = self.starts.insert(id.clone(), epoch).unwrap_or(0);
        if !self.seen.insert(tag) || epoch < last {
            self.starts.insert(id, epoch.max(last));
            self.fail("replayed_boot", offset, vec![]);
            return;
        }
        self.boot += 1;
        self.current.clone_from(&id);
        (self.key, self.epoch) = (Some(key), epoch);
        (self.previous, self.expected, self.broken) = (tag, 1, false);
        if let Some([boot_id, image]) = pairs(text, ["boot_id", "image_id"])
            && (boot_id == "-" || hex(boot_id, 32))
            && (image == "-" || hex(&image.to_ascii_lowercase(), 64))
        {
            timing.extend([("boot_id", Val::Str(boot_id.into())), ("image_id", Val::Str(image.into()))]);
        }
        let mut fields = vec![("boot", Val::Num(self.boot)), ("key_id", Val::Str(id))];
        fields.extend(timing);
        self.emit("audit_boot", offset, fields);
        self.alive(offset);
    }

    /// Чтение секретов и программы; `verified` — запись из целой цепочки.
    fn content(&mut self, kind: &str, text: &str, seq: u64, offset: u64, timing: &Fields, verified: bool) {
        let vault = || {
            let [op, result, program, pid, start, secret] =
                pairs(text, ["op", "result", "program", "pid", "start_us", "secret"])?;
            let known = ["open", "read", "map", "env"].contains(&op)
                && ["ok", "missing", "denied", "fd_limit", "invalid"].contains(&result)
                && secret.len() <= 64
                && word(secret, "_.-");
            known.then_some(())?;
            Some(vec![
                ("op", Val::Str(op.into())),
                ("result", Val::Str(result.into())),
                ("program", name(program)?),
                ("pid", num(pid)?),
                ("start_us", num(start)?),
                ("secret", if secret.is_empty() { Val::Null } else { Val::Str(secret.into()) }),
            ])
        };
        let process = |[program, pid, start]: [&str; 3]| {
            Some(vec![("program", name(program)?), ("pid", num(pid)?), ("start_us", num(start)?)])
        };
        let found = match kind {
            "vault-access" => vault().map_or(("vault_access_unparsed", vec![]), |f| ("vault_access", f)),
            "process-start" => match pairs(text, ["program", "pid", "start_us"]).and_then(process) {
                Some(f) => ("process_start", f),
                None => return,
            },
            "process-exit" => {
                let parsed = pairs(text, ["program", "pid", "start_us", "code"]).and_then(|[a, b, c, code]| {
                    let code: i64 = code.parse::<i32>().ok()?.into();
                    let mut f = process([a, b, c])?;
                    f.push(("code", Val::Int(code)));
                    Some(f)
                });
                match parsed {
                    Some(f) => ("process_exit", f),
                    None => return,
                }
            }
            _ => return,
        };
        let mut fields = vec![("boot", Val::Num(self.boot)), ("seq", Val::Num(seq))];
        fields.extend(found.1);
        fields.extend(timing.clone());
        if !verified {
            fields.extend([("verified", Val::Bool(false)), ("chain_broken", Val::Bool(true))]);
        }
        self.emit(found.0, offset, fields);
    }
}

/// Делит лог на строки, не держа в памяти строку любой длины.
#[derive(Default)]
pub struct Lines {
    pending: Vec<u8>,
    skip: bool,
    pub offset: u64,
    start: u64,
}

impl Lines {
    pub fn feed(&mut self, chain: &mut Chain, data: &[u8]) {
        for part in data.split_inclusive(|b| *b == b'\n') {
            self.offset += part.len() as u64;
            if !self.skip {
                if self.pending.len() + part.len() > MAX_LINE {
                    chain.fail("line_too_long", self.start, vec![]);
                    self.skip = true;
                } else {
                    self.pending.extend_from_slice(part);
                }
            }
            if part.ends_with(b"\n") {
                if !std::mem::take(&mut self.skip) {
                    chain.line(&self.pending, self.start);
                }
                self.pending.clear();
                self.start = self.offset;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Key = [7; 32];
    const NEXT: Key = [9; 32];

    /// Лог, который написало бы ядро.
    struct Log {
        key: Key,
        previous: Key,
        seq: u64,
        epoch: u64,
        text: Vec<u8>,
    }

    impl Log {
        fn new() -> Log {
            Log { key: KEY, previous: [0; 32], seq: 0, epoch: 0, text: Vec::new() }
        }

        fn add(&mut self, kind: &str, text: &str) -> &mut Log {
            let body = format!("{} 1000 {} {kind} {text}", self.seq, self.epoch);
            let tag = mac(&self.key, &[&self.previous, body.as_bytes()]).finalize().into_bytes();
            self.text.extend(format!("[    10] audit: {body} {}\r\n", crate::bundle::hex(&tag)).bytes());
            self.previous = tag.into();
            self.seq += 1;
            self
        }

        fn plain(&mut self, line: &str) -> &mut Log {
            self.text.extend(line.bytes());
            self.text.push(b'\n');
            self
        }
    }

    fn read(chain: &mut Chain, text: &[u8]) -> Vec<Found> {
        let mut lines = Lines::default();
        // Куски рвут строки где попало.
        text.chunks(7).for_each(|c| lines.feed(chain, c));
        chain.take()
    }

    fn kinds(found: &[Found]) -> Vec<&str> {
        found.iter().map(|f| f.kind).collect()
    }

    fn field<'a>(f: &'a Found, name: &str) -> Option<&'a Val> {
        f.fields.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
    }

    fn chain() -> Chain {
        Chain::new(&[KEY, NEXT], Duration::from_secs(60))
    }

    /// После `audit rekey` загрузки продолжают эпохи ключа с тома.
    #[test]
    fn boots_after_a_rekey() {
        let boot = |epoch: u64| {
            let mut log = Log::new();
            (log.key, log.epoch) = ((0..epoch).fold(KEY, |k, _| evolve(&k)), epoch);
            log.add("boot", "-").add("heartbeat", "-");
            log.text
        };
        let mut c = chain();
        assert_eq!(kinds(&read(&mut c, &boot(7))), ["audit_boot", "audit_heartbeat"]);
        assert_eq!(kinds(&read(&mut c, &boot(9))), ["audit_boot", "audit_heartbeat"]);
        assert_eq!(kinds(&read(&mut c, &boot(8)))[0], "audit_integrity_error");
        let far = [&b"[  1] audit: 0 1 9000000 boot - "[..], &[b'0'; 64], b"\n"].concat();
        assert_eq!(kinds(&read(&mut chain(), &far))[0], "audit_integrity_error");
    }

    /// Прежний ключ остался в образе: после смены цепочка от него — тревога.
    #[test]
    fn the_replaced_key_starts_nothing() {
        let mut log = Log::new();
        log.add("boot", "a").add("audit-rekey", &format!("next key {}", key_id(&NEXT)));
        let mut c = chain();
        assert_eq!(kinds(&read(&mut c, &log.text)), ["audit_boot", "audit_rekey"]);
        let mut old = Log::new();
        let found = read(&mut c, &old.add("boot", "b").add("heartbeat", "-").text);
        assert_eq!(kinds(&found), ["audit_integrity_error"]);
        assert_eq!(field(&found[0], "reason"), Some(&Val::Str("retired_key".into())));
        let mut new = Log::new();
        (new.key, new.epoch) = (evolve(&NEXT), 1);
        assert_eq!(kinds(&read(&mut c, &new.add("boot", "c").text)), ["audit_boot"]);
    }

    #[test]
    fn a_whole_log() {
        let id = "0123456789abcdef";
        let mut log = Log::new();
        log.add("boot", &format!("boot_id={id}{id} image_id=-"));
        log.plain(&format!("[  11] trace: request {id}{id} GET 443 3 200 1500 {id}"));
        log.plain(&format!("[  11] user: web[4]: tls connection {id} accepted h2"));
        log.plain(&format!("[  11] user: web[4]: app request {id}{id} begin"));
        log.plain("[  12] log: dropped 17 lines (buffer full)");
        log.plain("[  12] audit: stored 5 records");
        log.plain("[  12] user: web[4]: audit: 5 1 0 boot x");
        log.add("process-start", "program=web pid=4 start_us=9");
        log.add("process-exit", "program=web pid=4 start_us=9 code=-6");
        log.add("vault-access", "op=read result=ok program=web pid=4 start_us=9 secret=db_password");
        log.add("vault-access", "op=steal result=ok");
        (log.key, log.epoch) = (evolve(&KEY), 1);
        log.add("heartbeat", "vault_suppressed=2 audit_dropped=0");
        log.add("audit-rekey", &format!("next key {}", key_id(&NEXT)));
        (log.key, log.epoch) = (NEXT, 0);
        log.add("heartbeat", "-");
        let found = read(&mut chain(), &log.text);
        assert_eq!(
            kinds(&found),
            [
                "audit_boot", "guest_request", "tls_connection", "app_request", "guest_log_dropped",
                "process_start", "process_exit", "vault_access", "vault_access_unparsed", "audit_heartbeat",
                "audit_rekey", "audit_heartbeat"
            ]
        );
        assert_eq!(field(&found[1], "status"), Some(&Val::Num(200)));
        assert_eq!(field(&found[6], "code"), Some(&Val::Int(-6)));
        assert_eq!(field(&found[7], "secret"), Some(&Val::Str("db_password".into())));
        assert_eq!(field(&found[9], "vault_suppressed"), Some(&Val::Num(2)));
    }

    /// Любая правка целой цепочки видна, и записи после неё не пропадают.
    #[test]
    fn a_changed_log() {
        let mut log = Log::new();
        log.add("boot", "-").add("process-start", "program=web pid=4 start_us=9");
        log.add("vault-access", "op=read result=ok program=web pid=4 start_us=9 secret=x");
        let lines: Vec<&[u8]> = log.text.split_inclusive(|b| *b == b'\n').collect();
        let reason = |text: &[u8]| {
            let found = read(&mut chain(), text);
            let errors: Vec<_> = found.iter().filter(|f| f.kind == "audit_integrity_error").collect();
            assert_eq!(errors.len(), 1, "{:?}", kinds(&found));
            let Some(Val::Str(reason)) = field(errors[0], "reason") else { panic!() };
            (reason.clone(), found)
        };
        let (why, found) = reason(&[lines[0], lines[2]].concat());
        assert_eq!(why, "sequence_gap");
        assert_eq!(field(found.last().unwrap(), "verified"), Some(&Val::Bool(false)));
        let changed = String::from_utf8(log.text.clone()).unwrap().replacen("pid=4", "pid=5", 1);
        assert_eq!(reason(changed.as_bytes()).0, "hmac_mismatch");
        assert_eq!(reason(&[&log.text[..], lines[0]].concat()).0, "replayed_boot");
        assert_eq!(reason(b"[ 1] audit: 0 1 0 boot x\n").0, "malformed_record");
        let long = [&vec![b'x'; MAX_LINE + 1][..], b"\n", &log.text].concat();
        assert_eq!(reason(&long).0, "line_too_long");
        let mut foreign = Log::new();
        foreign.key = [1; 32];
        assert_eq!(reason(&foreign.add("boot", "-").text).0, "boot_hmac_mismatch");
        let mut jump = Log::new();
        jump.add("boot", "-").epoch = 5;
        assert_eq!(reason(&jump.add("heartbeat", "-").text).0, "invalid_epoch");
    }

    #[test]
    fn silence_and_life() {
        let mut c = Chain::new(&[KEY], Duration::ZERO);
        c.check_deadline(0);
        c.check_deadline(0);
        assert_eq!(kinds(&c.take()), ["audit_heartbeat_timeout"]);
        assert_eq!(kinds(&read(&mut c, &Log::new().add("boot", "-").text)), ["audit_boot", "audit_liveness_restored"]);
    }
}
