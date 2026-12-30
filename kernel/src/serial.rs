//! COM1 (0x3F8): основной канал диагностики.
//!
//! UART в ВМ эмулируется: каждое обращение к его порту — выход в гипервизор,
//! в VirtualBox десятки микросекунд. Строка метрик (~600 байт) при прямом
//! выводе занимала CPU на 30–50 мс, причём под локом, то есть с запрещёнными
//! прерываниями. Поэтому после запуска исполнителя `log!` только кладёт запись
//! (`wsos-logrec`: время, уровень, подсистема, сообщение, поля) в кольцо, а
//! исполнитель выводит её текстом по частям (`drain`) не дольше
//! DRAIN_BUDGET_US за итерацию, а пока CPU 0 ждёт работа — в небольшую
//! долю времени (`Turn`), с разрешёнными прерываниями и не дожидаясь
//! передатчика: на `e2` в Compute Engine порт держит свои 115200 бод, и
//! ожидание стоило 1,7 мс на итерацию, 0,6 с на строку метрик. То же кольцо
//! читают консоль (`log`) и файл лога на томе (`logfile.rs`), каждый со своей
//! позиции; формат выбирается при выводе.
//!
//! До запуска исполнителя `log!` пишет сразу: загрузка должна быть видна, даже
//! если до исполнителя дело не дойдёт. `log_raw!` (исключения и panic) сначала
//! дописывает невыведенное, если может захватить лок кольца, и пишет сразу.

use crate::arch::{inb, outb};
use crate::sync::{IrqGuard, IrqMutex};
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};
use wsos_logrec::follow::{Follower, Next};
use wsos_logrec::ring::Ring;
use wsos_logrec::uart::{Pace, Share, TX_FIFO, Turn};
use wsos_logrec::{Fields, Format, Level, MAX_RECORD, Meta, Notice, Record, Stamps, encode, set_unix};

const COM1: u16 = 0x3F8;
/// Сколько раз ждать освобождения передатчика, прежде чем отбросить байты.
/// Защищает от зависания, если UART в ВМ не подключён.
const TX_SPIN_LIMIT: u32 = 100_000;
/// Передатчик не освободился за [`TX_SPIN_LIMIT`]: дальше ждать его на каждом
/// байте значило бы отдать мёртвому порту процессор. Байт пробуется без
/// ожидания; порт ожил — всё как прежде.
static STUCK: AtomicBool = AtomicBool::new(false);
/// Кольцо записей: по нему же читает консоль и пишется файл на томе.
///
/// Хватает на секунду самого большого потока программ (`user::OUT_SPARE`) с
/// запасом: файл забирает записи раз в секунду.
pub const RING_SIZE: usize = 512 * 1024;
/// Строк программ в COM1: в секунду и запас; длинная — за несколько
/// (`user::OUT_LINE_UNIT`). Байт в порт — выход из виртуальной машины, и поток
/// строк отнимал бы время у запросов. В кольце, в файле и в консоли они есть.
/// Второй предел — время, которое порт и экран забирают у ядра ([`Share`]): у
/// Hetzner сто строк в секунду стоили бы четверть CPU 0.
const COM1_OUT_PER_S: u64 = 100;
const COM1_OUT_BURST: u64 = 800;
/// Пропущенных подряд за один захват лока.
const SKIP_MOST: u32 = 64;
/// Сколько записей могут ждать вывода в COM1, байт. Отставший больше порт
/// пропускает старые, кроме аудита, а число пропущенных выводится строкой. В
/// кольце, в файле на томе и в консоли они есть. 64 КиБ: строка счётчиков —
/// около 6,5 КиБ, а итог процесса при выходе (вызовы, куча) — серия строк; при
/// 16 КиБ и медленном UART они терялись (test-bun files).
const PENDING_SIZE: u64 = 64 * 1024;
/// Ждёт больше — вывод не уступает работе: иначе строки начнут пропадать.
const CROWDED: u64 = PENDING_SIZE / 4;
/// Строка COM1 длиннее обрезается.
const LINE_SIZE: usize = 9 * 1024;
/// Сколько байт выводить между проверками времени в `drain`.
const DRAIN_CHUNK: usize = 4;
/// Сколько выводить за одну итерацию исполнителя: пока идут запросы — меньше,
/// каждый из них ждёт конца итерации.
pub const DRAIN_BUDGET_US: u64 = 500;
pub const DRAIN_BUDGET_BUSY_US: u64 = 100;

pub fn init() {
    // SAFETY: стандартная инициализация 16550: 115200 бод, 8N1, FIFO, без IRQ.
    unsafe {
        outb(COM1 + 1, 0x00); // прерывания UART выключены
        outb(COM1 + 3, 0x80); // DLAB
        outb(COM1, 0x01); // делитель 1 → 115200
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03); // 8N1
        outb(COM1 + 2, 0xC7); // FIFO, очистка, порог 14 байт
        outb(COM1 + 4, 0x03); // DTR, RTS; OUT2 выключен — IRQ 4 не используется
    }
}

/// Байты прямо в COM1, без локов и экрана: последнее сообщение перед
/// сбросом, когда паника случилась при выводе лога.
pub fn write_unlocked(bytes: &[u8]) {
    write_bytes(bytes);
}

fn write_bytes(bytes: &[u8]) {
    write_bytes_fifo(bytes, &mut 0);
}

/// Пишет байты в UART: ждёт освобождения передатчика, затем заполняет FIFO;
/// свободное место в нём знает вызывающий. `\n` превращается в `\r\n`.
fn write_bytes_fifo(bytes: &[u8], fifo_free: &mut usize) {
    for &byte in bytes {
        if byte == b'\n' {
            put(b'\r', fifo_free);
        }
        put(byte, fifo_free);
    }
}

/// Передатчик всё отправил: FIFO пуст (бит THRE).
fn fifo_empty() -> bool {
    // SAFETY: чтение состояния COM1 ничего не меняет.
    unsafe { inb(COM1 + 5) & 0x20 != 0 }
}

/// Как [`write_bytes_fifo`], но без вопросов о месте: оно есть ([`Pace`]).
/// Возврат — сколько байт ушло в порт.
fn write_ready(bytes: &[u8]) -> usize {
    let mut n = 0;
    let mut out = |byte| {
        // SAFETY: регистры COM1 инициализированы в init().
        unsafe { outb(COM1, byte) };
        n += 1;
    };
    for &byte in bytes {
        if byte == b'\n' {
            out(b'\r');
        }
        out(byte);
    }
    n
}

fn put(byte: u8, fifo_free: &mut usize) {
    // SAFETY: регистры COM1 инициализированы в init().
    unsafe {
        if *fifo_free == 0 {
            let mut spins = 0;
            let limit = if STUCK.load(Ordering::Relaxed) { 1 } else { TX_SPIN_LIMIT };
            while !fifo_empty() {
                spins += 1;
                if spins == limit {
                    STUCK.store(true, Ordering::Relaxed);
                    return;
                }
            }
            STUCK.store(false, Ordering::Relaxed);
            *fifo_free = TX_FIFO;
        }
        outb(COM1, byte);
        *fifo_free -= 1;
    }
}

/// Прямой вывод: COM1 и экран. Экран — через `write_raw`: прямым выводом
/// пользуются и panic с исключениями, прервавшие владельца лока экрана.
struct Direct;

impl Write for Direct {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_bytes(s.as_bytes());
        crate::fbcon::write_raw(s.as_bytes());
        Ok(())
    }
}

/// Текст записи, который сейчас выводится в COM1.
struct Line {
    text: [u8; LINE_SIZE],
    len: usize,
    at: usize,
    /// Строка программы, а не ядра.
    output: bool,
}

impl Write for Line {
    /// Не поместившееся отбрасывается; последний байт — для перевода строки.
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = s.len().min(LINE_SIZE - 1 - self.len);
        self.text[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

impl Line {
    fn clear(&mut self) {
        (self.len, self.at) = (0, 0);
    }

    fn add(&mut self, record: &Record) {
        let from = self.len;
        let _ = record.write(Format::Uptime, self);
        if self.len == from || self.text[self.len - 1] != b'\n' {
            self.text[self.len] = b'\n';
            self.len += 1;
        }
    }
}

struct Log {
    ring: Ring<RING_SIZE>,
    stamps: Stamps,
    /// Запись, которую кладут или выводят: буфер, а не стек — стеки ядра
    /// малы. Под локом нужна только одна.
    record: [u8; MAX_RECORD],
    /// Что уже ушло в COM1.
    com1: Follower,
    out: Output,
    line: Line,
}

/// Строки программ в COM1 ([`COM1_OUT_PER_S`]).
struct Output {
    /// Запас в миллионных строки и время пополнения.
    left: u64,
    at_us: u64,
    /// Время, которое строки программ забирают у CPU 0. Строки ядра не в счёт:
    /// счётчики раз в 10 с съели бы его целиком.
    share: Share,
    /// Не выведено.
    held: Notice,
}

impl Output {
    fn allows(&mut self, record: &Record) -> bool {
        if record.output_of().is_none() {
            return true;
        }
        let past = record.uptime_us.saturating_sub(self.at_us);
        self.at_us = record.uptime_us;
        let refill = past.saturating_mul(COM1_OUT_PER_S);
        self.left = self.left.saturating_add(refill).min(COM1_OUT_BURST * 1_000_000);
        let price = 1_000_000 * crate::user::line_price(record.message.len());
        let time = self.share.left(crate::time::uptime_us());
        let Some(left) = self.left.checked_sub(price).filter(|_| time) else {
            self.held.add();
            return false;
        };
        self.left = left;
        true
    }
}

static LOG: IrqMutex<Log> = IrqMutex::new(
    "log buffer",
    Log {
        ring: Ring::new(),
        stamps: Stamps::new(),
        record: [0; MAX_RECORD],
        com1: Follower::new(),
        out: Output {
            left: COM1_OUT_BURST * 1_000_000,
            at_us: 0,
            share: Share::new(),
            held: Notice::new(),
        },
        line: Line {
            text: [0; LINE_SIZE],
            len: 0,
            at: 0,
            output: false,
        },
    },
);

impl Log {
    /// Кладёт запись; самые старые уступают ей место.
    fn push(&mut self, level: Option<Level>, subsystem: &str, args: fmt::Arguments, fields: Fields) {
        let unix_us = crate::clock::now_unix_us();
        let meta = Meta {
            level,
            uptime_us: self.stamps.next(crate::time::uptime_us()),
            // До запуска часов время — только от загрузки (`read`).
            unix_us: if unix_us < CLOCK_RUNS { 0 } else { unix_us },
            subsystem,
        };
        let n = encode(&mut self.record, &meta, args, fields);
        self.ring.push(&self.record[..n]);
        self.com1.pushed(subsystem == "audit");
    }

    /// Забирает до `out.len()` байт текста для COM1.
    fn pop(&mut self, out: &mut [u8]) -> usize {
        let mut skipped = 0;
        while self.line.at == self.line.len {
            let next = self
                .com1
                .next(&self.ring, &mut self.record, PENDING_SIZE, |r| r.subsystem == "audit");
            crate::metrics::AUDIT_LOG_DROPPED.add(self.com1.take_lost());
            let n = match next {
                None => return 0,
                Some(Next::Record(n)) => n,
                Some(Next::Dropped(dropped)) => {
                    let meta = Meta {
                        level: None,
                        uptime_us: crate::time::uptime_us(),
                        unix_us: 0,
                        subsystem: "log",
                    };
                    encode(
                        &mut self.record,
                        &meta,
                        format_args!("dropped {dropped} lines (buffer full)"),
                        &[],
                    )
                }
            };
            let Some((record, _)) = Record::parse(&self.record[..n]) else {
                continue;
            };
            if !self.out.allows(&record) {
                skipped += 1;
                if skipped == SKIP_MOST {
                    return 0;
                }
                continue;
            }
            self.line.clear();
            self.line.output = record.output_of().is_some();
            if let Some(held) = self.out.held.due(record.uptime_us) {
                let at = record.uptime_us / 1000;
                let _ = writeln!(
                    self.line,
                    "[{at:>8}] log: {held} program lines are not on this port: too many for it"
                );
            }
            self.line.add(&record);
        }
        let n = out.len().min(self.line.len - self.line.at);
        out[..n].copy_from_slice(&self.line.text[self.line.at..self.line.at + n]);
        self.line.at += n;
        n
    }

    fn pending(&self) -> bool {
        self.line.at < self.line.len || self.com1.pending(&self.ring)
    }

    fn backlog(&self) -> u64 {
        self.com1.backlog(&self.ring)
    }

    /// Выводит всё сразу, без локов вывода.
    fn print(&mut self) {
        let mut chunk = [0u8; 256];
        loop {
            let n = self.pop(&mut chunk);
            if n == 0 {
                // Прочитано всё или пропущена пачка строк программ.
                if self.pending() {
                    continue;
                }
                break;
            }
            write_bytes(&chunk[..n]);
            crate::fbcon::write_raw(&chunk[..n]);
        }
    }
}

/// Время раньше — часы ещё не запущены (2001 год, мкс Unix).
const CLOCK_RUNS: u64 = 1_000_000_000_000_000;
/// Буфер выводит кто-то один: порядок байтов не перемешивается.
static DRAINING: AtomicBool = AtomicBool::new(false);
static BUFFERED: AtomicBool = AtomicBool::new(false);
/// Появилось предупреждение: файлу лога на томе пора на диск.
static URGENT: AtomicBool = AtomicBool::new(false);

/// Переводит `log!` на буфер. Вызывает исполнитель при запуске.
pub fn start_buffering() {
    BUFFERED.store(true, Ordering::Release);
}

/// Запись лога; уровень — по началу сообщения (`WARNING`, `ERROR`).
pub fn log(subsystem: &str, args: fmt::Arguments) {
    record(None, subsystem, args, &[]);
}

/// Запись лога с полями; в тексте они — `ключ=значение` после сообщения.
pub fn record(level: Option<Level>, subsystem: &str, args: fmt::Arguments, fields: Fields) {
    let mut log = LOG.lock();
    log.push(level, subsystem, args, fields);
    // Предупреждения ядра — ещё и в отдельную историю (FAILURES В4): общий лог
    // короткий, и пульс журнала вытеснял бы их за часы. Вывод программ её не
    // заполнит: у него уровня нет.
    if let Some((record, _)) = Record::parse(&log.record)
        && record.level >= Level::Warning
    {
        WARNINGS.lock().push(&record);
        URGENT.store(true, Ordering::Release);
    }
    if !BUFFERED.load(Ordering::Acquire) {
        log.print();
    }
}

/// Было ли предупреждение с прошлого вызова.
pub fn urgent() -> bool {
    URGENT.swap(false, Ordering::AcqRel)
}

/// Последние предупреждения: строк и байт строки.
const WARNING_LINES: usize = 32;
const WARNING_LINE: usize = 240;

#[derive(Clone, Copy)]
struct WarningLine {
    text: [u8; WARNING_LINE],
    len: usize,
    uptime_us: u64,
    unix_us: u64,
}

impl Write for WarningLine {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = s.len().min(WARNING_LINE - self.len);
        self.text[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

struct Warnings {
    lines: [WarningLine; WARNING_LINES],
    next: usize,
}

impl Warnings {
    fn push(&mut self, record: &Record) {
        let line = &mut self.lines[self.next % WARNING_LINES];
        line.len = 0;
        line.uptime_us = record.uptime_us;
        line.unix_us = record.unix_us;
        let _ = record.write_text(line);
        self.next += 1;
    }
}

static WARNINGS: IrqMutex<Warnings> = IrqMutex::new(
    "log warnings",
    Warnings {
        lines: [WarningLine {
            text: [0; WARNING_LINE],
            len: 0,
            uptime_us: 0,
            unix_us: 0,
        }; WARNING_LINES],
        next: 0,
    },
);

/// Последние [`WARNING_LINES`] предупреждений, старые первыми (команда
/// `log warnings`).
pub fn warnings() -> alloc::string::String {
    let w = WARNINGS.lock();
    let mut s = alloc::string::String::new();
    for k in w.next.saturating_sub(WARNING_LINES)..w.next {
        let line = &w.lines[k % WARNING_LINES];
        let text = alloc::string::String::from_utf8_lossy(&line.text[..line.len]);
        let at = wsos_logrec::Utc(unix_at(line.unix_us, line.uptime_us), 3, ' ');
        let _ = writeln!(s, "{at} {}", text.trim_end());
    }
    s
}

/// Время записи; сделанной до запуска часов — по её времени от загрузки и
/// часам на момент их запуска.
fn unix_at(unix_us: u64, uptime_us: u64) -> u64 {
    if unix_us != 0 {
        return unix_us;
    }
    if let Some(at) = crate::clock::before_start_unix_us(uptime_us) {
        return at;
    }
    let age = crate::time::uptime_us().saturating_sub(uptime_us);
    crate::clock::now_unix_us().saturating_sub(age)
}

/// Копирует в `out` (не короче `MAX_RECORD`) запись кольца с позиции `pos`;
/// вытесненную заменяет самой старой. (Длина, позиция следующей) или `None` —
/// записей больше нет.
pub fn read(pos: u64, out: &mut [u8]) -> Option<(usize, u64)> {
    let (n, next) = LOG.lock().ring.read(pos, out)?;
    if let Some((record, _)) = Record::parse(&out[..n]) {
        let unix = unix_at(record.unix_us, record.uptime_us);
        set_unix(&mut out[..n], unix);
    }
    Some((n, next))
}

/// Позиция, с которой до конца кольца не больше `lines` записей, и сколько их.
pub fn tail(lines: usize) -> (u64, usize) {
    LOG.lock().ring.tail(lines)
}

/// Позиция самой старой записи кольца.
pub fn start() -> u64 {
    LOG.lock().ring.start()
}

/// Позиция конца кольца.
pub fn end() -> u64 {
    LOG.lock().ring.end()
}

/// Сколько байт займёт текст.
struct Count(usize);

impl Write for Count {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0 += s.len();
        Ok(())
    }
}

/// Текст в буфер, начиная с байта `skip`.
struct Skip<'a> {
    out: &'a mut [u8],
    len: usize,
    skip: usize,
}

impl Write for Skip<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let skipped = self.skip.min(s.len());
        self.skip -= skipped;
        let part = &s.as_bytes()[skipped..];
        let n = part.len().min(self.out.len() - self.len);
        self.out[self.len..self.len + n].copy_from_slice(&part[..n]);
        self.len += n;
        Ok(())
    }
}

/// Лок лога для кода сбоя. Другое ядро отпустит его через доли миллисекунды,
/// и сообщение не должно миновать историю: из неё пишется отчёт. Прерванный
/// владелец на этом же ядре не отпустит никогда, вставшее ядро — тоже,
/// поэтому ожидание со сроком и до первой неудачи.
fn lock_fatal() -> Option<IrqGuard<'static, Log>> {
    static GAVE_UP: AtomicBool = AtomicBool::new(false);
    let start = crate::time::uptime_us();
    // Предел попыток — на случай, если часы ещё не запущены.
    for _ in 0..10_000_000 {
        if let Some(log) = LOG.try_lock_fatal() {
            GAVE_UP.store(false, Ordering::Relaxed);
            return Some(log);
        }
        // Владелец записан мигом позже захвата: на нём не решать сразу.
        let limit = if LOG.held_here() { 1000 } else { FATAL_LOCK_US };
        if GAVE_UP.load(Ordering::Relaxed) || crate::time::uptime_us() - start > limit {
            break;
        }
        core::hint::spin_loop();
    }
    if !LOG.held_here() {
        GAVE_UP.store(true, Ordering::Relaxed);
    }
    None
}

/// Выполняет `f`, пока ни одно другое ядро не пишет в лог.
pub fn between_records(f: impl FnOnce()) {
    let _log = lock_fatal();
    f();
}

/// Кто-то держит лок лога: снимок истории сейчас не удастся.
pub fn busy() -> bool {
    LOG.is_locked()
}

/// Последние байты лога текстом (не больше `out.len()`); лок не освободился
/// — 0 (паника прервала его владельца). Без кучи: для отчёта о сбое
/// (`crash.rs`).
pub fn history_snapshot(out: &mut [u8]) -> usize {
    let Some(mut log) = lock_fatal() else {
        return 0;
    };
    let Log { ring, record, .. } = &mut *log;
    let mut each = |sink: &mut dyn FnMut(&Record)| {
        let mut pos = 0;
        while let Some((n, next)) = ring.read(pos, record) {
            if let Some((r, _)) = Record::parse(&record[..n]) {
                sink(&r);
            }
            pos = next;
        }
    };
    let mut total = Count(0);
    each(&mut |r| {
        let _ = r.write(Format::Uptime, &mut total);
    });
    let mut tail = Skip {
        skip: total.0.saturating_sub(out.len()),
        out,
        len: 0,
    };
    each(&mut |r| {
        let _ = r.write(Format::Uptime, &mut tail);
    });
    tail.len
}

/// Место в передатчике; меняет его владелец [`DRAINING`].
static PACE: IrqMutex<(Pace, Turn)> = IrqMutex::new("uart pace", (Pace::new(), Turn::new()));

/// В буфере есть невыведенное.
pub fn pending() -> bool {
    LOG.lock().pending()
}

/// Выводит буфер, пока он не опустеет, передатчик принимает байты, не вышел
/// `budget_us` и CPU 0 не ждёт работа (`waits`). Занятого передатчика не ждёт:
/// остаток — в следующий раз. Работа уже есть — порция раз в несколько
/// итераций ([`Turn`]). `true` — порт принимает, и вывести есть что: спать
/// рано, иначе остаток достанется времени, когда работа будет.
pub fn drain(budget_us: u64, waits: impl Fn() -> bool) -> bool {
    let crowded = {
        let log = LOG.lock();
        if !log.pending() {
            return false;
        }
        log.backlog() > CROWDED
    };
    let now = crate::time::uptime_us();
    let waiting = !crowded && waits();
    let budget_us = PACE.lock().1.budget(now, budget_us, waiting);
    if budget_us == 0 {
        return false;
    }
    let (left, wrote) = if crowded || waiting {
        drain_with(budget_us, DRAIN_CHUNK, false, || false)
    } else {
        // Байт — до ста микросекунд: работа не ждёт и четырёх.
        drain_with(budget_us, 1, false, waits)
    };
    if wrote {
        let backlog = LOG.lock().backlog();
        PACE.lock().1.took(crate::time::uptime_us(), backlog, PENDING_SIZE);
    }
    left && wrote
}

/// `wait` — ждать передатчик, `stop` — пора прерваться: спрашивается, как и
/// время, каждые `step` байт. Возврат: осталось ли что-то в буфере и вышло ли
/// хоть что-то.
fn drain_with(budget_us: u64, step: usize, wait: bool, stop: impl Fn() -> bool) -> (bool, bool) {
    if DRAINING.swap(true, Ordering::Acquire) {
        return (true, false);
    }
    let mut now = crate::time::uptime_us();
    // Время строк программ.
    let mut spent = 0;
    let mut wrote = false;
    let deadline = now + budget_us;
    let mut pace = PACE.lock().0;
    // Байт в эмулируемый UART в VirtualBox стоит до ~100 мкс, поэтому время
    // проверяется каждые `step` байт, а готовность передатчика — раз на FIFO.
    let mut chunk = [0u8; DRAIN_CHUNK];
    let mut fifo_free = 0;
    let pending = loop {
        // Без записей порт не спрашивать: это выход в гипервизор на итерацию.
        if !LOG.lock().pending() {
            break false;
        }
        // Перевод строки — два байта в порту.
        let room = if wait { step } else { pace.room(now, fifo_empty) / 2 };
        if room == 0 {
            break true;
        }
        let (n, output) = {
            let mut log = LOG.lock();
            (log.pop(&mut chunk[..room.min(step)]), log.line.output)
        };
        if n == 0 {
            // Прочитано всё или пропущена пачка строк программ.
            now = crate::time::uptime_us();
            if now < deadline && !stop() {
                continue;
            }
            break LOG.lock().pending();
        }
        wrote = true;
        if wait {
            write_bytes_fifo(&chunk[..n], &mut fifo_free);
        } else {
            pace.sent(write_ready(&chunk[..n]));
        }
        // И на экран: COM1 у облачного сервера может быть не виден.
        crate::fbcon::write(&chunk[..n]);
        let before = core::mem::replace(&mut now, crate::time::uptime_us());
        if output {
            spent += now - before;
        }
        if now >= deadline || stop() {
            break LOG.lock().pending();
        }
    };
    if wait {
        pace.forget();
    } else if spent > 0 {
        // Не больше срока: ядро могли отнять посреди вывода.
        LOG.lock().out.share.spent(spent.min(budget_us));
    }
    PACE.lock().0 = pace;
    DRAINING.store(false, Ordering::Release);
    (pending, wrote)
}

/// Выводит весь буфер: перед завершением QEMU. Со сроком: вывод мог остаться
/// за кодом, который уже не продолжится.
pub fn flush() {
    /// Полный буфер на 115200 бод — около 6 с.
    const LIMIT_US: u64 = 15_000_000;
    let start = crate::time::uptime_us();
    while drain_with(100_000, DRAIN_CHUNK, true, || false).0 && crate::time::uptime_us() - start < LIMIT_US {}
}

/// Сколько [`flush_fatal`] выводит лог и сколько код сбоя ждёт его лок.
const FATAL_FLUSH_US: u64 = 5_000_000;
const FATAL_LOCK_US: u64 = 100_000;

/// [`flush`] после сбоя ядра. Сбой мог прервать владельца [`LOG`] или
/// [`DRAINING`] на этом же ядре — они уже не освободятся. Поэтому
/// `DRAINING` не проверяется (порядок байтов тут не важен), а лок и вывод —
/// со сроком: сброс машины важнее хвоста лога.
pub fn flush_fatal() {
    let start = crate::time::uptime_us();
    let mut chunk = [0u8; DRAIN_CHUNK];
    let mut fifo_free = 0;
    loop {
        let Some((n, more)) = lock_fatal().map(|mut log| (log.pop(&mut chunk), log.pending())) else {
            return;
        };
        if (n == 0 && !more) || crate::time::uptime_us() - start > FATAL_FLUSH_US {
            return;
        }
        write_bytes_fifo(&chunk[..n], &mut fifo_free);
        crate::fbcon::write_raw(&chunk[..n]);
    }
}

/// Сбой посреди вывода лога: лок и [`DRAINING`] остаются занятыми.
#[cfg(feature = "log-fault-test")]
pub fn fault_test() {
    log(
        "test",
        format_args!("triggering page fault under the log lock"),
    );
    DRAINING.store(true, Ordering::Release);
    let _log = LOG.lock();
    // SAFETY: намеренное чтение неотображённого адреса.
    unsafe { core::ptr::read_volatile(0xdead_beef_000 as *const u64) };
}

/// Лок лога то занят, то свободен по 5 мс (первый раз — занят 20 мс, `held`
/// взводится): в это время паникует другое ядро (`smp::spawn_panic_test`).
pub fn busy_test(held: &AtomicBool) {
    for round in 0..200 {
        let log = LOG.lock();
        held.store(true, Ordering::Release);
        crate::time::spin_us(if round == 0 { 20_000 } else { 5_000 });
        drop(log);
        crate::time::spin_us(5_000);
    }
}

/// Запись лога сразу в UART: для исключений и panic. Сначала дописывает
/// невыведенное, чтобы сохранить порядок строк. Лок кольца не освободился
/// (обработчик мог прервать его владельца) — только прямой вывод.
pub fn log_raw(level: Level, subsystem: &str, args: fmt::Arguments) {
    if let Some(mut log) = lock_fatal() {
        log.print();
        log.push(Some(level), subsystem, args, &[]);
        log.print();
        return;
    }
    let ms = crate::time::uptime_us() / 1000;
    let _ = write!(Direct, "[{ms:>8}] {subsystem}: ");
    let _ = Direct.write_fmt(args);
    let _ = Direct.write_str("\n");
}

macro_rules! log {
    ($subsystem:expr, $($arg:tt)*) => {
        $crate::serial::log($subsystem, format_args!($($arg)*))
    };
}

/// Сообщение ядра, внутри которого есть слова посетителя или программы.
macro_rules! log_quoting {
    ($subsystem:expr, $($arg:tt)*) => {
        $crate::serial::record(
            None,
            $subsystem,
            format_args!($($arg)*),
            &[(wsos_logrec::QUOTES, true.into())],
        )
    };
}

macro_rules! log_raw {
    ($subsystem:expr, $($arg:tt)*) => {
        $crate::serial::log_raw(wsos_logrec::Level::Error, $subsystem, format_args!($($arg)*))
    };
}
