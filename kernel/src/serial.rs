//! COM1 (0x3F8): основной канал диагностики.
//!
//! UART в ВМ эмулируется: каждое обращение к его порту — выход в гипервизор,
//! в VirtualBox десятки микросекунд. Строка метрик (~600 байт) при прямом
//! выводе занимала CPU на 30–50 мс, причём под локом, то есть с запрещёнными
//! прерываниями. Поэтому после запуска исполнителя `log!` только кладёт запись
//! (`wsos-logrec`: время, уровень, подсистема, сообщение, поля) в кольцо, а
//! исполнитель выводит её текстом по частям (`drain`) не дольше
//! DRAIN_BUDGET_US за итерацию, с разрешёнными прерываниями. То же кольцо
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
use wsos_logrec::ring::Ring;
use wsos_logrec::{Fields, Format, Level, MAX_RECORD, Meta, Record, encode, set_unix};

const COM1: u16 = 0x3F8;
/// Глубина FIFO передатчика 16550: после освобождения передатчика (бит THRE)
/// можно записать столько байт без проверки.
const TX_FIFO: usize = 16;
/// Сколько раз ждать освобождения передатчика, прежде чем отбросить байты.
/// Защищает от зависания, если UART в ВМ не подключён.
const TX_SPIN_LIMIT: u32 = 100_000;
/// Передатчик не освободился за [`TX_SPIN_LIMIT`]: дальше ждать его на каждом
/// байте значило бы отдать мёртвому порту процессор. Байт пробуется без
/// ожидания; порт ожил — всё как прежде.
static STUCK: AtomicBool = AtomicBool::new(false);
/// Кольцо записей: по нему же читает консоль и пишется файл на томе.
pub const RING_SIZE: usize = 128 * 1024;
/// Сколько записей могут ждать вывода в COM1, байт. Запись, которая не
/// помещается, отбрасывается целиком, а число отброшенных выводится следующей
/// строкой. 64 КиБ: строка счётчиков — около 2,5 КиБ, а итог процесса при
/// выходе (вызовы, куча) — серия строк; при 16 КиБ и медленном UART они
/// терялись (test-bun files).
const PENDING_SIZE: u64 = 64 * 1024;
/// Строка COM1 длиннее обрезается.
const LINE_SIZE: usize = 9 * 1024;
/// Запас в общей очереди для аудита. Порядок отправки остаётся общим.
const AUDIT_RESERVE: u64 = 4 * 1024;
/// Сколько байт выводить между проверками времени в `drain`.
const DRAIN_CHUNK: usize = 4;
/// Сколько выводить за одну итерацию исполнителя.
pub const DRAIN_BUDGET_US: u64 = 500;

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

/// Байты лога и на экран (`fbcon`): COM1 у облачного сервера может быть не виден.
fn emit(bytes: &[u8], fifo_free: &mut usize) {
    write_bytes_fifo(bytes, fifo_free);
    crate::fbcon::write(bytes);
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

fn put(byte: u8, fifo_free: &mut usize) {
    // SAFETY: регистры COM1 инициализированы в init().
    unsafe {
        if *fifo_free == 0 {
            let mut spins = 0;
            let limit = if STUCK.load(Ordering::Relaxed) { 1 } else { TX_SPIN_LIMIT };
            while inb(COM1 + 5) & 0x20 == 0 {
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
    fn set(&mut self, record: &Record) {
        (self.len, self.at) = (0, 0);
        let _ = record.write(Format::Uptime, self);
        if self.len == 0 || self.text[self.len - 1] != b'\n' {
            self.text[self.len] = b'\n';
            self.len += 1;
        }
    }
}

struct Log {
    ring: Ring<RING_SIZE>,
    /// Запись, которую кладут или выводят: буфер, а не стек — стеки ядра
    /// малы. Под локом нужна только одна.
    record: [u8; MAX_RECORD],
    /// Позиция следующей записи для COM1.
    com1: u64,
    line: Line,
    /// Отброшено записей с последнего уведомления.
    dropped: u64,
}

static LOG: IrqMutex<Log> = IrqMutex::new(
    "log buffer",
    Log {
        ring: Ring::new(),
        record: [0; MAX_RECORD],
        com1: 0,
        line: Line {
            text: [0; LINE_SIZE],
            len: 0,
            at: 0,
        },
        dropped: 0,
    },
);

impl Log {
    /// Кладёт запись целиком или не кладёт ничего. `force` — сбой ядра: место
    /// есть всегда, ждать вывода уже нечего.
    fn push(
        &mut self,
        level: Option<Level>,
        subsystem: &str,
        args: fmt::Arguments,
        fields: Fields,
        force: bool,
    ) -> bool {
        let unix_us = crate::clock::now_unix_us();
        let meta = Meta {
            level,
            uptime_us: crate::time::uptime_us(),
            // До запуска часов время — только от загрузки (`read`).
            unix_us: if unix_us < CLOCK_RUNS { 0 } else { unix_us },
            subsystem,
        };
        let n = encode(&mut self.record, &meta, args, fields);
        let limit = if subsystem == "audit" {
            PENDING_SIZE
        } else {
            PENDING_SIZE - AUDIT_RESERVE
        };
        if !force && self.ring.end().saturating_sub(self.com1) + n as u64 > limit {
            return false;
        }
        self.ring.push(&self.record[..n]).is_some()
    }

    /// Забирает до `out.len()` байт текста для COM1.
    fn pop(&mut self, out: &mut [u8]) -> usize {
        while self.line.at == self.line.len {
            let Some((n, next)) = self.ring.read(self.com1, &mut self.record) else {
                return 0;
            };
            self.com1 = next;
            if let Some((record, _)) = Record::parse(&self.record[..n]) {
                self.line.set(&record);
            }
        }
        let n = out.len().min(self.line.len - self.line.at);
        out[..n].copy_from_slice(&self.line.text[self.line.at..self.line.at + n]);
        self.line.at += n;
        n
    }

    fn pending(&self) -> bool {
        self.line.at < self.line.len || self.com1 < self.ring.end()
    }

    /// Выводит всё сразу, без локов вывода.
    fn print(&mut self) {
        let mut chunk = [0u8; 256];
        loop {
            let n = self.pop(&mut chunk);
            if n == 0 {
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
    if log.dropped > 0 {
        let dropped = log.dropped;
        if log.push(
            None,
            "log",
            format_args!("dropped {dropped} lines (buffer full)"),
            &[],
            false,
        ) {
            log.dropped = 0;
        } else if subsystem != "audit" {
            log.dropped += 1;
            return;
        }
    }
    if !log.push(level, subsystem, args, fields, false) {
        log.dropped += 1;
        if subsystem == "audit" {
            crate::metrics::AUDIT_LOG_DROPPED.inc();
        }
        return;
    }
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

/// Выводит буфер, пока он не опустеет или не выйдет `budget_us`.
/// Возвращает true, если в буфере ещё что-то осталось.
pub fn drain(budget_us: u64) -> bool {
    if DRAINING.swap(true, Ordering::Acquire) {
        return true;
    }
    let deadline = crate::time::uptime_us() + budget_us;
    // Байт в эмулируемый UART в VirtualBox стоит до ~100 мкс, поэтому время
    // проверяется каждые DRAIN_CHUNK байт, а готовность передатчика — раз на FIFO.
    let mut chunk = [0u8; DRAIN_CHUNK];
    let mut fifo_free = 0;
    let pending = loop {
        let n = LOG.lock().pop(&mut chunk);
        if n == 0 {
            break false;
        }
        emit(&chunk[..n], &mut fifo_free);
        if crate::time::uptime_us() >= deadline {
            break LOG.lock().pending();
        }
    };
    DRAINING.store(false, Ordering::Release);
    pending
}

/// Выводит весь буфер: перед завершением QEMU. Со сроком: вывод мог остаться
/// за кодом, который уже не продолжится.
pub fn flush() {
    /// Полный буфер на 115200 бод — около 6 с.
    const LIMIT_US: u64 = 15_000_000;
    let start = crate::time::uptime_us();
    while drain(100_000) && crate::time::uptime_us() - start < LIMIT_US {}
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
        let Some(n) = lock_fatal().map(|mut log| log.pop(&mut chunk)) else {
            return;
        };
        if n == 0 || crate::time::uptime_us() - start > FATAL_FLUSH_US {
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
        if log.push(Some(level), subsystem, args, &[], true) {
            log.print();
            return;
        }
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
