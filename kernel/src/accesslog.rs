//! Журнал запросов (`access_log_mib` манифеста): каждый законченный запрос —
//! запись `wsos_logrec::access` в служебном файле тома `.wsos/access`, кольце
//! кусков, как у лога. Отдельно от лога: посетители не вытесняют из него строки
//! ядра и программ.
//!
//! На пути запроса — только копия записи в буфер; в файл её переносит задача
//! раз в [`PERIOD_MS`] и когда буфер наполовину полон. На диск файл попадает
//! обычной фиксацией тома.

use crate::fs::MemFile;
use crate::sync::{AsyncLock, IrqMutex};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Poll, Waker};
use embassy_futures::select::select;
use wsos_logrec::access::{self, Entry};
use wsos_logrec::segment::{HEADER, Header, SIZE};

/// Имя служебного файла.
pub const NAME: &str = "access";
const BUFFER: usize = 1 << 20;
const PERIOD_MS: u64 = 1_000;

struct Buffer {
    data: Vec<u8>,
    /// Записей, которым не хватило места.
    lost: u64,
    waker: Option<Waker>,
}

static BUFFER_: IrqMutex<Buffer> = IrqMutex::new(
    "request log buffer",
    Buffer { data: Vec::new(), lost: 0, waker: None },
);
static ON: AtomicBool = AtomicBool::new(false);

/// Место записи в файле.
struct Writer {
    slots: u64,
    /// Открытый кусок: номер, место, байт записей.
    number: u64,
    slot: u64,
    len: usize,
    boot: u64,
    /// Второй буфер: меняется с [`BUFFER_`] местами.
    spare: Vec<u8>,
}

static WRITER: IrqMutex<Option<Writer>> = IrqMutex::new("request log", None);
/// Пишет в файл кто-то один.
static TURN: AsyncLock = AsyncLock::new("request log turn");

pub fn on() -> bool {
    ON.load(Ordering::Relaxed)
}

/// Законченный запрос.
pub fn put(entry: &Entry) {
    let mut bytes = [0; access::MAX];
    let n = entry.encode(&mut bytes);
    let mut b = BUFFER_.lock();
    if b.data.len() + n > b.data.capacity() {
        b.lost += 1;
        return;
    }
    b.data.extend_from_slice(&bytes[..n]);
    let waker = if b.data.len() > BUFFER / 2 { b.waker.take() } else { None };
    drop(b);
    if let Some(w) = waker {
        w.wake();
    }
}

/// Том только что смонтирован, в нём `capacity` байт.
pub fn start(capacity: u64) {
    let mib = crate::apps::get().map_or(0, |m| m.access_log_mib);
    let slots = crate::logfile::fit(mib.into(), capacity) / SIZE as u64;
    if slots < 2 {
        return;
    }
    crate::executor::spawn(async move {
        if let Err(e) = open(slots).await {
            log!("access", "WARNING: the request log is off (error {e})");
            return;
        }
        ON.store(true, Ordering::Release);
        loop {
            let full = poll_fn(|cx| {
                let mut b = BUFFER_.lock();
                if b.data.len() > BUFFER / 2 {
                    return Poll::Ready(());
                }
                b.waker = Some(cx.waker().clone());
                Poll::Pending
            });
            select(crate::timer::sleep_ms(PERIOD_MS), full).await;
            flush().await;
        }
    });
}

fn file() -> Option<Arc<MemFile>> {
    crate::volume::kernel_handle(NAME)
}

fn header(file: &MemFile, slot: u64) -> Option<Header> {
    let mut head = [0; HEADER];
    file.read_at(slot * SIZE as u64, &mut head);
    Header::parse(&head)
}

async fn open(slots: u64) -> Result<(), i64> {
    if file().is_none() {
        crate::volume::write_kernel_file(NAME, Vec::new).await?;
    }
    let file = file().ok_or(-2)?;
    if file.len() > slots * SIZE as u64 {
        file.truncate(slots * SIZE as u64).await?;
    }
    let mut buffers = [Vec::new(), Vec::new()];
    for b in &mut buffers {
        b.try_reserve_exact(BUFFER).map_err(|_| -12)?;
    }
    let [data, spare] = buffers;
    BUFFER_.lock().data = data;
    let last = (0..slots).filter_map(|s| Some((header(&file, s)?.number, s))).max();
    let (number, slot) = last.unwrap_or((0, slots - 1));
    *WRITER.lock() = Some(Writer {
        slots,
        number,
        slot,
        // Прежняя загрузка могла не дописать кусок: дальше — новый.
        len: SIZE,
        boot: crate::clock::now_unix_us().saturating_sub(crate::time::uptime_us()),
        spare,
    });
    Ok(())
}

impl Writer {
    fn write(&mut self, file: &MemFile, records: &[u8]) -> Result<(), i64> {
        let at = (self.slot * SIZE as u64) + (HEADER + self.len) as u64;
        if file.write_at(Some(at), records)? != at + records.len() as u64 {
            return Err(-28);
        }
        self.len += records.len();
        self.head(file)
    }

    fn head(&self, file: &MemFile) -> Result<(), i64> {
        let head = Header { number: self.number, boot: self.boot, len: self.len };
        file.write_at(Some(self.slot * SIZE as u64), &head.encode()).map(|_| ())
    }
}

/// Переносит буфер в файл.
pub async fn flush() {
    let _turn = TURN.lock().await;
    let Some(file) = file() else { return };
    let Some(mut w) = WRITER.lock().take() else {
        return;
    };
    let mut data = core::mem::take(&mut w.spare);
    let lost = {
        let mut b = BUFFER_.lock();
        core::mem::swap(&mut b.data, &mut data);
        core::mem::take(&mut b.lost)
    };
    let mut rest = &data[..];
    while !rest.is_empty() {
        let n = access::whole(rest, (SIZE - HEADER).saturating_sub(w.len));
        if n > 0 {
            if let Err(e) = w.write(&file, &rest[..n]) {
                log!("access", "WARNING: {} bytes of the request log are lost (error {e})", rest.len());
                break;
            }
            rest = &rest[n..];
            continue;
        }
        // Номера идут подряд: по ним и находят место куска ([`Reader`]).
        (w.number, w.slot, w.len) = (w.number + 1, (w.slot + 1) % w.slots, 0);
        // Прежний заголовок — сначала: его длина относится к другим записям.
        if let Err(e) = w.head(&file) {
            log!("access", "WARNING: {} bytes of the request log are lost (error {e})", rest.len());
            break;
        }
        crate::user::yield_now().await;
    }
    data.clear();
    w.spare = data;
    *WRITER.lock() = Some(w);
    if lost > 0 {
        log!("access", "WARNING: {lost} requests are not in the request log: too many at once");
    }
}

/// Читает журнал от самого старого куска; кончился — [`Reader::next`] вернёт
/// `None`, а после [`flush`] и новое.
pub struct Reader {
    file: Arc<MemFile>,
    /// Куски от старых к новым: номер и место.
    left: Vec<(u64, u64)>,
    /// Текущий кусок, его номер и прочитанное.
    data: Vec<u8>,
    number: u64,
    slot: u64,
    at: usize,
}

impl Reader {
    pub async fn open() -> Option<Self> {
        if !on() {
            return None;
        }
        flush().await;
        let file = file()?;
        let slots = file.len().div_ceil(SIZE as u64);
        let mut left: Vec<(u64, u64)> =
            (0..slots).filter_map(|s| Some((header(&file, s)?.number, s))).collect();
        left.sort_unstable_by(|a, b| b.cmp(a));
        Some(Self { file, left, data: Vec::new(), number: 0, slot: 0, at: HEADER })
    }

    /// Перечитывает кусок `number` на месте `slot`; `false` — его уже нет.
    fn load(&mut self, number: u64, slot: u64) -> bool {
        self.data.resize(SIZE, 0);
        let n = self.file.read_at(slot * SIZE as u64, &mut self.data);
        self.data.truncate(n);
        match Header::parse(&self.data).filter(|h| h.number == number) {
            Some(h) => {
                self.data.truncate(HEADER + h.len);
                true
            }
            None => {
                self.data.clear();
                false
            }
        }
    }

    /// Записи следующей порции: `f` получает каждую. `false` — новых пока нет.
    pub fn batch(&mut self, mut f: impl FnMut(&Entry)) -> bool {
        while let Some((entry, n)) = self.data.get(self.at..).and_then(Entry::parse) {
            f(&entry);
            self.at += n;
        }
        if let Some((number, slot)) = self.left.pop() {
            // Номер — и у куска, которого уже нет: иначе его искали бы снова.
            (self.number, self.slot, self.at) = (number, slot, HEADER);
            self.load(number, slot);
            return true;
        }
        // Дальше — то, что дописали с тех пор.
        let Some((last, slot, slots)) = WRITER.lock().as_ref().map(|w| (w.number, w.slot, w.slots)) else {
            return false;
        };
        if last > self.number {
            // Отстали больше, чем на весь файл, — с самого старого.
            let first = (self.number + 1).max((last + 1).saturating_sub(slots));
            self.left = (first..=last).rev().map(|n| (n, (slot + slots - (last - n)) % slots)).collect();
            // Прежний кусок могли дописать перед тем, как начать новый.
            let (number, old) = (self.number, self.slot);
            if number == 0 || !self.load(number, old) {
                self.data.clear();
            }
            return true;
        }
        let had = self.data.len();
        self.load(self.number, self.slot) && self.data.len() > had
    }
}
