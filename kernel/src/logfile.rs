//! Лог на томе: служебный файл `.wsos/log` (программам не виден), кольцо
//! кусков `wsos_logrec::segment`. Переживает перезагрузку, а значит и выкатку;
//! `log N` на консоли читает и прошлые загрузки.
//!
//! Записи берутся из кольца в памяти (`serial.rs`) со своей позиции и пишутся
//! в файл пачкой раз в [`PERIOD_US`], после предупреждения и когда их набралось
//! больше [`BATCH`] — сразу, перед
//! штатной перезагрузкой — до последней фиксации. На диск файл попадает
//! обычной фиксацией тома. Вывод каждой программы — в своих кусках, и
//! вытесняется сначала тот, кто занял больше равной доли (`segment::victim`):
//! программа не выживает из файла строки ядра и соседей (блок Ж). При чтении
//! куски сливаются по времени. Строки счётчиков (`metrics`) туда не идут: они
//! вытеснили бы остальное.

use crate::fs::MemFile;
use crate::serial;
use crate::sync::{AsyncLock, IrqMutex};
use crate::time;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use wsos_logrec::segment::{self, HEADER, Header, Owner, SIZE};
use wsos_logrec::{MAX_RECORD, Record};

/// Имя служебного файла.
pub const NAME: &str = "log";
/// Размер без `log_mib` в манифесте, МиБ: 1/64 памяти файлов в этих границах.
/// Файл целиком живёт в памяти и читается при монтировании, поэтому не больше.
const DEFAULT_MIB: (u64, u64) = (4, 32);
/// Не больше такой доли тома и памяти файлов.
const SHARE: u64 = 32;
const PERIOD_US: u64 = 30_000_000;
const POLL_MS: u64 = 1_000;
/// Треть кольца: за [`POLL_MS`] остальное не заполнится.
const BATCH: u64 = serial::RING_SIZE as u64 / 3;
/// Владелец кусков защищённого журнала: строки ядра, которые вызывает кто
/// угодно (входы, отказы, команды узкого ключа), его не вытесняют.
const JOURNAL: Owner = Owner::MAX;
/// Записей подряд, после которых процессор — другим задачам.
const TURN_RECORDS: u32 = 64;

struct Writer {
    /// Позиция в кольце.
    pos: u64,
    /// Чей кусок на каждом месте файла и его номер.
    slots: Vec<Option<(Owner, u64)>>,
    /// Открытые куски: владелец, место, заголовок.
    heads: Vec<(Owner, usize, Header)>,
    /// Номер следующего куска.
    number: u64,
    boot: u64,
}

impl Writer {
    /// Владелец записи: ядро — 0, журнал — [`JOURNAL`], программы и задания — по месту в
    /// манифесте. Программ больше, чем мест на половину файла, — делят.
    fn owner(&self, record: &Record) -> Owner {
        let Some(name) = output_of(record) else {
            return match record.subsystem {
                "audit" => JOURNAL,
                _ => 0,
            };
        };
        let owners = (self.slots.len() / 2).min(64);
        if owners < 2 {
            return 0;
        }
        let place = crate::apps::get().and_then(|m| {
            let programs = m.programs.iter().map(|p| &p.process);
            programs
                .chain(m.jobs.iter().map(|j| &j.process))
                .position(|p| p.name == name)
        });
        // Программы прежнего выпуска — вместе.
        place.map_or(1, |i| 1 + (i % (owners - 1)) as Owner)
    }

    /// Место и заголовок куска, куда поместится `record` владельца `owner`.
    fn head(&mut self, file: &MemFile, owner: Owner, record: &[u8]) -> Result<usize, i64> {
        if let Some(i) = self.heads.iter().position(|(o, ..)| *o == owner) {
            let (_, slot, head) = &self.heads[i];
            if segment::fits(head.len, record) {
                return Ok(i);
            }
            file.write_at(Some((*slot * SIZE) as u64), &head.encode())?;
            self.heads.swap_remove(i);
        }
        let slot = segment::victim(&self.slots, owner).ok_or(-28)?;
        let head = Header {
            number: self.number,
            boot: self.boot,
            len: 0,
        };
        // Прежний заголовок — сначала: его длина относится к другим записям.
        file.write_at(Some((slot * SIZE) as u64), &head.encode())?;
        self.number += 1;
        self.slots[slot] = Some((owner, head.number));
        // Вытеснен открытый кусок: мест меньше, чем владельцев.
        self.heads.retain(|(_, s, _)| *s != slot);
        self.heads.push((owner, slot, head));
        Ok(self.heads.len() - 1)
    }
}

/// Программа, чей это вывод, без номера экземпляра.
fn output_of<'a>(record: &Record<'a>) -> Option<&'a str> {
    let (name, _) = record.output_of()?;
    Some(match name.rsplit_once('.') {
        Some((base, k)) if !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit()) => base,
        _ => name,
    })
}

static WRITER: IrqMutex<Option<Writer>> = IrqMutex::new("log file", None);
/// Пишет в файл кто-то один: задача или перезагрузка.
static TURN: AsyncLock = AsyncLock::new("log file turn");
/// Начало этой загрузки в файле, мкс Unix (0 — лога на томе нет).
static BOOT: AtomicU64 = AtomicU64::new(0);

/// Байт на файл журнала в `mib` МиБ на томе в `capacity` байт.
pub fn fit(mib: u64, capacity: u64) -> u64 {
    (mib << 20)
        .min(capacity / SHARE)
        .min(crate::fs::mem_limit() / SHARE)
}

/// Запускает запись; том только что смонтирован, в нём `capacity` байт.
pub fn start(capacity: u64) {
    let mib = crate::apps::get()
        .and_then(|m| m.log_mib)
        .map_or_else(
            || (crate::fs::mem_limit() >> 26).clamp(DEFAULT_MIB.0, DEFAULT_MIB.1),
            u64::from,
        );
    let slots = fit(mib, capacity) / SIZE as u64;
    if slots < 2 {
        return;
    }
    crate::executor::spawn(async move {
        if let Err(e) = open(slots).await {
            log!("log", "the log is not kept on the volume (error {e})");
            return;
        }
        let mut due = time::uptime_us();
        loop {
            let waiting = WRITER.lock().as_ref().map_or(0, |w| serial::end() - w.pos);
            if serial::urgent() || waiting > BATCH || time::uptime_us() >= due {
                due = time::uptime_us() + PERIOD_US;
                flush().await;
            }
            crate::timer::sleep_ms(POLL_MS).await;
        }
    });
}

/// Начало этой загрузки, как оно записано в файле.
pub fn boot() -> u64 {
    BOOT.load(Ordering::Acquire)
}

fn file() -> Option<Arc<MemFile>> {
    crate::volume::kernel_handle(NAME)
}

async fn open(slots: u64) -> Result<(), i64> {
    if file().is_none() {
        crate::volume::write_kernel_file(NAME, Vec::new).await?;
    }
    let file = file().ok_or(-2)?;
    // `log_mib` уменьшили: куски за новым концом не нужны.
    if file.len() > slots * SIZE as u64 {
        file.truncate(slots * SIZE as u64).await?;
    }
    let boot = crate::clock::now_unix_us().saturating_sub(time::uptime_us());
    let mut writer = Writer {
        pos: 0,
        slots: alloc::vec![None; slots as usize],
        heads: Vec::new(),
        number: 0,
        boot,
    };
    for (head, slot) in segments(&file) {
        writer.number = head.number + 1;
        let owner = first_record(&file, slot, |r| writer.owner(r)).unwrap_or(0);
        if let Some(place) = writer.slots.get_mut(slot as usize) {
            *place = Some((owner, head.number));
        }
    }
    *WRITER.lock() = Some(writer);
    BOOT.store(boot, Ordering::Release);
    Ok(())
}

/// `f` от первой записи куска; `None` — кусок пуст или испорчен.
fn first_record<T>(file: &MemFile, slot: u64, f: impl FnOnce(&Record) -> T) -> Option<T> {
    let mut data = alloc::vec![0u8; MAX_RECORD];
    let n = file.read_at(slot * SIZE as u64 + HEADER as u64, &mut data);
    Record::parse(&data[..n]).map(|(r, _)| f(&r))
}

/// Заголовки кусков по порядку и их места в файле.
fn segments(file: &MemFile) -> Vec<(Header, u64)> {
    let mut found = Vec::new();
    for slot in 0..file.len().div_ceil(SIZE as u64) {
        let mut head = [0; HEADER];
        file.read_at(slot * SIZE as u64, &mut head);
        if let Some(head) = Header::parse(&head) {
            found.push((head, slot));
        }
    }
    found.sort_unstable_by_key(|(h, _)| h.number);
    found
}

/// Переносит новые записи из кольца в файл. На диск — со следующей
/// фиксацией тома.
pub async fn flush() {
    let _turn = TURN.lock().await;
    let Some(file) = file() else { return };
    let Some(mut writer) = WRITER.lock().take() else {
        return;
    };
    let w = &mut writer;
    let mut buf = alloc::vec![0u8; MAX_RECORD];
    let mut changed = false;
    let mut moved = 0u32;
    let lost = serial::start().saturating_sub(w.pos);
    if lost > 0 && w.pos > 0 {
        log!(
            "log",
            "WARNING: {lost} bytes of the log did not reach the volume in time"
        );
    }
    while let Some((n, next)) = serial::read(w.pos, &mut buf) {
        let record = &buf[..n];
        let Some((parsed, _)) = Record::parse(record) else {
            w.pos = next;
            continue;
        };
        if parsed.subsystem == "metrics" {
            w.pos = next;
            continue;
        }
        let owner = w.owner(&parsed);
        let put = |w: &mut Writer| -> Result<(), i64> {
            let i = w.head(&file, owner, record)?;
            let (_, slot, head) = &mut w.heads[i];
            let at = (*slot * SIZE + HEADER + head.len) as u64;
            if file.write_at(Some(at), record)? != at + n as u64 {
                return Err(-28);
            }
            head.len += n;
            Ok(())
        };
        if put(w).is_err() {
            // Памяти нет: следующая пачка попробует снова с этой записи.
            break;
        }
        w.pos = next;
        changed = true;
        moved += 1;
        if moved.is_multiple_of(TURN_RECORDS) {
            crate::user::yield_now().await;
        }
    }
    if changed {
        for (_, slot, head) in &w.heads {
            let _ = file.write_at(Some((*slot * SIZE) as u64), &head.encode());
        }
    }
    *WRITER.lock() = Some(writer);
}

/// Записи старше кольца в памяти, по времени.
pub struct Older {
    file: Arc<MemFile>,
    lanes: Vec<Lane>,
    /// Загрузки по порядку.
    boots: Vec<u64>,
    /// Эта загрузка; её записи с этого времени (от загрузки) — в кольце.
    boot: u64,
    ring_from_us: u64,
    /// Только записи этой загрузки не старше: остальные уже прочитаны
    /// ([`Older::rest`]).
    from_us: Option<u64>,
}

/// Куски одного владельца: по времени они идут друг за другом.
struct Lane {
    /// Имя программы (пусто — ядро).
    name: String,
    /// Оставшиеся куски, следующий — последний.
    left: Vec<(Header, u64)>,
    /// Записи текущего куска, с какого места читать, его загрузка.
    data: Vec<u8>,
    at: usize,
    boot: u64,
}

impl Lane {
    /// Следующая запись: номер загрузки, время и длина.
    fn next(&mut self, file: &MemFile, boots: &[u64]) -> Option<(usize, u64, usize)> {
        loop {
            if let Some((r, n)) = Record::parse(&self.data[self.at..]) {
                let boot = boots.iter().position(|&b| b == self.boot)?;
                return Some((boot, r.uptime_us, n));
            }
            let (head, slot) = self.left.pop()?;
            let mut data = alloc::vec![0u8; SIZE];
            file.read_at(slot * SIZE as u64, &mut data);
            // Кусок уже перезаписан — пропущен.
            let Some(now) = Header::parse(&data).filter(|h| h.number == head.number) else {
                continue;
            };
            data.truncate(HEADER + now.len);
            (self.data, self.at, self.boot) = (data, HEADER, now.boot);
        }
    }
}

impl Older {
    pub fn open() -> Option<Self> {
        Self::open_from(None)
    }

    /// Записи, которые кольцо вытеснило, пока читались эти; `None` — таких нет.
    /// Чтение с медленной отправкой идёт минутами, а кольцо за это время уходит
    /// вперёд: без этого записи на стыке не попали бы ни в одну из частей.
    pub fn rest(self) -> Option<Self> {
        Self::open_from(Some(self.ring_from_us)).filter(|o| o.ring_from_us > self.ring_from_us)
    }

    fn open_from(from_us: Option<u64>) -> Option<Self> {
        let file = file()?;
        let mut first = alloc::vec![0u8; MAX_RECORD];
        let ring_from_us = serial::read(0, &mut first)
            .and_then(|(n, _)| Some(Record::parse(&first[..n])?.0.uptime_us))?;
        let mut lanes: Vec<Lane> = Vec::new();
        let mut boots = Vec::new();
        for (head, slot) in segments(&file) {
            if !boots.contains(&head.boot) {
                boots.push(head.boot);
            }
            let name = first_record(&file, slot, |r| String::from(output_of(r).unwrap_or("")));
            let Some(name) = name else { continue };
            match lanes.iter_mut().find(|l| l.name == name) {
                Some(l) => l.left.push((head, slot)),
                None => lanes.push(Lane {
                    name,
                    left: alloc::vec![(head, slot)],
                    data: Vec::new(),
                    at: 0,
                    boot: 0,
                }),
            }
        }
        for l in &mut lanes {
            l.left.reverse();
        }
        Some(Self {
            file,
            lanes,
            boots,
            boot: BOOT.load(Ordering::Acquire),
            ring_from_us,
            from_us,
        })
    }

    /// Следующая по времени запись, которой нет в кольце, и начало её
    /// загрузки, мкс Unix.
    pub fn next(&mut self) -> Option<(u64, Record<'_>)> {
        loop {
            let mut best: Option<((usize, u64), usize, usize)> = None;
            for (i, lane) in self.lanes.iter_mut().enumerate() {
                if let Some((boot, at, n)) = lane.next(&self.file, &self.boots)
                    && best.is_none_or(|(key, ..)| (boot, at) < key)
                {
                    best = Some(((boot, at), i, n));
                }
            }
            let ((_, uptime_us), i, n) = best?;
            let lane = &mut self.lanes[i];
            let from = lane.at;
            lane.at += n;
            let this = lane.boot == self.boot;
            if this && uptime_us >= self.ring_from_us
                || self.from_us.is_some_and(|from| !this || uptime_us < from)
            {
                continue;
            }
            let lane = &self.lanes[i];
            return Some((lane.boot, Record::parse(&lane.data[from..])?.0));
        }
    }
}
