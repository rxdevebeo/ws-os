//! TPM 2.0 и измеряемая загрузка.
//!
//! Прошивка измеряет драйверы UEFI (PCR 2), загрузчик (PCR 4) и ключи Secure Boot
//! (PCR 7), загрузчик
//! — ядро, ramdisk и `boot.json` образа (PCR 9, `measure.rs` в загрузчике),
//! ядро образа — ядро выпуска до перехода в него (PCR 11, [`measure_kernel`]).
//! С BIOS загрузчик не измеряет ничего, и PCR 9 остаётся нулевым.
//!
//! Регистр PCR можно только дополнить, вернуть прежнее значение — нет, до
//! сброса машины. Поэтому то, что запечатано под нужные значения, изменённому
//! ядру не открыть. Значение само по себе ничего не доказывает: его печатает
//! то же ядро.
//!
//! Два интерфейса: FIFO (TIS) и CRB, адрес — в таблице ACPI `TPM2`. Запуск
//! через методы ACPI и SMC не поддержан. Обмен — опросом: при загрузке ядро
//! ждёт ответа на месте ([`block_on`]), потом между опросами спит — ключ
//! настоящий TPM создаёт сотни миллисекунд.
//!
//! Запечатывание ключа хранилища — крейт `wsos-tpm` поверх [`Bus`], его
//! порядок — `vaultkey.rs`.

use crate::sync::{AsyncGuard, AsyncLock, IrqMutex};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

/// Область регистров локальности 0, если таблица её не называет.
const BASE: u64 = 0xfed4_0000;
/// Способы запуска из таблицы `TPM2`.
const START_TIS: u32 = 6;
const START_CRB: u32 = 7;

/// Драйверы UEFI и код плат — измеряет прошивка.
const PCR_DRIVERS: u8 = 2;
/// Ядро, ramdisk и настройки образа — измеряет загрузчик.
const PCR_IMAGE: u8 = 9;
/// Ядро выпуска — измеряет ядро образа.
const PCR_RELEASE: u8 = 11;
/// Что показывает консоль: драйверы UEFI, загрузчик, ключи Secure Boot и два своих.
const SHOWN: [(u8, &str); wsos_tpm::PCRS.len()] = [
    (PCR_DRIVERS, "UEFI drivers"),
    (4, "boot loader"),
    (7, "Secure Boot keys"),
    (PCR_IMAGE, "kernel and ramdisk of the image"),
    (
        PCR_RELEASE,
        "running kernel: of the image or of the release",
    ),
];

/// Регистр не меняется дольше — TPM неисправен.
const TIMEOUT_US: u64 = 2_000_000;
/// Столько ждать ответа на команду: долгие, по спецификации PC Client, — до
/// 2 с, но прошивки медленнее её; создание ключа срока не имеет.
const ANSWER_US: u64 = 10_000_000;
const SLOW_ANSWER_US: u64 = 60_000_000;
const MAX_RESPONSE: usize = 4096;

#[derive(Clone, Copy)]
enum Port {
    /// Регистры локальности 0.
    Fifo { regs: u64 },
    Crb {
        /// Регистры локальности; область управления — со смещения 0x40.
        regs: u64,
        command: u64,
        command_len: usize,
        response: u64,
        response_len: usize,
    },
}

static PORT: IrqMutex<Option<Port>> = IrqMutex::new("tpm", None);
/// Команды и сеансы — по одному: у TPM один буфер и единицы мест под объекты.
static TURN: AsyncLock = AsyncLock::new("tpm turn");
/// Исполнитель ещё не работает: ждать на месте ([`block_on`]).
static BLOCKING: AtomicBool = AtomicBool::new(false);
/// Значения [`SHOWN`] при загрузке.
static VALUES: IrqMutex<Option<[[u8; 32]; 5]>> = IrqMutex::new("tpm values", None);
/// Строки для консоли: после выбора ядра ([`measure_image`]) PCR не меняются.
static TEXT: IrqMutex<String> = IrqMutex::new("tpm text", String::new());

fn read(at: u64) -> u32 {
    // SAFETY: адрес — в окне регистров TPM, отображённом `map_mmio`; все
    // регистры, читаемые здесь, — 32-разрядные и выровнены.
    unsafe { core::ptr::read_volatile(at as *const u32) }
}

fn write(at: u64, value: u32) {
    // SAFETY: как в [`read`].
    unsafe { core::ptr::write_volatile(at as *mut u32, value) }
}

fn read_byte(at: u64) -> u8 {
    // SAFETY: регистр или буфер TPM в отображённом окне; доступ по байту
    // разрешён и там, и там.
    unsafe { core::ptr::read_volatile(at as *const u8) }
}

fn write_byte(at: u64, value: u8) {
    // SAFETY: как в [`read_byte`].
    unsafe { core::ptr::write_volatile(at as *mut u8, value) }
}

async fn wait(what: &'static str, done: impl FnMut() -> bool) -> Result<(), &'static str> {
    wait_for(TIMEOUT_US, what, done).await
}

async fn wait_for(
    limit_us: u64,
    what: &'static str,
    mut done: impl FnMut() -> bool,
) -> Result<(), &'static str> {
    // Регистры меняются за микросекунды: коротко — без сна.
    const SPIN_US: u64 = 100;
    let start = crate::time::uptime_us();
    while !done() {
        let waited = crate::time::uptime_us() - start;
        if waited > limit_us {
            return Err(what);
        }
        if waited < SPIN_US || BLOCKING.load(Ordering::Relaxed) {
            crate::time::spin_us(10);
        } else {
            crate::timer::sleep_ms(1).await;
        }
    }
    Ok(())
}

/// Выполняет работу с TPM до запуска исполнителя: ожидания в ней — на месте.
pub fn block_on<T>(work: impl Future<Output = T>) -> T {
    BLOCKING.store(true, Ordering::Relaxed);
    let mut work = core::pin::pin!(work);
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    let out = loop {
        if let core::task::Poll::Ready(v) = work.as_mut().poll(&mut cx) {
            break v;
        }
        core::hint::spin_loop();
    };
    BLOCKING.store(false, Ordering::Relaxed);
    out
}

// Регистры FIFO (PC Client Platform TPM Profile, 6.5).
const ACCESS: u64 = 0x00;
const STS: u64 = 0x18;
const DATA: u64 = 0x24;
const ACCESS_VALID: u8 = 0x80;
const ACCESS_ACTIVE: u8 = 0x20;
const ACCESS_REQUEST: u8 = 0x02;
const STS_VALID: u32 = 0x80;
const STS_READY: u32 = 0x40;
const STS_GO: u32 = 0x20;
const STS_DATA: u32 = 0x10;
const STS_EXPECT: u32 = 0x08;

// Регистры CRB (там же, 6.5.3).
const LOC_STATE: u64 = 0x00;
const LOC_CTRL: u64 = 0x08;
const CTRL_REQ: u64 = 0x40;
const CTRL_STS: u64 = 0x44;
const CTRL_CANCEL: u64 = 0x48;
const CTRL_START: u64 = 0x4c;
const CMD_SIZE: u64 = 0x58;
const CMD_ADDR: u64 = 0x5c;
const RSP_SIZE: u64 = 0x64;
const RSP_ADDR: u64 = 0x68;

/// Локальность 0 за нами, и TPM готов принять команду.
async fn crb_ready(regs: u64) -> Result<(), &'static str> {
    write(regs + LOC_CTRL, 1);
    // locAssigned и tpmRegValidSts.
    wait("access is not granted", || {
        read(regs + LOC_STATE) & 0x82 == 0x82
    })
    .await?;
    write(regs + CTRL_REQ, 1);
    wait("not ready for a command", || read(regs + CTRL_REQ) & 1 == 0).await
}

async fn crb_idle(regs: u64) -> Result<(), &'static str> {
    write(regs + CTRL_REQ, 2);
    wait("does not go idle", || read(regs + CTRL_REQ) & 2 == 0).await
}

/// Прерывает команду, которая ещё выполняется: до этого в буфере нельзя
/// собирать следующую.
async fn crb_cancel(regs: u64) -> Result<(), &'static str> {
    write(regs + CTRL_CANCEL, 1);
    let stopped = wait("does not cancel a command", || read(regs + CTRL_START) & 1 == 0).await;
    write(regs + CTRL_CANCEL, 0);
    stopped
}

impl Port {
    async fn open(method: u32, control: u64) -> Result<Port, &'static str> {
        match method {
            START_TIS => {
                let regs = crate::memory::map_mmio(BASE, 0x1000);
                // Нет устройства — шина отдаёт единицы.
                if read(regs + 0xf00) == u32::MAX {
                    return Err("no device at the address of the TPM");
                }
                Ok(Port::Fifo { regs })
            }
            START_CRB => {
                if control & 0xfff != 0x40 || control >= crate::memory::PHYS_END {
                    return Err("unexpected address of the control area");
                }
                let regs = crate::memory::map_mmio(control - 0x40, 0x1000);
                // Вне готовности адреса буферов могут быть нулями или
                // единицами (PC Client Platform TPM Profile, 6.5.3).
                crb_ready(regs).await?;
                let buffer = |size: u64, addr: u64| {
                    let len = read(regs + size) as usize;
                    let phys = u64::from(read(regs + addr)) | u64::from(read(regs + addr + 4)) << 32;
                    let end = phys.checked_add(len as u64);
                    ((64..=1 << 16).contains(&len)
                        && phys != 0
                        && end.is_some_and(|end| end <= crate::memory::PHYS_END))
                        .then(|| (crate::memory::map_mmio(phys, len as u64), len))
                        .ok_or("bad buffer of the TPM")
                };
                let buffers = buffer(CMD_SIZE, CMD_ADDR)
                    .and_then(|command| Ok((command, buffer(RSP_SIZE, RSP_ADDR)?)));
                crb_idle(regs).await?;
                let ((command, command_len), (response, response_len)) = buffers?;
                Ok(Port::Crb {
                    regs,
                    command,
                    command_len,
                    response,
                    response_len,
                })
            }
            _ => Err("the firmware offers it only through ACPI methods"),
        }
    }

    /// Посылает команду и возвращает ответ целиком.
    async fn exchange(self, command: &[u8], slow: bool) -> Result<Vec<u8>, &'static str> {
        let limit_us = if slow { SLOW_ANSWER_US } else { ANSWER_US };
        match self {
            Port::Fifo { regs } => {
                let active = ACCESS_VALID | ACCESS_ACTIVE;
                if read_byte(regs + ACCESS) & active != active {
                    write_byte(regs + ACCESS, ACCESS_REQUEST);
                    wait("access is not granted", || {
                        read_byte(regs + ACCESS) & active == active
                    })
                    .await?;
                }
                let out = fifo(regs, command, limit_us).await;
                // И после ошибки: команда прервана, ответ выброшен.
                write(regs + STS, STS_READY);
                out
            }
            Port::Crb {
                regs,
                command: to,
                command_len,
                response,
                response_len,
            } => {
                if command.len() > command_len {
                    return Err("the command is too long");
                }
                // Прошлую команду прервать не удалось.
                if read(regs + CTRL_START) & 1 != 0 {
                    crb_cancel(regs).await?;
                }
                crb_ready(regs).await?;
                for (at, b) in (to..).zip(command) {
                    write_byte(at, *b);
                }
                write(regs + CTRL_START, 1);
                let done = wait_for(limit_us, "no answer", || read(regs + CTRL_START) & 1 == 0).await;
                if let Err(e) = done {
                    if crb_cancel(regs).await.is_ok() {
                        let _ = crb_idle(regs).await;
                    }
                    return Err(e);
                }
                if read(regs + CTRL_STS) & 1 != 0 {
                    let _ = crb_idle(regs).await;
                    return Err("fatal error");
                }
                let take = |len: usize| (0..len as u64).map(|i| read_byte(response + i)).collect::<Vec<u8>>();
                let len = answer_len(&take(10)).filter(|n| *n <= response_len);
                let out = len.map(take).ok_or("bad answer");
                crb_idle(regs).await?;
                out
            }
        }
    }
}

/// Сколько байт можно передать подряд.
async fn burst(regs: u64) -> Result<usize, &'static str> {
    let mut n = 0;
    wait("no room for data", || {
        n = read(regs + STS) >> 8 & 0xffff;
        n != 0
    })
    .await?;
    Ok(n as usize)
}

async fn fifo(regs: u64, command: &[u8], limit_us: u64) -> Result<Vec<u8>, &'static str> {
    let status = |bits: u32| read(regs + STS) & bits == bits;
    write(regs + STS, STS_READY);
    wait("not ready for a command", || status(STS_READY)).await?;
    let mut rest = command;
    while !rest.is_empty() {
        let (now, later) = rest.split_at(burst(regs).await?.min(rest.len()));
        now.iter().for_each(|b| write_byte(regs + DATA, *b));
        rest = later;
    }
    wait("the command is not accepted", || status(STS_VALID)).await?;
    if status(STS_EXPECT) {
        return Err("the command is not accepted");
    }
    write(regs + STS, STS_GO);
    wait_for(limit_us, "no answer", || status(STS_VALID | STS_DATA)).await?;
    let mut out = Vec::new();
    let mut len = 10;
    while out.len() < len {
        wait("the answer is cut short", || status(STS_VALID | STS_DATA)).await?;
        for _ in 0..burst(regs).await?.min(len - out.len()) {
            out.push(read_byte(regs + DATA));
        }
        if out.len() == 10 {
            len = answer_len(&out).ok_or("bad answer")?;
        }
    }
    Ok(out)
}

/// Длина ответа по его заголовку: метка, длина, код.
fn answer_len(head: &[u8]) -> Option<usize> {
    let len = u32::from_be_bytes(head.get(2..6)?.try_into().ok()?) as usize;
    (10..=MAX_RESPONSE).contains(&len).then_some(len)
}

const NO_SESSIONS: u16 = 0x8001;
const SESSIONS: u16 = 0x8002;
const PCR_EVENT: u32 = 0x13c;
const PCR_READ: u32 = 0x17e;
const ALG_SHA256: u16 = 0x000b;

/// TPM в одних руках: пока держится, другие ждут.
pub struct Bus {
    port: Port,
    _turn: AsyncGuard<'static>,
}

/// Занимает TPM; `Err` — его нет.
pub async fn bus() -> Result<Bus, String> {
    let port = (*PORT.lock()).ok_or("no TPM")?;
    Ok(Bus {
        port,
        _turn: TURN.lock().await,
    })
}

impl wsos_tpm::Transport for Bus {
    async fn exchange(&self, command: &[u8], slow: bool) -> Result<Vec<u8>, String> {
        self.port
            .exchange(command, slow)
            .await
            .map_err(|e| alloc::format!("TPM: {e}"))
    }

    async fn pause(&self) {
        if BLOCKING.load(Ordering::Relaxed) {
            crate::time::spin_us(5_000);
        } else {
            crate::timer::sleep_ms(5).await;
        }
    }

    fn random(&self, out: &mut [u8]) -> Result<(), String> {
        crate::rng::fill(out).map_err(|()| "no random numbers".into())
    }
}

/// Счётчик состояний тома ([`wsos_tpm::count`]).
pub async fn count() -> Result<wsos_tpm::Count, String> {
    wsos_tpm::count(&bus().await?).await
}

/// Увеличивает счётчик, а нет его — создаёт; возвращает новое значение.
pub async fn advance() -> Result<u64, String> {
    let bus = bus().await?;
    if wsos_tpm::count(&bus).await? == wsos_tpm::Count::Absent {
        wsos_tpm::make_counter(&bus).await?;
    }
    wsos_tpm::advance(&bus).await
}

/// Отметка «счётчик заводится» ([`wsos_tpm::starting`]).
pub async fn starting() -> Result<bool, String> {
    wsos_tpm::starting(&bus().await?).await
}

pub async fn start() -> Result<(), String> {
    wsos_tpm::start(&bus().await?).await
}

pub async fn started() -> Result<(), String> {
    wsos_tpm::started(&bus().await?).await
}

/// Короткая запись в TPM ([`wsos_tpm::record`]).
pub async fn record() -> Result<Option<[u8; wsos_tpm::RECORD_LEN]>, String> {
    wsos_tpm::record(&bus().await?).await
}

pub async fn set_record(data: &[u8; wsos_tpm::RECORD_LEN]) -> Result<(), String> {
    wsos_tpm::set_record(&bus().await?, data).await
}

/// Измерен ли образ: на такой машине ключ хранилища запечатывают. Известно
/// раньше [`measured`] — до выбора ядра.
pub fn image_measured() -> bool {
    PORT.lock().is_some() && VALUES.lock().is_some_and(|v| v[3] != [0; 32])
}

/// Драйверы UEFI, загрузчик, Secure Boot, образ и ядро выпуска в регистрах TPM —
/// значения политики [`wsos_tpm::PCRS`]. `Err` — почему запечатать под них нельзя.
pub fn measured() -> Result<[[u8; 32]; 5], &'static str> {
    if PORT.lock().is_none() {
        return Err("no TPM 2.0");
    }
    let values = (*VALUES.lock()).ok_or("the TPM does not give its registers")?;
    if values[3] == [0; 32] {
        return Err("the boot is not measured (BIOS instead of UEFI)");
    }
    if values[4] == [0; 32] {
        return Err("the running kernel is not measured");
    }
    Ok(values)
}

/// Выполняет команду при загрузке; возвращает ответ после заголовка.
fn run(tag: u16, code: u32, body: &[u8]) -> Result<Vec<u8>, String> {
    let mut command = Vec::with_capacity(10 + body.len());
    command.extend(tag.to_be_bytes());
    command.extend((10 + body.len() as u32).to_be_bytes());
    command.extend(code.to_be_bytes());
    command.extend(body);
    let port = (*PORT.lock()).ok_or("no TPM")?;
    for _ in 0..wsos_tpm::RETRIES {
        let mut answer = block_on(port.exchange(&command, false))?;
        match u32::from_be_bytes(answer[6..10].try_into().unwrap_or([0xff; 4])) {
            0 => return Ok(answer.split_off(10)),
            rc if wsos_tpm::busy(rc) => crate::time::spin_us(5_000),
            rc => return Err(alloc::format!("command {code:#x}: error {rc:#x}")),
        }
    }
    Err(alloc::format!("command {code:#x}: the TPM stays busy"))
}

/// Значение PCR из банка SHA-256.
fn pcr(index: u8) -> Result<[u8; 32], String> {
    let mut select = [0u8; 3];
    select[usize::from(index / 8)] = 1 << (index % 8);
    let mut body = Vec::from(1u32.to_be_bytes());
    body.extend(ALG_SHA256.to_be_bytes());
    body.push(3);
    body.extend(select);
    let answer = run(NO_SESSIONS, PCR_READ, &body)?;
    // Счётчик изменений (4), выбор (4 + 2 + 1 + 3), число значений (4),
    // длина значения (2).
    match (answer.get(14..20), answer.get(20..52)) {
        (Some([0, 0, 0, 1, 0, 32]), Some(value)) => Ok(value.try_into().unwrap_or_default()),
        _ => Err("no SHA-256 bank".into()),
    }
}

/// Дополняет PCR хешем данных во всех банках.
fn event(index: u8, data: &[u8]) -> Result<(), String> {
    let mut body = Vec::from(u32::from(index).to_be_bytes());
    // Пустой пароль: 9 байт — TPM_RS_PW, без одноразового числа, признаков и
    // самого пароля.
    body.extend([0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0, 0, 0]);
    body.extend((data.len() as u16).to_be_bytes());
    body.extend(data);
    run(SESSIONS, PCR_EVENT, &body).map(|_| ())
}

/// Находит TPM; без него или с неисправным машина работает как раньше.
pub fn init() {
    let Some((method, control)) = crate::acpi::tpm2() else {
        return;
    };
    match block_on(Port::open(method, control)) {
        Ok(port) => *PORT.lock() = Some(port),
        Err(e) => {
            log!("tpm", "WARNING: TPM 2.0 is not used: {e}");
            return;
        }
    }
    show();
}

fn show() {
    let text = values();
    text.lines().for_each(|l| log!("tpm", "{l}"));
    *TEXT.lock() = text;
}

/// Ядро образа остаётся работать само: выпуск уже выбран. Не вышло — PCR 11
/// нулевой, и ключ хранилища не откроется ([`measured`]).
pub fn measure_image() {
    if PORT.lock().is_none() {
        return;
    }
    if let Err(e) = event(PCR_RELEASE, &wsos_tpm::IMAGE_TAG) {
        log!(
            "tpm",
            "WARNING: the kernel of the image is not measured: {e}"
        );
    }
    show();
}

/// PCR 11, под который запечатывают ключ для ядра `kernel`; `None` — ядро
/// образа. Прежние образы себя не измеряли, и их PCR 11 — ноль: ядро выпуска
/// на таком образе обязано сохранить копию под него, иначе возврат к ядру
/// образа запер бы машину.
pub fn release_pcr(kernel: Option<&[u8; 32]>) -> [u8; 32] {
    match crate::chain::chosen() {
        Some(c) if kernel.is_none() && !c.image_measured => [0; 32],
        _ => wsos_tpm::release_pcr(kernel),
    }
}

/// Измеряет ядро выпуска до перехода в него. Не вышло — переход всё равно
/// будет: PCR останется нулевым, а под ноль ничего не запечатано.
pub fn measure_kernel(sha256: &[u8; 32]) {
    if PORT.lock().is_none() {
        return;
    }
    let mut data = [0u8; 48];
    data[..16].copy_from_slice(&wsos_tpm::RELEASE_TAG);
    data[16..].copy_from_slice(sha256);
    if let Err(e) = event(PCR_RELEASE, &data) {
        log!("tpm", "WARNING: the kernel of the release is not measured: {e}");
    }
}

/// Строки команды консоли `boot`.
pub fn text() -> String {
    let t = TEXT.lock().clone();
    if t.is_empty() {
        return "TPM: none, the boot is not measured\n".into();
    }
    t
}

fn values() -> String {
    let mut t = String::new();
    let mut all = [[0; 32]; SHOWN.len()];
    let mut known = 0;
    for (i, (index, about)) in SHOWN.into_iter().enumerate() {
        match pcr(index) {
            Ok(value) => {
                all[i] = value;
                known += 1;
                let _ = write!(t, "PCR {index} ");
                value.iter().for_each(|b| {
                    let _ = write!(t, "{b:02x}");
                });
                let _ = writeln!(
                    t,
                    " {about}{}",
                    if value == [0; 32] { ": not measured" } else { "" }
                );
            }
            Err(e) => {
                let _ = writeln!(t, "PCR {index} ({about}): {e}");
                break;
            }
        }
    }
    *VALUES.lock() = (known == all.len()).then_some(all);
    t
}
