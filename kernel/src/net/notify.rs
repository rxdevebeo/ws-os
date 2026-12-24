//! Уведомления устройства virtio-net: одна запись в регистр на очередь за опрос.
//!
//! Уведомление — запись в регистр устройства, то есть выход в гипервизор.
//! `PciTransport::notify` из virtio-drivers делает три обращения (выбор очереди,
//! чтение её смещения уведомления, запись), а `VirtIONetRaw` уведомляет на каждый
//! кадр. В VirtualBox пачка из 45 кадров после одного ACK занимала 2–4,5 мс,
//! причём под локом сети, то есть с запрещёнными прерываниями.
//!
//! Здесь адрес регистра каждой очереди вычисляется один раз при инициализации,
//! а внутри опроса сети (`begin_batch`…`end_batch`) уведомления только
//! отмечаются и отправляются в конце, по одной записи на очередь. Устройство
//! всё равно обработает все кадры, добавленные в очередь к моменту уведомления.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering, fence};

const QUEUES: usize = 2;
/// Карт virtio-net не больше (по биту на очередь в [`PENDING`]).
pub const DEVICES: usize = 4;

/// Виртуальный адрес 16-битного регистра уведомления очереди или, у старого
/// virtio, номер порта (меньше 2^16: таких адресов у ядра нет); 0 — не настроен
/// (до `init` уведомления идут через транспорт virtio-drivers).
static ADDR: [[AtomicU64; QUEUES]; DEVICES] =
    [const { [const { AtomicU64::new(0) }; QUEUES] }; DEVICES];
static BATCH: AtomicBool = AtomicBool::new(false);
/// Очереди, ожидающие уведомления (бит на очередь каждой карты).
static PENDING: AtomicU8 = AtomicU8::new(0);

/// Число записей в регистры уведомления и затраченное на них время по очередям
/// (0 — приём, 1 — отправка), с последнего `take_stats`.
static WRITES: [AtomicU64; QUEUES] = [AtomicU64::new(0), AtomicU64::new(0)];
static WRITE_US: [AtomicU64; QUEUES] = [AtomicU64::new(0), AtomicU64::new(0)];

/// Запоминает адрес (или порт) регистра уведомления очереди `queue` карты `device`.
pub fn set_address(device: usize, queue: u16, virt: u64) {
    ADDR[device][usize::from(queue)].store(virt, Ordering::Release);
}

/// Карты, чья очередь не приняла вектор MSI-X.
static NO_INTERRUPTS: [AtomicBool; DEVICES] = [const { AtomicBool::new(false) }; DEVICES];

pub fn no_interrupts(device: usize) {
    NO_INTERRUPTS[device].store(true, Ordering::Relaxed);
}

/// Обе очереди карты `device` приняли вектор MSI-X.
pub fn interrupts(device: usize) -> bool {
    !NO_INTERRUPTS[device].load(Ordering::Relaxed)
}

/// Уведомление от драйвера. `false` — адрес не настроен, уведомлять транспортом.
pub fn notify(device: usize, queue: u16) -> bool {
    let q = usize::from(queue);
    if q >= QUEUES || ADDR[device][q].load(Ordering::Acquire) == 0 {
        return false;
    }
    if BATCH.load(Ordering::Relaxed) {
        PENDING.fetch_or(1 << (device * QUEUES + q), Ordering::Relaxed);
    } else {
        write(device, q);
    }
    true
}

/// Начало опроса сети (под локом сети).
pub fn begin_batch() {
    BATCH.store(true, Ordering::Relaxed);
}

/// Конец опроса: отправляет накопленные уведомления.
pub fn end_batch() {
    BATCH.store(false, Ordering::Relaxed);
    let pending = PENDING.swap(0, Ordering::Relaxed);
    if pending == 0 {
        return;
    }
    for i in 0..DEVICES * QUEUES {
        if pending & (1 << i) != 0 {
            write(i / QUEUES, i % QUEUES);
        }
    }
}

fn write(device: usize, q: usize) {
    // Записи в кольцо очереди должны быть видны устройству до уведомления.
    fence(Ordering::SeqCst);
    let start = crate::time::uptime_us();
    let addr = ADDR[device][q].load(Ordering::Acquire);
    // SAFETY: адрес — некешируемое отображение регистра уведомления, а порт —
    // этот же регистр старого устройства; заданы в init.
    unsafe {
        match u16::try_from(addr) {
            Ok(port) => crate::arch::outw(port, q as u16),
            Err(_) => (addr as *mut u16).write_volatile(q as u16),
        }
    }
    WRITE_US[q].fetch_add(crate::time::uptime_us() - start, Ordering::Relaxed);
    WRITES[q].fetch_add(1, Ordering::Relaxed);
}

/// Забирает и обнуляет счётчики: ([записей приём, отправка], [мкс приём, отправка]).
pub fn take_stats() -> ([u64; QUEUES], [u64; QUEUES]) {
    let take = |a: &[AtomicU64; QUEUES]| {
        [
            a[0].swap(0, Ordering::Relaxed),
            a[1].swap(0, Ordering::Relaxed),
        ]
    };
    (take(&WRITES), take(&WRITE_US))
}
