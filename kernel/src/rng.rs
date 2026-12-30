//! Криптостойкие случайные числа (нужны SSH: эфемерные ключи, nonce).
//!
//! Зерно 32 байта собирается при старте из всех доступных источников и
//! складывается XOR: инструкции процессора RDSEED/RDRAND и устройство virtio-rng
//! (у сервера Hetzner есть оба, у QEMU без KVM — только virtio-rng, если его
//! подключить). Дальше — генератор на ChaCha20 со стиранием ключа (fast key
//! erasure): каждая выдача берёт поток ChaCha20 от текущего ключа, первые 32
//! байта потока становятся новым ключом, остальное отдаётся. Старый ключ после
//! выдачи не восстановить, поэтому выданные раньше числа не вычислить.
//!
//! Раз в минуту (`spawn_reseed`) в ключ подмешивается свежее зерно от
//! RDSEED/RDRAND, а без них — от virtio-rng: за месяцы работы генератор не живёт на одном зерне, а
//! машина, восстановленная из снимка или клонированная, через минуту
//! расходится с исходной. Где гипервизор сообщает поколение ВМ (`vmgenid.rs`),
//! она расходится сразу: новое поколение и свежие байты подмешиваются до
//! первой же выдачи.
//!
//! Если источника нет, генератор не готов, и `fill` возвращает ошибку: SSH
//! тогда не запускается. Подменять источник временем (TSC) нельзя — такие
//! ключи предсказуемы.

use crate::sync::IrqMutex;
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use core::arch::x86_64::{__cpuid, __cpuid_count, _rdrand64_step, _rdseed64_step};

struct Generator {
    key: [u8; 32],
    /// Поколение ВМ, которое уже в ключе.
    generation: [u64; 2],
    /// Есть RDRAND: CPUID в виртуальной машине — выход к гипервизору.
    rdrand: bool,
}

impl Generator {
    /// Такты и число RDRAND — в ключ на каждый запрос. Поколение ВМ видно не
    /// везде (`vmgenid.rs`: только раскладка QEMU), а два клона одного снимка
    /// без этого до подмеса ([`RESEED_MS`]) выдавали бы одни и те же числа
    /// (аудит 2026-12-21, Я-4). Не дал RDRAND числа — остаются такты.
    fn diverge(&mut self) {
        // SAFETY: RDTSC есть у любого x86-64 и ничего не меняет.
        let tsc = unsafe { core::arch::x86_64::_rdtsc() };
        let hardware = if self.rdrand { hw_u64(false) } else { None };
        let words = self.key.as_chunks_mut::<8>().0;
        for (word, value) in words.iter_mut().zip([tsc, hardware.unwrap_or(0)]) {
            *word = (u64::from_le_bytes(*word) ^ value).to_le_bytes();
        }
    }

    /// Снимок или клон: тот же ключ есть у другой машины. Поколение у каждой
    /// копии своё, его хватает, чтобы разойтись; свежие байты делают ключ
    /// неизвестным тому, кто прочитал снимок.
    fn follow_generation(&mut self) {
        let now = crate::vmgenid::current();
        if now == self.generation {
            return;
        }
        self.generation = now;
        let _ = (has_rdseed() && xor_hw(&mut self.key, true))
            || (has_rdrand() && xor_hw(&mut self.key, false));
        for (chunk, word) in self.key.as_chunks_mut::<8>().0.iter_mut().zip(now) {
            for (k, b) in chunk.iter_mut().zip(word.to_le_bytes()) {
                *k ^= b;
            }
        }
    }
}

static GENERATOR: IrqMutex<Option<Generator>> = IrqMutex::new("rng", None);

/// Какие источники дали зерно (для лога и `/metrics`).
#[derive(Default, Clone, Copy)]
pub struct Sources {
    pub rdseed: bool,
    pub rdrand: bool,
    pub virtio: bool,
}

fn has_rdrand() -> bool {
    __cpuid(1).ecx & (1 << 30) != 0
}

fn has_rdseed() -> bool {
    // Лист 7 есть, если максимальный лист не меньше 7.
    __cpuid(0).eax >= 7 && __cpuid_count(7, 0).ebx & (1 << 18) != 0
}

/// Есть ли у процессора свой источник случайных чисел.
pub fn has_hardware() -> bool {
    has_rdrand() || has_rdseed()
}

/// Число для раскладки адресов ядра (KASLR): нужно и до [`init`]. Без
/// источника в процессоре остаётся счётчик тактов — угадать такой адрес
/// проще, но загрузке это не мешает. Ключи так получать нельзя.
pub fn layout_u64() -> u64 {
    let mut ready = [0u8; 8];
    let _ = fill(&mut ready);
    // SAFETY: RDTSC есть у любого x86-64 и ничего не меняет.
    let tsc = unsafe { core::arch::x86_64::_rdtsc() };
    let hardware = if has_rdrand() { hw_u64(false) } else { None };
    u64::from_le_bytes(ready) ^ hardware.unwrap_or(0) ^ tsc.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(32)
}

/// 8 случайных байт инструкцией; `None`, если она многократно не дала результат.
fn hw_u64(seed: bool) -> Option<u64> {
    let mut value = 0u64;
    for _ in 0..100 {
        // SAFETY: инструкция поддерживается (проверено CPUID вызывающим).
        let ok = unsafe {
            if seed {
                _rdseed64_step(&mut value)
            } else {
                _rdrand64_step(&mut value)
            }
        };
        // Флаг успеха без значения: известная ошибка AMD (после сна RDRAND
        // отвечает успехом и всеми единицами) — такой источник не годится.
        if ok == 1 && value != 0 && value != u64::MAX {
            return Some(value);
        }
        core::hint::spin_loop();
    }
    None
}

fn xor_hw(seed: &mut [u8; 32], use_rdseed: bool) -> bool {
    let mut words = [0u64; 4];
    let mut prev = None;
    for word in &mut words {
        let Some(v) = hw_u64(use_rdseed) else {
            return false;
        };
        // Два одинаковых 64-битных числа подряд у исправного источника не
        // встречаются: источник застрял, его вклад не учитывается.
        if prev == Some(v) {
            return false;
        }
        prev = Some(v);
        *word = v;
    }
    for (chunk, v) in seed.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        for (b, r) in chunk.iter_mut().zip(v.to_le_bytes()) {
            *b ^= r;
        }
    }
    true
}

/// Собирает зерно. `virtio` — байты от virtio-rng, если устройство есть.
pub fn init(virtio: Option<[u8; 32]>) -> Sources {
    let mut seed = [0u8; 32];
    let mut sources = Sources::default();
    if has_rdseed() {
        sources.rdseed = xor_hw(&mut seed, true);
    }
    if has_rdrand() {
        sources.rdrand = xor_hw(&mut seed, false);
    }
    if let Some(bytes) = virtio {
        for (b, r) in seed.iter_mut().zip(bytes) {
            *b ^= r;
        }
        sources.virtio = true;
    }
    if sources.rdseed || sources.rdrand || sources.virtio {
        *GENERATOR.lock() = Some(Generator {
            key: seed,
            generation: crate::vmgenid::current(),
            rdrand: has_rdrand(),
        });
        log!(
            "rng",
            "seeded from{}{}{}",
            if sources.rdseed { " rdseed" } else { "" },
            if sources.rdrand { " rdrand" } else { "" },
            if sources.virtio { " virtio-rng" } else { "" }
        );
    } else {
        log!(
            "rng",
            "no entropy source (no RDRAND/RDSEED, no virtio-rng): SSH disabled"
        );
    }
    wsos_vault::Zeroize::zeroize(&mut seed);
    sources
}

/// Период подмеса свежего зерна (как `crng_reseed` в Linux — раз в минуту).
const RESEED_MS: u64 = 60_000;

/// 32 свежих байта: от RDSEED (или RDRAND), а без них — от `device`.
async fn fresh(device: &mut Option<Device>) -> Option<[u8; 32]> {
    let mut fresh = [0u8; 32];
    if (has_rdseed() && xor_hw(&mut fresh, true)) || (has_rdrand() && xor_hw(&mut fresh, false)) {
        return Some(fresh);
    }
    let bytes = device.as_mut()?.read(async || crate::timer::sleep_ms(5).await).await;
    if bytes.is_none() {
        // Оно ещё может писать в очередь: память остаётся ему.
        core::mem::forget(device.take());
    }
    bytes
}

/// Подмешивает свежие байты в ключ. `false` — генератор не готов.
fn mix(mut fresh: [u8; 32]) -> bool {
    let mixed = GENERATOR.lock().as_mut().is_some_and(|generator| {
        // XOR независимых байт не ослабляет ключ; следующая выдача
        // (`fill`) всё равно заменит его потоком ChaCha20.
        for (k, r) in generator.key.iter_mut().zip(fresh) {
            *k ^= r;
        }
        true
    });
    wsos_vault::Zeroize::zeroize(&mut fresh);
    mixed
}

/// Задача подмеса раз в `RESEED_MS`.
pub fn spawn_reseed() {
    let mut device = DEVICE.lock().take();
    if !ready() || !(has_rdseed() || has_rdrand() || device.is_some()) {
        return;
    }
    crate::executor::spawn(async move {
        let mut failing = false;
        loop {
            crate::timer::sleep_ms(RESEED_MS).await;
            let ok = fresh(&mut device).await.is_some_and(mix);
            if ok {
                crate::metrics::RNG_RESEEDS.inc();
            } else if !failing {
                log!("rng", "WARNING: reseed failed: no source gave fresh bytes");
            }
            failing = !ok;
        }
    });
}

pub fn ready() -> bool {
    GENERATOR.lock().is_some()
}

/// Заполняет `out` случайными байтами. `Err`, если генератор не готов.
///
/// Под локом — только два ключа из потока генератора: следующий ключ
/// генератора и ключ этого запроса. Сам поток длиной `out` — без лока:
/// `getrandom` на 64 КиБ держал лок `rng` десятки миллисекунд в отладочной
/// сборке (`tools/test-sysfuzz-glibc.sh`), а его ждут TLS и SSH.
pub fn fill(out: &mut [u8]) -> Result<(), ()> {
    let mut keys = [0u8; 64];
    {
        let mut guard = GENERATOR.lock();
        let generator = guard.as_mut().ok_or(())?;
        generator.follow_generation();
        generator.diverge();
        let mut cipher = ChaCha20::new(&generator.key.into(), &[0u8; 12].into());
        cipher.apply_keystream(&mut keys);
        generator.key.copy_from_slice(&keys[..32]);
    }
    let mut request = [0u8; 32];
    request.copy_from_slice(&keys[32..]);
    wsos_vault::Zeroize::zeroize(&mut keys);
    let mut cipher = ChaCha20::new(&request.into(), &[0u8; 12].into());
    wsos_vault::Zeroize::zeroize(&mut request);
    out.fill(0);
    cipher.apply_keystream(out);
    Ok(())
}

/// Похоже ли на случайные: ни одно 64-битное слово не 0 и не все единицы,
/// соседние слова разные.
fn plausible(seed: &[u8; 32]) -> bool {
    let words = seed.as_chunks::<8>().0;
    words.iter().all(|w| {
        let v = u64::from_le_bytes(*w);
        v != 0 && v != u64::MAX
    }) && words.windows(2).all(|p| p[0] != p[1])
}

/// Сколько ждать virtio-rng, мкс: молчащее устройство не останавливает загрузку.
const VIRTIO_WAIT_US: u64 = 2_000_000;

/// Устройство virtio-rng на шине PCI.
struct Device {
    at: virtio_drivers::transport::pci::bus::DeviceFunction,
    rng: virtio_drivers::device::rng::VirtIORng<
        crate::virtio::KernelHal,
        crate::virtio::pci::VirtioPci,
    >,
    /// Буфер запроса. Не ответившему устройству он остаётся навсегда: оно ещё
    /// может писать.
    buffer: Option<&'static mut [u8; 32]>,
}

/// Ответившее при загрузке устройство: на машине без RDRAND и RDSEED других
/// свежих байт нет.
static DEVICE: IrqMutex<Option<Device>> = IrqMutex::new("virtio-rng", None);

/// 32 байта от устройства virtio-rng, если оно есть на шине PCI. Ждёт на
/// месте: вызывается один раз при загрузке, до исполнителя.
pub fn virtio_seed() -> Option<[u8; 32]> {
    let mut device = Device::find()?;
    let Some(seed) = embassy_futures::block_on(device.read(async || core::hint::spin_loop())) else {
        // Как в `fresh`: молчащее устройство может не выполнить и сброс, а
        // память очереди вернулась бы ядру.
        core::mem::forget(device);
        return None;
    };
    device.log(format_args!("virtio-rng"), "");
    if !has_rdseed() && !has_rdrand() {
        *DEVICE.lock() = Some(device);
    }
    Some(seed)
}

impl Device {
    fn find() -> Option<Self> {
        use virtio_drivers::transport::DeviceType;
        use virtio_drivers::transport::pci::bus::{Command, PciRoot};
        use virtio_drivers::transport::pci::virtio_device_type;

        let (at, _) = crate::pci::devices()
            .into_iter()
            .find(|(_, info)| virtio_device_type(info) == Some(DeviceType::EntropySource))?;
        let mut root = PciRoot::new(crate::pci::PortCam);
        // Прерывание никто не обслуживает: ответ ждут опросом.
        root.set_command(
            at,
            Command::IO_SPACE
                | Command::MEMORY_SPACE
                | Command::BUS_MASTER
                | Command::INTERRUPT_DISABLE,
        );
        let transport = crate::virtio::pci::open(&mut root, at).ok()?;
        let mut rng = virtio_drivers::device::rng::VirtIORng::new(transport).ok()?;
        rng.disable_interrupts();
        Some(Self {
            at,
            rng,
            buffer: Some(alloc::boxed::Box::leak(alloc::boxed::Box::new([0; 32]))),
        })
    }

    fn log(&self, what: core::fmt::Arguments, tail: &str) {
        let at = self.at;
        log!("rng", "{what} at {:02x}:{:02x}.{}{tail}", at.bus, at.device, at.function);
    }

    /// 32 свежих байта; между проверками ответа — `pause`. `None` — устройство
    /// неисправно, и спрашивать его больше нельзя.
    async fn read(&mut self, mut pause: impl AsyncFnMut()) -> Option<[u8; 32]> {
        let whole = self.buffer.take()?;
        let mut seed = [0u8; 32];
        let mut filled = 0;
        let until = crate::time::uptime_us() + VIRTIO_WAIT_US;
        for _ in 0..16 {
            // Запрос — на остаток.
            let wanted = seed.len() - filled;
            // SAFETY: `whole` не отдан никому другому, а ссылка на его начало
            // живёт до возврата ответа ниже; после ошибки `whole` забыт.
            let part = unsafe { core::slice::from_raw_parts_mut(whole.as_mut_ptr(), wanted) };
            let wait = async || {
                pause().await;
                crate::time::uptime_us() < until
            };
            let n = match self.rng.request_entropy(part, wait).await {
                Ok((n, _)) => n,
                Err(e) => {
                    self.log(format_args!("WARNING: virtio-rng"), &alloc::format!(" does not answer ({e:?}): ignored"));
                    return None;
                }
            };
            // Длину называет устройство: больше запрошенного — оно неисправно.
            if n > wanted {
                self.log(format_args!("WARNING: virtio-rng"), " says it gave more than was asked: ignored");
                return None;
            }
            seed[filled..filled + n].copy_from_slice(&whole[..n]);
            wsos_vault::Zeroize::zeroize(&mut whole[..n]);
            filled += n;
            if filled == seed.len() {
                // Как у RDRAND (`hw_u64`, `xor_hw`): нули, единицы или два
                // одинаковых слова подряд — источник неисправен, его вклад не
                // учитывается (аудит 2026-12-16, L8).
                if !plausible(&seed) {
                    self.log(format_args!("WARNING: virtio-rng"), " gave a stuck value: ignored");
                    return None;
                }
                self.buffer = Some(whole);
                return Some(seed);
            }
        }
        None
    }
}
