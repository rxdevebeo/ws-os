//! Ядро из выпуска: ядро образа проверяет подпись выпуска (`release.rs`),
//! раскладывает его раздел `kernel` в памяти и передаёт ему управление, как
//! `kexec` в Linux. Загрузочный диск не меняется: ядро образа остаётся
//! первой ступенью, и если ядро выпуска не работает, следующая загрузка
//! откатывается той же пробой, что и программы.
//!
//! Переход делается при загрузке, до сети, томов и программ ([`boot`]):
//! работают только диски. Перед ним другие ядра процессора останавливаются
//! (`smp::stop_others`), устройствам запрещается доступ к памяти, таймер замолкает. Новому
//! ядру строится то же окружение, что у загрузчика (`bootloader_api`):
//! таблица страниц, стек, `BootInfo` с исходной картой памяти. Занятыми в
//! ней остаются ядро образа, его ramdisk (секреты, ключи) и то, что
//! приготовлено здесь; прочую память новое ядро получает всю.
//!
//! Что уже решено первой ступенью — слот, проба ли это, хеши — новое ядро
//! узнаёт из передачи ([`handoff`]): архива cpio, чей адрес записан в его
//! раздел `.wsos-chain`. По этому же разделу первая ступень узнаёт, что
//! ядро умеет так запускаться, и какая у него версия соглашения ([`ABI`]).
//! Выпуск новое ядро читает с диска и проверяет само, второй раз: общая у
//! двух ядер только память, которую первое описало в карте.

use alloc::string::String;
use alloc::vec::Vec;
use bootloader_api::BootInfo;
use bootloader_api::info::{
    FrameBuffer, FrameBufferInfo, MemoryRegion, MemoryRegionKind, MemoryRegions,
};
use core::sync::atomic::{AtomicU64, Ordering};
use wsos_elf::image::{self, Access};
use x86_64::registers::control::{Cr0, Cr4, Cr4Flags};
use x86_64::registers::model_specific::Msr;

use crate::memory::{self, PAGE_SIZE, phys_to_virt};

/// Версия соглашения: `BootInfo` из `bootloader_api` 0.11.17, раскладка
/// [`Marker`], передача — cpio. Меняется при несовместимой правке.
pub const ABI: u64 = wsos_manifest::contracts::CHAIN as u64;
/// Не вина выпуска: слот за это не бракуется (`release.rs`).
pub const NO_MEMORY: &str = "no memory for the kernel of the release";

/// Сколько загрузок подряд ядро выпуска может не дойти до тома, прежде чем
/// его перестанут запускать, даже если выпуск действующий.
const MAX_EARLY_FAILURES: u32 = 3;

#[repr(C)]
struct Marker {
    magic: [u8; 8],
    abi: AtomicU64,
    /// Физический адрес и длина передачи; 0 — ядро запустил загрузчик.
    handoff: AtomicU64,
    handoff_len: AtomicU64,
    /// Эпоха безопасности ядра: её читает сборка выпуска.
    epoch: AtomicU64,
}

/// Изменяемые поля — в данных ядра: их заполняет первая ступень до запуска.
#[used]
#[unsafe(link_section = ".wsos-chain")]
static MARKER: Marker = Marker {
    magic: image::CHAIN_MAGIC,
    abi: AtomicU64::new(ABI),
    handoff: AtomicU64::new(0),
    handoff_len: AtomicU64::new(0),
    epoch: AtomicU64::new(crate::about::EPOCH as u64),
};

/// Режим сборки: по нему `wsos` узнаёт тестовое ядро, ядро с ключом хоста и
/// политику TPM, которую ядро знает.
#[used]
#[unsafe(link_section = ".wsos-build")]
static BUILD: AtomicU64 = AtomicU64::new(
    (crate::config::TEST_ROUTES || crate::config::TRUST_GATEWAY) as u64 * image::BUILD_TEST
        + crate::ssh::HOST_KEY.is_some() as u64 * image::BUILD_HOST_KEY
        + image::BUILD_DRIVERS,
);

/// Что передал загрузчик: нужно для карты памяти нового ядра.
static BOOT_INFO: AtomicU64 = AtomicU64::new(0);
static SCREEN: crate::sync::IrqMutex<Option<(u64, FrameBufferInfo)>> =
    crate::sync::IrqMutex::new("chain screen", None);

/// Запоминает экран, пока его не забрала консоль (`fbcon`).
pub fn remember_screen(framebuffer: &FrameBuffer) {
    *SCREEN.lock() = Some((framebuffer.buffer().as_ptr() as u64, framebuffer.info()));
}

pub fn remember(boot_info: *const BootInfo) {
    BOOT_INFO.store(boot_info as u64, Ordering::Release);
}

/// Передача первой ступени — архив cpio, или `None`: ядро из образа.
pub fn handoff() -> Option<&'static [u8]> {
    let at = MARKER.handoff.load(Ordering::Relaxed);
    let len = MARKER.handoff_len.load(Ordering::Relaxed);
    // SAFETY: первая ступень записала архив в кадры, которые карта памяти
    // называет занятыми; они отображены по смещению и не меняются.
    (at != 0 && len != 0)
        .then(|| unsafe { core::slice::from_raw_parts(phys_to_virt(at) as *const u8, len as usize) })
}

/// Решение первой ступени о выпуске.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chosen {
    pub slot: u8,
    pub trial: bool,
    /// SHA-256 контейнера выпуска и раздела `kernel` в нём.
    pub release: [u8; 32],
    pub kernel: [u8; 32],
    /// Эпоха безопасности ядра образа — первой ступени; `None` — оно о ней
    /// не сказало.
    pub image_epoch: Option<u32>,
    /// Ядро образа измеряет в PCR 11 и себя (`tpm::measure_image`).
    pub image_measured: bool,
    /// Ядро образа открывает ключ, запечатанный и под драйверы UEFI.
    pub image_drivers: bool,
}

const CHOSEN: &str = "chain/release";
/// Страница, где ждут остановленные ядра процессора: физический адрес, 16 цифр.
const PARKED: &str = "chain/park";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| alloc::format!("{b:02x}")).collect()
}

impl Chosen {
    fn render(&self) -> String {
        alloc::format!(
            "{} {} {} {} {} measured drivers",
            self.slot,
            u8::from(self.trial),
            hex(&self.release),
            hex(&self.kernel),
            crate::about::EPOCH
        )
    }

    fn parse(text: &str) -> Option<Chosen> {
        let mut words = text.split_whitespace();
        Some(Chosen {
            slot: words.next()?.parse().ok().filter(|s| *s < 2)?,
            trial: words.next()? == "1",
            release: crate::ssh::hex32(words.next()?)?,
            kernel: crate::ssh::hex32(words.next()?)?,
            image_epoch: words.next().and_then(|w| w.parse().ok()),
            image_measured: words.next() == Some("measured"),
            image_drivers: words.next() == Some("drivers"),
        })
    }
}

/// Выпуск, из которого это ядро; `None` — ядро образа.
pub fn chosen() -> Option<Chosen> {
    let text = crate::secrets::find(handoff()?, CHOSEN)?;
    Chosen::parse(core::str::from_utf8(text).ok()?)
}

/// Где первая ступень оставила другие ядра процессора ждать.
pub fn parked() -> Option<u64> {
    let text = crate::secrets::find(handoff()?, PARKED)?;
    let at = u64::from_str_radix(core::str::from_utf8(text).ok()?, 16).ok()?;
    (at != 0 && at.is_multiple_of(PAGE_SIZE)).then_some(at)
}

/// Разрешил ли владелец образа ядра из выпусков: секрет `release/kernel` со
/// словом `allow`. Без него ключ выпусков, как и раньше, не даёт кольца 0.
pub fn allowed() -> bool {
    crate::secrets::get("release/kernel").is_some_and(|t| t.trim_ascii() == b"allow")
}

/// Можно ли запускать ядро действующего выпуска в эту загрузку.
pub fn fit_to_try() -> bool {
    crate::crash::early_failures() < MAX_EARLY_FAILURES
}

/// Раздел `kernel.ref` выпуска: `ВЕРСИЯ-СОГЛАШЕНИЯ SHA256-HEX` раздела `kernel`.
pub fn parse_ref(text: &[u8]) -> Result<[u8; 32], String> {
    let text = core::str::from_utf8(text).unwrap_or("");
    let (abi, hash) = text.trim().split_once(' ').ok_or("kernel.ref: ABI SHA256-HEX")?;
    if abi.parse() != Ok(ABI) {
        return Err(alloc::format!(
            "the kernel of the release needs loader ABI {abi}, this image has {ABI}: write a newer image to the boot disk"
        ));
    }
    Ok(crate::ssh::hex32(hash).ok_or("kernel.ref: bad SHA-256")?)
}

/// Одна запись cpio newc (формат `secrets.rs`).
fn cpio(out: &mut Vec<u8>, name: &str, data: &[u8]) {
    let mut fields = [0usize; 13];
    (fields[1], fields[6], fields[11]) = (0o100600, data.len(), name.len() + 1);
    out.extend_from_slice(b"070701");
    for f in fields {
        out.extend_from_slice(alloc::format!("{f:08x}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.resize(out.len().next_multiple_of(4), 0);
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

/// Непрерывная физическая память под всё, что нужно новому ядру; кадры
/// обнулены и выдаются подряд.
struct Arena {
    start: u64,
    next: u64,
    end: u64,
}

impl Arena {
    fn new(pages: u64) -> Result<Self, &'static str> {
        let start = memory::alloc_frames(pages).ok_or(NO_MEMORY)?;
        // SAFETY: кадры только что выделены и отображены по смещению.
        unsafe {
            (phys_to_virt(start) as *mut u8).write_bytes(0, (pages * PAGE_SIZE) as usize);
        }
        Ok(Arena {
            start,
            next: start,
            end: start + pages * PAGE_SIZE,
        })
    }

    fn take(&mut self, pages: u64) -> Result<u64, &'static str> {
        let at = self.next;
        self.next += pages * PAGE_SIZE;
        if self.next > self.end {
            return Err("the kernel of the release needs more page tables than reserved");
        }
        Ok(at)
    }

    /// `pages` страниц с начала `at` — байтами.
    fn bytes(&mut self, at: u64, pages: u64) -> &mut [u8] {
        assert!(at >= self.start && at + pages * PAGE_SIZE <= self.end);
        // SAFETY: кадры этой памяти, больше никем не занятой; ссылка одна,
        // пока занята `self`.
        unsafe {
            core::slice::from_raw_parts_mut(
                phys_to_virt(at) as *mut u8,
                (pages * PAGE_SIZE) as usize,
            )
        }
    }
}

const PRESENT: u64 = 1;
const WRITABLE: u64 = 1 << 1;
const HUGE: u64 = 1 << 7;
const NO_EXECUTE: u64 = 1 << 63;
const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const HUGE_PAGE: u64 = 2 << 20;

/// Таблица страниц нового ядра: ещё не действует, поэтому TLB не касается.
struct Table {
    root: u64,
}

impl Table {
    /// Запись уровня `level` (1 — страница 4 КиБ, 2 — 2 МиБ) для `virt`.
    fn map(&self, arena: &mut Arena, virt: u64, phys: u64, level: u32, flags: u64) -> Result<(), &'static str> {
        let mut table = self.root;
        for l in (level..=4).rev() {
            let index = virt >> (12 + 9 * (l - 1)) & 511;
            let entry = (phys_to_virt(table) + index * 8) as *mut u64;
            // SAFETY: таблица — обнулённый кадр арены, отображена по
            // смещению; index < 512.
            let old = unsafe { entry.read() };
            let new = if l == level {
                if old != 0 {
                    return Err("the kernel of the release overlaps another mapping");
                }
                phys | flags | PRESENT | if l == 2 { HUGE } else { 0 }
            } else if old == 0 {
                table = arena.take(1)?;
                table | PRESENT | WRITABLE
            } else {
                table = old & ADDRESS;
                continue;
            };
            // SAFETY: как выше.
            unsafe { entry.write(new) };
        }
        Ok(())
    }

    fn map_pages(&self, arena: &mut Arena, virt: u64, phys: u64, pages: u64, flags: u64) -> Result<(), &'static str> {
        (0..pages).try_for_each(|i| self.map(arena, virt + i * PAGE_SIZE, phys + i * PAGE_SIZE, 1, flags))
    }
}

/// Таблица страниц для остановленных ядер: корень и по три таблицы на страницу
/// кода и на первый мебибайт.
const PARK_PAGES: u64 = 7;
const LOW: u64 = 1 << 20;
/// Одна запись таблицы 4-го уровня: 512 ГиБ адресов.
const ENTRY: u64 = 1 << 39;
/// Записей верхней половины без последней ([`memory::KERNEL_HALF_END`]).
const ENTRIES: usize = 255;

/// Адреса областей нового ядра (KASLR), как у загрузчика: у каждой свои
/// записи таблицы 4-го уровня и случайное смещение в них.
struct Spots([bool; ENTRIES]);

impl Spots {
    fn take(&mut self, size: u64, align: u64) -> Result<u64, &'static str> {
        let n = size.div_ceil(ENTRY).max(1) as usize;
        let free = |at: &usize| self.0[*at..*at + n].iter().all(|used| !used);
        let starts = 0..(ENTRIES + 1).saturating_sub(n);
        let count = starts.clone().filter(free).count() as u64;
        let nth = crate::rng::layout_u64().checked_rem(count).ok_or("no addresses for the kernel of the release")?;
        let at = starts.clone().filter(free).nth(nth as usize).ok_or("no addresses for the kernel of the release")?;
        self.0[at..at + n].fill(true);
        let slack = n as u64 * ENTRY - size;
        let offset = crate::rng::layout_u64() % (slack / align + 1) * align;
        Ok(0xffff_8000_0000_0000 + at as u64 * ENTRY + offset)
    }
}

/// Карта памяти загрузчика, из свободного в которой вырезаны `taken`. Кусок
/// может лежать на стыке областей: ядро их при выделении не различает.
/// `None` — часть куска ни в одной области: новое ядро сочло бы её своей.
fn memory_map(original: &[MemoryRegion], taken: &[(u64, u64)]) -> Option<Vec<MemoryRegion>> {
    let mut out: Vec<MemoryRegion> = Vec::new();
    let mut cut = 0;
    for region in original {
        let mut start = region.start;
        if region.kind == MemoryRegionKind::Usable {
            for &(from, to) in taken {
                let (from, to) = (from.max(region.start), to.min(region.end));
                if from < to {
                    cut += to - from;
                    out.push(MemoryRegion { start, end: from, kind: region.kind });
                    out.push(MemoryRegion {
                        start: from,
                        end: to,
                        kind: MemoryRegionKind::Bootloader,
                    });
                    start = to;
                }
            }
        }
        out.push(MemoryRegion { start, ..*region });
    }
    out.retain(|r| r.start < r.end);
    (cut == taken.iter().map(|(from, to)| to - from).sum::<u64>()).then_some(out)
}

core::arch::global_asm!(
    r#"
    .section .text.wsos_chain, "ax"
    .global wsos_chain_start
    .global wsos_chain_end
    wsos_chain_start:
        mov cr3, rax
        mov rsp, rdx
        xor ebp, ebp
        push 0
        jmp rcx
    // Здесь остаются другие ядра процессора, пока новое ядро их не запустит.
    .global wsos_chain_park
    wsos_chain_park:
        cli
        mov cr3, rax
        lea rbx, [rip + wsos_chain_start]
        rdtsc
        shl rdx, 32
        lea r8, [rax + rdx]
        mov rax, 1 << 36
        add r8, rax
    2:
        mov rcx, qword ptr [rbx + {mailbox}]
        test rcx, rcx
        jnz 4f
        pause
        rdtsc
        shl rdx, 32
        or rax, rdx
        cmp rax, r8
        jb 2b
        // Новое ядро этого не умеет или работает на одном процессоре (20–60 с).
    3:
        cli
        hlt
        jmp 3b
    4:
        jmp rcx
    wsos_chain_end:
    .text
    "#,
    mailbox = const crate::smp::MAILBOX,
);

unsafe extern "C" {
    static wsos_chain_start: u8;
    static wsos_chain_end: u8;
    static wsos_chain_park: u8;
}

/// Всё готово к переходу: адреса новой таблицы, стека, входа и `BootInfo`.
struct Jump {
    root: u64,
    stack: u64,
    entry: u64,
    info: u64,
    /// Страница с кодом перехода, отображённая сама на себя в обеих таблицах.
    trampoline: u64,
    park: crate::smp::Park,
}

fn prepare(file: &[u8], chosen: &Chosen) -> Result<Jump, &'static str> {
    let original = BOOT_INFO.load(Ordering::Acquire);
    if original == 0 {
        return Err("no boot information");
    }
    // SAFETY: адрес записан из `&'static BootInfo` ([`remember`]).
    let original = unsafe { &*(original as *const BootInfo) };

    let plan = image::image(file).map_err(|_| "the kernel of the release is not a loadable ELF")?;
    let image_pages = plan.pages.len() as u64;
    let (marker_at, marker_len) =
        image::section(file, image::CHAIN_SECTION).ok_or("the kernel of the release cannot be started by this one")?;
    let marker = usize::try_from(marker_at)
        .ok()
        .filter(|m| marker_len as usize >= size_of::<Marker>() && m.checked_add(size_of::<Marker>()).is_some_and(|end| end <= plan.pages.len() * PAGE_SIZE as usize))
        .ok_or("bad .wsos-chain section")?;

    // Ключи, вшитые в ядро образа: консоль должна остаться прежней. Заданные
    // секретами новое ядро прочтёт само, из того же ramdisk.
    let handoff = |park: u64| {
        let mut out = Vec::new();
        cpio(&mut out, CHOSEN, chosen.render().as_bytes());
        cpio(&mut out, PARKED, alloc::format!("{park:016x}").as_bytes());
        for (name, value) in crate::ssh::built_in() {
            cpio(&mut out, name, value.as_bytes());
        }
        cpio(&mut out, "TRAILER!!!", &[]);
        out
    };
    let handoff_len = handoff(0).len();

    let screen = SCREEN.lock().take();
    let screen_pages = screen
        .as_ref()
        .map_or(0, |(at, info)| (at % PAGE_SIZE + info.byte_len as u64).div_ceil(PAGE_SIZE));
    // Вся физическая память, как у загрузчика: не меньше 4 ГиБ.
    let top = original
        .memory_regions
        .iter()
        .map(|r| r.end)
        .fold(4 << 30, u64::max)
        .next_multiple_of(HUGE_PAGE);

    let handoff_pages = (handoff_len as u64).div_ceil(PAGE_SIZE);
    let stack_pages = crate::KERNEL_STACK_SIZE / PAGE_SIZE;
    // Из карты вырезается не больше двух кусков: каждый добавляет два региона.
    let info_bytes = size_of::<BootInfo>() + (original.memory_regions.len() + 4) * size_of::<MemoryRegion>();
    let info_pages = (info_bytes as u64).div_ceil(PAGE_SIZE);
    let small = image_pages + stack_pages + info_pages + screen_pages;
    let tables = 1 + top.div_ceil(1 << 30) + 2 * top.div_ceil(ENTRY) + small / 512 + 5 * 8;
    let mut arena = Arena::new(image_pages + handoff_pages + info_pages + stack_pages + tables + 1 + PARK_PAGES)?;

    let mut spots = Spots([false; ENTRIES]);
    let physical = spots.take(top, HUGE_PAGE)?;
    let base = spots.take(image_pages * PAGE_SIZE, PAGE_SIZE)?;
    // Страница под стеком не отображена.
    let stack = spots.take(crate::KERNEL_STACK_SIZE + PAGE_SIZE, PAGE_SIZE)? + PAGE_SIZE;
    let info = spots.take(info_pages * PAGE_SIZE, PAGE_SIZE)?;
    let screen_at = spots.take(screen_pages.max(1) * PAGE_SIZE, PAGE_SIZE)?;

    let image_phys = arena.take(image_pages)?;
    let memory = arena.bytes(image_phys, image_pages);
    image::place(file, memory, base).map_err(|_| "the kernel of the release is damaged")?;
    let handoff_phys = arena.take(handoff_pages)?;
    let trampoline = arena.take(1)?;
    arena.bytes(handoff_phys, handoff_pages)[..handoff_len].copy_from_slice(&handoff(trampoline));
    {
        // SAFETY: раздел внутри образа (проверено выше), выравнивание — 8:
        // проверяется; все значения полей допустимы.
        let at = phys_to_virt(image_phys) + marker as u64;
        if !at.is_multiple_of(align_of::<Marker>() as u64) {
            return Err("bad .wsos-chain section");
        }
        let m = unsafe { &*(at as *const Marker) };
        if m.magic != image::CHAIN_MAGIC || m.abi.load(Ordering::Relaxed) != ABI {
            return Err("the kernel of the release has another loader ABI");
        }
        m.handoff.store(handoff_phys, Ordering::Relaxed);
        m.handoff_len.store(handoff_len as u64, Ordering::Relaxed);
    }

    let table = Table { root: arena.take(1)? };
    for at in (0..top).step_by(HUGE_PAGE as usize) {
        table.map(&mut arena, physical + at, at, 2, WRITABLE | NO_EXECUTE)?;
    }
    for (i, access) in plan.pages.iter().enumerate() {
        let flags = match access {
            Access::None => continue,
            Access::Read => NO_EXECUTE,
            Access::Write => WRITABLE | NO_EXECUTE,
            Access::Execute => 0,
        };
        let at = i as u64 * PAGE_SIZE;
        table.map(&mut arena, base + at, image_phys + at, 1, flags)?;
    }
    let stack_phys = arena.take(stack_pages)?;
    table.map_pages(&mut arena, stack, stack_phys, stack_pages, WRITABLE | NO_EXECUTE)?;

    let mut new = BootInfo::new(MemoryRegions::from(&mut [][..]));
    if let Some((at, about)) = screen {
        let phys = memory::virt_to_phys(at).ok_or("framebuffer is not mapped")?;
        let offset = phys % PAGE_SIZE;
        table.map_pages(&mut arena, screen_at, phys - offset, screen_pages, WRITABLE | NO_EXECUTE)?;
        // SAFETY: адрес действует в таблице нового ядра, буфер отображён
        // целиком.
        new.framebuffer = Some(unsafe { FrameBuffer::new(screen_at + offset, about) }).into();
    }
    new.physical_memory_offset = Some(physical).into();
    new.rsdp_addr = original.rsdp_addr.into_option().into();
    if let Some(ramdisk) = original.ramdisk_addr.into_option() {
        let phys = memory::virt_to_phys(ramdisk).ok_or("ramdisk is not mapped")?;
        // Загрузчик кладёт ramdisk одним куском: он виден в отображении
        // всей памяти.
        let last = (original.ramdisk_len.max(1) - 1) / PAGE_SIZE * PAGE_SIZE;
        if memory::virt_to_phys(ramdisk + last) != Some(phys + last) {
            return Err("ramdisk is not contiguous");
        }
        new.ramdisk_addr = Some(physical + phys).into();
        new.ramdisk_len = original.ramdisk_len;
    }
    // Заголовки ELF — в начале образа (`memory::protect_kernel_image`).
    new.kernel_addr = image_phys;
    new.kernel_len = PAGE_SIZE.min(file.len() as u64);
    new.kernel_image_offset = base;
    new.kernel_stack_bottom = stack;
    new.kernel_stack_len = crate::KERNEL_STACK_SIZE;

    let info_phys = arena.take(info_pages)?;
    table.map_pages(&mut arena, info, info_phys, info_pages, WRITABLE | NO_EXECUTE)?;
    table.map(&mut arena, trampoline, trampoline, 1, 0)?;
    // SAFETY: метки кода перехода в одном разделе, он короче страницы.
    let code = unsafe {
        let start = &raw const wsos_chain_start;
        core::slice::from_raw_parts(start, (&raw const wsos_chain_end) as usize - start as usize)
    };
    assert!(code.len() as u64 <= crate::smp::MAILBOX);
    arena.bytes(trampoline, 1)[..code.len()].copy_from_slice(code);
    // Своя таблица: в общей новое ядро первым делом убирает нижнюю половину.
    // Первый мебибайт — там продолжит процессор, когда его заберут.
    let parked = Table { root: arena.take(1)? };
    parked.map(&mut arena, trampoline, trampoline, 1, 0)?;
    parked.map_pages(&mut arena, 0, 0, LOW / PAGE_SIZE, 0)?;
    let park = crate::smp::Park {
        root: parked.root,
        code: trampoline + (&raw const wsos_chain_park as u64 - &raw const wsos_chain_start as u64),
        page: trampoline,
    };

    // Кадр, куда гипервизор пишет отнятое время каждого ядра: выключить
    // запись могут только сами ядра, поэтому он не достаётся никому.
    let mut taken = Vec::from([(arena.start, arena.end)]);
    taken.extend(crate::steal::frame().map(|f| (f, f + PAGE_SIZE)));
    taken.sort();
    let map = memory_map(&original.memory_regions, &taken)
        .ok_or("the memory of the new kernel is outside the memory map")?;
    let regions_at = size_of::<BootInfo>().next_multiple_of(align_of::<MemoryRegion>());
    if regions_at + map.len() * size_of::<MemoryRegion>() > (info_pages * PAGE_SIZE) as usize {
        return Err("the memory map does not fit");
    }
    // SAFETY: `BootInfo` и карта — в своих страницах арены (длина проверена),
    // выровнены; ссылка на карту — её адрес в таблице нового ядра, здесь по
    // ней не ходят.
    unsafe {
        let at = phys_to_virt(info_phys);
        ((at + regions_at as u64) as *mut MemoryRegion).copy_from_nonoverlapping(map.as_ptr(), map.len());
        new.memory_regions = MemoryRegions::from(core::slice::from_raw_parts_mut(
            (info + regions_at as u64) as *mut MemoryRegion,
            map.len(),
        ));
        (at as *mut BootInfo).write(new);
    }
    memory::map_identity_code(trampoline)?;
    Ok(Jump {
        root: table.root,
        stack: stack + crate::KERNEL_STACK_SIZE,
        entry: base + plan.entry,
        info,
        trampoline,
        park,
    })
}

/// Запускает ядро выпуска. Возвращается только с ошибкой, и тогда ничего
/// ещё не остановлено: можно загружаться дальше с этим ядром.
pub fn boot(file: &[u8], chosen: &Chosen) -> Result<core::convert::Infallible, &'static str> {
    let jump = prepare(file, chosen)?;
    crate::tpm::measure_kernel(&chosen.kernel);
    log!(
        "chain",
        "starting kernel {} of the release ({} KiB)",
        &hex(&chosen.kernel)[..12],
        file.len() / 1024
    );
    crate::serial::flush();
    x86_64::instructions::interrupts::disable();
    if !crate::smp::stop_others(&jump.park) {
        log!("chain", "WARNING: a processor did not answer the request to stop");
        crate::serial::flush();
    }
    // Иначе хост писал бы в память нового ядра, а то не подключилось бы к шине.
    #[cfg(feature = "drv-netvsc")]
    crate::vpci::stop();
    #[cfg(feature = "vmbus")]
    crate::vmbus::stop();
    crate::pci::stop_dma();
    crate::apic::timer_stop();
    // Прерывания, пришедшие за время загрузки, забирают эти обработчики, а
    // не таблица нового ядра.
    x86_64::instructions::interrupts::enable();
    x86_64::instructions::nop();
    x86_64::instructions::interrupts::disable();
    // SAFETY: прерывания запрещены, остальные ядра стоят, устройства памяти
    // не касаются. Код перехода отображён на свой физический адрес и в
    // действующей таблице, и в новой; новая отображает стек, вход и
    // `BootInfo`. Глобальных страниц и PCID ядро не использует, но бит мог
    // остаться от прошивки: без них запись CR3 сбрасывает весь TLB.
    unsafe {
        Cr4::update(|f| {
            f.remove(
                Cr4Flags::PAGE_GLOBAL
                    | Cr4Flags::PCID
                    | Cr4Flags::SUPERVISOR_MODE_ACCESS_PREVENTION
                    | Cr4Flags::SUPERVISOR_MODE_EXECUTION_PROTECTION,
            )
        });
        Cr0::update(|f| f.remove(x86_64::registers::control::Cr0Flags::TASK_SWITCHED));
        // FS, GS и теневой GS — нули, как после загрузчика.
        for msr in [0xc000_0100, 0xc000_0101, 0xc000_0102] {
            Msr::new(msr).write(0);
        }
        core::arch::asm!(
            "jmp {to}",
            to = in(reg) jump.trampoline,
            in("rax") jump.root,
            in("rdx") jump.stack,
            in("rcx") jump.entry,
            in("rdi") jump.info,
            options(noreturn)
        );
    }
}
