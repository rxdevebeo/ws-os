//! Адресное пространство процесса: области памяти (VMA) и страницы по обращению.
//!
//! Своя таблица 4-го уровня: нижняя половина (до `USER_END`) — память
//! программы, верхняя — общая с ядром (записи 256..511 копируются из таблицы
//! ядра; все они созданы заранее, `memory::prefill_kernel_half`).
//!
//! Память программы описывается областями (`Vma`): начало, конец, права. `mmap`
//! только добавляет область; кадр выделяется при первом обращении к странице
//! (page fault, [`AddressSpace::handle_fault`]) и обнуляется. Поэтому резерв
//! Bun в гигабайты (`MAP_NORESERVE`) ничего не стоит, пока его не трогают.
//! `munmap`, `madvise(MADV_DONTNEED)` и выход процесса возвращают кадры
//! (`memory::free_frame`), при выходе освобождаются и таблицы страниц.
//!
//! Отображения файлов: копия страницы при обращении (MAP_PRIVATE) или сами
//! кадры файла в памяти (MAP_SHARED, `Backing::Shared`). Файлы выпуска и так
//! лежат в памяти целиком: страницы кода и данных без права записи — сами
//! кадры архива ([`IMAGE_PAGE`]), одни на все процессы. Копия — когда
//! странице нужна запись (`.data`, перемещения, `mprotect`).
//!
//! Ядро пишет в память программы и читает её через отображение физической
//! памяти; ещё не выделенные страницы при этом выделяются, как при обращении.

use super::uaddr::Pages;
use crate::fs::{DataOwner, MemFile, Reader};
use crate::memory::{self, PAGE_SIZE};
use crate::memprof::{Op, Timer};
use crate::metrics;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use wsos_vmarea::tables::{BLOCK, MapError, Memory, Tables};
use wsos_vmarea::{Area, AreaError, Areas, Source};
pub use wsos_vmarea::{Prot, USER_END};
use x86_64::registers::control::{Cr3, Cr3Flags};
use x86_64::structures::paging::{PageTable, PageTableFlags, PhysFrame};
use x86_64::{PhysAddr, VirtAddr};

/// Нижняя граница для `mmap` без адреса: ниже — исполняемый файл и куча.
const MMAP_MIN: u64 = 0x0000_1000_0000;
/// Верх области `mmap` (ниже стека и зазора под него).
pub const MMAP_TOP: u64 = 0x7ff0_0000_0000;
/// Окно `MAP_32BIT`, как в Linux: второй гигабайт. Ниже — программа без PIE и
/// её растущая куча.
const LOW_MIN: u64 = 1 << 30;
pub const LOW_TOP: u64 = 1 << 31;
/// Предел областей процесса (Vec в куче ядра, ~48 байт на область). Вызов,
/// после которого их стало бы больше, — ENOMEM, как `vm.max_map_count` в Linux.
pub const MAX_VMAS: usize = 16384;
/// Столько областей процесс держит без записи на его кучу ядра за файлы под
/// ними; дальше каждое новое отображение файла в памяти записано на него
/// ([`FileCharge`]). Как первые дескрипторы: обычной программе хватает.
pub const FREE_VMAS: usize = 1024;

/// Запись на программу за объект файла, который держит отображение: после
/// `close` и `unlink` файл не числится больше ни за кем, и программа копила бы
/// такие без предела. Одна на все части разрезанного отображения.
pub type FileCharge = Option<Arc<super::budget::Charge>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmError {
    /// Нет физической памяти (ENOMEM).
    NoMemory,
    /// Адрес вне памяти программы или не отображён (EFAULT).
    Fault,
    /// Нет свободного места под область или неверные аргументы (ENOMEM/EINVAL).
    NoSpace,
    /// Права не позволяют: запись в MAP_SHARED файла, открытого только на
    /// чтение (EACCES).
    Access,
}

/// Почему обращение к странице не выполнить ([`AddressSpace::handle_fault`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Области нет или права не те — `SIGSEGV`.
    Access,
    /// За концом файла в отображении `MAP_SHARED` — `SIGBUS`.
    PastEnd,
    /// Память: предел процесса, его доля или кадры машины — `SIGKILL`, как
    /// OOM в Linux. `SIGSEGV` программа приняла бы за свою ошибку.
    NoMemory,
}

/// Флаги страницы для прав области. Для PROT_NONE страница остаётся
/// присутствующей, но без доступа из кольца 3: обращение программы — отказ,
/// а данные сохраняются до возврата прав (как в Linux).
fn prot_flags(prot: Prot) -> PageTableFlags {
    if !prot.accessible() {
        return PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE;
    }
    let mut flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    if prot.write {
        flags |= PageTableFlags::WRITABLE;
    }
    if !prot.exec {
        flags |= PageTableFlags::NO_EXECUTE;
    }
    flags
}

/// Слово программы одним чтением; `phys` кратен 4.
pub fn load_word(phys: u64) -> u32 {
    // SAFETY: кадр программы через отображение памяти ядра; слово выровнено и
    // целиком в странице, а меняют его только неделимо.
    unsafe { AtomicU32::from_ptr(memory::phys_to_virt(phys) as *mut u32) }.load(Ordering::Acquire)
}

/// Копирование памяти программы с другого ядра (`user::fast`): обход
/// таблицы `pml4` без блокировки пространства и без выделения страниц.
/// Каждая страница `[va, va + len)` должна быть уже отображена и доступна
/// программе (USER, при `write` — и WRITABLE), как при её собственном
/// обращении; иначе `false` (вызов — на CPU 0, там страница появится по
/// обращению). `f(phys, смещение, длина)` — по кускам внутри страниц.
///
/// Записи таблицы живы до конца вызова: пока поток на другом ядре, CPU 0 не
/// снимает и не ограничивает отображения процесса, не выведя его оттуда
/// (`smp::evict` в `free_pages` и `protect`), а новые записи только
/// добавляются.
pub fn present_copy(
    pml4: u64,
    va: u64,
    len: usize,
    write: bool,
    mut f: impl FnMut(u64, usize, usize),
) -> bool {
    let Some(end) = va.checked_add(len as u64) else {
        return false;
    };
    if end > USER_END {
        return false;
    }
    let mut done = 0;
    while done < len {
        let addr = va + done as u64;
        let n = ((PAGE_SIZE - (addr & (PAGE_SIZE - 1))) as usize).min(len - done);
        let Some(phys) = present_phys(pml4, addr, write) else {
            return false;
        };
        f(phys, done, n);
        done += n;
    }
    true
}

fn present_phys(pml4: u64, va: u64, write: bool) -> Option<u64> {
    const PRESENT: u64 = 1;
    const WRITABLE: u64 = 1 << 1;
    const USER: u64 = 1 << 2;
    const DIRTY: u64 = 1 << 6;
    const HUGE: u64 = 1 << 7;
    const ADDR: u64 = 0x000f_ffff_ffff_f000;
    let need = PRESENT | USER | if write { WRITABLE } else { 0 };
    let mut table = pml4 & ADDR;
    for shift in [39u32, 30, 21, 12] {
        let index = ((va >> shift) & 511) as usize;
        // SAFETY: таблица этого процесса через отображение памяти ядра;
        // запись читается целиком (выровненные 8 байт).
        let e = unsafe {
            core::ptr::read_volatile((memory::phys_to_virt(table) as *const u64).add(index))
        };
        if e & need != need {
            return None;
        }
        if shift != 12 && e & HUGE != 0 {
            // Блок программы (`huge`): своя память, отметки записи не нужны.
            return (shift == 21).then(|| (e & ADDR) + (va & (BLOCK - 1)));
        }
        if write && shift == 12 && e & FILE_PAGE.bits() != 0 && e & DIRTY == 0 {
            // Ядро пишет через своё отображение: бит Dirty за процессор.
            // SAFETY: та же запись; соседние биты атомарное «или» не меняет.
            unsafe {
                AtomicU64::from_ptr((memory::phys_to_virt(table) as *mut u64).add(index))
                    .fetch_or(DIRTY, Ordering::Relaxed);
            }
        }
        table = e & ADDR;
    }
    Some(table + (va & (PAGE_SIZE - 1)))
}

/// Перенос отображения порциями ([`AddressSpace::begin_move`]).
pub struct Move {
    pub old: Pages,
    pub new: Pages,
    what: (Prot, Option<(Backing, u64)>),
    /// Место под записи одного окна таблиц ([`AddressSpace::copy_entries`]),
    /// взятое до первой порции: возврат памяти не просит.
    entries: Entries,
}

type Entries = Vec<(u64, u64)>;

/// Страниц в окне [`AddressSpace::copy_entries`].
const WINDOW: u64 = 512;

fn entries() -> Result<Entries, VmError> {
    let mut list = Vec::new();
    match memory::try_grow(&mut list, WINDOW as usize) {
        true => Ok(list),
        false => Err(VmError::NoMemory),
    }
}

/// Источник страниц отображения файла.
#[derive(Clone)]
pub enum Backing {
    /// Данные (срез ramdisk, синтетический файл): при обращении страница
    /// заполняется копией, за концом файла — нулями. `false` — MAP_SHARED:
    /// такой файл открыт только на чтение, и `mprotect` права записи не даст.
    Data(super::files::Data, bool),
    /// Файл в памяти, MAP_PRIVATE: копия страницы при первом обращении.
    Private(Arc<MemFile>, FileCharge),
    /// Файл в памяти, MAP_SHARED: отображаются сами кадры файла, запись
    /// видна в файле и другим отображениям.
    Shared(SharedMap),
}

/// Отображение MAP_SHARED файла в памяти. Пока такие есть, усечение файла
/// не освобождает его кадры (`MemFile::truncate`).
/// `writable` — файл открыт на запись: только тогда `mprotect` может
/// добавить отображению право записи. Последнее — кто платит за дыры файла,
/// если не его владелец.
pub struct SharedMap(Arc<MemFile>, bool, Option<Reader>, FileCharge);

impl SharedMap {
    pub fn new(
        file: Arc<MemFile>,
        writable: bool,
        payer: Option<Reader>,
        charge: FileCharge,
    ) -> Self {
        file.map_added(writable);
        Self(file, writable, payer, charge)
    }

    fn frame(&self, index: u64) -> Option<u64> {
        self.0.frame_for_map(index, self.2.as_ref())
    }
}

impl Clone for SharedMap {
    fn clone(&self) -> Self {
        Self::new(self.0.clone(), self.1, self.2.clone(), self.3.clone())
    }
}

impl Backing {
    /// Тот же файл, отображённый так же.
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Backing::Data(a, x), Backing::Data(b, y)) => {
                x == y && core::ptr::eq(a.bytes(), b.bytes())
            }
            (Backing::Private(a, _), Backing::Private(b, _)) => Arc::ptr_eq(a, b),
            (Backing::Shared(a), Backing::Shared(b)) => a.1 == b.1 && Arc::ptr_eq(&a.0, &b.0),
            _ => false,
        }
    }
}

impl Source for Backing {
    /// Право записи нельзя дать MAP_SHARED файла, открытого только на чтение.
    fn may_write(&self) -> bool {
        match self {
            Backing::Data(_, writable) => *writable,
            Backing::Private(..) => true,
            Backing::Shared(map) => map.1,
        }
    }
}

impl Drop for SharedMap {
    fn drop(&mut self) {
        self.0.map_removed(self.1);
    }
}

#[cfg(feature = "vm-audit")]
#[path = "vm_audit.rs"]
mod audit;

/// Бит записи таблицы страниц, свободный для ОС: страница — кадр файла
/// (MAP_SHARED), а не свой кадр программы. Такой кадр при снятии
/// отображения не освобождается.
const FILE_PAGE: PageTableFlags = PageTableFlags::BIT_9;

/// Бит записи таблицы страниц вместе с [`FILE_PAGE`]: кадр архива выпуска.
/// Его видят другие процессы и само ядро, поэтому права записи такая
/// страница не получает никогда: `mprotect` с записью и загрузчик сначала
/// снимают её, и следующее обращение получает копию. Кадры живут, пока живы
/// процессы поколения (`swap::free_later`).
const IMAGE_PAGE: PageTableFlags = PageTableFlags::BIT_10;

/// Вместе с тронутой страницей архива отображаются её соседи в этом окне:
/// копировать их не надо, а отказов при запуске меньше.
const IMAGE_WINDOW: u64 = 16 * PAGE_SIZE;

/// Кадр архива со страницей файла со смещения `off`. Только целая страница
/// файла на границе страницы: в неполной дальше лежит чужой файл. Файлы ELF
/// сборщик выравнивает (`tools/bundle.py`).
fn image_frame(source: &Backing, off: u64) -> Option<u64> {
    let Backing::Data(super::files::Data::Static(bytes), _) = source else {
        return None;
    };
    let from = usize::try_from(off).ok()?;
    let page = bytes.get(from..from.checked_add(PAGE_SIZE as usize)?)?;
    let virt = page.as_ptr() as u64;
    if !virt.is_multiple_of(PAGE_SIZE) {
        return None;
    }
    memory::virt_to_phys(virt).filter(|p| p.is_multiple_of(PAGE_SIZE))
}

// Запись в отображённый файл. Страница MAP_SHARED сначала отображается без
// права записи; первая запись после каждой фиксации приходит отказом
// ([`AddressSpace::open_page`]): страница отмечается изменённой, счёт области
// `/data` растёт сразу, а не при фиксации, и программа ждёт своей порции
// (`volume::admit`), как при `write`. Фиксация ([`AddressSpace::harvest`])
// право снова снимает. Запись между отметкой и снимком страницы по-прежнему
// видна по биту Dirty.

/// Область памяти `[start, end)` с правами и источником страниц
/// (`wsos_vmarea::Area`).
pub type Vma = Area<Backing>;

/// Обнулённый кадр для страницы или таблицы.
fn zeroed_frame(service: bool) -> Option<u64> {
    let timer = Timer::start(Op::Frame);
    let phys = if service {
        memory::alloc_frame_service()?
    } else {
        memory::alloc_frame_user()?
    };
    timer.stop();
    // SAFETY: кадр только что выделен и доступен через отображение памяти.
    unsafe { core::ptr::write_bytes(memory::phys_to_virt(phys) as *mut u8, 0, PAGE_SIZE as usize) };
    Some(phys)
}

pub struct AddressSpace {
    pml4: PhysFrame,
    /// Служебный процесс SSH: ему — и часть резерва ядра
    /// ([`memory::alloc_frame_service`]).
    service: bool,
    /// Области, упорядочены по адресу, не пересекаются (`wsos_vmarea`).
    vmas: Areas<Backing>,
    /// Верх области `mmap` без адреса: `MMAP_TOP` минус случайный сдвиг
    /// (ASLR, [`AddressSpace::set_mmap_top`]).
    mmap_top: u64,
    /// Страницы памяти процесса (свои кадры, без отображений файлов) и их
    /// предел из манифеста (`memory_mib`; 0 — без предела).
    pages: u64,
    /// Из них таблицы страниц.
    table_pages: u64,
    page_limit: u64,
    /// Наибольшее `pages` за жизнь процесса (`ru_maxrss` в `getrusage`).
    pages_peak: u64,
    /// Отображённые страницы архива выпуска ([`IMAGE_PAGE`]): общие с другими
    /// процессами, в предел не входят.
    image_pages: u64,
    /// Сообщение об исчерпании предела уже было.
    memory_warned: bool,
    /// Отображённые файлы (ELF и `mmap` с дескриптором): по ним отчёт о
    /// падении называет модуль и смещение в нём (`bun+0x1234`).
    images: Vec<Image>,
    /// Область `/data`, в отображённый файл которой писало само ядро (`read`
    /// в такую память): порции программа ждёт после вызова.
    wrote_shared: Option<Arc<DataOwner>>,
}

/// Первые обращения к анонимным страницам: чтения и записи программ, чтения и
/// записи ядра в их вызовах.
#[cfg(feature = "mem-profile")]
pub static ANON_FAULTS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// Ответ [`AddressSpace::census`], в страницах (блоки — по 2 МиБ).
#[cfg(feature = "mem-profile")]
#[derive(Default)]
pub struct Census {
    pub areas: u64,
    pub pages: u64,
    pub tables: u64,
    pub image: u64,
    pub anon: u64,
    /// Анонимные страницы из одних нулей; из них программа не писала никогда.
    pub anon_zero: u64,
    pub anon_clean: u64,
    /// Копии страниц файлов; из них программа не писала.
    pub copies: u64,
    pub copies_clean: u64,
    /// Блоки анонимной памяти, где есть страницы; страниц в них; занятые
    /// наполовину и целиком.
    pub blocks: u64,
    pub block_pages: u64,
    pub blocks_half: u64,
    pub blocks_full: u64,
}

/// Файл, отображённый с адреса `start` до `end` от смещения `offset`.
struct Image {
    start: u64,
    end: u64,
    offset: u64,
    path: Arc<str>,
}

/// Сколько отображений файлов помнить для отчёта о падении: у Bun с
/// нативными модулями их десятки.
const MAX_IMAGES: usize = 256;

/// Столько из 512 страниц участка должно быть занято, чтобы он стал блоком:
/// больше 1/16 лишней памяти блок не возьмёт.
const DENSE: usize = 480;

/// Право, которое ядро проверяет, обращаясь к памяти программы.
#[derive(Clone, Copy)]
enum Access {
    Read,
    Write,
}

/// Может ли список областей вырасти до `bytes` (запас кучи ядра).
fn heap_allows(bytes: usize) -> bool {
    memory::heap_allows(bytes as u64)
}

fn area_err(e: AreaError) -> VmError {
    match e {
        AreaError::NoMemory => VmError::NoMemory,
        AreaError::Access => VmError::Access,
    }
}

fn page_down(a: u64) -> u64 {
    a & !(PAGE_SIZE - 1)
}

/// Таблиц страниц (по 2 МиБ памяти программы) за один обход.
const PIECE: usize = 16;
/// Памяти под одной таблицей страниц.
const TABLE_SPAN: u64 = 2 << 20;

/// Таблицы пространства через отображение физической памяти. Вся логика —
/// в `wsos_vmarea::tables`, здесь только обращение к одной записи.
struct Physical;

impl Memory for Physical {
    fn read(&self, table: u64, index: usize) -> u64 {
        // SAFETY: `table` — живая таблица пространства (контракт `Memory`),
        // `index < 512`; запись читается целиком. Биты A и D процессор может
        // поставить в это же время, остальные меняет только держатель
        // блокировки пространства.
        unsafe { (memory::phys_to_virt(table) as *const u64).add(index).read_volatile() }
    }

    fn write(&mut self, table: u64, index: usize, entry: u64) {
        // SAFETY: как в `read`; пространство заблокировано (`&mut` у
        // вызывающего), а перед сужением прав потоки выведены с других ядер.
        unsafe { (memory::phys_to_virt(table) as *mut u64).add(index).write_volatile(entry) }
    }

    fn changed(&mut self, va: u64) {
        flush(va);
    }

    fn parked(&self, block: u64) -> u64 {
        memory::parked(block)
    }

    fn park(&mut self, block: u64, table: u64) {
        if table == 0 {
            metrics::USER_HUGE_SPLITS.inc();
        }
        memory::park(block, table);
    }
}

/// [`Physical`] для обхода, который меняет много записей: отдельная страница
/// уходит из TLB своей инструкцией, а после [`Bulk::SINGLY`] таких — весь TLB
/// разом в конце. До него программа не выполняется: пространство заблокировано,
/// её потоки выведены с других ядер.
#[derive(Default)]
struct Bulk {
    edits: u32,
}

impl Bulk {
    /// Инструкция стоит как обход десятков записей, полный сброс — как
    /// десяток инструкций и промахи после него.
    const SINGLY: u32 = 33;

    fn finish(self, root: PhysFrame) {
        if self.edits > Self::SINGLY {
            let (current, flags) = Cr3::read();
            if current == root {
                // SAFETY: та же таблица; запись сбрасывает TLB.
                unsafe { Cr3::write(current, flags) };
            }
        }
    }
}

impl Memory for Bulk {
    fn read(&self, table: u64, index: usize) -> u64 {
        Physical.read(table, index)
    }

    fn write(&mut self, table: u64, index: usize, entry: u64) {
        Physical.write(table, index, entry);
    }

    fn changed(&mut self, va: u64) {
        self.edits += 1;
        if self.edits <= Self::SINGLY {
            flush(va);
        }
    }

    fn parked(&self, block: u64) -> u64 {
        Physical.parked(block)
    }

    fn park(&mut self, block: u64, table: u64) {
        Physical.park(block, table);
    }
}

/// Запись таблицы для кадра.
fn leaf(frame: u64, flags: PageTableFlags) -> u64 {
    frame | flags.bits()
}

fn flags_of(entry: u64) -> PageTableFlags {
    PageTableFlags::from_bits_truncate(entry)
}

fn frame_of(entry: u64) -> u64 {
    entry & wsos_vmarea::tables::FRAME
}

fn flush(va: u64) {
    super::speculation::tables_changed();
    x86_64::instructions::tlb::flush(VirtAddr::new(va));
}

impl AddressSpace {
    /// Пустая память программы и общая с ядром верхняя половина.
    pub fn new(service: bool) -> Result<Self, VmError> {
        let root = zeroed_frame(service).ok_or(VmError::NoMemory)?;
        let pml4 = PhysFrame::containing_address(PhysAddr::new(root));
        let (current, _) = Cr3::read();
        // SAFETY: обе таблицы — целые кадры, доступные через отображение памяти.
        unsafe {
            let src =
                &*(memory::phys_to_virt(current.start_address().as_u64()) as *const PageTable);
            let dst = &mut *(memory::phys_to_virt(pml4.start_address().as_u64()) as *mut PageTable);
            for i in 256..512 {
                dst[i] = src[i].clone();
            }
        }
        Ok(Self {
            pml4,
            service,
            vmas: Areas::new(MAX_VMAS),
            mmap_top: MMAP_TOP,
            pages: 0,
            table_pages: 0,
            pages_peak: 0,
            image_pages: 0,
            page_limit: 0,
            memory_warned: false,
            images: Vec::new(),
            wrote_shared: None,
        })
    }

    fn tables(&self) -> Tables {
        Tables::new(self.root())
    }

    pub fn vmas(&self) -> impl DoubleEndedIterator<Item = &Vma> + Clone {
        self.vmas.iter()
    }

    /// Пора ли записывать отображения файлов на процесс ([`FREE_VMAS`]).
    pub fn charges_files(&self) -> bool {
        self.vmas.len() >= FREE_VMAS
    }

    /// Областей осталось меньше, чем может понадобиться одному вызову:
    /// сколько занято.
    pub fn areas_full(&self) -> Option<usize> {
        let n = self.vmas.len();
        (n + 2 > MAX_VMAS).then_some(n)
    }

    /// Запоминает отображение файла `path` (смещение `offset` в файле —
    /// с адреса `start`) для отчёта о падении. Записи, которые новое
    /// отображение перекрыло, забываются.
    pub fn note_image(&mut self, start: u64, end: u64, offset: u64, path: &str) {
        self.images.retain(|i| i.end <= start || i.start >= end);
        if self.images.len() >= MAX_IMAGES {
            self.images.remove(0);
        }
        if heap_allows(path.len() + 64) && memory::try_grow(&mut self.images, 1) {
            self.images.push(Image {
                start,
                end,
                offset,
                path: Arc::from(path),
            });
        }
    }

    /// Файл и смещение в нём для адреса `addr`, если там отображён файл:
    /// для отчёта о падении. Анонимная область на месте снятого файла
    /// (код JIT) — `None`.
    pub fn image_at(&self, addr: u64) -> Option<(Arc<str>, u64)> {
        self.vma_at(addr)?.file.as_ref()?;
        self.images
            .iter()
            .find(|i| i.start <= addr && addr < i.end)
            .map(|i| (i.path.clone(), addr - i.start + i.offset))
    }

    /// Свободен ли диапазон: ни одна область его не задевает.
    pub fn is_free(&self, p: Pages) -> bool {
        self.vmas.is_free(p)
    }

    /// Покрыт ли диапазон областями без пропусков.
    pub fn is_covered(&self, p: Pages) -> bool {
        self.vmas.is_covered(p)
    }

    pub fn vma_at(&self, addr: u64) -> Option<&Vma> {
        self.vmas.at(addr)
    }

    /// Адрес в отображении `MAP_SHARED` файла, на странице за концом файла:
    /// Linux отвечает на обращение `SIGBUS`, а не `SIGSEGV`.
    fn past_shared_eof(&self, addr: u64) -> bool {
        self.vma_at(addr).is_some_and(|v| match &v.file {
            Some((Backing::Shared(map), off)) => {
                let page = off + ((addr & !(PAGE_SIZE - 1)) - v.start);
                page >= map.0.len().div_ceil(PAGE_SIZE) * PAGE_SIZE
            }
            _ => false,
        })
    }

    /// Добавляет область; пересекающиеся части прежних областей удаляются
    /// вместе со страницами (как MAP_FIXED).
    pub fn add_vma(&mut self, p: Pages, prot: Prot) -> Result<(), VmError> {
        self.add_vma_file(p, prot, None)
    }

    /// То же для отображения файла: `file` — данные и смещение для начала.
    pub fn add_vma_file(
        &mut self,
        p: Pages,
        prot: Prot,
        file: Option<(Backing, u64)>,
    ) -> Result<(), VmError> {
        // Страницы бывают только внутри областей: на свободном месте нечего
        // ни собирать, ни снимать. Так добавляются все сегменты нового
        // процесса — без вывода потоков с ядер и обхода таблиц на каждый.
        if self.vmas.is_free(p) {
            return self
                .vmas
                .insert(p, prot, file, &mut heap_allows)
                .map_err(area_err);
        }
        // Один запрет на всё: между сбором изменений и снятием страниц поток
        // не запишет в прежний файл мимо учёта.
        let evicted = crate::smp::evict(self.root());
        self.harvest_held(p.start(), p.end(), Some(&evicted));
        // Как в `unmap`: прежние отображения файла уходят после страниц,
        // иначе их кадры освобождаются, пока старые PTE ещё видны другим
        // потокам (аудит 2026-12-14, п. 2.5).
        let held = self.hold_shared(p)?;
        self.vmas
            .insert(p, prot, file, &mut heap_allows)
            .map_err(area_err)?;
        self.drop_pages(p, &evicted);
        drop(evicted);
        drop(held);
        Ok(())
    }

    /// Клоны отображений файлов, пересекающих `p`: держат кадры файла, пока
    /// страницы диапазона не сняты из таблиц.
    fn hold_shared(&self, p: Pages) -> Result<alloc::vec::Vec<SharedMap>, VmError> {
        let mut held: alloc::vec::Vec<SharedMap> = alloc::vec::Vec::new();
        for a in self.vmas.within(p.start(), p.end()) {
            if let Some((Backing::Shared(map), _)) = &a.file {
                if !memory::try_grow(&mut held, 1) {
                    return Err(VmError::NoMemory);
                }
                held.push(map.clone());
            }
        }
        Ok(held)
    }

    /// Свободный участок длиной `len` сверху вниз от верха области `mmap`.
    pub fn find_free(&self, len: u64) -> Option<Pages> {
        self.vmas.find_free(len, MMAP_MIN, self.mmap_top)
    }

    /// То же ниже 2 ГиБ (`MAP_32BIT`).
    pub fn find_free_low(&self, len: u64) -> Option<Pages> {
        self.vmas.find_free(len, LOW_MIN, LOW_TOP)
    }

    /// Предел страниц процесса (0 — без предела).
    /// Занятые страницы и их предел (0 — без предела).
    pub fn pages(&self) -> (u64, u64) {
        (self.pages, self.page_limit)
    }

    /// Страницы без таблиц — как в `user_pages`.
    pub fn mapped_pages(&self) -> u64 {
        self.pages - self.table_pages
    }

    /// Отображённые страницы файлов выпуска, общие с другими процессами.
    pub fn image_pages(&self) -> u64 {
        self.image_pages
    }

    fn image_dropped(&mut self, count: u64) {
        self.image_pages = self.image_pages.saturating_sub(count);
        metrics::USER_IMAGE_PAGES.sub(count);
    }

    /// Наибольшее число занятых страниц за жизнь процесса.
    pub fn pages_peak(&self) -> u64 {
        self.pages_peak
    }

    pub fn set_page_limit(&mut self, pages: u64) {
        self.page_limit = pages;
    }

    /// Предел страниц вырос; возвращает действующий.
    pub fn raise_page_limit(&mut self, pages: u64) -> u64 {
        self.page_limit = self.page_limit.max(pages);
        self.page_limit
    }

    /// Верх области `mmap` (не выше `MMAP_TOP`, выровнен по странице).
    pub fn set_mmap_top(&mut self, top: u64) {
        self.mmap_top = page_down(top.clamp(MMAP_MIN, MMAP_TOP));
    }

    /// Удаляет области в диапазоне (с разрезанием на краях) и освобождает
    /// страницы. Разрез посередине области добавляет одну: сверх `MAX_VMAS` —
    /// `NoMemory`, ничего не меняется.
    pub fn unmap(&mut self, p: Pages) -> Result<(), VmError> {
        if self.vmas.is_free(p) {
            return Ok(());
        }
        // Один запрет на весь вызов, как в `add_vma_file`.
        let evicted = crate::smp::evict(self.root());
        self.harvest_held(p.start(), p.end(), Some(&evicted));
        // Отображение файла держит его кадры: оно уходит после страниц, иначе
        // другой поток писал бы через них в уже освобождённую память.
        let held = self.hold_shared(p)?;
        if self.vmas.remove(p, &mut heap_allows).map_err(area_err)? {
            self.drop_pages(p, &evicted);
            self.free_tables(p, &evicted);
        }
        drop(evicted);
        drop(held);
        Ok(())
    }

    /// `p` как одно отображение Linux: права и источник с начала `p`. Областей
    /// может быть несколько (после роста или `mprotect` туда и обратно), но
    /// права у них одни, а у файла — ещё и объект, режим и смещения подряд.
    /// `None` — это разные отображения или в `p` есть пропуск.
    pub fn mapping(&self, p: Pages) -> Option<(Prot, Option<(Backing, u64)>)> {
        if !self.is_covered(p) {
            return None;
        }
        let first = self.vma_at(p.start())?;
        let from = |at: u64| first.file.as_ref().map(|(b, off)| (b, off + (at - first.start)));
        let whole = self.vmas.within(p.start(), p.end()).all(|a| {
            a.prot == first.prot
                && match (&a.file, from(a.start.max(first.start))) {
                    (None, None) => true,
                    (Some((b, off)), Some((source, want))) => b.same(source) && *off == want,
                    _ => false,
                }
        });
        whole.then(|| (first.prot, from(p.start()).map(|(b, off)| (b.clone(), off))))
    }

    /// Снимает страницы файла `file` с номера `from` в его отображениях
    /// MAP_SHARED не ниже адреса `at`: файл стал короче. Ответ — с какого
    /// адреса продолжать: отображений и таблиц под ними программа заводит
    /// сколько хочет, и за раз проходится не больше [`PIECE`] таблиц. Без
    /// кучи: отказать усечению нельзя.
    pub fn revoke(&mut self, file: &MemFile, from: u64, at: u64) -> Option<u64> {
        let mut evicted = None;
        let mut left = PIECE;
        let mut next = None;
        let from = from * PAGE_SIZE;
        for a in self.vmas.within(at, USER_END) {
            let Some((Backing::Shared(m), off)) = &a.file else {
                continue;
            };
            let start = (a.start + from.saturating_sub(*off)).max(at);
            let end = a.end;
            if !core::ptr::eq(Arc::as_ptr(&m.0), file) || start >= end {
                continue;
            }
            if left == 0 {
                next = Some(start);
                break;
            }
            // Потоки процесса на других ядрах помнят записи в TLB.
            if evicted.is_none() {
                evicted = Some(crate::smp::evict(self.root()));
            }
            let reached = self.tables().reach(&Physical, start, end, left);
            self.walk(start, reached, |_, _| 0);
            if reached < end {
                next = Some(reached);
                break;
            }
            // Таблиц под участком не больше, чем в нём по 2 МиБ.
            left = left.saturating_sub((end - start).div_ceil(TABLE_SPAN) as usize);
        }
        drop(evicted);
        next
    }

    /// Доступны ли программе на запись `len` байт с `va`: страницы
    /// выделяются, содержимое не меняется.
    pub fn check_write(&mut self, va: u64, len: usize) -> Result<(), VmError> {
        self.copy(va, len, Some(Access::Write), |_, _, _| {})
    }

    /// Все страницы `len` байт с `va` уже есть и открыты программе на запись:
    /// [`Self::write`] в них не откажет. Ничего не выделяет; `false` — не
    /// отказ, а «неизвестно».
    pub fn ready(&self, va: u64, len: usize) -> bool {
        let need = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
        let Some(end) = va.checked_add(len as u64).filter(|&end| end <= USER_END) else {
            return false;
        };
        let mut page = if len == 0 { end } else { page_down(va) };
        while page < end {
            let entry = self.tables().entry(&Physical, page);
            if !entry.is_some_and(|e| flags_of(e).contains(need)) {
                return false;
            }
            page += PAGE_SIZE;
        }
        true
    }

    /// Отображение `old` вместо прежнего места — на свободном, длиной `len`
    /// (`mremap` с MREMAP_MAYMOVE); возвращает новое начало. Свои страницы
    /// переезжают без копирования, страницы файла (MAP_SHARED) отобразятся
    /// заново по обращению. При отказе ничего не меняется.
    pub fn move_to_free(&mut self, old: Pages, len: u64) -> Result<u64, VmError> {
        let (prot, file) = self.mapping(old).ok_or(VmError::Fault)?;
        let new = self.find_free(len).ok_or(VmError::NoSpace)?;
        let mut entries = entries()?;
        let evicted = crate::smp::evict(self.root());
        self.harvest_held(old.start(), old.end(), Some(&evicted));
        let held = self.hold_shared(old)?;
        self.vmas
            .insert(new, prot, file, &mut heap_allows)
            .map_err(area_err)?;
        // Страницы сначала видны по обоим адресам: потоки программы выведены
        // с ядер, а при отказе достаточно снять новые записи.
        let moved = self.copy_entries(old, new.start(), &mut entries).and_then(|()| {
            self.vmas
                .remove(old, &mut heap_allows)
                .map(|_| ())
                .map_err(area_err)
        });
        let stale = if moved.is_ok() { old } else { new };
        let mut shared = 0;
        self.walk(stale.start(), stale.end(), |_, entry| {
            shared += u64::from(flags_of(entry).contains(IMAGE_PAGE));
            0
        });
        if moved.is_err() {
            // Целая область без разреза: места для неё хватило при вставке.
            let _ = self.vmas.remove(new, &mut heap_allows);
        }
        self.image_dropped(shared);
        self.free_tables(stale, &evicted);
        drop(evicted);
        drop(held);
        moved.map(|()| new.start())
    }

    /// Начало переноса порциями ([`Self::move_piece`]): место длиной `len`
    /// под отображение `old` занято, страницы ещё на прежнем.
    pub fn begin_move(&mut self, old: Pages, len: u64) -> Result<Move, VmError> {
        let what = self.mapping(old).ok_or(VmError::Fault)?;
        let new = self.find_free(len).ok_or(VmError::NoSpace)?;
        let entries = entries()?;
        self.vmas
            .insert(new, what.0, what.1.clone(), &mut heap_allows)
            .map_err(area_err)?;
        Ok(Move {
            old,
            new,
            what,
            entries,
        })
    }

    /// Переносит свои страницы порции `p` прежнего места на новое, а с `back`
    /// — обратно. Кадр всё время записан в одном месте: между порциями другие
    /// потоки программы работают и могут снять любое из двух отображений.
    /// Сняли или заменили — `Fault`, и страницы остаются где были. Прежнему месту
    /// за это время могли сменить права: страницы возвращаются и туда, с ними.
    pub fn move_piece(&mut self, m: &mut Move, p: Pages, back: bool) -> Result<(), VmError> {
        let shift = p.start() - m.old.start();
        let there = Pages::new(m.new.start() + shift, p.len()).ok_or(VmError::Fault)?;
        let home = self.part(p, m, shift).filter(|prot| back || *prot == m.what.0);
        let (Some(prot), true) = (home, self.is_part(there, m, shift)) else {
            return Err(VmError::Fault);
        };
        let (from, to) = if back { (there, p) } else { (p, there) };
        let evicted = crate::smp::evict(self.root());
        self.harvest_held(from.start(), from.end(), Some(&evicted));
        // Туда могли обратиться раньше времени: там только пустые страницы.
        self.drop_pages(to, &evicted);
        let moved = self.copy_entries(from, to.start(), &mut m.entries);
        let stale = if moved.is_ok() { from } else { to };
        let mut shared = 0;
        self.walk(stale.start(), stale.end(), |_, entry| {
            shared += u64::from(flags_of(entry).contains(IMAGE_PAGE));
            0
        });
        self.image_dropped(shared);
        // Пока потоков программы нет на ядрах: с прежними правами они успели бы
        // писать туда, где запись уже запрещена.
        if moved.is_ok() && prot != m.what.0 {
            self.relabel(p, prot, &evicted);
        }
        // Опустевшие таблицы прежнего места остаются до его снятия: возврат
        // обходится без новых и отказать не может.
        drop(evicted);
        moved
    }

    /// Снимает порцию `p` опустевшего места: прежнего, а с `back` — нового.
    /// Занятое другим потоком не трогает. Кадры файла держит сам `m`.
    pub fn end_move(&mut self, m: &Move, p: Pages, back: bool) -> Result<(), VmError> {
        let shift = p.start() - if back { m.new.start() } else { m.old.start() };
        if !self.is_part(p, m, shift) {
            return Ok(());
        }
        let evicted = crate::smp::evict(self.root());
        self.harvest_held(p.start(), p.end(), Some(&evicted));
        if self.vmas.remove(p, &mut heap_allows).map_err(area_err)? {
            self.drop_pages(p, &evicted);
            self.free_tables(p, &evicted);
        }
        Ok(())
    }

    /// `p` — всё ещё часть переносимого отображения со сдвигом `shift`.
    fn is_part(&self, p: Pages, m: &Move, shift: u64) -> bool {
        self.part(p, m, shift) == Some(m.what.0)
    }

    /// Права `p`, если это часть переносимого отображения, хотя бы и с другими
    /// правами.
    fn part(&self, p: Pages, m: &Move, shift: u64) -> Option<Prot> {
        let (prot, file) = self.mapping(p)?;
        let same = match (&file, &m.what.1) {
            (None, None) => true,
            (Some((a, at)), Some((b, from))) => a.same(b) && *at == from + shift,
            _ => false,
        };
        same.then_some(prot)
    }

    /// Повторяет записи таблицы для своих страниц `old` с адреса `to`.
    /// `pages` — место на [`WINDOW`] записей.
    fn copy_entries(&mut self, old: Pages, to: u64, pages: &mut Entries) -> Result<(), VmError> {
        pages.clear();
        let mut at = old.start();
        while at < old.end() {
            let end = (at + WINDOW * PAGE_SIZE).min(old.end());
            self.walk(at, end, |va, entry| {
                if !flags_of(entry).contains(FILE_PAGE) {
                    pages.push((va, entry));
                }
                entry
            });
            for (va, entry) in pages.drain(..) {
                // Кадр — этого пространства; прежняя запись снимается до
                // возврата потоков программы на ядра.
                self.map(to + (va - old.start()), entry, 0)?;
            }
            at = end;
        }
        Ok(())
    }

    /// Меняет права областей в диапазоне (с разрезанием) и уже отображённых страниц.
    /// Если часть диапазона не покрыта областями — меняет до первого
    /// пропуска и отвечает `Fault` (ENOMEM в Linux);
    /// запись в MAP_SHARED файла, открытого только на чтение, — `Access`.
    pub fn protect(&mut self, p: Pages, prot: Prot) -> Result<(), VmError> {
        let whole = self
            .vmas
            .protect(p, prot, &mut heap_allows)
            .map_err(area_err)?;
        let Some(p) = self.vmas.covered(p) else {
            return Err(VmError::Fault);
        };
        let evicted = crate::smp::evict(self.root());
        self.relabel(p, prot, &evicted);
        if whole { Ok(()) } else { Err(VmError::Fault) }
    }

    /// Права уже отображённых страниц `p`.
    fn relabel(&mut self, p: Pages, prot: Prot, _evicted: &crate::smp::Evicted) {
        let mut shared = 0;
        self.walk(p.start(), p.end(), |_, entry| {
            let old = flags_of(entry);
            if prot.write && old.contains(IMAGE_PAGE) {
                // Писать будут в копию: её даст следующее обращение.
                shared += 1;
                return 0;
            }
            let kept = FILE_PAGE | IMAGE_PAGE | PageTableFlags::DIRTY;
            let mut flags = prot_flags(prot) | (old & kept);
            // Неотмеченной странице файла право записи даёт только отказ.
            if old.contains(FILE_PAGE) && !old.contains(PageTableFlags::WRITABLE) {
                flags -= PageTableFlags::WRITABLE;
            }
            leaf(frame_of(entry), flags)
        });
        self.image_dropped(shared);
    }

    /// Есть ли в `p` отображение файла, в который пишут программы (`/data`,
    /// `/tmp`, `writable`): файлы выпуска — срезы образа.
    pub fn maps_written_file(&self, p: Pages) -> bool {
        self.vmas
            .within(p.start(), p.end())
            .any(|a| matches!(a.file, Some((Backing::Private(..) | Backing::Shared(_), _))))
    }

    /// Есть ли в `p` отображение самого файла, который переживёт программу.
    pub fn maps_lasting_file(&self, p: Pages) -> bool {
        self.vmas.within(p.start(), p.end()).any(
            |a| matches!(&a.file, Some((Backing::Shared(m), _)) if m.1 && !m.0.temporary()),
        )
    }

    /// Обход отображённых страниц ([`Tables::walk`]): ответ `f` — новая запись.
    /// TLB этого ядра прежних записей к возврату уже не помнит.
    fn walk(&self, start: u64, end: u64, f: impl FnMut(u64, u64) -> u64) {
        let mut m = Bulk::default();
        self.tables().walk(&mut m, start, end, f);
        m.finish(self.pml4);
    }

    /// Начало `p`, которое можно обойти за раз, и остаток. Обход идёт с
    /// закрытыми прерываниями, а размер диапазона выбирает программа: вызов
    /// берёт порцию, отпускает пространство и уступает процессор.
    pub fn piece(&self, p: Pages) -> (Pages, Option<Pages>) {
        let to = self.tables().reach(&Physical, p.start(), p.end(), PIECE);
        match (Pages::between(p.start(), to), Pages::between(to, p.end())) {
            (Some(now), rest) => (now, rest),
            (None, _) => (p, None),
        }
    }

    /// Следующее не раньше `at` место, куда программа могла писать мимо ядра
    /// (отображение файла MAP_SHARED), — порция для [`Self::harvest`].
    pub fn next_shared(&self, at: u64) -> Option<Pages> {
        let a = self
            .vmas
            .within(at, USER_END)
            .find(|a| matches!(&a.file, Some((b, _)) if b.may_write()))?;
        Some(self.piece(Pages::between(a.start.max(at), a.end)?).0)
    }

    /// Отображает страницу: `entry` — кадр и флаги. `extra` — сколько кадров
    /// вызывающий уже взял сверх учтённых; таблицы входят в предел памяти и в долю.
    fn map(&mut self, va: u64, entry: u64, extra: u64) -> Result<(), VmError> {
        let mut left = match self.page_limit {
            0 => u64::MAX,
            limit => limit.saturating_sub(self.pages + extra),
        };
        let mut taken = 0;
        let mut unfair = false;
        let service = self.service;
        let mapped = self.tables().map(&mut Physical, va, entry, || {
            if left == 0 {
                return None;
            }
            // Страница общего файла доли не занимает, а таблицы под неё — да.
            if self.over_share() {
                unfair = true;
                return None;
            }
            let frame = zeroed_frame(service)?;
            left -= 1;
            taken += 1;
            Some(frame)
        });
        // Таблицы, взятые и при неудаче, остаются в дереве до выхода процесса.
        self.pages += taken;
        self.table_pages += taken;
        self.pages_peak = self.pages_peak.max(self.pages);
        match mapped {
            // TLB сбрасывать незачем: записи здесь не было, а об отсутствии
            // процессор не помнит. Сброс стоил бы программе всех её записей на
            // каждом отказе страницы, и на других ядрах тоже.
            Ok(()) => Ok(()),
            Err(MapError::NoMemory) => {
                if unfair {
                    crate::metrics::USER_MEMORY_UNFAIR.inc();
                } else if left == 0 {
                    crate::metrics::USER_MEMORY_DENIED.inc();
                }
                Err(VmError::NoMemory)
            }
            Err(MapError::Occupied) => Err(VmError::Fault),
        }
    }

    /// Освобождает отображённые страницы диапазона (области остаются,
    /// следующее обращение получит обнулённую страницу — MADV_DONTNEED).
    pub fn free_pages(&mut self, p: Pages) {
        let evicted = crate::smp::evict(self.root());
        self.harvest_held(p.start(), p.end(), Some(&evicted));
        self.drop_pages(p, &evicted);
    }

    /// [`Self::free_pages`] вместе с таблицами: процесс завершился, и `Drop`
    /// обходит остаток, не уступая процессор.
    pub fn vacate(&mut self, p: Pages) {
        let evicted = crate::smp::evict(self.root());
        self.harvest_held(p.start(), p.end(), Some(&evicted));
        self.drop_pages(p, &evicted);
        self.free_tables(p, &evicted);
    }

    /// `MADV_FREE`: Linux вправе забрать такие страницы в любой момент, здесь —
    /// сразу. Только анонимная память: на отображении файла — отказ, память до
    /// него уже отдана.
    pub fn free_anonymous(&mut self, p: Pages) -> Result<(), VmError> {
        let file = self
            .vmas
            .within(p.start(), p.end())
            .find(|a| a.file.is_some())
            .map(|a| a.start.max(p.start()));
        let end = file.unwrap_or(p.end());
        if let Some(before) = Pages::new(p.start(), end - p.start()) {
            self.free_pages(before);
        }
        file.map_or(Ok(()), |_| Err(VmError::NoSpace))
    }

    /// Снимает страницы диапазона. Изменения файлов уже собраны
    /// ([`Self::harvest`]) под тем же запретом.
    fn drop_pages(&mut self, p: Pages, _evicted: &crate::smp::Evicted) {
        let mut freed = memory::FrameBatch::new();
        let mut count = 0;
        let mut shared = 0;
        self.walk(p.start(), p.end(), |_, entry| {
            let flags = flags_of(entry);
            shared += u64::from(flags.contains(IMAGE_PAGE));
            if !flags.contains(FILE_PAGE) {
                freed.free(frame_of(entry));
                count += 1;
            }
            0
        });
        // Кадры — обратно, когда записей на них уже нет.
        drop(freed);
        metrics::USER_PAGES.sub(count);
        self.pages = self.pages.saturating_sub(count);
        self.image_dropped(shared);
    }

    /// Возвращает кадры таблиц страниц, опустевших в диапазоне: иначе
    /// программа, которая отображает память каждый раз на новом месте, до
    /// выхода копит таблицы и упирается в `memory_mib`. Потоков программы на
    /// других ядрах в это время нет (`smp::evict`), а при возврате они
    /// загружают CR3 заново; здесь его перезагрузка сбрасывает и кеш верхних
    /// уровней таблиц.
    ///
    /// Запрет на потоки передаёт вызывающий: вложенный снял бы внешний раньше
    /// времени, а проверка `RunQueue::hold` останавливает на нём ядро.
    fn free_tables(&mut self, p: Pages, _evicted: &crate::smp::Evicted) {
        let mut freed = memory::FrameBatch::new();
        let count = self.tables().prune(&mut Physical, p, |frame| freed.free(frame));
        if count > 0 {
            super::speculation::tables_changed();
            let (current, flags) = Cr3::read();
            if current == self.pml4 {
                // SAFETY: та же таблица; запись сбрасывает TLB и кеш таблиц.
                unsafe { Cr3::write(current, flags) };
            }
        }
        // Кадры — обратно только после сброса.
        drop(freed);
        self.pages = self.pages.saturating_sub(count);
        self.table_pages = self.table_pages.saturating_sub(count);
    }

    /// Страница `addr` отображена в таблице. Адрес — любой: в QEMU без KVM
    /// #PF приходит и с неканоническим (тест hostile-rsp).
    pub fn is_mapped(&self, addr: u64) -> bool {
        self.tables().entry(&Physical, addr).is_some()
    }

    /// Память машины кончается, а процесс занял больше своей доли: отказ
    /// сначала ему, а не соседу, который до своей не дошёл.
    fn over_share(&self) -> bool {
        self.page_limit != 0
            && self.pages >= crate::apps::fair_pages(self.page_limit)
            && memory::is_tight()
    }

    /// Странице по обращению, возможно, откажут (предел или доля): решает
    /// CPU 0, иначе отказ был бы посчитан и здесь, и там.
    pub fn may_refuse(&self) -> bool {
        // Сама страница и до трёх таблиц.
        const FAULT_FRAMES: u64 = 4;
        self.page_limit != 0 && self.pages + FAULT_FRAMES > self.page_limit || self.over_share()
    }

    /// Выделяет страницу по обращению. `write`/`exec` — тип обращения.
    pub fn handle_fault(&mut self, addr: u64, write: bool, exec: bool) -> Result<(), Refused> {
        let vma = self.vma_at(addr).cloned().ok_or(Refused::Access)?;
        let allowed = if exec {
            vma.prot.exec
        } else if write {
            vma.prot.write
        } else {
            vma.prot.read || vma.prot.write || vma.prot.exec
        };
        if !allowed {
            return Err(Refused::Access);
        }
        let page = page_down(addr);
        if self.is_mapped(addr) {
            // Страница уже есть и права позволяют: первая запись в страницу
            // файла после фиксации, гонка или устаревшая запись TLB.
            // Повторить обращение.
            if write {
                self.open_page(addr, false);
            }
            flush(addr);
            return Ok(());
        }
        #[cfg(feature = "mem-profile")]
        if vma.file.is_none() {
            ANON_FAULTS[usize::from(write)].fetch_add(1, Ordering::Relaxed);
        }
        let timer = Timer::start(Op::Fault);
        let failed = |s: &mut Self| s.populate(page, vma.prot, false).is_err();
        if (0..memory::FAULT_TRIES).all(|_| failed(self)) {
            // Область есть, права верны: остаются конец файла и память.
            return Err(if self.past_shared_eof(addr) {
                Refused::PastEnd
            } else {
                Refused::NoMemory
            });
        }
        if !vma.prot.write {
            self.map_around(&vma, page);
        }
        if write {
            self.open_page(addr, false);
        }
        timer.stop();
        Ok(())
    }

    /// Отображённый файл и номер страницы по адресу `va`, если область пишет
    /// в сам файл (MAP_SHARED с правом записи).
    fn shared_page(&self, va: u64) -> Option<(Arc<MemFile>, u64)> {
        let a = self.vma_at(va)?;
        match &a.file {
            Some((Backing::Shared(m), off)) if m.1 && a.prot.write => {
                Some((m.0.clone(), (off + (page_down(va) - a.start)) / PAGE_SIZE))
            }
            _ => None,
        }
    }

    /// Запись в отображённую страницу файла: отметить её изменённой и дать
    /// право записи. `kernel` — пишет ядро: бит Dirty ставится сразу, процессор
    /// его не поставит. Остальные страницы не меняет.
    fn open_page(&mut self, va: u64, kernel: bool) {
        let Some((file, index)) = self.shared_page(va) else {
            return;
        };
        let mut want = PageTableFlags::WRITABLE;
        if kernel {
            want |= PageTableFlags::DIRTY;
        }
        let mut opened = false;
        self.walk(page_down(va), page_down(va) + PAGE_SIZE, |_, entry| {
            let flags = flags_of(entry);
            if flags.contains(FILE_PAGE) && !flags.contains(want) {
                opened = !flags.contains(PageTableFlags::WRITABLE);
                return entry | want.bits();
            }
            entry
        });
        if opened {
            file.mark_pages(&[index]);
            metrics::USER_SHARED_WRITES.inc();
            if kernel {
                self.wrote_shared = file.data_owner();
            }
        }
    }

    /// Чьей порции ждать перед записью программы в `va`: страница файла
    /// `/data`, ещё не отмеченная после последней фиксации.
    pub fn write_owner(&self, va: u64) -> Option<Arc<DataOwner>> {
        let (file, _) = self.shared_page(va)?;
        let entry = self.tables().entry(&Physical, va);
        let open = entry.is_some_and(|e| flags_of(e).contains(PageTableFlags::WRITABLE));
        if open { None } else { file.data_owner() }
    }

    /// Область, в чей отображённый файл писал последний вызов.
    pub fn take_wrote_shared(&mut self) -> Option<Arc<DataOwner>> {
        self.wrote_shared.take()
    }

    /// Соседи страницы архива `va` — в той же таблице 1-го уровня, которая уже
    /// есть. Занятые записи не трогает; памяти не берёт.
    fn map_around(&mut self, vma: &Vma, va: u64) {
        let Some((source, offset)) = &vma.file else {
            return;
        };
        if image_frame(source, offset + (va - vma.start)).is_none() {
            return;
        }
        let window = va & !(IMAGE_WINDOW - 1);
        let (start, end) = (window.max(vma.start), (window + IMAGE_WINDOW).min(vma.end));
        let flags = prot_flags(vma.prot) | FILE_PAGE | IMAGE_PAGE;
        let mapped = self.tables().fill(&mut Physical, start, end, |page| {
            image_frame(source, offset + (page - vma.start)).map(|phys| leaf(phys, flags))
        });
        self.image_pages += mapped;
        metrics::USER_IMAGE_PAGES.add(mapped);
    }

    /// Отображает страницу области с правами `prot`. `own` — нужен свой кадр,
    /// даже если права записи нет (пишет загрузчик).
    fn populate(&mut self, va: u64, prot: Prot, own: bool) -> Result<(), VmError> {
        let source = self
            .vma_at(va)
            .and_then(|v| v.file.clone().map(|(b, off)| (b, off + (va - v.start))));
        let shared = match &source {
            Some((from, off)) if !own && !prot.write => image_frame(from, *off),
            _ => None,
        };
        let (frame, flags, own) = match &source {
            // Файл выпуска: кадр архива, общий для всех процессов.
            _ if let Some(phys) = shared => (
                phys,
                prot_flags(prot) | FILE_PAGE | IMAGE_PAGE,
                false,
            ),
            // MAP_SHARED: кадр самого файла; за концом файла — отказ.
            Some((Backing::Shared(map), off)) => {
                let phys = map.frame(off / PAGE_SIZE).ok_or(VmError::Fault)?;
                (
                    phys,
                    (prot_flags(prot) - PageTableFlags::WRITABLE) | FILE_PAGE,
                    false,
                )
            }
            _ => {
                if self.page_limit != 0 && self.pages >= self.page_limit {
                    if !self.memory_warned {
                        log!(
                            "user",
                            "memory budget of {} MiB is used up",
                            self.page_limit / 256
                        );
                        self.memory_warned = true;
                    }
                    crate::metrics::USER_MEMORY_DENIED.inc();
                    return Err(VmError::NoMemory);
                }
                if self.over_share() {
                    if !self.memory_warned {
                        log!(
                            "user",
                            "machine memory is low: {} MiB used is over the fair share of {} MiB",
                            self.pages / 256,
                            crate::apps::fair_pages(self.page_limit) / 256
                        );
                        self.memory_warned = true;
                    }
                    crate::metrics::USER_MEMORY_UNFAIR.inc();
                    return Err(VmError::NoMemory);
                }
                let frame = zeroed_frame(self.service).ok_or(VmError::NoMemory)?;
                // SAFETY: кадр новый (уже обнулён), доступен через отображение памяти.
                let dst = unsafe {
                    core::slice::from_raw_parts_mut(
                        memory::phys_to_virt(frame) as *mut u8,
                        PAGE_SIZE as usize,
                    )
                };
                match &source {
                    Some((Backing::Data(data, _), off)) => {
                        let bytes = data.bytes();
                        let from = *off as usize;
                        if from < bytes.len() {
                            let n = (bytes.len() - from).min(PAGE_SIZE as usize);
                            dst[..n].copy_from_slice(&bytes[from..from + n]);
                        }
                    }
                    Some((Backing::Private(file, _), off)) => file.copy_page(off / PAGE_SIZE, dst),
                    _ => {}
                }
                (frame, prot_flags(prot), true)
            }
        };
        if let Err(e) = self.map(va, leaf(frame, flags), u64::from(own)) {
            if own {
                memory::free_frame(frame);
            }
            return Err(e);
        }
        if own {
            metrics::USER_PAGES.inc();
            self.pages += 1;
            self.pages_peak = self.pages_peak.max(self.pages);
        } else if shared.is_some() {
            self.image_pages += 1;
            metrics::USER_IMAGE_PAGES.add(1);
        }
        metrics::USER_PAGE_FAULTS.inc();
        Ok(())
    }

    /// Добавляет область и сразу выделяет её страницы (загрузка ELF, стек).
    pub fn map_populated(&mut self, p: Pages, prot: Prot) -> Result<(), VmError> {
        self.add_vma(p, prot)?;
        self.populate_all(p, prot)
    }

    /// Выделяет все страницы `p` — части одной только что добавленной области.
    pub fn populate_all(&mut self, p: Pages, prot: Prot) -> Result<(), VmError> {
        let mut addr = p.start();
        while addr < p.end() {
            self.populate(addr, prot, false)?;
            addr += PAGE_SIZE;
        }
        Ok(())
    }

    /// Физический адрес байта `va`; ещё не выделенная страница внутри области
    /// выделяется (ядро обращается к памяти программы так же, как она сама).
    /// `need` — какое право области нужно: `None` — никакого (загрузчик).
    fn phys(&mut self, va: u64, need: Option<Access>) -> Result<u64, VmError> {
        if va >= USER_END {
            return Err(VmError::Fault);
        }
        let prot = self.vma_at(va).ok_or(VmError::Fault)?.prot;
        let allowed = match need {
            None => true,
            Some(Access::Read) => prot.accessible(),
            Some(Access::Write) => prot.write,
        };
        if !allowed {
            return Err(VmError::Fault);
        }
        let write = !matches!(need, Some(Access::Read));
        // Загрузчик пишет и в страницы без права записи.
        if need.is_none() {
            self.drop_image_page(va);
        }
        if let Some(entry) = self.tables().entry(&Physical, va) {
            if write && flags_of(entry).contains(FILE_PAGE) {
                self.open_page(va, true);
            }
            return Ok(frame_of(entry) + (va & (PAGE_SIZE - 1)));
        }
        #[cfg(feature = "mem-profile")]
        if self.vma_at(va).is_some_and(|v| v.file.is_none()) {
            ANON_FAULTS[2 + usize::from(write)].fetch_add(1, Ordering::Relaxed);
        }
        self.populate(page_down(va), prot, need.is_none())?;
        if write {
            self.open_page(va, true);
        }
        let entry = self.tables().entry(&Physical, va).ok_or(VmError::Fault)?;
        Ok(frame_of(entry) + (va & (PAGE_SIZE - 1)))
    }

    /// Перед записью ядра в `va`: страница архива снимается, вместо неё будет
    /// копия. Писать в сам архив нельзя никому.
    fn drop_image_page(&mut self, va: u64) {
        let page = page_down(va);
        let entry = self.tables().entry(&Physical, page);
        if entry.is_some_and(|e| flags_of(e).contains(IMAGE_PAGE)) {
            // Со снятием потоков с других ядер.
            if let Some(p) = Pages::between(page, page + PAGE_SIZE) {
                self.free_pages(p);
            }
        }
    }

    /// Копирует `data` в память программы от её имени: страницы должны быть
    /// доступны программе на запись (EFAULT иначе, как в Linux: `read` в
    /// страницу кода не обходит W^X).
    pub fn write(&mut self, va: u64, data: &[u8]) -> Result<(), VmError> {
        self.write_as(va, data, Some(Access::Write))
    }

    /// Запись загрузчика (сегменты ELF, перемещения, начальный стек): права
    /// областей не проверяются, страница должна лишь входить в область.
    pub fn write_init(&mut self, va: u64, data: &[u8]) -> Result<(), VmError> {
        self.write_as(va, data, None)
    }

    fn write_as(&mut self, va: u64, data: &[u8], need: Option<Access>) -> Result<(), VmError> {
        self.copy(va, data.len(), need, |phys, off, n| {
            // SAFETY: кадр программы доступен через отображение памяти.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data[off..].as_ptr(),
                    memory::phys_to_virt(phys) as *mut u8,
                    n,
                )
            }
        })
    }

    /// Читает из памяти программы в `out` (EFAULT вне областей).
    pub fn read(&mut self, va: u64, out: &mut [u8]) -> Result<(), VmError> {
        let len = out.len();
        self.copy(va, len, Some(Access::Read), |phys, off, n| {
            // SAFETY: см. write.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    memory::phys_to_virt(phys) as *const u8,
                    out[off..].as_mut_ptr(),
                    n,
                )
            }
        })
    }

    /// Слово программы, которое меняют её потоки на других ядрах. [`Self::read`]
    /// копирует по байту и мог застать половину прежнего значения и половину
    /// нового.
    pub fn read_word(&mut self, va: u64) -> Result<u32, VmError> {
        if !va.is_multiple_of(4) {
            return Err(VmError::Fault);
        }
        let mut value = 0;
        self.copy(va, 4, Some(Access::Read), |phys, _, _| value = load_word(phys))?;
        Ok(value)
    }

    /// Пишет слово, которое ждут потоки программы на других ядрах, целиком.
    pub fn write_word(&mut self, va: u64, value: u32) -> Result<(), VmError> {
        if !va.is_multiple_of(4) {
            return self.write(va, &value.to_le_bytes());
        }
        self.copy(va, 4, Some(Access::Write), |phys, _, _| {
            // SAFETY: см. write; адрес кратен 4, и слово целиком в странице.
            unsafe { AtomicU32::from_ptr(memory::phys_to_virt(phys) as *mut u32) }
                .store(value, Ordering::Release);
        })
    }

    /// Меняет слово программы `old` на `new` неделимо для её потоков на
    /// других ядрах; `false` — там уже другое значение.
    pub fn swap_word(&mut self, va: u64, old: u32, new: u32) -> Result<bool, VmError> {
        if !va.is_multiple_of(4) {
            return Err(VmError::Fault);
        }
        let mut swapped = false;
        self.copy(va, 4, Some(Access::Write), |phys, _, _| {
            // SAFETY: см. write; адрес кратен 4, и слово целиком в странице.
            let word = unsafe { AtomicU32::from_ptr(memory::phys_to_virt(phys) as *mut u32) };
            swapped = word
                .compare_exchange(old, new, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok();
        })?;
        Ok(swapped)
    }

    fn copy(
        &mut self,
        va: u64,
        len: usize,
        need: Option<Access>,
        mut f: impl FnMut(u64, usize, usize),
    ) -> Result<(), VmError> {
        let end = va.checked_add(len as u64).ok_or(VmError::Fault)?;
        if end > USER_END {
            return Err(VmError::Fault);
        }
        let mut done = 0;
        while done < len {
            let addr = va + done as u64;
            let in_page = (PAGE_SIZE - (addr & (PAGE_SIZE - 1))) as usize;
            let n = in_page.min(len - done);
            let phys = self.phys(addr, need)?;
            f(phys, done, n);
            done += n;
        }
        Ok(())
    }

    /// Физический адрес таблицы 4-го уровня (CR3 потоков процесса).
    /// Страницы файлов MAP_SHARED в `[start, end)`, изменённые через
    /// отображение (бит Dirty записи таблицы, его ставит процессор), —
    /// отметить в файле, сбросить бит и снять право записи (FAILURES Х6: раньше файл с
    /// отображением целиком переписывался каждой фиксацией тома). Перед
    /// сбросом потоки процесса выводятся с других ядер: их TLB помнит бит и
    /// не поставил бы его снова.
    ///
    /// Без кучи: зовётся из `munmap`, выхода процесса и фиксации тома, где
    /// отказать нельзя, а областей и грязных страниц — сколько выбрала
    /// программа. Номера страниц уходят в файл порциями.
    pub fn harvest(&mut self, start: u64, end: u64) {
        self.harvest_held(start, end, None);
    }

    /// `held` — запрет на потоки процесса, если вызывающий его уже держит:
    /// вложенного быть не может (`RunQueue::hold`).
    fn harvest_held(&mut self, start: u64, end: u64, held: Option<&crate::smp::Evicted>) {
        const BATCH: usize = 64;
        let mut evicted = None;
        for a in self.vmas.within(start, end) {
            // Без права записи у файла запись таблицы не получает бит
            // записи (`may_write`), и процессор не ставит Dirty: так
            // отображены код процесса HTTP и vDSO.
            let Some((Backing::Shared(m), off)) = a.file.as_ref().filter(|(b, _)| b.may_write()) else {
                continue;
            };
            let s = a.start.max(start);
            let e = a.end.min(end);
            let (file, off) = (m.0.clone(), off + (s - a.start));
            if held.is_none() && evicted.is_none() {
                evicted = Some(crate::smp::evict(self.root()));
            }
            let mut batch = [0u64; BATCH];
            let mut n = 0;
            self.walk(s, e, |va, entry| {
                let flags = flags_of(entry);
                let open = PageTableFlags::DIRTY | PageTableFlags::WRITABLE;
                if !flags.contains(FILE_PAGE) || !flags.intersects(open) {
                    return entry;
                }
                if flags.contains(PageTableFlags::DIRTY) {
                    batch[n] = (off + (va - s)) / PAGE_SIZE;
                    n += 1;
                    if n == BATCH {
                        file.mark_pages(&batch);
                        n = 0;
                    }
                }
                entry & !open.bits()
            });
            if n > 0 {
                file.mark_pages(&batch[..n]);
            }
        }
        drop(evicted);
    }

    /// Собирает в блок ближайшие с адреса `at` 2 МиБ, занятые почти целиком
    /// (`huge`); просматривает не больше `tables` таблиц. Ответ — собран ли
    /// блок и откуда продолжать.
    pub fn collapse_next(&mut self, mut at: u64, tables: &mut usize) -> (bool, u64) {
        while at < USER_END && *tables > 0 {
            let (found, next) = self.tables().dense(&Physical, at, USER_END, DENSE, tables);
            at = next;
            if let Some(va) = found
                && self.collapse(va)
            {
                return (true, at);
            }
        }
        (false, at)
    }

    fn collapse(&mut self, va: u64) -> bool {
        // Анонимная память с одними правами, без пропусков. Исполняемая — нет:
        // на части процессоров Intel смена размера страницы кода опасна (iTLB
        // multihit).
        let mut end = va;
        let mut prot = None;
        for a in self.vmas.within(va, va + BLOCK) {
            let fits = a.file.is_none() && a.prot.write && !a.prot.exec;
            if !fits || a.start > end || prot.is_some_and(|p| p != a.prot) {
                return false;
            }
            prot = Some(a.prot);
            end = a.end;
        }
        let Some(prot) = prot.filter(|_| end >= va + BLOCK) else {
            return false;
        };
        // Пустых мест не больше этого, и они тоже станут страницами.
        let holes = BLOCK / PAGE_SIZE - DENSE as u64;
        if self.page_limit != 0 && self.pages + holes > self.page_limit {
            return false;
        }
        let Some(block) = memory::alloc_block_user() else {
            return false;
        };
        let evicted = crate::smp::evict(self.root());
        // Биты A и D сразу: процессору не придётся ставить их записью.
        let flags = prot_flags(prot) | PageTableFlags::ACCESSED | PageTableFlags::DIRTY;
        let mut freed = memory::FrameBatch::new();
        let mut added = 0;
        let done = self
            .tables()
            .collapse(&mut Physical, va, block, flags.bits(), |i, entry| {
                let to = memory::phys_to_virt(block + i as u64 * PAGE_SIZE) as *mut u8;
                if entry == 0 {
                    // SAFETY: страница нового блока, он пока только наш.
                    unsafe { core::ptr::write_bytes(to, 0, PAGE_SIZE as usize) };
                    added += 1;
                    return;
                }
                debug_assert!(!flags_of(entry).contains(FILE_PAGE));
                let from = memory::phys_to_virt(frame_of(entry)) as *const u8;
                // SAFETY: кадр этого пространства и страница нового блока;
                // потоки программы выведены с ядер, никто не пишет.
                unsafe { core::ptr::copy_nonoverlapping(from, to, PAGE_SIZE as usize) };
                freed.free(frame_of(entry));
            });
        if done {
            super::speculation::tables_changed();
            let (current, flags) = Cr3::read();
            if current == self.pml4 {
                // SAFETY: та же таблица; запись сбрасывает TLB и кеш таблиц.
                unsafe { Cr3::write(current, flags) };
            }
            metrics::USER_PAGES.add(added);
            self.pages += added;
            self.pages_peak = self.pages_peak.max(self.pages);
            metrics::USER_HUGE_COLLAPSES.inc();
        } else {
            memory::free_frames(block, BLOCK / PAGE_SIZE);
        }
        // Кадры — обратно только после сброса.
        drop(freed);
        drop(evicted);
        done
    }

    /// Перепись страниц (`mem-profile`): сколько памяти сберегли бы нулевая
    /// страница, общие копии файлов и страницы по 2 МиБ.
    #[cfg(feature = "mem-profile")]
    pub fn census(&self) -> Census {
        let mut c = Census {
            areas: self.vmas.len() as u64,
            pages: self.pages,
            tables: self.table_pages,
            image: self.image_pages,
            ..Census::default()
        };
        // Блок, где сейчас обход: начало и сколько в нём страниц.
        let mut block = (u64::MAX, 0u64);
        let close = |c: &mut Census, block: (u64, u64)| {
            if block.0 != u64::MAX {
                c.blocks += 1;
                c.block_pages += block.1;
                c.blocks_half += u64::from(block.1 >= 256);
                c.blocks_full += u64::from(block.1 == 512);
            }
        };
        for a in self.vmas() {
            self.tables().walk(&mut Physical, a.start, a.end, |va, entry| {
                let flags = flags_of(entry);
                if flags.contains(FILE_PAGE) {
                    return entry;
                }
                // SAFETY: кадр этого пространства через отображение памяти.
                let words = unsafe {
                    core::slice::from_raw_parts(
                        memory::phys_to_virt(frame_of(entry)) as *const u64,
                        PAGE_SIZE as usize / 8,
                    )
                };
                let zero = words.iter().all(|w| *w == 0);
                let clean = !flags.contains(PageTableFlags::DIRTY);
                if a.file.is_some() {
                    c.copies += 1;
                    c.copies_clean += u64::from(clean);
                    return entry;
                }
                c.anon += 1;
                c.anon_zero += u64::from(zero);
                c.anon_clean += u64::from(clean && zero);
                let start = va & !(BLOCK - 1);
                if a.prot.write && a.start <= start && start + BLOCK <= a.end {
                    if block.0 != start {
                        close(&mut c, block);
                        block = (start, 0);
                    }
                    block.1 += 1;
                }
                entry
            });
        }
        close(&mut c, block);
        c
    }

    pub fn root(&self) -> u64 {
        self.pml4.start_address().as_u64()
    }

    /// Делает пространство текущим (если оно ещё не текущее).
    pub fn activate(&self) {
        let (current, _) = Cr3::read();
        if current != self.pml4 {
            // SAFETY: верхняя половина совпадает с ядром, код ядра остаётся доступен.
            unsafe { Cr3::write(self.pml4, Cr3Flags::empty()) };
        }
    }
}

impl Drop for AddressSpace {
    /// Освобождает страницы и таблицы нижней половины и саму таблицу 4-го
    /// уровня. Если пространство текущее, сначала переключается на таблицу ядра.
    fn drop(&mut self) {
        // Изменения через отображения файлов — в файлы до снятия таблиц.
        self.harvest(0, USER_END);
        let (current, _) = Cr3::read();
        if current == self.pml4 {
            // SAFETY: таблица ядра действительна всегда.
            unsafe { Cr3::write(crate::memory::kernel_pml4(), Cr3Flags::empty()) };
        }
        // Кадр таблицы может достаться новому процессу с тем же адресом.
        super::speculation::tables_changed();
        let freed = core::cell::RefCell::new(memory::FrameBatch::new());
        let mut pages = 0;
        self.tables().dismantle(
            &Physical,
            |entry| {
                // Кадры файлов (MAP_SHARED) принадлежат файлам.
                if !flags_of(entry).contains(FILE_PAGE) {
                    freed.borrow_mut().free(frame_of(entry));
                    pages += 1;
                }
            },
            |table| freed.borrow_mut().free(table),
        );
        let mut freed = freed.into_inner();
        freed.free(self.pml4.start_address().as_u64());
        metrics::USER_PAGES.sub(pages);
        metrics::USER_IMAGE_PAGES.sub(self.image_pages);
    }
}
