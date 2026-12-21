//! Сверка таблиц страниц со списком областей (фича `vm-audit`,
//! `tools/test-sysfuzz.sh`, PLAN-HISTORY К3): после каждого вызова, который
//! меняет память, таблицы обходятся целиком. Права процессор берёт из таблиц,
//! а решает о них список областей; расхождение — доступ, которого никто не
//! давал, или кадр, которым владеют двое. Найденное — паника с описанием.
//!
//! Стоит O(отображённых страниц) на вызов: только для тестов.

use super::{
    AddressSpace, Backing, FILE_PAGE, IMAGE_PAGE, PAGE_SIZE, Vma, image_frame, memory, page_down,
};
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use wsos_vmarea::tables::BLOCK;
use x86_64::structures::paging::{PageTable, PageTableFlags};

impl AddressSpace {
    /// Паникует при первом расхождении. `after` — номер вызова, после
    /// которого сверка.
    pub fn audit(&self, after: u64) {
        crate::metrics::VM_AUDITS.inc();
        if let Err(why) = self.check_tables() {
            panic!("vm-audit: after syscall {after}: {why}");
        }
    }

    fn check_tables(&self) -> Result<(), String> {
        let mut seen = Seen::default();
        self.level(self.root(), 4, 0, &mut seen)?;
        if seen.own + seen.tables != self.pages {
            return Err(format!(
                "{} own pages and {} tables, but {} counted",
                seen.own, seen.tables, self.pages
            ));
        }
        if seen.image != self.image_pages {
            return Err(format!(
                "{} release pages, but {} counted",
                seen.image, self.image_pages
            ));
        }
        Ok(())
    }

    fn level(&self, at: u64, level: u32, base: u64, seen: &mut Seen) -> Result<(), String> {
        // SAFETY: таблица этого пространства, через отображение памяти; под
        // блокировкой пространства её никто не меняет.
        let table = unsafe { &*(memory::phys_to_virt(at) as *const PageTable) };
        for (i, entry) in table.iter().enumerate() {
            if entry.is_unused() {
                continue;
            }
            let flags = entry.flags();
            let va = base | (i as u64) << (12 + 9 * (level - 1));
            if level == 4 && i >= 256 {
                // Половина ядра: программе её не видно.
                if flags.contains(PageTableFlags::USER_ACCESSIBLE) {
                    return Err(format!("kernel half entry {i} is open to programs: {flags:?}"));
                }
                continue;
            }
            let frame = entry.addr().as_u64();
            if !flags.contains(PageTableFlags::PRESENT) {
                return Err(format!("{va:#x}: level {level} entry is not present: {flags:?}"));
            }
            if level == 1 {
                self.leaf(va, frame, flags, seen)?;
                continue;
            }
            if flags.contains(PageTableFlags::HUGE_PAGE) {
                if level != 2 || !frame.is_multiple_of(BLOCK) {
                    return Err(format!("{va:#x}: huge page at level {level}"));
                }
                self.block(va, frame, flags - PageTableFlags::HUGE_PAGE, seen)?;
                continue;
            }
            if !seen.frames.insert(frame) {
                return Err(format!("{va:#x}: table frame {frame:#x} is used twice"));
            }
            seen.tables += 1;
            self.level(frame, level - 1, va, seen)?;
        }
        Ok(())
    }

    /// Блок по 2 МиБ: процессор видит запись, а обходы ядра — отложенную
    /// таблицу; они описывают одни и те же страницы.
    fn block(
        &self,
        va: u64,
        block: u64,
        flags: PageTableFlags,
        seen: &mut Seen,
    ) -> Result<(), String> {
        let parked = memory::parked(block);
        if !seen.frames.insert(parked) {
            return Err(format!("{va:#x}: parked table {parked:#x} is used twice"));
        }
        seen.tables += 1;
        // SAFETY: таблица этого пространства, как в `level`.
        let table = unsafe { &*(memory::phys_to_virt(parked) as *const PageTable) };
        for (i, entry) in table.iter().enumerate() {
            let at = i as u64 * PAGE_SIZE;
            if entry.addr().as_u64() != block + at || entry.flags() != flags {
                return Err(format!("{:#x}: the block has {flags:?}, its table {entry:?}", va + at));
            }
            self.leaf(va + at, block + at, flags, seen)?;
        }
        Ok(())
    }

    fn leaf(
        &self,
        va: u64,
        frame: u64,
        flags: PageTableFlags,
        seen: &mut Seen,
    ) -> Result<(), String> {
        let say = |what: &str| Err(format!("{va:#x} -> {frame:#x} {flags:?}: {what}"));
        let Some(vma) = self.vma_at(va) else {
            return say("no area");
        };
        let user = flags.contains(PageTableFlags::USER_ACCESSIBLE);
        let write = flags.contains(PageTableFlags::WRITABLE);
        let exec = !flags.contains(PageTableFlags::NO_EXECUTE);
        if user != vma.prot.accessible() {
            return say("access differs from the area");
        }
        if write && !vma.prot.write {
            return say("writable, the area is not");
        }
        if exec && !vma.prot.exec {
            return say("executable, the area is not");
        }
        if flags.contains(FILE_PAGE) {
            return match foreign(vma, va, flags) {
                Ok(expected) if expected.is_none_or(|e| e == frame) => {
                    if flags.contains(IMAGE_PAGE) {
                        seen.image += 1;
                        if write {
                            return say("a release page is writable");
                        }
                    }
                    Ok(())
                }
                Ok(expected) => say(&format!("the file has {expected:x?} here")),
                Err(what) => say(what),
            };
        }
        if flags.contains(IMAGE_PAGE) {
            return say("a release page without the file mark");
        }
        if matches!(vma.file, Some((Backing::Shared(_), _))) {
            return say("a private frame in a shared mapping");
        }
        if !seen.frames.insert(frame) {
            return say("this frame is used twice");
        }
        seen.own += 1;
        Ok(())
    }
}

/// Кадр файла, который должен быть по адресу `va`; `None` — страница уже за
/// концом усечённого файла (кадр держится, пока есть отображение).
fn foreign(vma: &Vma, va: u64, flags: PageTableFlags) -> Result<Option<u64>, &'static str> {
    let Some((source, offset)) = &vma.file else {
        return Err("a file page in anonymous memory");
    };
    let off = offset + (page_down(va) - vma.start);
    if flags.contains(IMAGE_PAGE) {
        return image_frame(source, off)
            .map(Some)
            .ok_or("not a whole page of the release");
    }
    match source {
        Backing::Shared(map) => Ok(map.0.frame_for_map(off / PAGE_SIZE)),
        _ => Err("a file frame in a private mapping"),
    }
}

#[derive(Default)]
struct Seen {
    /// Свои кадры и кадры таблиц: каждый — в одном месте.
    frames: BTreeSet<u64>,
    own: u64,
    tables: u64,
    image: u64,
}
