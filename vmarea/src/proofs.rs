//! Доказательства Kani (`cargo kani -p wsos-vmarea`): свойства проверяются
//! для всех значений `u64`, а не для выборки, как в тестах и фаззере.

use crate::tables::{ENTRIES, MapError, Memory, Tables, after, index};
use crate::{Area, Areas, PAGE_SIZE, Pages, Prot, Source, USER_END, UserAddr, round_up};
use alloc::vec;

#[derive(Clone)]
struct NoFile;

impl Source for NoFile {
    fn may_write(&self) -> bool {
        true
    }
}

fn assert_valid(p: Pages) {
    assert!(p.start().is_multiple_of(PAGE_SIZE));
    assert!(p.end().is_multiple_of(PAGE_SIZE));
    assert!(p.start() < p.end());
    assert!(p.end() <= USER_END);
    assert!(p.len() > 0);
}

#[kani::proof]
fn user_addr_is_lower_half() {
    let addr: u64 = kani::any();
    match UserAddr::new(addr) {
        Some(a) => assert!(a.get() == addr && addr < USER_END),
        None => assert!(addr >= USER_END),
    }
}

#[kani::proof]
fn round_up_is_tight() {
    let len: u64 = kani::any();
    match round_up(len) {
        Some(r) => {
            assert!(r >= len && r.is_multiple_of(PAGE_SIZE) && r - len < PAGE_SIZE);
        }
        None => assert!(len > u64::MAX - (PAGE_SIZE - 1)),
    }
}

/// `covering` даёт ровно покрывающий диапазон, а отказывает только тогда,
/// когда диапазон пуст или не помещается в нижнюю половину.
#[kani::proof]
fn covering_is_sound_and_complete() {
    let addr: u64 = kani::any();
    let len: u64 = kani::any();
    match Pages::covering(addr, len) {
        Some(p) => {
            assert_valid(p);
            let end = addr + len; // без переполнения: иначе было бы None
            assert!(p.start() <= addr && end <= p.end());
            assert!(addr - p.start() < PAGE_SIZE && p.end() - end < PAGE_SIZE);
        }
        None => assert!(len == 0 || addr > USER_END || len > USER_END - addr),
    }
}

#[kani::proof]
fn new_requires_alignment() {
    let addr: u64 = kani::any();
    let len: u64 = kani::any();
    let p = Pages::new(addr, len);
    if addr.is_multiple_of(PAGE_SIZE) {
        assert!(p == Pages::covering(addr, len));
    } else {
        assert!(p.is_none());
    }
    if let Some(p) = p {
        assert!(p.start() == addr);
    }
}

#[kani::proof]
fn sub_stays_inside() {
    let (a, b, s, e): (u64, u64, u64, u64) = (kani::any(), kani::any(), kani::any(), kani::any());
    let Some(p) = Pages::between(a, b) else {
        return;
    };
    assert_valid(p);
    if let Some(q) = p.sub(s, e) {
        assert_valid(q);
        assert!(p.start() <= q.start() && q.end() <= p.end());
        assert!(s <= q.start() && q.end() <= e);
    }
}

fn any_pages() -> Pages {
    // Небольшие номера страниц: границы адресного пространства проверены
    // выше, здесь важна логика списка.
    let start: u64 = kani::any_where(|&s: &u64| s < 8);
    let len: u64 = kani::any_where(|&l: &u64| l > 0 && l <= 3);
    Pages::between(start * PAGE_SIZE, (start + len) * PAGE_SIZE).unwrap()
}

fn area(p: Pages) -> Area<NoFile> {
    Area {
        start: p.start(),
        end: p.end(),
        prot: Prot::RW,
        file: None,
    }
}

/// `find_free` находит действительно свободный участок внутри `[min, top)`,
/// какие бы две области ни были в списке. Список собран готовым: вместе со
/// вставкой решателю не хватало 15 ГиБ, а её проверяет фаззер с моделью.
#[kani::proof]
#[kani::unwind(4)]
fn find_free_is_free() {
    let (a, b) = (any_pages(), any_pages());
    kani::assume(a.end() <= b.start());
    let areas = Areas::of(vec![area(a), area(b)]);
    let len: u64 = kani::any_where(|&l: &u64| l > 0 && l <= 3 * PAGE_SIZE);
    let min: u64 = kani::any_where(|&m: &u64| m <= 20 * PAGE_SIZE);
    let top: u64 = kani::any_where(|&t: &u64| t <= 20 * PAGE_SIZE && t.is_multiple_of(PAGE_SIZE));
    if let Some(p) = areas.find_free(len, min, top) {
        assert_valid(p);
        assert!(p.end() <= a.start() || a.end() <= p.start());
        assert!(p.end() <= b.start() || b.end() <= p.start());
        assert!(min <= p.start() && p.end() <= top && p.len() >= len);
    }
}

// --- Таблицы страниц -----------------------------------------------------

/// Память таблиц — журнал записей: неописанная запись равна нулю (кадры
/// обнулены). Адреса символьные, поэтому массив по кадрам не подошёл бы.
struct Log {
    writes: [(u64, usize, u64); Log::ROOM],
    len: usize,
}

impl Log {
    /// Две страницы: по три таблицы и по записи самой страницы.
    const ROOM: usize = 8;

    fn new() -> Self {
        Self {
            writes: [(0, 0, 0); Self::ROOM],
            len: 0,
        }
    }
}

impl Memory for Log {
    fn read(&self, table: u64, index: usize) -> u64 {
        assert!(index < ENTRIES);
        let mut i = self.len;
        while i > 0 {
            i -= 1;
            let (t, n, entry) = self.writes[i];
            if t == table && n == index {
                return entry;
            }
        }
        0
    }

    fn write(&mut self, table: u64, index: usize, entry: u64) {
        assert!(index < ENTRIES);
        // Половину ядра не трогает никто.
        assert!(table != ROOT || index < ENTRIES / 2);
        self.writes[self.len] = (table, index, entry);
        self.len += 1;
    }

    fn changed(&mut self, _: u64) {}

    // Блоков здесь нет: `map` их не создаёт.
    fn parked(&self, _: u64) -> u64 {
        unreachable!()
    }

    fn park(&mut self, _: u64, _: u64) {}
}

const ROOT: u64 = 0x1000;

fn any_page() -> u64 {
    let page: u64 = kani::any_where(|&p: &u64| p < USER_END / PAGE_SIZE);
    page * PAGE_SIZE
}

/// Участок записи любого уровня: конец дальше начала, выровнен, без
/// переполнения, а все адреса до него идут через ту же запись.
fn check_after(level: u32) {
    let va: u64 = kani::any_where(|&va: &u64| va < USER_END);
    let next = after(va, level);
    assert!(next > va && next <= 1 << 47);
    assert!(next & ((PAGE_SIZE << (9 * (level - 1))) - 1) == 0);
    let other: u64 = kani::any_where(|&o: &u64| o >= va && o < next);
    let mut differs = next >= USER_END;
    let mut l = level;
    while l <= 4 {
        assert!(index(other, l) == index(va, l));
        differs |= index(next, l) != index(va, l);
        l += 1;
    }
    assert!(differs);
}

#[kani::proof]
#[kani::unwind(6)]
fn after_is_the_next_entry() {
    // Уровни — по одному: с символьным сдвигом решатель не справляется.
    check_after(1);
    check_after(2);
    check_after(3);
    check_after(4);
}

/// Запись в нижней половине корня — у любого адреса программы.
#[kani::proof]
fn programs_use_the_lower_half() {
    let va: u64 = kani::any();
    if va < USER_END {
        assert!(index(va, 4) < ENTRIES / 2);
    }
}

/// Две любые страницы, отображённые одна за другой, видны по своим адресам и
/// ни по какому третьему; вторая запись по тому же адресу отклоняется.
#[kani::proof]
#[kani::unwind(10)]
fn map_shows_only_its_page() {
    let tables = Tables::new(ROOT);
    let mut m = Log::new();
    let mut next = ROOT;
    let mut take = || {
        next += PAGE_SIZE;
        Some(next)
    };
    let (a, b) = (any_page(), any_page());
    let (x, y): (u64, u64) = (kani::any(), kani::any());
    kani::assume(x != 0 && y != 0);
    assert!(tables.map(&mut m, a, x, &mut take) == Ok(()));
    let second = tables.map(&mut m, b, y, &mut take);
    assert!(
        second
            == if a == b {
                Err(MapError::Occupied)
            } else {
                Ok(())
            }
    );

    let probe: u64 = kani::any();
    let seen = tables.entry(&m, probe);
    let page = probe & !(PAGE_SIZE - 1);
    if probe < USER_END && page == a {
        assert!(seen == Some(x));
    } else if probe < USER_END && page == b {
        assert!(seen == Some(y));
    } else {
        assert!(seen.is_none());
    }
}

/// Кадры кончились на любом шаге: страница не появляется, прежняя цела.
#[kani::proof]
#[kani::unwind(10)]
fn failed_map_changes_no_page() {
    let tables = Tables::new(ROOT);
    let mut m = Log::new();
    let mut next = ROOT;
    let mut left: u32 = kani::any_where(|&l: &u32| l >= 3 && l <= 6);
    let mut take = || {
        left = left.checked_sub(1)?;
        next += PAGE_SIZE;
        Some(next)
    };
    let (a, b) = (any_page(), any_page());
    assert!(tables.map(&mut m, a, 1, &mut take) == Ok(()));
    if tables.map(&mut m, b, 2, &mut take) == Err(MapError::NoMemory) {
        assert!(a != b);
        assert!(tables.entry(&m, b).is_none());
    }
    assert!(tables.entry(&m, a) == Some(1));
}
