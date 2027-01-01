//! Буферы отправки по требованию для сокетов пулов (этап 11а): сокет берёт
//! буфер при первой записи и возвращает его, когда все данные подтверждены
//! (патч smoltcp, `set_tx_lazy`). Простаивающее keep-alive соединение
//! держит только буфер приёма: пул входной точки на 1 024 соединения больше
//! не занимает 64 МиБ буферами отправки, которые нужны лишь отвечающим.
//!
//! Возвращённые буферы лежат в запасе (до 1/32 кучи): следующий ответ берёт
//! готовый буфер без выделения и обнуления 64 КиБ.

use crate::metrics;
use crate::sync::IrqMutex;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

static SPARE: IrqMutex<Spare> = IrqMutex::new(
    "tx spare",
    Spare {
        buffers: Vec::new(),
        bytes: 0,
    },
);

struct Spare {
    buffers: Vec<Vec<u8>>,
    bytes: usize,
}

fn spare_limit() -> usize {
    (crate::memory::heap_size() / 32) as usize
}

/// `usual` — сразу обычный буфер: сокет ядра или входной точки, а не
/// программы. Ему — и запас ядра: он под эти буферы и отложен
/// (`memory::service_tx_reserve`), а без буфера соединение молчало бы, пока
/// программы держат кучу.
fn alloc(len: usize, usual: bool) -> Option<Vec<u8>> {
    let reused = SPARE.with(|s| {
        let i = s.buffers.iter().rposition(|b| b.len() == len)?;
        let b = s.buffers.swap_remove(i);
        s.bytes -= b.len();
        metrics::TX_BUFFERS_SPARE.set(s.buffers.len() as u64);
        Some(b)
    });
    let buf = match reused {
        Some(b) => b,
        None => {
            let b = if usual {
                crate::memory::zeroed_answer(len)?
            } else {
                crate::memory::try_zeroed(len)?
            };
            metrics::TX_BUFFERS_ALLOCATED.inc();
            b
        }
    };
    metrics::TX_BUFFERS_OUT.inc();
    metrics::TX_BUFFERS_OUT_PEAK.max(metrics::TX_BUFFERS_OUT.get());
    Some(buf)
}

fn free(buf: Vec<u8>) {
    metrics::TX_BUFFERS_OUT.sub(1);
    SPARE.with(|s| {
        if s.bytes + buf.len() <= spare_limit() {
            s.bytes += buf.len();
            s.buffers.push(buf);
            metrics::TX_BUFFERS_SPARE.set(s.buffers.len() as u64);
        }
    });
}

/// Большие буферы отправки (`config::TX_GROW`): соединение получает такой,
/// когда ответ не уместился в обычный, и возвращает, когда всё подтверждено.
/// Все вместе — не больше 1/8 кучи, с её ростом больше: медленные читатели больших
/// ответов её не займут, остальные отправляют с обычным буфером. Широкие
/// (`config::TX_WIDE`, дальний клиент) берутся, только пока занято меньше
/// половины предела: вчетверо больше соединений обходятся без них.
///
/// Соединения программ с другими машинами (большой `INSERT`, отправка в
/// очередь) — из своего запаса, тоже в 1/8 кучи: он не отнимает места у ответов
/// клиентам.
static LARGE: [IrqMutex<Grown>; 2] = [
    IrqMutex::new(
        "tx large",
        Grown {
            spare: Vec::new(),
            out: 0,
        },
    ),
    IrqMutex::new(
        "tx large out",
        Grown {
            spare: Vec::new(),
            out: 0,
        },
    ),
];

const LARGE_SPARE: usize = 64;

/// Поместится ли в долю кучи ещё один большой буфер: 1/8 ([`heap_share_allows`]
/// растит её вместе с кучей), широкий — 1/16. Счёт читается до выделения:
/// одновременные запросы превысят предел самое большее на буфер каждый.
///
/// [`heap_share_allows`]: crate::memory::heap_share_allows
fn share_allows(grown: &IrqMutex<Grown>, len: usize, wide: bool) -> bool {
    let out = grown.with(|g| g.out);
    crate::memory::heap_share_allows(out, len, if wide { 16 } else { 8 })
}

/// Запаса вместе с выданным — не больше.
fn pool_limit() -> usize {
    (crate::memory::heap_base() / 8) as usize
}

/// Буфер из запаса или новый. Под новый уступает место запас: буферы другой
/// длины он иначе держал бы сверх доли, пока их не попросят снова.
fn take(pool: &IrqMutex<Grown>, len: usize) -> Option<Vec<u8>> {
    let mut extra = Vec::new();
    let reused = pool.with(|g| {
        g.out += len;
        if let Some(i) = g.spare.iter().rposition(|b| b.len() == len) {
            return Some(g.spare.swap_remove(i));
        }
        let held = g.spare.iter().map(Vec::len).sum::<usize>();
        if held + g.out > pool_limit() {
            extra = core::mem::take(&mut g.spare);
        }
        None
    });
    // Освобождение — вне блокировки.
    drop(extra);
    reused.or_else(|| {
        let new = crate::memory::try_zeroed(len);
        if new.is_none() {
            pool.with(|g| g.out -= len);
        }
        new
    })
}

fn alloc_large(len: usize, program: bool) -> Option<Vec<u8>> {
    let wide = len > crate::config::TX_GROW;
    let large = &LARGE[usize::from(program)];
    // Как у буферов приёма программ: пока свободна ещё 1/8 кучи.
    if program && !crate::memory::heap_allows(len as u64 + crate::memory::heap_base() / 8) {
        metrics::TX_GROW_DENIED.inc();
        return None;
    }
    let buf = share_allows(large, len, wide).then(|| take(large, len)).flatten();
    match buf {
        Some(_) if wide => metrics::TX_WIDENED.inc(),
        Some(_) => metrics::TX_GROWN.inc(),
        None => metrics::TX_GROW_DENIED.inc(),
    }
    buf
}

fn free_large(buf: Vec<u8>, program: bool) {
    let limit = pool_limit();
    let spare = if program { GROWN_SPARE } else { LARGE_SPARE };
    LARGE[usize::from(program)].with(|g| {
        g.out -= buf.len();
        let kept = g.spare.iter().map(Vec::len).sum::<usize>() + buf.len();
        if g.spare.len() < spare && kept + g.out <= limit {
            g.spare.push(buf);
        }
    });
}

/// Большие буферы приёма (`config::RX_GROW`): соединение получает такой, когда
/// клиент шлёт подряд больше исходного буфера (загрузка файла), и держит до
/// закрытия. Все вместе — не больше 1/8 кучи; сверх того загрузки идут с
/// исходным окном, медленнее, но идут. Широкие (`config::RX_WIDE`, дальний
/// клиент) берутся, только пока занято меньше половины предела, а шире
/// `config::RX_SHARED` — пока все вместе не больше `config::RX_WIDE_TOTAL` и
/// 1/32 кучи: одна загрузка идёт на всю скорость, многие не переполняют карту.
///
/// Соединения программ с другими машинами (`config::OUT_RX_GROW`) — из своего
/// запаса, тоже в 1/8 кучи: соединение с базой живёт часами, и его буфер не
/// должен отнимать место у загрузок клиентов.
static GROWN: [IrqMutex<Grown>; 2] = [
    IrqMutex::new(
        "rx grown",
        Grown {
            spare: Vec::new(),
            out: 0,
        },
    ),
    IrqMutex::new(
        "rx grown out",
        Grown {
            spare: Vec::new(),
            out: 0,
        },
    ),
];

struct Grown {
    /// Возвращённые буферы, не больше [`GROWN_SPARE`].
    spare: Vec<Vec<u8>>,
    /// Байт на руках у сокетов.
    out: usize,
}

const GROWN_SPARE: usize = 4;

fn alloc_rx(len: usize, program: bool) -> Option<Vec<u8>> {
    let wide = len > crate::config::RX_GROW;
    let grown = &GROWN[usize::from(program)];
    // Программе — пока сверх запаса ядра свободна ещё 1/8 кучи: большие буферы
    // в расчёт куч программ не входят и не должны стоить соседу соединения.
    if program && !crate::memory::heap_allows(len as u64 + crate::memory::heap_base() / 8) {
        metrics::RX_GROW_DENIED.inc();
        return None;
    }
    let room = program || len <= crate::config::RX_SHARED || {
        let most = crate::config::RX_WIDE_TOTAL.min((crate::memory::heap_base() / 32) as usize);
        grown.with(|g| g.out) + len <= most
    };
    let buf = (room && share_allows(grown, len, wide)).then(|| take(grown, len)).flatten();
    match buf {
        Some(_) if wide => metrics::RX_WIDENED.inc(),
        Some(_) => metrics::RX_GROWN.inc(),
        None => metrics::RX_GROW_DENIED.inc(),
    }
    buf
}

fn free_rx(buf: Vec<u8>, program: bool) {
    let limit = pool_limit();
    GROWN[usize::from(program)].with(|g| {
        g.out -= buf.len();
        let kept = g.spare.iter().map(Vec::len).sum::<usize>() + buf.len();
        if g.spare.len() < GROWN_SPARE && kept + g.out <= limit {
            g.spare.push(buf);
        }
    });
}

/// Байт в обычных буферах отправки, взятых сокетами программ вместо начальных
/// (`Socket::set_tx_start`). Все вместе — не больше 1/8 кучи; каждая программа —
/// в своём пределе (`HeapBudget::grown_tx`), сверх него — начальный буфер.
static FULL: AtomicUsize = AtomicUsize::new(0);

fn alloc_full(len: usize) -> Option<Vec<u8>> {
    let out = FULL.fetch_add(len, Ordering::Relaxed);
    // Как у буферов приёма: пока сверх запаса ядра свободна ещё 1/8 кучи.
    let spare = len as u64 + crate::memory::heap_base() / 8;
    let buf = (crate::config::TX_FULL
        && crate::memory::heap_share_allows(out, len, 8)
        && crate::memory::heap_allows(spare))
        .then(|| alloc(len, false))
        .flatten();
    if buf.is_none() {
        FULL.fetch_sub(len, Ordering::Relaxed);
        metrics::TX_FULL_DENIED.inc();
    }
    buf
}

fn free_full(buf: Vec<u8>) {
    FULL.fetch_sub(buf.len(), Ordering::Relaxed);
    free(buf);
}

pub(super) fn init() {
    let _ = smoltcp::socket::tcp::set_tx_buffer_hooks(smoltcp::socket::tcp::TxBufferHooks {
        alloc,
        free,
        alloc_rx,
        free_rx,
        alloc_large,
        free_large,
        alloc_full,
        free_full,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RX_GROW, RX_SHARED, RX_WIDE, TX_GROW, TX_WIDE};
    use crate::testing::setup;

    /// Доля буферов — 8 МиБ, широких — половина.
    const HEAP: u64 = 64 << 20;

    type Hooks = (
        &'static IrqMutex<Grown>,
        fn(usize, bool) -> Option<Vec<u8>>,
        fn(Vec<u8>, bool),
    );

    /// Байт в запасе и на руках.
    fn held(pool: &IrqMutex<Grown>) -> (usize, usize) {
        pool.with(|g| (g.spare.iter().map(Vec::len).sum(), g.out))
    }

    /// Буфер `wide` лежит в запасе, а соединениям нужны `normal`.
    fn check((pool, alloc, free): Hooks, normal: usize, wide: usize) {
        pool.with(|g| (g.spare.clear(), g.out = 0));
        free(alloc(wide, false).unwrap(), false);
        assert_eq!(held(pool), (wide, 0));
        let mut out = vec![alloc(normal, false).unwrap()];
        // Места хватает обоим: свою длину берут из запаса.
        assert_eq!(held(pool), (wide, normal));
        free(alloc(wide, false).unwrap(), false);
        assert_eq!(held(pool), (wide, normal));

        // Памяти не дали — на руках ничего не прибавилось.
        crate::memory::set_heap(HEAP, 0, false);
        assert!(alloc(normal, false).is_none());
        assert_eq!(held(pool), (wide, normal));
        crate::memory::set_heap(HEAP, 0, true);

        // Доля кончается: запас уступает, вместе с выданным он её не превысит.
        while held(pool).1 + normal <= pool_limit() {
            out.push(alloc(normal, false).unwrap());
            let (spare, taken) = held(pool);
            assert!(spare + taken <= pool_limit(), "{spare} spare and {taken} in use");
        }
        assert_eq!(held(pool), (0, pool_limit()));
        out.into_iter().for_each(|b| free(b, false));
        assert_eq!(held(pool).1, 0);
        pool.with(|g| g.spare.clear());
    }

    #[test]
    fn spare_buffers_of_another_length_give_way() {
        let _guard = setup();
        crate::memory::set_heap(HEAP, 0, true);
        check((&LARGE[0], alloc_large, free_large), TX_GROW, TX_WIDE);
        check((&GROWN[0], alloc_rx, free_rx), RX_GROW, RX_SHARED);
    }

    #[test]
    fn the_widest_receive_buffer_is_for_a_few_uploads() {
        let _guard = setup();
        let pool = &GROWN[0];
        pool.with(|g| (g.spare.clear(), g.out = 0));
        crate::memory::set_heap(1 << 30, 0, true);
        let first = alloc_rx(RX_WIDE, false).unwrap();
        let _ = alloc_rx(RX_GROW, false).unwrap();
        assert!(alloc_rx(RX_WIDE, false).is_none());
        assert_eq!(held(pool).1, RX_WIDE + RX_GROW);
        let _ = alloc_rx(RX_WIDE / 2, false).unwrap();
        for _ in 0..8 {
            assert!(alloc_rx(RX_SHARED, false).is_some());
        }
        assert!(alloc_rx(2 * RX_SHARED, false).is_none());
        // A small machine gives nobody that much.
        pool.with(|g| g.out = 0);
        drop(first);
        crate::memory::set_heap(128 << 20, 0, true);
        assert!(alloc_rx(RX_WIDE, false).is_none());
        assert!(alloc_rx(RX_SHARED, false).is_some());
        pool.with(|g| (g.spare.clear(), g.out = 0));
    }
}
