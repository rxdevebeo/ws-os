//! Кадры удалённых файлов, которые ещё предстоит вернуть.
//!
//! Последняя ссылка на файл уходит где угодно, в том числе под замком дерева
//! имён, а кадров у него бывает миллион. Поэтому большой файл отдаёт сюда
//! листья целиком, а кадры возвращают порциями задача [`collector`] и сами
//! выделения под файлы ([`help`]): программа, которая пишет и удаляет без
//! остановки, не обгонит уборку.

use super::{LEAF_ENTRIES, frame_of, leaf_slot};
use crate::sync::IrqMutex;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Poll, Waker};

struct Buried {
    files: Vec<Vec<u64>>,
    /// Разбираемый лист и место в нём; 0 — листа нет.
    leaf: u64,
    at: u64,
    collector: Option<Waker>,
}

static BURIED: IrqMutex<Buried> = IrqMutex::new(
    "buried files",
    Buried {
        files: Vec::new(),
        leaf: 0,
        at: 0,
        collector: None,
    },
);
/// Есть ли что возвращать: обычное выделение замок не трогает.
static WAITING: AtomicBool = AtomicBool::new(false);

/// Кадров за один захват.
const PART: usize = 64;

/// Принимает листья файла (0 — дыра). Не хватило кучи под запись о них —
/// возвращает их вызывающему.
pub fn put(leaves: Vec<u64>) -> Result<(), Vec<u64>> {
    let mut b = BURIED.lock();
    if b.files.try_reserve(1).is_err() {
        return Err(leaves);
    }
    b.files.push(leaves);
    WAITING.store(true, Ordering::Release);
    if let Some(w) = b.collector.take() {
        w.wake();
    }
    Ok(())
}

impl Buried {
    fn next_leaf(&mut self) -> bool {
        while self.leaf == 0 {
            let Some(file) = self.files.last_mut() else {
                return false;
            };
            match file.pop() {
                Some(leaf) => self.leaf = frame_of(leaf),
                None => _ = self.files.pop(),
            }
        }
        true
    }

    /// Следующий кадр: страница файла или сам разобранный лист.
    fn next(&mut self) -> Option<u64> {
        if !self.next_leaf() {
            return None;
        }
        while self.at < LEAF_ENTRIES {
            // SAFETY: лист принадлежит очереди, индекс внутри листа.
            let frame = frame_of(unsafe { leaf_slot(self.leaf, self.at).read() });
            self.at += 1;
            if frame != 0 {
                return Some(frame);
            }
        }
        self.at = 0;
        Some(core::mem::take(&mut self.leaf))
    }
}

/// Возвращает до [`PART`] кадров; `false` — возвращать нечего.
fn part() -> bool {
    let mut frames = [0; PART];
    let mut n = 0;
    {
        let mut b = BURIED.lock();
        while n < PART
            && let Some(frame) = b.next()
        {
            frames[n] = frame;
            n += 1;
        }
        if n < PART {
            WAITING.store(false, Ordering::Release);
        }
    }
    for &frame in &frames[..n] {
        crate::memory::free_frame(frame);
    }
    n == PART
}

/// Перед выделением кадра под файл: возвращает больше, чем берёт.
pub fn help() {
    if WAITING.load(Ordering::Acquire) {
        part();
    }
}

/// Возвращает кадры, уступая после каждых [`super::PIECE`].
pub async fn collector() {
    loop {
        core::future::poll_fn(|cx| {
            let mut b = BURIED.lock();
            if b.leaf != 0 || !b.files.is_empty() {
                return Poll::Ready(());
            }
            b.collector = Some(cx.waker().clone());
            Poll::Pending
        })
        .await;
        for _ in 0..super::PIECE / PART as u64 {
            if !part() {
                break;
            }
        }
        crate::user::yield_now().await;
    }
}
