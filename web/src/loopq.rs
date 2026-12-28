//! Очередь кадров петли: пакеты этой машины самой себе ждут здесь приёма.
//! Общая на всех, поэтому UDP — не больше четверти: датаграммы одной
//! программы не вытесняют кадры TCP соединений остальных, например с базой
//! на этой же машине.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// Кадров в очереди не больше этого; лишние отбрасываются (TCP повторит).
/// Кадры сокетов до этого не доходят: они ждут места ([`LoopQueue::is_full`]).
pub const MAX: usize = 256;
/// Из них с UDP.
pub const UDP_MAX: usize = MAX / 4;

#[derive(Default)]
pub struct LoopQueue {
    frames: VecDeque<Vec<u8>>,
    udp: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pushed {
    Queued,
    /// Доля UDP занята.
    UdpFull,
    Full,
}

impl LoopQueue {
    pub fn push(&mut self, frame: &[u8]) -> Pushed {
        let udp = is_udp(frame);
        if udp && self.udp >= UDP_MAX {
            return Pushed::UdpFull;
        }
        if self.frames.len() >= MAX {
            return Pushed::Full;
        }
        // Куча занята: кадр потерян, как при полной очереди, а не паника.
        let mut copy = Vec::new();
        if copy.try_reserve_exact(frame.len()).is_err() || self.frames.try_reserve(1).is_err() {
            return Pushed::Full;
        }
        copy.extend_from_slice(frame);
        self.udp += usize::from(udp);
        self.frames.push_back(copy);
        Pushed::Queued
    }

    pub fn pop(&mut self) -> Option<Vec<u8>> {
        let frame = self.frames.pop_front()?;
        self.udp -= usize::from(is_udp(&frame));
        Some(frame)
    }

    /// Новых кадров пока не отправлять. Ответ на принятый кадр место найдёт
    /// всегда: принятый его освободил.
    pub fn is_full(&self) -> bool {
        self.frames.len() >= MAX
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }
}

/// Кадр Ethernet с UDP в IPv4 или IPv6 (свои кадры — без расширений IPv6).
fn is_udp(frame: &[u8]) -> bool {
    const UDP: u8 = 17;
    match frame.get(12..14) {
        Some([0x08, 0x00]) => frame.get(23) == Some(&UDP),
        Some([0x86, 0xDD]) => frame.get(20) == Some(&UDP),
        _ => false,
    }
}
