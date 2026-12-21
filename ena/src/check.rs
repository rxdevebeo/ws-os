//! Проверка очередей против устройства, которое пишет что угодно
//! (`tools/fuzz.sh ena`, `cargo test -p wsos-ena`).
//!
//! Байты сценария — операции драйвера (поставить кадр, выложить буфер
//! приёма, отправить команду, позвонить, опросить) и записи устройства:
//! произвольные байты в слот любой очереди завершений, с любой фазой.
//! Инварианты: опрос не паникует; завершение отправки или приёма
//! возвращает только номер, который сейчас в полёте, и снимает его; длина
//! принятого кадра не больше буфера; ответ админ-команды — только на ту
//! команду, что ждёт ответа. После `Fault` очередь создаётся заново, как
//! после сброса устройства.

use crate::admin::{self, Admin, Aenq, Command, LlqChoice};
use crate::io::{LLQ_ENTRY, RX_CDESC, RX_DESC, RxQueue, TX_CDESC, TX_DESC, TxFrame, TxQueue};
use alloc::vec;
use alloc::vec::Vec;

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let n = n.min(self.0.len());
        let (b, rest) = self.0.split_at(n);
        self.0 = rest;
        b.to_vec()
    }
}

const IDS: u16 = 8;
const CAPACITY: u16 = 2048;

struct World {
    depth: u16,
    llq: Option<LlqChoice>,
    tx: TxQueue,
    tx_sq: Vec<u8>,
    tx_cq: Vec<u8>,
    tx_live: [bool; IDS as usize],
    rx: RxQueue,
    rx_sq: Vec<u8>,
    rx_cq: Vec<u8>,
    rx_live: [bool; IDS as usize],
    admin: Admin,
    aq: Vec<u8>,
    acq: Vec<u8>,
    /// Номер команды, ждущей ответа.
    admin_wait: Option<u16>,
    aenq: Aenq,
    aenq_mem: Vec<u8>,
}

impl World {
    fn new(depth: u16, llq: Option<LlqChoice>) -> Self {
        let d = usize::from(depth);
        Self {
            depth,
            llq,
            tx: TxQueue::new(IDS, depth, depth, llq.as_ref()),
            tx_sq: vec![0; d * if llq.is_some() { LLQ_ENTRY } else { TX_DESC }],
            tx_cq: vec![0; d * TX_CDESC],
            tx_live: [false; IDS as usize],
            rx: RxQueue::new(IDS, depth, depth),
            rx_sq: vec![0; d * RX_DESC],
            rx_cq: vec![0; d * RX_CDESC],
            rx_live: [false; IDS as usize],
            admin: Admin::new(depth),
            aq: vec![0; d * admin::ENTRY],
            acq: vec![0; d * admin::ENTRY],
            admin_wait: None,
            aenq: Aenq::new(depth),
            aenq_mem: vec![0; d * admin::ENTRY],
        }
    }

    /// Сброс устройства: все очереди заново, буферы драйвера свободны.
    fn reset(&mut self) {
        *self = Self::new(self.depth, self.llq);
    }
}

/// Прогон сценария `data`; нарушение инварианта — паника.
pub fn run(data: &[u8]) {
    let mut input = Input(data);
    let Some(cfg) = input.byte() else { return };
    let depth = 2u16 << (cfg & 3);
    let llq = (cfg & 4 != 0).then_some(LlqChoice {
        header_location: 1,
        entry_size: 1,
        descs_before_header: 2,
        stride: 1,
        accel: 2,
        max_tx_burst: u16::from(cfg >> 4),
    });
    let mut w = World::new(depth, llq);
    let frame = [0x5au8; 300];
    while let Some(op) = input.byte() {
        let arg = input.byte().unwrap_or(0);
        match op % 10 {
            0 => {
                let id = u16::from(arg) % (IDS + 2);
                let len = 14 + usize::from(arg) % (frame.len() - 14);
                let ok = w.tx.post(
                    &mut w.tx_sq[..],
                    TxFrame {
                        req_id: id,
                        addr: 0x1000,
                        frame: &frame[..len],
                        offload: None,
                    },
                );
                if ok {
                    assert!(
                        id < IDS && !w.tx_live[usize::from(id)],
                        "TX post accepted a busy or foreign id"
                    );
                    w.tx_live[usize::from(id)] = true;
                }
            }
            1 => {
                let _ = w.tx.doorbell();
                let _ = w.rx.doorbell();
            }
            2 => {
                let slot = usize::from(arg) % usize::from(depth);
                let b = input.bytes(TX_CDESC);
                w.tx_cq[slot * TX_CDESC..slot * TX_CDESC + b.len()].copy_from_slice(&b);
            }
            3 => match w.tx.poll(&w.tx_cq[..]) {
                Ok(Some(id)) => {
                    assert!(
                        id < IDS && w.tx_live[usize::from(id)],
                        "TX completion for an id not in flight"
                    );
                    w.tx_live[usize::from(id)] = false;
                }
                Ok(None) => {}
                Err(_) => w.reset(),
            },
            4 => {
                let id = u16::from(arg) % (IDS + 2);
                if w.rx.post(&mut w.rx_sq[..], id, 0x8000, CAPACITY) {
                    assert!(
                        id < IDS && !w.rx_live[usize::from(id)],
                        "RX post accepted a busy or foreign id"
                    );
                    w.rx_live[usize::from(id)] = true;
                }
            }
            5 => {
                let slot = usize::from(arg) % usize::from(depth);
                let b = input.bytes(RX_CDESC);
                w.rx_cq[slot * RX_CDESC..slot * RX_CDESC + b.len()].copy_from_slice(&b);
            }
            6 => match w.rx.poll(&w.rx_cq[..]) {
                Ok(Some(f)) => {
                    assert!(
                        f.req_id < IDS && w.rx_live[usize::from(f.req_id)],
                        "RX completion for an id not in flight"
                    );
                    assert!(f.len <= CAPACITY, "RX frame longer than its buffer");
                    w.rx_live[usize::from(f.req_id)] = false;
                }
                Ok(None) => {}
                Err(_) => w.reset(),
            },
            7 => {
                let slot = (w.admin_slot()) * admin::ENTRY;
                match w.admin.submit(&mut w.aq[..], Command::get_feature(arg)) {
                    Ok(_) => {
                        assert!(
                            w.admin_wait.is_none(),
                            "second admin command before a response"
                        );
                        w.admin_wait = Some(u16::from_le_bytes([w.aq[slot], w.aq[slot + 1]]));
                    }
                    Err(_) => assert!(
                        w.admin_wait.is_some(),
                        "admin refused without a pending command"
                    ),
                }
            }
            8 => {
                // Ответ или событие: произвольная запись в ACQ или AENQ.
                let slot = usize::from(arg >> 1) % usize::from(depth) * admin::ENTRY;
                let b = input.bytes(admin::ENTRY);
                let mem = if arg & 1 == 0 {
                    &mut w.acq
                } else {
                    &mut w.aenq_mem
                };
                mem[slot..slot + b.len()].copy_from_slice(&b);
            }
            _ => {
                if arg & 1 == 0 {
                    match w.admin.poll(&w.acq[..]) {
                        Ok(Some(r)) => {
                            assert_eq!(
                                Some(r.command_id()),
                                w.admin_wait,
                                "response to another command"
                            );
                            w.admin_wait = None;
                        }
                        Ok(None) => {}
                        Err(_) => w.reset(),
                    }
                } else {
                    let _ = w.aenq.poll(&w.aenq_mem[..]);
                }
            }
        }
        assert!(
            w.tx.in_flight() as usize == w.tx_live.iter().filter(|&&l| l).count(),
            "TX in-flight count"
        );
    }
}

impl World {
    /// Слот AQ, в который ляжет следующая команда (по числу отправленных).
    fn admin_slot(&self) -> usize {
        usize::from(self.admin.submitted()) % usize::from(self.depth)
    }
}
