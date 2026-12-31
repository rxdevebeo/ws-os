//! Драйвер storvsc (`kernel/src/blk/storvsc.rs`) против модели хоста Hyper-V.
//! Хост отвечает в выбранный тестом момент — между любыми двумя проверками
//! драйвера: так видно потерянное пробуждение, которого в `tools/test-openvmm.sh`
//! не видно (там задачу опрашивают, а не будят).

#![allow(dead_code, unexpected_cfgs)]

extern crate alloc;

macro_rules! log {
    ($subsystem:expr, $($arg:tt)*) => {
        println!("[{}] {}", $subsystem, format_args!($($arg)*))
    };
}

use blk::storvsc::{self, StorvscDisk};
use blk::{Device, Op};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use wsos_kernel_tests::{metrics, sync, time};
use wsos_store::{BLOCK, Error};

/// Заглушка `kernel/src/blk.rs`; сам драйвер — как есть.
#[path = "../../kernel/src/blk"]
mod blk {
    pub mod storvsc;

    pub const ON_THE_SPOT_US: u64 = 30_000_000;
    pub const SLOW_US: u64 = 30_000_000;
    const BUSY_RETRIES: u32 = 10;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Op {
        Read,
        Write,
        Flush,
        Discard,
    }

    pub enum Device {
        Storvsc(storvsc::StorvscDisk),
    }

    pub struct Found {
        pub name: String,
        pub disk: Device,
    }

    /// Как в ядре: остановка машины в срок ответа не входит.
    #[derive(Default)]
    pub struct Pauses {
        seen: u64,
        resumed: u64,
    }

    impl Pauses {
        pub fn look(&mut self, now: u64) {
            if now.saturating_sub(self.seen) > 5_000_000 {
                self.resumed = now;
            }
            self.seen = now;
        }

        pub fn waited(&self, now: u64, since: u64) -> u64 {
            now.saturating_sub(since.max(self.resumed))
        }
    }

    fn busy_pause(_: u32) -> u64 {
        1000
    }

    fn report_slow(name: std::fmt::Arguments<'_>, _: u64) {
        panic!("{name} waits too long");
    }

    fn count(_: Op, _: u64) {}
}

mod crash {
    pub fn busy_disk_test() {}
}

mod timer {
    /// Нужен только `rescan`, а его тест не зовёт.
    pub async fn sleep_ms(_: u64) {
        panic!("nobody sleeps here");
    }
}

mod user {
    /// Уступает исполнителю один круг.
    pub async fn yield_now() {
        let mut waited = false;
        std::future::poll_fn(|cx| {
            if std::mem::replace(&mut waited, true) {
                return std::task::Poll::Ready(());
            }
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        })
        .await;
    }
}

/// Шина и хост: один контроллер с одним диском.
mod vmbus {
    use std::collections::VecDeque;
    use std::future::Future;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};
    use wsos_hyperv::PAGE;
    use wsos_hyperv::ring::{Kind, Packet, ReceiveError, Received, SendError};

    pub const BLOCKS: u64 = 1 << 20;
    pub type Failure = &'static str;

    pub struct Offer {
        pub channel: u32,
    }

    pub struct Shared {
        pub phys: u64,
        bytes: usize,
    }

    impl Shared {
        pub fn new(frames: u64) -> Option<Self> {
            let bytes = frames as usize * PAGE;
            let words = Box::leak(vec![0u64; (bytes + PAGE) / 8].into_boxed_slice());
            let phys = (words.as_mut_ptr() as u64).next_multiple_of(PAGE as u64);
            Some(Self { phys, bytes })
        }

        pub fn at<T>(&self, offset: usize) -> *const T {
            assert!(offset + size_of::<T>() <= self.bytes);
            (self.phys as usize + offset) as *const T
        }
    }

    pub struct Host {
        /// Команды без ответа: номер, пакет, адрес буфера.
        pub asked: Vec<(u64, Vec<u8>, u64)>,
        answers: VecDeque<(u64, Vec<u8>)>,
        /// Ответить на всё, когда драйвер заглянет в кольцо столько раз; 0 —
        /// отвечать сразу.
        after: u64,
        looks: u64,
    }

    pub static HOST: Mutex<Host> =
        Mutex::new(Host { asked: Vec::new(), answers: VecDeque::new(), after: 0, looks: 0 });

    impl Host {
        pub fn answer_after(&mut self, looks: u64) {
            (self.after, self.looks) = (looks, 0);
        }

        pub fn answer_all(&mut self) {
            for (id, packet, buffer) in std::mem::take(&mut self.asked) {
                self.answers.push_back((id, answer(&packet, buffer)));
            }
        }
    }

    /// Выполняет команду и составляет ответ на неё.
    fn answer(packet: &[u8], buffer: u64) -> Vec<u8> {
        let mut out = vec![0; 64];
        out[0] = 1;
        let cdb = &packet[28..44];
        let (target, len) = (packet[18], u32::from_le_bytes(packet[24..28].try_into().unwrap()));
        // SAFETY: буфер места драйвера, до ответа он принадлежит хосту.
        let data = match len {
            0 => &mut [][..],
            n => unsafe { std::slice::from_raw_parts_mut(buffer as *mut u8, n as usize) },
        };
        let lba = || u64::from_be_bytes(cdb[2..10].try_into().unwrap());
        match cdb[0] {
            0x12 => data[8..20].copy_from_slice(b"Msft    Disk"),
            0xa0 => data[3] = if target == 0 { 8 } else { 0 },
            0x9e => {
                data[..8].copy_from_slice(&(BLOCKS - 1).to_be_bytes());
                data[8..12].copy_from_slice(&4096u32.to_be_bytes());
            }
            0x88 => data.fill(lba() as u8),
            0x8a | 0x35 => {}
            other => panic!("unknown command {other:#x}"),
        }
        out[14] = 1;
        out[24..28].copy_from_slice(&len.to_le_bytes());
        out
    }

    pub struct Channel;

    impl Channel {
        pub fn gone(&self) -> bool {
            false
        }

        pub fn send(&mut self, kind: Kind, number: u64, payload: &[u8]) -> Result<(), SendError> {
            let buffer = match kind {
                Kind::Direct(ranges) => ranges[0].frames[0] * PAGE as u64,
                _ => 0,
            };
            let mut host = HOST.lock().unwrap();
            host.asked.push((number, payload.to_vec(), buffer));
            if host.after == 0 {
                host.answer_all();
            }
            Ok(())
        }

        pub fn receive<'b>(
            &mut self,
            buffer: &'b mut [u8],
        ) -> Result<Option<Packet<'b>>, ReceiveError> {
            let mut host = HOST.lock().unwrap();
            host.looks += 1;
            if host.looks == host.after {
                host.answer_all();
            }
            let Some((transaction, payload)) = host.answers.pop_front() else {
                return Ok(None);
            };
            let out = &mut buffer[..payload.len()];
            out.copy_from_slice(&payload);
            Ok(Some(Packet { kind: Received::Completion { transaction }, payload: out }))
        }

        /// Настройка протокола: согласие и 256 КиБ в одной команде.
        pub async fn request<'b>(
            &mut self,
            _: u64,
            _: &[u8],
            buffer: &'b mut [u8],
        ) -> Result<&'b [u8], Failure> {
            let out = &mut buffer[..64];
            out.fill(0);
            out[0] = 1;
            out[24..28].copy_from_slice(&0x40000u32.to_le_bytes());
            Ok(out)
        }
    }

    pub fn wait<T>(work: impl Future<Output = T>) -> T {
        let mut work = std::pin::pin!(work);
        match work.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("the model answers at once"),
        }
    }

    pub fn take(_: wsos_hyperv::Guid) -> Vec<Offer> {
        vec![Offer { channel: 1 }]
    }

    pub fn open(_: &Offer, _: u64) -> Result<Channel, Failure> {
        Ok(Channel)
    }
}

struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

struct Task<'a> {
    work: Pin<Box<dyn Future<Output = Result<(), Error>> + 'a>>,
    woken: Arc<Flag>,
}

/// Исполнитель ядра: опрашивает только разбуженных, на каждом круге забирает
/// ответы. `false` — все ответы получены, а разбудить задачу некому.
fn finishes(mut tasks: Vec<Task<'_>>) -> bool {
    while !tasks.is_empty() {
        let mut ran = false;
        tasks.retain_mut(|t| {
            if !t.woken.0.swap(false, Ordering::Relaxed) {
                return true;
            }
            ran = true;
            let waker = Waker::from(t.woken.clone());
            match t.work.as_mut().poll(&mut Context::from_waker(&waker)) {
                Poll::Ready(result) => {
                    result.expect("the disk works");
                    false
                }
                Poll::Pending => true,
            }
        });
        storvsc::poll();
        if ran || tasks.iter().any(|t| t.woken.0.load(Ordering::Relaxed)) {
            continue;
        }
        let mut host = vmbus::HOST.lock().unwrap();
        if host.asked.is_empty() {
            return false;
        }
        host.answer_all();
    }
    true
}

/// Чтение `count` блоков без соседей: по команде на блок.
fn read<'a>(disk: &'a StorvscDisk, items: &'a mut [(u64, Box<[u8; BLOCK]>)]) -> Task<'a> {
    let woken = Arc::new(Flag(AtomicBool::new(true)));
    Task { work: Box::pin(disk.run(Op::Read, items, 0)), woken }
}

fn blocks(first: u64, count: u64) -> Vec<(u64, Box<[u8; BLOCK]>)> {
    (0..count).map(|i| (first + 2 * i, Box::new([0xEE; BLOCK]))).collect()
}

#[test]
fn a_task_waiting_for_a_slot_is_woken_whenever_the_host_answers() {
    let found = storvsc::disks();
    let [found] = &found[..] else { panic!("{} disks", found.len()) };
    let Device::Storvsc(disk) = &found.disk;
    assert_eq!(disk.blocks(), vmbus::BLOCKS);
    // Мест 8: пачке на 20 команд их не хватает, а вторая ждёт первую.
    for others in [0, 3] {
        for looks in 1..=120 {
            vmbus::HOST.lock().unwrap().answer_after(looks);
            let (mut long, mut short) = (blocks(3, 20), blocks(101, others));
            let mut tasks = vec![read(disk, &mut long)];
            if others != 0 {
                tasks.push(read(disk, &mut short));
            }
            assert!(
                finishes(tasks),
                "answers at look {looks} into the ring, {others} commands beside: a task sleeps forever"
            );
            for (block, data) in long.iter().chain(&short) {
                assert!(data.iter().all(|b| *b == *block as u8), "wrong data in block {block}");
            }
        }
    }
}
