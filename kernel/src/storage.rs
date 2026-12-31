//! Общее у хранилищ `/data`, `/db` и `/files`: назначение дисков,
//! печать блоков и диск, который не ждёт.

use crate::blk::Device;
use crate::sync::IrqMutex;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use wsos_cipher::{Cipher, Cpu, Random, Secret};
use wsos_store::{BLOCK, Block, Disk, Error, Guard, Sum};

/// Назначение диска в его суперблоке: диск `/db` не примут за том `/data`.
pub const DATA: u8 = 1;
pub const DB: u8 = 2;
/// Суперблок `/files` — тот же формат, хранилище своё (`wsos-files`).
pub const FILES: u8 = wsos_files::ROLE;
const _: () = assert!(FILES != DATA && FILES != DB);

/// Печать шифрованного диска.
pub const CIPHER: u8 = wsos_cipher::ID;

pub type Seals = Box<dyn Guard + Send>;

/// Манифест требует шифровать диски (`encrypt = true`).
pub fn encrypt() -> bool {
    crate::apps::get().is_some_and(|m| m.encrypt)
}

/// Чем считать шифр: инструкциями процессора, если они есть.
fn cpu() -> Cpu {
    // SAFETY: диски печатает и читает только ядро CPU 0 (`claim` это проверяет),
    // а оно не вытесняется: между `claim` и следующим входом в программу xmm
    // никто не займёт.
    unsafe { Cpu::detect(crate::user::fpu::claim) }
}

const RANDOM: Random = Random {
    fill: crate::rng::fill,
    copy_of: || {
        let [a, b] = crate::vmgenid::current();
        a ^ b.rotate_left(32)
    },
};

/// Печать блоков диска `role` по её виду и закрытому ключу из суперблока.
/// Шифр открывается ключом хранилища: пока тот заперт — `None`.
pub fn guard(role: u8) -> impl Fn(u8, &[u8]) -> Option<Seals> {
    move |id, keys| match id {
        0 => Some(Box::new(Sum)),
        _ => Some(Box::new(opened(role, id, keys)?)),
    }
}

/// Шифр диска по закрытому ключу из его суперблока.
pub fn opened(role: u8, id: u8, keys: &[u8]) -> Option<Cipher> {
    if id != CIPHER {
        return None;
    }
    let cpu = cpu();
    let disk = wsos_cipher::unwrap(cpu, &*crate::vaultkey::own()?, role, keys)?;
    Cipher::new(cpu, RANDOM, disk, keys)
}

/// Печать для разметки пустого диска `role`: шифр с новым ключом, если его
/// требует манифест.
pub fn fresh(role: u8) -> Result<Seals, &'static str> {
    match encrypt() {
        true => Ok(Box::new(cipher(role)?)),
        false => Ok(Box::new(Sum)),
    }
}

/// Шифр с новым ключом.
pub fn cipher(role: u8) -> Result<Cipher, &'static str> {
    const RNG: &str = "no random numbers";
    let machine = crate::vaultkey::own().ok_or("the vault key is not open")?;
    let cpu = cpu();
    let mut disk = Secret::default();
    let mut nonce = [0; 12];
    crate::rng::fill(&mut disk[..]).map_err(|()| RNG)?;
    crate::rng::fill(&mut nonce).map_err(|()| RNG)?;
    let keys = wsos_cipher::wrap(cpu, &machine, role, &disk, nonce);
    Cipher::new(cpu, RANDOM, disk, &keys).ok_or(RNG)
}

/// Почему программам нельзя запускаться: диск не шифрован, хотя должен, или не
/// открылся. До перезагрузки это не меняется.
static REFUSALS: IrqMutex<Vec<String>> = IrqMutex::new("disk refusals", Vec::new());
/// Смонтированные диски: где и шифрован ли.
static MOUNTS: IrqMutex<Vec<(&str, bool)>> = IrqMutex::new("encrypted mounts", Vec::new());

/// Почему хранилище не смонтировано. Чинить нечитаемый суперблок ядру нельзя,
/// поэтому называются его блоки: дальше — копия диска.
pub fn unread(e: Error) -> String {
    match e {
        Error::Unread([a, b]) => alloc::format!(
            "blocks {a} and {b} of {BLOCK} bytes cannot be read: both copies of one superblock; copy the disk"
        ),
        e => alloc::format!("{e:?}"),
    }
}

pub fn refuse(subsystem: &'static str, why: String) {
    log!(subsystem, "ERROR: {why}");
    REFUSALS.lock().push(why);
}

pub fn refusal() -> Option<String> {
    let list = REFUSALS.lock();
    (!list.is_empty()).then(|| list.join("; "))
}

/// Диск `mount` смонтирован. Нешифрованный при `encrypt = true` открывается —
/// выгрузить данные, — но программ на нём не будет.
pub fn mounted(subsystem: &'static str, mount: &'static str, encrypted: bool) {
    MOUNTS.lock().push((mount, encrypted));
    if encrypted {
        let how = if cpu().is_fast() { "AES instructions" } else { "no AES instructions: slow" };
        log!(subsystem, "{mount} is encrypted: AES-256-GCM, {how}");
    } else if encrypt() {
        refuse(
            subsystem,
            alloc::format!("encrypt = true, but the disk of {mount} is not encrypted: export the data, wipe the disk, import"),
        );
    }
}

/// Пустой диск не размечен: шифровать нечем.
pub fn unformatted(subsystem: &'static str, disk: &str, why: &str) {
    refuse(
        subsystem,
        alloc::format!("encrypt = true, but {why}: the blank disk {disk} is not formatted"),
    );
}

/// Диск `mount` не открылся: его ключ закрыт другим ключом хранилища.
pub fn unopened(subsystem: &'static str, mount: &'static str) {
    refuse(
        subsystem,
        alloc::format!("the disk of {mount} is encrypted, and the vault key does not open it: after vault recover reboot; after vault reset its data is lost, wipe the disk"),
    );
}

pub fn mounts() -> Vec<(&'static str, bool)> {
    MOUNTS.lock().clone()
}

pub fn empty_block() -> Box<Block> {
    Box::new([0; BLOCK])
}

/// Начинается ли диск с метки прежнего формата.
pub fn marked(d: &mut Device, magic: &[u8; 8]) -> bool {
    let mut b = empty_block();
    (0..2).any(|at| d.read(at, &mut b).is_ok() && b.starts_with(magic))
}

/// Диск для операций хранилища: на месте не читает, а запоминает, чего не
/// хватило; записи копит.
#[derive(Default)]
pub struct Gate {
    pub blocks: BTreeMap<u64, Box<Block>>,
    pub want: Option<u64>,
    /// Блоки, чья печать не сошлась, со второй половины зеркала; `None` — их
    /// там нет.
    pub others: BTreeMap<u64, Option<Box<Block>>>,
    /// Какой из них нужен. Просит только том `/data`: зеркало есть у него.
    pub want_other: Option<u64>,
    pub writes: Vec<(u64, Box<Block>)>,
}

impl Disk for Gate {
    fn blocks(&self) -> u64 {
        u64::MAX
    }
    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        match self.blocks.get(&block) {
            Some(b) => {
                *buf = **b;
                Ok(())
            }
            None => {
                self.want = Some(block);
                Err(Error::Io)
            }
        }
    }
    fn read_other(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        match self.others.get(&block) {
            Some(Some(b)) => {
                *buf = **b;
                Ok(())
            }
            Some(None) => Err(Error::Io),
            None => {
                self.want_other = Some(block);
                Err(Error::Io)
            }
        }
    }
    fn write(&mut self, block: u64, buf: &Block) -> Result<(), Error> {
        self.writes.push((block, Box::new(*buf)));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}
