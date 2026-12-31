//! Портит в образе диска `/data` служебный каталог `.wsos`: такой том ядро
//! обязано принять (`tools/test-volume-damaged.sh`).
//!   system_file ОБРАЗ             на месте каталога — обычный файл
//!   system_file ОБРАЗ ИМЯ ДЛИНА   в каталоге — пустой файл такой длины

use std::error::Error;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use wsos_store::{BLOCK, Block, Disk, Error as StoreError, Guard, Kind, ROOT, Store, Sum};

/// Назначение диска `/data` (`kernel/src/storage.rs`).
const DATA: u8 = 1;
const DIR: &str = ".wsos";

struct Image(File);

impl Image {
    fn at(&mut self, block: u64) -> Result<&mut File, StoreError> {
        let place = SeekFrom::Start(block * BLOCK as u64);
        self.0.seek(place).map_err(|_| StoreError::Io)?;
        Ok(&mut self.0)
    }
}

impl Disk for Image {
    fn blocks(&self) -> u64 {
        self.0.metadata().map_or(0, |m| m.len() / BLOCK as u64)
    }
    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), StoreError> {
        self.at(block)?.read_exact(buf).map_err(|_| StoreError::Io)
    }
    fn write(&mut self, block: u64, buf: &Block) -> Result<(), StoreError> {
        self.at(block)?.write_all(buf).map_err(|_| StoreError::Io)
    }
    fn flush(&mut self) -> Result<(), StoreError> {
        self.0.sync_all().map_err(|_| StoreError::Io)
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args().nth(1).ok_or("usage: system_file DISK_IMAGE [NAME LENGTH]")?;
    let mut disk = Image(OpenOptions::new().read(true).write(true).open(path)?);
    let guard = |id: u8, _: &[u8]| -> Option<Box<dyn Guard + Send>> { (id == Sum.id()).then(|| Box::new(Sum) as _) };
    let failed = |e: StoreError| format!("{e:?}");
    let mut store = Store::mount_as(&mut disk, DATA, guard).map_err(failed)?.ok_or("no store")?;
    let dir = store.resolve(DIR).map_err(failed)?;
    if let (Some(name), Some(len)) = (std::env::args().nth(2), std::env::args().nth(3)) {
        let id = store.create(dir, &name, Kind::File, 0o600).map_err(failed)?;
        store.set_len(&mut disk, id, len.parse()?).map_err(failed)?;
        store.commit(&mut disk, true).map_err(failed)?;
        println!("{DIR}/{name}: an empty file of {len} bytes");
        return Ok(());
    }
    let names: Vec<String> = store.list(dir).map_err(failed)?.map(|(n, _)| n.to_owned()).collect();
    for name in &names {
        store.remove(dir, name).map_err(failed)?;
    }
    store.remove(ROOT, DIR).map_err(failed)?;
    store.create(ROOT, DIR, Kind::File, 0o644).map_err(failed)?;
    store.commit(&mut disk, true).map_err(failed)?;
    println!("{DIR}: a file instead of a directory with {} files", names.len());
    Ok(())
}
