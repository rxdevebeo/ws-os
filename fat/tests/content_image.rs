//! Читает образ, собранный tools/content.sh, и сверяет файлы с исходниками.
//! Без образа тест пропускается.

use std::cell::Cell;
use std::future::Future;
use std::path::Path;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use wsos_fat::{BLOCK_SIZE, BlockDevice, ShortName, Volume};

/// Устройство в памяти отвечает сразу, поэтому футуры завершаются за один опрос.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
}

/// Образ в памяти; считает запросы к устройству.
struct Image(Vec<u8>, Cell<u64>);

impl BlockDevice for &Image {
    type Error = ();

    async fn read_blocks(&self, lba: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.1.set(self.1.get() + 1);
        let start = lba as usize * BLOCK_SIZE;
        buf.copy_from_slice(self.0.get(start..start + buf.len()).ok_or(())?);
        Ok(())
    }

    fn num_blocks(&self) -> u64 {
        (self.0.len() / BLOCK_SIZE) as u64
    }
}

fn name(s: &str) -> ShortName {
    let mut out = [b' '; 11];
    let (base, ext) = s.split_once('.').unwrap_or((s, ""));
    out[..base.len()].copy_from_slice(base.as_bytes());
    out[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
    out
}

fn read_all(volume: &Volume<&Image>, path: &[ShortName], chunk: usize) -> Vec<u8> {
    let entry = block_on(volume.lookup(path))
        .unwrap()
        .expect("file not found");
    let mut reader = volume.reader(&entry);
    let mut out = Vec::new();
    let mut buf = vec![0u8; chunk];
    loop {
        let n = block_on(volume.read(&mut reader, &mut buf)).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

#[test]
fn reads_content_image() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let Ok(bytes) = std::fs::read(root.join("out/content.img")) else {
        eprintln!("out/content.img нет, тест пропущен (соберите tools/content.sh)");
        return;
    };
    let image = Image(bytes, Cell::new(0));
    let volume = block_on(Volume::open(&image)).unwrap();

    let index = std::fs::read(root.join("site/INDEX.HTM")).unwrap();
    assert_eq!(read_all(&volume, &[name("INDEX.HTM")], 4096), index);
    let docs = std::fs::read(root.join("site/DOCS/INDEX.HTM")).unwrap();
    assert_eq!(
        read_all(&volume, &[name("DOCS"), name("INDEX.HTM")], 100),
        docs
    );

    // Время записи — время изменения исходника в UTC с шагом 2 с.
    let entry = block_on(volume.lookup(&[name("INDEX.HTM")]))
        .unwrap()
        .unwrap();
    let modified = wsos_fat::DateTime::from_fat(entry.modified).expect("no FAT timestamp");
    let mtime = std::fs::metadata(root.join("site/INDEX.HTM"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(unix_seconds(modified), mtime / 2 * 2);

    let big = std::fs::read(root.join("out/gen/BIG.BIN")).unwrap();
    // Порции, не кратные блоку, проверяют чтение через границы блоков и кластеров.
    let before = image.1.get();
    assert_eq!(read_all(&volume, &[name("BIG.BIN")], 4096), big);
    // Файл лежит непрерывно: порция 4 КиБ — один запрос данных, плюс редкие чтения
    // FAT (128 записей на блок) и поиск в каталоге.
    let requests = image.1.get() - before;
    let portions = big.len().div_ceil(4096) as u64;
    assert!(
        requests <= portions + portions / 8 + 8,
        "{requests} requests for {portions} portions"
    );
    assert_eq!(read_all(&volume, &[name("BIG.BIN")], 1000), big);

    assert_eq!(block_on(volume.lookup(&[name("NOPE.HTM")])).unwrap(), None);
    assert_eq!(
        block_on(volume.lookup(&[name("INDEX.HTM"), name("X")])).unwrap(),
        None
    );
    assert!(
        block_on(volume.lookup(&[name("DOCS")]))
            .unwrap()
            .unwrap()
            .is_dir
    );
}

/// Секунды Unix для даты по григорианскому календарю (алгоритм days_from_civil).
fn unix_seconds(t: wsos_fat::DateTime) -> u64 {
    let (y, m, d) = (i64::from(t.year), i64::from(t.month), i64::from(t.day));
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (days * 86_400 + i64::from(t.hour) * 3600 + i64::from(t.minute) * 60 + i64::from(t.second))
        as u64
}
