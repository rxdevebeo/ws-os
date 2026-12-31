//! Файлы выпуска (`root` и `alias` манифеста, п. 2) и файлы
//! хранилища `/files` из `X-Accel-Redirect`. Ищет и держит их ядро, процессу
//! достаётся дескриптор; байты клиенту шлёт тоже ядро ([`Op::Send`]), без копии
//! через процесс.

use crate::client::State;
use crate::sys;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString as _};
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::future::poll_fn;
use core::task::{Poll, Waker};
use sha2::{Digest as _, Sha256};
use wsos_gateway::{Stop, accel};
use wsos_gateway::files::{Accepted, ENCODINGS};
use wsos_gateway::ring3::{AssetAsk, AssetFound, Get, MAX_BUF, Op, Put};
use wsos_httpd::local::Local;
use wsos_manifest::files::{Entry, Found};
use wsos_manifest::server::Action;

const EAGAIN: i64 = 11;

/// Байт файла между передачами управления, пока считается тег.
const HASH_STEP: usize = 64 * 1024;

/// Дескриптор файла; закрывается при сбросе.
pub struct File(pub u32);

impl Drop for File {
    fn drop(&mut self) {
        sys::call(Op::Close, self.0, 0, &mut []);
    }
}

/// Найденный файл выпуска.
pub struct Asset {
    /// Имя без окончания сжатого варианта.
    pub name: String,
    pub encoding: Option<&'static str>,
    pub vary: u8,
    pub fallback: bool,
    pub len: u64,
    pub file: File,
    generation: u32,
}

/// Итог поиска.
pub enum Lookup {
    File(Asset),
    Slash,
    Program(usize),
    Status(u16),
}

/// Файл для пути запроса в блоке `block` (сервер и его `location`). `accepted`
/// — какие из [`ENCODINGS`] берёт клиент.
pub fn find(
    state: &State,
    block: (usize, Option<usize>),
    path: &[u8],
    accepted: Accepted,
) -> Lookup {
    if path.len() > AssetAsk::MAX_PATH {
        return nowhere(state, block, path);
    }
    let ask = AssetAsk {
        server: block.0 as u32,
        location: block.1.map(|l| l as u32),
        accepted,
        page: 0,
        path,
    };
    look(state, &ask)
}

fn look(state: &State, ask: &AssetAsk<'_>) -> Lookup {
    let mut buf = [0; MAX_BUF];
    let mut p = Put::new(&mut buf);
    ask.put(&mut p);
    let len = p.len() as u64;
    if state.call(Op::Asset, len, &mut buf) < 0 {
        return Lookup::Status(503);
    }
    match AssetFound::get(&buf) {
        Some(AssetFound::File {
            fd,
            len,
            generation,
            encoding,
            vary,
            fallback,
            name,
        }) => Lookup::File(Asset {
            name: String::from_utf8_lossy(name).into_owned(),
            encoding: encoding
                .and_then(|i| ENCODINGS.get(usize::from(i)))
                .map(|e| e.1),
            vary,
            fallback,
            len,
            file: File(fd),
            generation,
        }),
        Some(AssetFound::Slash) => Lookup::Slash,
        Some(AssetFound::Program(i)) => Lookup::Program(i as usize),
        Some(AssetFound::Status(code)) => Lookup::Status(code),
        None => Lookup::Status(404),
    }
}

/// Страница ошибки больше не читается: её шлют из памяти процесса.
const MAX_PAGE: u64 = 64 * 1024;

/// Страница `error_page` блока для кода `code`.
pub async fn error_page(state: &State, block: (usize, Option<usize>), code: u16) -> Option<Vec<u8>> {
    let ask = AssetAsk {
        server: block.0 as u32,
        location: block.1.map(|l| l as u32),
        accepted: [false; 4],
        page: code,
        path: b"",
    };
    let Lookup::File(asset) = look(state, &ask) else {
        return None;
    };
    if asset.len == 0 || asset.len > MAX_PAGE {
        return None;
    }
    let mut out = alloc::vec![0; asset.len as usize];
    let mut at = 0;
    while at < out.len() {
        let n = sys::read(asset.file.0, &mut out[at..]);
        at += usize::try_from(n).ok().filter(|&n| n > 0)?;
        wsos_httpd::task::yield_now().await;
    }
    Some(out)
}

/// Путь длиннее любого имени файла: ответ блока на отсутствующий файл.
fn nowhere(state: &State, (server, location): (usize, Option<usize>), path: &[u8]) -> Lookup {
    let server = &state.setup.manifest.servers[server];
    let own = location.and_then(|l| server.locations[l].directives.action.as_ref());
    let Some(Action::Files(files)) = own.or(server.directives.action.as_ref()) else {
        return Lookup::Status(404);
    };
    match files.resolve(path, |_| Entry::Missing) {
        Found::Program(i) => Lookup::Program(i),
        Found::Status(code) => Lookup::Status(code),
        _ => Lookup::Status(404),
    }
}

/// Файл в таблице тегов: выпуск, имя и сжатие.
type Key = (u32, String, Option<&'static str>);

/// Теги файлов. Записей не больше, чем файлов в выпуске.
static TAGS: Local<BTreeMap<Key, [u8; 16]>> = Local::new(BTreeMap::new());

/// Чьи теги считаются сейчас и кто их ждёт.
static COUNTING: Local<Vec<(Key, Vec<Waker>)>> = Local::new(Vec::new());

/// Право считать тег файла; уходит — ждущие смотрят в таблицу снова.
struct Turn(Key);

impl Drop for Turn {
    fn drop(&mut self) {
        let done: Vec<_> = COUNTING.get().extract_if(.., |c| c.0 == self.0).collect();
        done.into_iter().flat_map(|c| c.1).for_each(Waker::wake);
    }
}

impl Asset {
    /// Сильный тег: начало SHA-256 содержимого. Считается при первом запросе
    /// файла; у того же файла в следующем выпуске тег прежний, и копия у
    /// браузера остаётся годной. `None` — файл не читается.
    pub async fn etag(&self) -> Option<String> {
        let key = (self.generation, self.name.clone(), self.encoding);
        let known = TAGS.get().get(&key).copied();
        let hash = match known {
            Some(hash) => hash,
            None => self.counted(key).await?,
        };
        let mut out = String::with_capacity(34);
        out.push('"');
        for b in hash {
            let _ = write!(out, "{b:02x}");
        }
        out.push('"');
        Some(out)
    }

    /// Считает тег один на всех, кто спросил файл разом: чтение и хеш большого
    /// файла идут на том же ядре, что и запросы. Ушёл считавший — считает
    /// следующий.
    async fn counted(&self, key: Key) -> Option<[u8; 16]> {
        let _turn = poll_fn(|cx| {
            let mut counting = COUNTING.get();
            if let Some((_, waiting)) = counting.iter_mut().find(|c| c.0 == key) {
                if !waiting.iter().any(|w| w.will_wake(cx.waker())) {
                    waiting.push(cx.waker().clone());
                }
                return Poll::Pending;
            }
            counting.push((key.clone(), Vec::new()));
            Poll::Ready(Turn(key.clone()))
        })
        .await;
        // Пока ждали, тег мог появиться.
        let known = TAGS.get().get(&key).copied();
        if known.is_some() {
            return known;
        }
        let hash = self.hash().await?;
        TAGS.get().insert(key, hash);
        Some(hash)
    }

    async fn hash(&self) -> Option<[u8; 16]> {
        let mut sha = Sha256::new();
        let mut part = alloc::vec![0; HASH_STEP.min(self.len as usize + 1)];
        loop {
            let n = sys::read(self.file.0, &mut part);
            match usize::try_from(n).ok()? {
                0 => break,
                n => sha.update(&part[..n]),
            }
            wsos_httpd::task::yield_now().await;
        }
        let mut hash = [0; 16];
        hash.copy_from_slice(&sha.finalize()[..16]);
        Some(hash)
    }
}

/// Выпуска больше нет: его теги не нужны.
pub fn forget(generation: u32) {
    TAGS.get().retain(|k, _| k.0 != generation);
}

/// Файл хранилища, который назвал последний ответ программы в канале `up`.
pub fn stored(state: &State, up: u32) -> Result<Option<accel::Found<File>>, Stop> {
    let mut buf = [0; MAX_BUF];
    let fd = state.call(Op::Stored, up.into(), &mut buf);
    if fd == -EAGAIN {
        return Err(Stop::Error(503, "Service Unavailable", Some(1)));
    }
    Ok(found(fd, &buf))
}

fn found(fd: i64, buf: &[u8]) -> Option<accel::Found<File>> {
    let file = File(u32::try_from(fd).ok()?);
    let mut g = Get(buf);
    let len = g.u64()?;
    let tag = usize::from(g.u8()?);
    let etag = core::str::from_utf8(g.bytes(tag)?).ok()?.to_string();
    Some(accel::Found { file, len, etag })
}
