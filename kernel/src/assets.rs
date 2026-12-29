//! Файлы выпуска через входную точку (`root` и `alias` манифеста): поиск в дереве файлов поколения, которому сейчас
//! идут запросы, и его байты. Разбор запроса и ответ — в процессе HTTP
//! (`httpd/src/assets.rs`).
//!
//! Отдаются только файлы архива выпуска — он подписан и не меняется. Файл,
//! который программа создала или переписала на ходу, считается
//! отсутствующим: содержимое, зависящее от работы программы, отдаёт она.
//!
//! Байты — срез памяти выпуска, без копии. После `release live` память
//! старого выпуска освобождается (`swap::free_later`), а ответ медленному
//! клиенту ещё идёт, поэтому файл держит поколение ([`Pin`]).

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use wsos_gateway::files::{Accepted, BY_ENCODING, BY_IMAGE, ENCODINGS, IMAGES, has_images};
use wsos_manifest::files::{Entry, Files, Found};
use wsos_tmpfs::Kind;

/// Поколения, чью память читают ответы, и сколько их.
static PINS: IrqMutex<Vec<(u32, u32)>> = IrqMutex::new("asset pins", Vec::new());

/// Память поколения не освобождается, пока жив.
pub struct Pin(u32);

impl Pin {
    /// Берётся до поиска файла: [`pinned`] спрашивают после удаления дерева
    /// поколения, и файл, который поиск успел найти, уже учтён.
    fn new(generation: u32) -> Self {
        let mut pins = PINS.lock();
        match pins.iter_mut().find(|p| p.0 == generation) {
            Some(p) => p.1 += 1,
            None => pins.push((generation, 1)),
        }
        Self(generation)
    }
}

impl Drop for Pin {
    fn drop(&mut self) {
        let mut pins = PINS.lock();
        if let Some(i) = pins.iter().position(|p| p.0 == self.0) {
            pins[i].1 -= 1;
            if pins[i].1 == 0 {
                pins.swap_remove(i);
            }
        }
    }
}

/// Читает ли память поколения чей-то ответ.
pub fn pinned(generation: u32) -> bool {
    PINS.lock().iter().any(|p| p.0 == generation)
}

/// Тело ответа.
pub struct Body {
    data: &'static [u8],
    _pin: Pin,
}

impl AsRef<[u8]> for Body {
    fn as_ref(&self) -> &[u8] {
        self.data
    }
}

/// Найденный файл.
pub struct Asset {
    /// Имя без окончания сжатого варианта.
    pub name: String,
    /// Сжатый вариант: номер в [`ENCODINGS`].
    pub encoding: Option<u8>,
    pub vary: u8,
    pub fallback: bool,
    data: &'static [u8],
    pin: Pin,
}

/// Итог поиска.
pub enum Lookup {
    File(Asset),
    Slash,
    Program(usize),
    Status(u16),
}

/// Файл для пути запроса. `accepted` — какие варианты берёт клиент.
pub fn find(files: &Files, path: &[u8], accepted: Accepted) -> Lookup {
    let generation = crate::apps::live();
    let pin = Pin::new(generation);
    let found = crate::fs::with(generation, |tree| {
        // Ссылки раскрываются, но итог обязан лежать в самом каталоге:
        // ссылка на код или на том наружу не выводит.
        let root = match tree.lookup("/", &files.root, true) {
            Ok((root, node)) if matches!(node.kind, Kind::Dir) && root.starts_with("/app/") => root,
            _ => return (Found::Status(404), None),
        };
        let open = |p: &str| -> (Entry, &'static [u8]) {
            let Ok((path, node)) = tree.lookup("/", p, true) else {
                return (Entry::Missing, &[]);
            };
            let inside = path
                .strip_prefix(root.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
            match node.kind {
                _ if !inside => (Entry::Missing, &[]),
                // Ссылка с безобидным именем на исходник.
                Kind::File(_) if files.withheld(&path) => (Entry::Missing, &[]),
                Kind::File(data) => (Entry::File, data),
                Kind::Dir => (Entry::Dir, &[]),
                _ => (Entry::Missing, &[]),
            }
        };
        let mut found = files.resolve(path, |p| open(p).0);
        let Found::File { path, .. } = &mut found else {
            return (found, None);
        };
        let mut data = open(path).1;
        let (mut encoding, mut vary) = (None, 0);
        if has_images(path) {
            let mut best = None;
            for ((suffix, _), accepted) in IMAGES.iter().zip(&accepted[ENCODINGS.len()..]) {
                let name = alloc::format!("{path}{suffix}");
                if let (Entry::File, image) = open(&name) {
                    vary |= BY_IMAGE;
                    if *accepted && image.len() < data.len() {
                        (best, data) = (Some(name), image);
                    }
                }
            }
            if let Some(name) = best {
                *path = name;
                return (found, Some((data, None, vary)));
            }
        }
        for ((i, (suffix, _)), accepted) in (0..).zip(ENCODINGS).zip(accepted) {
            if let (Entry::File, packed) = open(&alloc::format!("{path}{suffix}")) {
                vary |= BY_ENCODING;
                if accepted && encoding.is_none() {
                    (encoding, data) = (Some(i), packed);
                }
            }
        }
        (found, Some((data, encoding, vary)))
    });
    match found {
        Ok((Found::File { path, fallback }, Some((data, encoding, vary)))) => Lookup::File(Asset {
            name: path,
            encoding,
            vary,
            fallback,
            data,
            pin,
        }),
        Ok((Found::Slash, _)) => Lookup::Slash,
        Ok((Found::Program(i), _)) => Lookup::Program(i),
        Ok((Found::Status(code), _)) => Lookup::Status(code),
        _ => Lookup::Status(404),
    }
}

/// Страница ошибки: файл `path` выпуска. Как и у [`find`], созданное
/// программой на ходу не отдаётся, а ссылка из `/app` не выводит.
pub fn page(path: &str) -> Lookup {
    let generation = crate::apps::live();
    let pin = Pin::new(generation);
    let data = crate::fs::with(generation, |tree| match tree.lookup("/", path, true) {
        Ok((real, node)) if real.starts_with("/app/") => match node.kind {
            Kind::File(data) => Some(data),
            _ => None,
        },
        _ => None,
    });
    match data {
        Ok(Some(data)) => Lookup::File(Asset {
            name: String::from(path),
            encoding: None,
            vary: 0,
            fallback: false,
            data,
            pin,
        }),
        _ => Lookup::Status(404),
    }
}

impl Asset {
    pub fn len(&self) -> u64 {
        self.data.len() as u64
    }

    pub fn generation(&self) -> u32 {
        self.pin.0
    }

    /// Тело: байты файла и поколение, которое его держит.
    pub fn body(self) -> Body {
        Body {
            data: self.data,
            _pin: self.pin,
        }
    }
}

/// Каталоги манифеста, которых в поколении нет: запросы к ним получали бы
/// 404 без объяснения.
pub fn check_roots(m: &wsos_manifest::Manifest, generation: u32) {
    use wsos_manifest::server::Action;
    let blocks = m.servers.iter().flat_map(|s| {
        core::iter::once(&s.directives).chain(s.locations.iter().map(|l| &l.directives))
    });
    for d in blocks {
        for page in d.error_page.iter().flatten() {
            if !matches!(crate::fs::lookup(generation, "/", &page.file, true), Ok((_, n)) if matches!(n.kind, Kind::File(_))) {
                log!(
                    "gateway",
                    "WARNING: error_page {}: no such file in the release",
                    page.file
                );
            }
        }
        if let Some(Action::Files(f)) = &d.action {
            let dir = crate::fs::lookup(generation, "/", &f.root, true)
                .is_ok_and(|(_, n)| matches!(n.kind, Kind::Dir));
            if !dir {
                log!(
                    "gateway",
                    "WARNING: root {}: no such directory in the release",
                    f.root
                );
            }
        }
    }
}
