//! Статический сайт: путь URL → имена 8.3, `Content-Type` по расширению,
//! `GET`/`HEAD`, коды ошибок. Файловую систему предоставляет ядро через `Site`.

use picoserve::ResponseSent;
use picoserve::io::{Read, Write};
use picoserve::request::{Path, Request};
use picoserve::response::{Content, IntoResponse, Response, ResponseWriter, StatusCode};
use picoserve::routing::PathRouterService;

use crate::conditional::{self, CACHE_CONTROL, ETag, HttpDate};

/// Максимальная длина пути URL в байтах.
pub const MAX_PATH_LEN: usize = 128;
/// Максимальная глубина пути (число сегментов).
pub const MAX_DEPTH: usize = 8;
/// Порция тела ответа.
pub const CHUNK: usize = 4096;

/// Имя 8.3 в формате записи каталога FAT: 8 байт имени и 3 байта расширения,
/// дополненные пробелами.
pub type ShortName = [u8; 11];

const INDEX: ShortName = *b"INDEX   HTM";

/// Ошибка хранилища: чтение блока не удалось или файловая система повреждена.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageError;

/// Содержимое сайта.
#[allow(async_fn_in_trait)]
pub trait Site: Sync {
    type File: SiteFile;

    /// Открывает файл по пути из имён 8.3 от корня.
    /// `Ok(None)` — файла нет или по пути лежит каталог.
    /// Сайт живёт всё время работы, поэтому файл может ссылаться на него.
    async fn open(&'static self, path: &[ShortName]) -> Result<Option<Self::File>, StorageError>;
}

/// Открытый файл: известная длина и последовательное чтение.
// Исполнитель однопоточный, Send для future не нужен.
/// Ресурс освобождается при удалении значения.
#[allow(async_fn_in_trait)]
pub trait SiteFile {
    fn size(&self) -> u64;

    /// Время последнего изменения в UTC, если известно (`Last-Modified`).
    fn modified(&self) -> Option<HttpDate>;

    /// Идентичность содержимого для `ETag`: другой файл или другая версия
    /// файла даёт другое значение вместе с длиной и временем изменения.
    fn id(&self) -> u64;

    /// Читает следующие байты; 0 — конец файла.
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, StorageError>;
}

/// Путь из имён 8.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SitePath {
    names: [ShortName; MAX_DEPTH],
    len: usize,
}

impl SitePath {
    pub fn names(&self) -> &[ShortName] {
        &self.names[..self.len]
    }

    fn push(&mut self, name: ShortName) -> Result<(), PathError> {
        let slot = self.names.get_mut(self.len).ok_or(PathError::NotFound)?;
        *slot = name;
        self.len += 1;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// `400`: `..`, `%`, слишком длинный или не абсолютный путь.
    BadRequest,
    /// `404`: сегмент не является именем 8.3.
    NotFound,
}

/// Разбирает путь URL (без строки запроса) в имена 8.3.
/// Путь, оканчивающийся на `/`, указывает на `INDEX.HTM` в каталоге.
pub fn parse_path(path: &str) -> Result<SitePath, PathError> {
    let rest = path.strip_prefix('/').ok_or(PathError::BadRequest)?;
    if path.len() > MAX_PATH_LEN || path.contains('%') || rest.split('/').any(|s| s == "..") {
        return Err(PathError::BadRequest);
    }
    let mut out = SitePath {
        names: [[b' '; 11]; MAX_DEPTH],
        len: 0,
    };
    let mut segments = rest.split('/').peekable();
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        if last && segment.is_empty() {
            out.push(INDEX)?;
        } else {
            out.push(short_name(segment).ok_or(PathError::NotFound)?)?;
        }
    }
    Ok(out)
}

/// Символы, допустимые в имени 8.3 помимо букв и цифр. `tools/content.sh`
/// проверяет имена в `site/` по тому же набору.
fn is_name_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"_~!#$&'(){}@^-".contains(&c)
}

/// Имя 8.3 из сегмента URL; регистр не важен.
pub fn short_name(segment: &str) -> Option<ShortName> {
    let (base, ext) = segment.split_once('.').unwrap_or((segment, ""));
    let valid = |part: &str, max: usize| part.len() <= max && part.bytes().all(is_name_char);
    if base.is_empty() || !valid(base, 8) || !valid(ext, 3) {
        return None;
    }
    // `NAME.` без расширения не считаем допустимым.
    if ext.is_empty() && segment.ends_with('.') {
        return None;
    }
    let mut name = [b' '; 11];
    for (dst, src) in name.iter_mut().zip(base.bytes()) {
        *dst = src.to_ascii_uppercase();
    }
    for (dst, src) in name[8..].iter_mut().zip(ext.bytes()) {
        *dst = src.to_ascii_uppercase();
    }
    Some(name)
}

/// `Content-Type` по расширению имени 8.3.
pub fn content_type(name: &ShortName) -> &'static str {
    match &name[8..] {
        b"HTM" => "text/html; charset=utf-8",
        b"CSS" => "text/css; charset=utf-8",
        b"JS " => "text/javascript; charset=utf-8",
        b"TXT" => "text/plain; charset=utf-8",
        b"SVG" => "image/svg+xml",
        b"PNG" => "image/png",
        b"JPG" => "image/jpeg",
        b"GIF" => "image/gif",
        b"ICO" => "image/x-icon",
        _ => "application/octet-stream",
    }
}

/// Тело ответа из файла. Для `HEAD` заголовки те же, тело не пишется.
struct FileBody<F> {
    file: F,
    content_type: &'static str,
    include_body: bool,
}

impl<F: SiteFile> Content for FileBody<F> {
    fn content_type(&self) -> &'static str {
        self.content_type
    }

    fn content_length(&self) -> usize {
        self.file.size() as usize
    }

    async fn write_content<W: Write>(mut self, mut writer: W) -> Result<(), W::Error> {
        if !self.include_body {
            return Ok(());
        }
        let mut chunk = [0u8; CHUNK];
        let mut left = self.file.size();
        while left > 0 {
            let want = chunk.len().min(left as usize);
            // Заголовки уже отправлены, сменить статус нельзя. При ошибке ответ
            // обрывается раньше Content-Length; реализация `Site` должна при этом
            // сбросить соединение (ядро так и делает).
            let n = match self.file.read(&mut chunk[..want]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            writer.write_all(&chunk[..n]).await?;
            left -= n as u64;
        }
        Ok(())
    }
}

/// Обработчик всех путей, не занятых служебными маршрутами.
pub struct SiteService<S: 'static> {
    pub site: &'static S,
}

impl<S: Site> PathRouterService<()> for SiteService<S> {
    async fn call_path_router_service<R: Read, W: ResponseWriter<Error = R::Error>>(
        &self,
        _state: &(),
        _path_parameters: (),
        path: Path<'_>,
        request: Request<'_, R>,
        response_writer: W,
    ) -> Result<ResponseSent, W::Error> {
        let include_body = match request.parts.method() {
            "GET" => true,
            "HEAD" => false,
            _ => {
                let connection = request.body_connection.finalize().await?;
                return Response::new(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n")
                    .with_header("Allow", "GET, HEAD")
                    .write_to(connection, response_writer)
                    .await;
            }
        };
        let connection = request.body_connection.finalize().await?;

        let parsed = match parse_path(path.encoded()) {
            Ok(parsed) => parsed,
            Err(PathError::BadRequest) => {
                return (StatusCode::BAD_REQUEST, "bad request\n")
                    .write_to(connection, response_writer)
                    .await;
            }
            Err(PathError::NotFound) => {
                return (StatusCode::NOT_FOUND, "not found\n")
                    .write_to(connection, response_writer)
                    .await;
            }
        };
        let names = parsed.names();
        match self.site.open(names).await {
            Ok(Some(file)) => {
                let modified = file.modified();
                let etag = ETag {
                    id: file.id(),
                    size: file.size(),
                    modified: modified.map_or(0, |m| m.unix_seconds()),
                };
                let last_modified = modified.map(|m| ("Last-Modified", m));
                let headers = request.parts.headers();
                let header = |name| headers.get(name).and_then(|v| v.as_str().ok());
                if conditional::not_modified(
                    &etag,
                    modified,
                    header("If-None-Match"),
                    header("If-Modified-Since"),
                ) {
                    // Файл закрывается сразу: тело не нужно.
                    drop(file);
                    return Response::empty(StatusCode::NOT_MODIFIED)
                        .with_header("ETag", etag)
                        .with_headers(last_modified)
                        .with_header("Cache-Control", CACHE_CONTROL)
                        .write_to(connection, response_writer)
                        .await;
                }
                let body = FileBody {
                    file,
                    content_type: content_type(&names[names.len() - 1]),
                    include_body,
                };
                Response::ok(body)
                    .with_header("ETag", etag)
                    .with_headers(last_modified)
                    .with_header("Cache-Control", CACHE_CONTROL)
                    .write_to(connection, response_writer)
                    .await
            }
            Ok(None) => {
                (StatusCode::NOT_FOUND, "not found\n")
                    .write_to(connection, response_writer)
                    .await
            }
            Err(StorageError) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "storage error\n")
                    .write_to(connection, response_writer)
                    .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(path: &str) -> Result<alloc::vec::Vec<&'static str>, PathError> {
        parse_path(path).map(|p| {
            p.names()
                .iter()
                .map(|n| &*alloc::string::String::from_utf8(n.to_vec()).unwrap().leak())
                .collect()
        })
    }

    #[test]
    fn maps_paths_to_short_names() {
        assert_eq!(names("/"), Ok(alloc::vec!["INDEX   HTM"]));
        assert_eq!(
            names("/docs/"),
            Ok(alloc::vec!["DOCS       ", "INDEX   HTM"])
        );
        assert_eq!(names("/style.css"), Ok(alloc::vec!["STYLE   CSS"]));
        assert_eq!(
            names("/Docs/Readme.Txt"),
            Ok(alloc::vec!["DOCS       ", "README  TXT"])
        );
        assert_eq!(names("/BIG.BIN"), Ok(alloc::vec!["BIG     BIN"]));
    }

    #[test]
    fn rejects_bad_paths() {
        assert_eq!(names("/../x"), Err(PathError::BadRequest));
        assert_eq!(names("/a/.."), Err(PathError::BadRequest));
        assert_eq!(names("/a%20b"), Err(PathError::BadRequest));
        assert_eq!(names("x"), Err(PathError::BadRequest));
        let long = alloc::format!("/{}", "A/".repeat(64));
        assert_eq!(names(&long), Err(PathError::BadRequest));

        assert_eq!(names("/longername.htm"), Err(PathError::NotFound));
        assert_eq!(names("/a.html"), Err(PathError::NotFound));
        assert_eq!(names("/a.b.c"), Err(PathError::NotFound));
        assert_eq!(names("/.htm"), Err(PathError::NotFound));
        assert_eq!(names("/a."), Err(PathError::NotFound));
        assert_eq!(names("/."), Err(PathError::NotFound));
        assert_eq!(names("/a//b"), Err(PathError::NotFound));
        assert_eq!(names("/a b"), Err(PathError::NotFound));
        assert_eq!(names("/1/2/3/4/5/6/7/8/9"), Err(PathError::NotFound));
    }

    #[test]
    fn content_types() {
        assert_eq!(content_type(b"INDEX   HTM"), "text/html; charset=utf-8");
        assert_eq!(
            content_type(b"APP     JS "),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(content_type(b"BIG     BIN"), "application/octet-stream");
        assert_eq!(content_type(b"README     "), "application/octet-stream");
    }
}
