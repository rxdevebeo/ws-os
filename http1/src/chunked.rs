//! Конец тела в формате chunked без перекодирования: входная точка
//! пересылает байты как есть, а [`Chunked`] говорит, где кончается тело.

/// Предел расширений строки размера и одной строки трейлера, байт.
const MAX_LINE: u32 = 4096;
/// Предел всех трейлеров вместе, байт.
const MAX_TRAILERS: u32 = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkedError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Цифры размера (`digits` — сколько уже прочитано).
    Size {
        digits: u8,
    },
    /// После размера: расширения `;...` до CR.
    Ext,
    /// Ждём LF после CR строки размера.
    SizeLf,
    /// Данные блока: осталось байт.
    Data,
    /// CR после данных.
    DataCr,
    /// LF после данных.
    DataLf,
    /// Начало строки трейлера (или пустая строка — конец).
    TrailerStart,
    /// Внутри строки трейлера.
    Trailer,
    /// LF после CR строки трейлера.
    TrailerLf,
    /// LF после CR пустой строки: конец тела.
    EndLf,
    Done,
}

/// Состояние разбора тела chunked.
#[derive(Debug, Clone)]
pub struct Chunked {
    state: State,
    size: u64,
    line: u32,
    trailers: u32,
    /// Строка трейлера: ещё имя (до `:`) и его начало в нижнем регистре.
    in_name: bool,
    name: [u8; NAME_PREFIX],
    /// Тело запроса: и поля, которые входная точка вырезает из заголовка.
    request: bool,
    /// Трейлеров быть не должно.
    bare: bool,
}

/// Сколько первых байт имени трейлера хранится для сверки с запретными.
const NAME_PREFIX: usize = 20;

/// Поля о границах тела и о соединении: в трейлере им не место ни у кого.
const FRAMING_TRAILERS: [&[u8]; 8] = [
    b"content-length",
    b"transfer-encoding",
    b"host",
    b"connection",
    b"keep-alive",
    b"te",
    b"trailer",
    b"upgrade",
];

/// Поля, которым не место в трейлере запроса (RFC 9110, 6.5.1): несовместимая
/// программа приняла бы их за поля заголовка (аудит 2026-12-14, п. 1.7). В
/// ответе своей программы они остаются: клиент их не читает, а отказ оборвал
/// бы ответ на середине.
const REQUEST_TRAILERS: [&[u8]; 9] = [
    b"content-type",
    b"content-encoding",
    b"content-range",
    b"authorization",
    b"cookie",
    b"set-cookie",
    b"range",
    b"expect",
    b"cache-control",
];

impl Default for Chunked {
    fn default() -> Self {
        Self::new()
    }
}

impl Chunked {
    pub const fn new() -> Self {
        Self {
            state: State::Size { digits: 0 },
            size: 0,
            line: 0,
            trailers: 0,
            in_name: false,
            name: [0; NAME_PREFIX],
            request: false,
            bare: false,
        }
    }

    /// Тело запроса клиента: в трейлерах ещё и поля, которые входная точка
    /// вырезает из заголовка (`X-Forwarded-*`, `X-Real-IP`, `X-WSOS-*`,
    /// `X-Original-*`, трассировка), — отказ: программа, сливающая трейлеры
    /// с заголовком, приняла бы поддельный адрес клиента (аудит 2026-12-16,
    /// M7).
    pub const fn request() -> Self {
        let mut c = Self::new();
        c.request = true;
        c
    }

    /// С трейлером — отказ: программе с `auth_headers` он назвал бы вошедшего.
    pub const fn bare(mut self, bare: bool) -> Self {
        self.bare = bare;
        self
    }

    pub fn done(&self) -> bool {
        self.state == State::Done
    }

    /// Разбирает очередные байты тела. `Ok(Some(n))` — тело кончилось на
    /// `n`-м байте `buf` (байты после него — уже не тело), `Ok(None)` — всё
    /// `buf` — тело, конца ещё нет.
    pub fn feed(&mut self, buf: &[u8]) -> Result<Option<usize>, ChunkedError> {
        self.feed_with(buf, |_| {})
    }

    /// Как [`Chunked::feed`], и данные блоков (без разметки) — в `data`:
    /// тело без chunked для клиента HTTP/1.0.
    pub fn feed_with(
        &mut self,
        buf: &[u8],
        mut data: impl FnMut(&[u8]),
    ) -> Result<Option<usize>, ChunkedError> {
        let mut i = 0;
        while i < buf.len() {
            let b = buf[i];
            match self.state {
                State::Done => return Ok(Some(0)),
                State::Size { digits } => match (b as char).to_digit(16) {
                    // 15 шестнадцатеричных цифр — 2^60: больше не бывает.
                    Some(d) if digits < 15 => {
                        self.size = self.size * 16 + u64::from(d);
                        self.state = State::Size { digits: digits + 1 };
                    }
                    Some(_) => return Err(ChunkedError),
                    None if digits == 0 => return Err(ChunkedError),
                    None => match b {
                        b';' => {
                            self.line = 0;
                            self.state = State::Ext;
                        }
                        b'\r' => self.state = State::SizeLf,
                        _ => return Err(ChunkedError),
                    },
                },
                State::Ext => match b {
                    b'\r' => self.state = State::SizeLf,
                    b'\n' => return Err(ChunkedError),
                    // Расширения не разбираются, но управляющих байт в них нет.
                    b if b < 0x20 && b != b'\t' || b == 0x7F => return Err(ChunkedError),
                    _ => {
                        self.line += 1;
                        if self.line > MAX_LINE {
                            return Err(ChunkedError);
                        }
                    }
                },
                State::SizeLf => {
                    if b != b'\n' {
                        return Err(ChunkedError);
                    }
                    self.state = if self.size == 0 {
                        self.line = 0;
                        State::TrailerStart
                    } else {
                        State::Data
                    };
                }
                State::Data => {
                    let take =
                        (buf.len() - i).min(usize::try_from(self.size).unwrap_or(usize::MAX));
                    data(&buf[i..i + take]);
                    self.size -= take as u64;
                    i += take;
                    if self.size == 0 {
                        self.state = State::DataCr;
                    }
                    continue;
                }
                State::DataCr => {
                    if b != b'\r' {
                        return Err(ChunkedError);
                    }
                    self.state = State::DataLf;
                }
                State::DataLf => {
                    if b != b'\n' {
                        return Err(ChunkedError);
                    }
                    self.state = State::Size { digits: 0 };
                }
                State::TrailerStart => match b {
                    b'\r' => self.state = State::EndLf,
                    // Имя поля — токен (RFC 9110, 5.1).
                    _ if self.bare || !super::is_tchar(b) => return Err(ChunkedError),
                    _ => {
                        self.line = 1;
                        self.in_name = true;
                        self.name = [0; NAME_PREFIX];
                        self.name[0] = b.to_ascii_lowercase();
                        self.state = State::Trailer;
                        self.count_trailer()?;
                    }
                },
                State::Trailer => match b {
                    // Строка без `:` — не поле.
                    b'\r' if self.in_name => return Err(ChunkedError),
                    b'\r' => self.state = State::TrailerLf,
                    b'\n' => return Err(ChunkedError),
                    _ => {
                        if self.in_name {
                            if b == b':' {
                                self.in_name = false;
                                let len = (self.line as usize).min(NAME_PREFIX);
                                let name = &self.name[..len];
                                let whole = self.line as usize <= NAME_PREFIX;
                                // Программа с CGI примет `Content_Length`
                                // за `Content-Length`; ответ читает клиент,
                                // и там имя сверяется точно.
                                let named = |known: &[&[u8]]| {
                                    whole
                                        && known.iter().any(|k| match self.request {
                                            true => super::same_name(name, k),
                                            false => name == *k,
                                        })
                                };
                                if named(&FRAMING_TRAILERS) {
                                    return Err(ChunkedError);
                                }
                                if self.request
                                    && (named(&REQUEST_TRAILERS)
                                        || super::not_from_client(name, whole))
                                {
                                    return Err(ChunkedError);
                                }
                            } else if !super::is_tchar(b) {
                                return Err(ChunkedError);
                            } else if (self.line as usize) < NAME_PREFIX {
                                self.name[self.line as usize] = b.to_ascii_lowercase();
                            }
                        } else if (b < 0x20 && b != b'\t') || b == 0x7f {
                            // Управляющие байты в значении.
                            return Err(ChunkedError);
                        }
                        self.line += 1;
                        if self.line > MAX_LINE {
                            return Err(ChunkedError);
                        }
                        self.count_trailer()?;
                    }
                },
                State::TrailerLf => {
                    if b != b'\n' {
                        return Err(ChunkedError);
                    }
                    self.state = State::TrailerStart;
                }
                State::EndLf => {
                    if b != b'\n' {
                        return Err(ChunkedError);
                    }
                    self.state = State::Done;
                    return Ok(Some(i + 1));
                }
            }
            i += 1;
        }
        Ok(None)
    }

    fn count_trailer(&mut self) -> Result<(), ChunkedError> {
        self.trailers += 1;
        if self.trailers > MAX_TRAILERS {
            Err(ChunkedError)
        } else {
            Ok(())
        }
    }
}
