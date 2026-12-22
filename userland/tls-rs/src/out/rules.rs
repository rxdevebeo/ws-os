//! Правила канала `refuse` (docs/technical/EGRESS.md): какие запросы пропускать, что
//! может быть в их полях, сколько это стоит квоте. Без сети и часов.

use super::policy::{Keys, parse_headers, secrets_in};
use super::quota::{Charge, Denied, Spend};
use wsos_http1::Method;
use wsos_manifest::toml::Section;

/// Суммы и пределы — в миллионных долях: `12.50` — это 12 500 000.
type Amount = u64;
const SCALE: u64 = 1_000_000;
/// Вложенность JSON и полей в теле.
const MAX_DEPTH: usize = 16;
const MAX_FIELDS: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    /// Ни тела, ни строки запроса.
    None,
    Json,
    Form,
    /// Поля — в строке запроса.
    Query,
    /// Поля и файлы частями (`multipart/form-data`).
    Multipart,
    /// Любое тело: файл в хранилище. Содержимое и тип не проверяются.
    Raw,
}

impl BodyKind {
    pub fn content_type(self) -> Option<&'static str> {
        match self {
            BodyKind::Json => Some("application/json"),
            BodyKind::Form => Some("application/x-www-form-urlencoded"),
            BodyKind::Multipart => Some("multipart/form-data"),
            BodyKind::None | BodyKind::Query | BodyKind::Raw => None,
        }
    }
}

#[derive(Debug)]
pub struct Rule {
    pub name: String,
    method: Method,
    /// Части пути; `*` — любая одна.
    path: Vec<String>,
    pub body: BodyKind,
    /// Тип, с которым тело уходит; `None` — обычный для `body`.
    pub content_type: Option<String>,
    /// Постоянные заголовки. Программа их не меняет, а своим таким же может
    /// только выбрать правило.
    pub headers: Vec<(String, String)>,
    /// Имена; `имя.*` (JSON) и `имя[*]` (форма) — всё вложенное, `?имя` —
    /// поле строки запроса рядом с телом.
    fields: Vec<String>,
    /// Имена частей, в которых может быть файл.
    files: Vec<String>,
    max: Vec<(String, Amount)>,
    values: Vec<(String, Vec<String>)>,
    per_minute: Option<u64>,
    per_day: Option<u64>,
    day_total: Vec<(String, Amount)>,
}

/// Запрос программы.
pub struct Ask<'a> {
    pub method: Method,
    pub target: &'a str,
    pub content_type: Option<&'a str>,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

pub fn method_name(m: Method) -> &'static str {
    match m {
        Method::Get => "GET",
        Method::Head => "HEAD",
        Method::Post => "POST",
        Method::Put => "PUT",
        Method::Delete => "DELETE",
        Method::Patch => "PATCH",
        Method::Options => "OPTIONS",
    }
}

const METHODS: [Method; 6] = [
    Method::Get,
    Method::Head,
    Method::Post,
    Method::Put,
    Method::Delete,
    Method::Patch,
];

// ------------------------------------------------------------- разбор файла

/// Правило и имя его канала.
pub fn parse_rule(s: &Section) -> Result<(String, Rule), String> {
    let k = Keys::new(
        s,
        &[
            "channel",
            "request",
            "body",
            "type",
            "headers",
            "fields",
            "files",
            "max",
            "values",
            "per_minute",
            "per_day",
            "day_total",
        ],
    )?;
    let at = |why: &str| format!("line {}: allow {}: {why}", s.line, s.name);
    let (method, path) = k
        .need("request")?
        .split_once(' ')
        .ok_or_else(|| at("request is METHOD /PATH"))?;
    let method = METHODS
        .into_iter()
        .find(|m| method_name(*m) == method)
        .ok_or_else(|| at("unknown method"))?;
    let path = segments(path)
        .ok_or_else(|| at("request is METHOD /PATH; * stands for one part of the path"))?;
    let body = match k.str("body")? {
        None | Some("none") => BodyKind::None,
        Some("json") => BodyKind::Json,
        Some("form") => BodyKind::Form,
        Some("query") => BodyKind::Query,
        Some("multipart") => BodyKind::Multipart,
        Some("raw") => BodyKind::Raw,
        Some(_) => return Err(at("body is none, json, form, query, multipart or raw")),
    };
    let fields = k.list("fields")?.to_vec();
    let files = k.list("files")?.to_vec();
    if !files.is_empty() && body != BodyKind::Multipart {
        return Err(at("files need body = \"multipart\""));
    }
    let content_type = k.str("type")?;
    if let Some(t) = content_type {
        if !matches!(body, BodyKind::Json | BodyKind::Raw) {
            return Err(at("type needs body = \"json\" or \"raw\""));
        }
        let word = |w: &str| {
            !w.is_empty()
                && w.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
        };
        if !t.split_once('/').is_some_and(|(a, b)| word(a) && word(b)) {
            return Err(at("type is like \"application/json\""));
        }
    }
    let headers = parse_headers(k.list("headers")?, None).map_err(|e| at(&e))?;
    // Фигурные скобки бывают и в самом значении (JSON), но не как секрет.
    if headers
        .iter()
        .any(|(_, v)| secrets_in(v).is_some_and(|names| !names.is_empty()))
    {
        return Err(at("headers with a secret belong to the channel"));
    }
    let amounts = |key: &str| -> Result<Vec<(String, Amount)>, String> {
        k.pairs(key)?
            .into_iter()
            .map(|(f, v)| {
                amount(v)
                    .map(|v| (f.to_string(), v))
                    .ok_or_else(|| at(&format!("{key}: {v} is not a number")))
            })
            .collect()
    };
    let max = amounts("max")?;
    let day_total = amounts("day_total")?;
    let values: Vec<(String, Vec<String>)> = k
        .pairs("values")?
        .into_iter()
        .map(|(f, v)| (f.to_string(), v.split('|').map(str::to_string).collect()))
        .collect();
    let limited = max
        .iter()
        .chain(&day_total)
        .map(|(f, _)| f)
        .chain(values.iter().map(|(f, _)| f));
    for f in limited {
        if !fields.contains(f) || f.ends_with('*') {
            return Err(at(&format!("{f} is limited, but is not in fields")));
        }
        // Под образцом прошло бы и другое написание имени (`Amount`), а часть
        // поставщиков читает его так же.
        if let Some(p) = fields.iter().find(|p| p.ends_with('*') && covers(p, f)) {
            return Err(at(&format!("{f} is limited, but {p} lets it in")));
        }
    }
    for f in fields.iter().filter(|f| f.contains('*')) {
        let start = match body {
            BodyKind::Json if !f.starts_with('?') => f.strip_suffix(".*"),
            _ => f.strip_suffix("[*]"),
        };
        if start.is_none_or(|s| s.trim_start_matches('?').is_empty() || s.contains('*')) {
            return Err(at(&format!(
                "fields: {f}: * stands only at the end, NAME.* in JSON and NAME[*] in a form"
            )));
        }
    }
    let in_query = |f: &String| f.starts_with('?');
    if body == BodyKind::Query && fields.iter().any(in_query) {
        return Err(at("with body = \"query\" names are written without ?"));
    }
    if matches!(body, BodyKind::None | BodyKind::Raw) && !fields.iter().all(in_query) {
        return Err(at(
            "fields need body = \"json\", \"form\", \"query\" or \"multipart\"",
        ));
    }
    let rule = Rule {
        name: s.name.clone(),
        method,
        path,
        body,
        content_type: content_type.map(str::to_string),
        headers,
        fields,
        files,
        max,
        values,
        per_minute: k.int("per_minute")?,
        per_day: k.int("per_day")?,
        day_total,
    };
    // Чтение без предела — обычное дело, действие — нет.
    if rule.per_day.is_none() && !matches!(method, Method::Get | Method::Head) {
        return Err(at("per_day is required for requests that change something"));
    }
    Ok((k.need("channel")?.to_string(), rule))
}

// ----------------------------------------------------------------- решение

/// Подходит ли имя поля под запись в `fields`.
fn covers(pattern: &str, field: &str) -> bool {
    if let Some(name) = pattern.strip_suffix(".*") {
        // И само поле: вместо массива бывает `[]` или `null`.
        return field
            .strip_prefix(name)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'));
    }
    match pattern.strip_suffix("[*]") {
        Some(name) => field
            .strip_prefix(name)
            .is_some_and(|rest| rest.starts_with('[') && rest.ends_with(']')),
        None => pattern == field,
    }
}

/// Часть пути без процентной записи. Знаки, которые меняют разбор пути
/// (`/`, `\`, `.`, `%`, `?`, `#`, `;`), в этой записи — отказ.
fn plain(part: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut bytes = part.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            let ok = b.is_ascii_alphanumeric() || b"-_.~@:*!".contains(&b);
            out.push(ok.then_some(b)?);
            continue;
        }
        let digit = |b: Option<u8>| char::from(b?).to_digit(16);
        let b = (digit(bytes.next())? * 16 + digit(bytes.next())?) as u8;
        let ok = !b.is_ascii() || b.is_ascii_alphanumeric() || b"-_~@:! +,=&()'".contains(&b);
        out.push(ok.then_some(b)?);
    }
    String::from_utf8(out)
        .ok()
        .filter(|t| !t.chars().any(char::is_control))
}

/// Части пути, уже раскодированные: `%64elete` — то же, что `delete`, и мимо
/// строгого правила не пройдёт. Пустые части и точки — отказ: поставщик мог бы
/// прочитать такой путь иначе, чем правило.
fn segments(path: &str) -> Option<Vec<String>> {
    // Корень — одна пустая часть: список бакета S3, SNS.
    if path == "/" {
        return Some(vec![String::new()]);
    }
    path.strip_prefix('/')?
        .split('/')
        .map(|p| plain(p).filter(|p| !matches!(p.as_str(), "" | "." | "..")))
        .collect()
}

/// Разрешён ли запрос каналу; что он потратит.
pub fn admit<'a>(
    channel: &str,
    rules: &'a [Rule],
    ask: &Ask,
) -> Result<(&'a Rule, Charge), Denied> {
    let (path, query) = match ask.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (ask.target, None),
    };
    let path = segments(path)
        .filter(|p| !p.iter().any(|s| s.contains('*')))
        .ok_or_else(|| Denied::new(403, "this path is not allowed"))?;
    // Первое правило с этим методом и путём решает: второе, мягче, не
    // обходит его пределы. Выбрать другое программа может только среди правил
    // с теми же заголовками: у AWS в них имя операции.
    let mut found = rules
        .iter()
        .filter(|r| r.method == ask.method && r.matches(&path));
    let rule = found
        .next()
        .and_then(|first| {
            std::iter::once(first)
                .chain(found.filter(|r| r.same_headers(first)))
                .find(|r| r.agrees(ask.headers))
        })
        .ok_or_else(|| Denied::new(403, "this request is not allowed"))?;
    let fields = rule.read(ask, query)?;
    let totals = rule.check(&fields)?;
    Ok((rule, rule.charge(channel, &totals)))
}

impl Rule {
    fn charge(&self, channel: &str, totals: &[(String, Amount)]) -> Charge {
        let key = format!("{channel}/{}", self.name);
        let count = self.per_day.map(|limit| Spend {
            key: key.clone(),
            add: 1,
            limit,
            over: format!("the daily limit of {} is used up", self.name),
        });
        let sums = self
            .day_total
            .iter()
            .zip(totals)
            .map(|((field, limit), (_, sum))| Spend {
                key: format!("{key}/{field}"),
                add: *sum,
                limit: *limit,
                over: format!("the daily total of {field} would be exceeded"),
            });
        Charge {
            day: count.into_iter().chain(sums).collect(),
            minute: self.per_minute.map(|n| (key.clone(), n)),
        }
    }

    fn matches(&self, path: &[String]) -> bool {
        self.path.len() == path.len()
            && self
                .path
                .iter()
                .zip(path)
                .all(|(w, p)| w == p || (w == "*" && !p.is_empty()))
    }

    fn same_headers(&self, other: &Rule) -> bool {
        let has =
            |r: &Rule, name: &str| r.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name));
        self.headers.len() == other.headers.len() && self.headers.iter().all(|(n, _)| has(other, n))
    }

    /// Не просит ли программа другого значения заголовков правила.
    fn agrees(&self, sent: &[(String, String)]) -> bool {
        self.headers.iter().all(|(name, value)| {
            sent.iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                .all(|(_, v)| v.trim() == value)
        })
    }

    fn read(&self, ask: &Ask, query: Option<&str>) -> Result<Vec<(String, String)>, Denied> {
        let bad = |why: &str| Denied::new(400, why);
        let mut beside = Vec::new();
        if let Some(query) = query
            && self.body != BodyKind::Query
        {
            if !self.fields.iter().any(|f| f.starts_with('?')) {
                return Err(Denied::new(403, "a query string is not allowed here"));
            }
            beside = form(query.as_bytes()).ok_or_else(|| bad("bad query string"))?;
            for (name, _) in &mut beside {
                name.insert(0, '?');
            }
        }
        let got = ask.content_type.unwrap_or("").split(';').next();
        let got = got.unwrap_or("").trim();
        let own = self.content_type.as_deref();
        let is_own = own.is_some_and(|t| got.eq_ignore_ascii_case(t));
        match self.body.content_type() {
            None if !ask.body.is_empty() && self.body != BodyKind::Raw => {
                return Err(Denied::new(403, "a body is not allowed here"));
            }
            Some(want) => {
                if !is_own && !got.eq_ignore_ascii_case(want) {
                    let want = own.unwrap_or(want);
                    return Err(Denied::new(415, format!("Content-Type must be {want}")));
                }
            }
            // Любое тело, но тип назван в правиле: другой — не подменять молча.
            None if !is_own
                && !got.is_empty()
                && let Some(want) = own =>
            {
                return Err(Denied::new(415, format!("Content-Type must be {want}")));
            }
            None => {}
        }
        let mut fields = match self.body {
            BodyKind::None | BodyKind::Raw => Ok(Vec::new()),
            BodyKind::Query => {
                form(query.unwrap_or("").as_bytes()).ok_or_else(|| bad("bad query string"))
            }
            BodyKind::Form => form(ask.body).ok_or_else(|| bad("bad form body")),
            BodyKind::Json => json(ask.body).ok_or_else(|| bad("bad JSON body")),
            BodyKind::Multipart => {
                let (fields, files) = ask
                    .content_type
                    .and_then(boundary)
                    .and_then(|b| multipart(ask.body, b))
                    .ok_or_else(|| bad("bad multipart body"))?;
                match files.iter().find(|f| !self.files.contains(f)) {
                    Some(f) => Err(Denied::new(403, format!("a file in {f} is not allowed"))),
                    None => Ok(fields),
                }
            }
        }?;
        // Поле тела не выдаст себя за поле строки запроса.
        if fields.iter().any(|(f, _)| f.starts_with('?')) {
            return Err(bad("a field name starts with ?"));
        }
        fields.append(&mut beside);
        Ok(fields)
    }

    /// Поля и их значения; возвращает суммы для `day_total`.
    fn check(&self, fields: &[(String, String)]) -> Result<Vec<(String, Amount)>, Denied> {
        let no = |why: String| Denied::new(403, why);
        if let Some((f, _)) = fields
            .iter()
            .find(|(f, _)| !self.fields.iter().any(|p| covers(p, f)))
        {
            let shown: String = f.chars().filter(|c| !c.is_control()).take(60).collect();
            return Err(no(format!("field {shown} is not allowed")));
        }
        // Ограниченного поля нет — поставщик взял бы своё значение: отказ.
        let all = |name: &str| -> Result<Vec<&str>, Denied> {
            let found: Vec<&str> = fields
                .iter()
                .filter(|(f, _)| f == name)
                .map(|(_, v)| v.as_str())
                .collect();
            if found.is_empty() {
                return Err(no(format!("field {name} is required")));
            }
            Ok(found)
        };
        let number = |name: &str| -> Result<Amount, Denied> {
            all(name)?
                .into_iter()
                .try_fold(0u64, |sum, v| sum.checked_add(amount(v)?))
                .ok_or_else(|| no(format!("field {name} is not a plain number")))
        };
        for (name, limit) in &self.max {
            if number(name)? > *limit {
                return Err(no(format!("field {name} is over the limit")));
            }
        }
        for (name, allowed) in &self.values {
            if !all(name)?
                .iter()
                .all(|v| allowed.iter().any(|a| value_matches(a, v)))
            {
                return Err(no(format!("this value of {name} is not allowed")));
            }
        }
        self.day_total
            .iter()
            .map(|(n, _)| Ok((n.clone(), number(n)?)))
            .collect()
    }
}

/// `*` в начале образца — непустое начало без пробелов и знаков, которыми
/// разделяют адреса: `*@example.com` не пропускает список из двух адресов.
fn value_matches(pattern: &str, value: &str) -> bool {
    match pattern.strip_prefix('*') {
        None => pattern == value,
        Some(end) => value.strip_suffix(end).is_some_and(|start| {
            !start.is_empty()
                && start.chars().all(|c| {
                    !c.is_control() && !c.is_whitespace() && !",;:<>\"()[]\\@%!".contains(c)
                })
        }),
    }
}

/// Неотрицательное число без знака, показателя и лишних нулей.
fn amount(text: &str) -> Option<Amount> {
    let (whole, part) = match text.split_once('.') {
        Some((w, p)) if !p.is_empty() && p.len() <= 6 => (w, p),
        Some(_) => return None,
        None => (text, ""),
    };
    let digits = |t: &str| t.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty()
        || !digits(whole)
        || !digits(part)
        || (whole.len() > 1 && whole.starts_with('0'))
    {
        return None;
    }
    let part: u64 = format!("{part:0<6}").parse().ok()?;
    whole
        .parse::<u64>()
        .ok()?
        .checked_mul(SCALE)?
        .checked_add(part)
}

/// Поля формы. Повтор имени — отказ, кроме списков `имя[]`.
fn form(text: &[u8]) -> Option<Vec<(String, String)>> {
    let text = std::str::from_utf8(text).ok()?;
    let mut out: Vec<(String, String)> = Vec::new();
    if text.is_empty() {
        return Some(out);
    }
    for pair in text.split('&') {
        let (name, value) = pair.split_once('=')?;
        let (name, value) = (percent(name)?, percent(value)?);
        if name.is_empty()
            || out.len() >= MAX_FIELDS
            || (!name.ends_with("[]") && out.iter().any(|(n, _)| *n == name))
        {
            return None;
        }
        out.push((name, value));
    }
    Some(out)
}

fn percent(text: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'+' => b' ',
            b'%' => {
                let hex = [bytes.next()?, bytes.next()?];
                if !hex.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?
            }
            // `;` у части серверов тоже разделяет поля.
            0x21..=0x7e if b != b';' => b,
            _ => return None,
        });
    }
    String::from_utf8(out).ok()
}

/// Граница частей из `Content-Type`. Других параметров быть не должно.
fn boundary(content_type: &str) -> Option<&str> {
    let (_, param) = content_type.split_once(';')?;
    let (name, value) = param.trim().split_once('=')?;
    let value = value
        .strip_prefix('"')
        .map_or(Some(value), |v| v.strip_suffix('"'))?;
    (name.eq_ignore_ascii_case("boundary")
        && (1..=70).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(&b)))
    .then_some(value)
}

/// Поля со значениями и имена частей с файлами.
type Parts = (Vec<(String, String)>, Vec<String>);

/// Разбирает тело `multipart/form-data`. Всё, что другой разбор мог
/// бы понять иначе, — отказ: граница не на своём месте, текст до первой или
/// после последней части, повтор имени, лишний заголовок части.
fn multipart(body: &[u8], boundary: &str) -> Option<Parts> {
    let mark = format!("--{boundary}");
    let mark = mark.as_bytes();
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    let mut rest = body.strip_prefix(mark)?;
    while !matches!(rest, b"--" | b"--\r\n") {
        rest = rest.strip_prefix(b"\r\n")?;
        let at = crate::https::find(rest, mark)?;
        let part = rest[..at].strip_suffix(b"\r\n")?;
        rest = &rest[at + mark.len()..];
        let end = crate::https::find(part, b"\r\n\r\n")?;
        let (name, is_file) = part_name(std::str::from_utf8(&part[..end]).ok()?)?;
        let known = fields.iter().map(|(n, _)| n).chain(&files);
        if fields.len() + files.len() >= MAX_FIELDS
            || (!name.ends_with("[]") && known.into_iter().any(|n| *n == name))
        {
            return None;
        }
        if is_file {
            files.push(name);
        } else {
            let value = std::str::from_utf8(&part[end + 4..]).ok()?;
            fields.push((name, value.to_string()));
        }
    }
    Some((fields, files))
}

/// Имя части и файл ли это — из её заголовков.
fn part_name(head: &str) -> Option<(String, bool)> {
    let mut found = None;
    for line in head.split("\r\n") {
        let (name, value) = line.split_once(':')?;
        if value.chars().any(char::is_control) {
            return None;
        }
        match name.to_ascii_lowercase().as_str() {
            "content-type" | "content-length" => {}
            "content-disposition" if found.is_none() => found = Some(disposition(value.trim())?),
            _ => return None,
        }
    }
    found
}

/// `form-data; name="…"; filename="…"`. Кавычек и `\\` внутри значений нет:
/// их снимают по-разному.
fn disposition(text: &str) -> Option<(String, bool)> {
    let mut rest = text.strip_prefix("form-data")?;
    let (mut name, mut is_file, mut encoded) = (None, false, false);
    while !rest.is_empty() {
        rest = rest.strip_prefix(';')?.trim_start();
        if let Some(t) = rest.strip_prefix("filename*=") {
            let end = t.find(';').unwrap_or(t.len());
            let ok = |b: u8| b.is_ascii_alphanumeric() || b"%'-._~!#$&+^`|".contains(&b);
            if encoded || end == 0 || !t[..end].bytes().all(ok) {
                return None;
            }
            (is_file, encoded, rest) = (true, true, &t[end..]);
            continue;
        }
        let (key, t) = rest.split_once("=\"")?;
        let (value, t) = t.split_once('"')?;
        if value.contains('\\') {
            return None;
        }
        match key {
            "name" if name.is_none() && !value.is_empty() && !value.contains('%') => {
                name = Some(value.to_string());
            }
            "filename" if !is_file || encoded => is_file = true,
            _ => return None,
        }
        rest = t;
    }
    Some((name?, is_file))
}

/// JSON как список «путь — значение»: вложенные поля — через точку, элементы
/// массива — под именем массива. Повтор ключа, точка в ключе и всё не по RFC
/// 8259 — отказ: иначе поставщик прочитал бы тело иначе.
pub fn json(text: &[u8]) -> Option<Vec<(String, String)>> {
    let mut p = Json {
        s: std::str::from_utf8(text).ok()?.as_bytes(),
        at: 0,
        out: Vec::new(),
    };
    p.space();
    if p.s.get(p.at) != Some(&b'{') {
        return None;
    }
    p.value("", 0)?;
    p.space();
    (p.at == p.s.len()).then_some(p.out)
}

struct Json<'a> {
    s: &'a [u8],
    at: usize,
    out: Vec<(String, String)>,
}

impl Json<'_> {
    fn space(&mut self) {
        while self.s.get(self.at).is_some_and(|b| b" \t\r\n".contains(b)) {
            self.at += 1;
        }
    }

    fn eat(&mut self, b: u8) -> Option<()> {
        self.space();
        (self.s.get(self.at) == Some(&b)).then(|| self.at += 1)
    }

    fn leaf(&mut self, path: &str, value: String) -> Option<()> {
        (self.out.len() < MAX_FIELDS).then(|| self.out.push((path.into(), value)))
    }

    fn value(&mut self, path: &str, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.space();
        match *self.s.get(self.at)? {
            b'{' => self.object(path, depth),
            b'[' => {
                self.at += 1;
                if self.eat(b']').is_some() {
                    return self.leaf(path, String::new());
                }
                loop {
                    self.value(path, depth + 1)?;
                    if self.eat(b',').is_none() {
                        return self.eat(b']');
                    }
                }
            }
            b'"' => {
                let v = self.string()?;
                self.leaf(path, v)
            }
            _ => {
                let from = self.at;
                while self
                    .s
                    .get(self.at)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b))
                {
                    self.at += 1;
                }
                let word = std::str::from_utf8(&self.s[from..self.at]).ok()?;
                if !matches!(word, "true" | "false" | "null") && !is_json_number(word) {
                    return None;
                }
                let word = word.to_string();
                self.leaf(path, word)
            }
        }
    }

    fn object(&mut self, path: &str, depth: usize) -> Option<()> {
        self.at += 1;
        if self.eat(b'}').is_some() {
            // Пустой объект внутри тела тоже виден правилу.
            return match path {
                "" => Some(()),
                _ => self.leaf(path, String::new()),
            };
        }
        let mut seen: Vec<String> = Vec::new();
        loop {
            let key = self.string()?;
            if key.is_empty()
                || key.contains('.')
                || seen.contains(&key)
                || seen.len() >= MAX_FIELDS
            {
                return None;
            }
            self.eat(b':')?;
            let full = match path {
                "" => key.clone(),
                _ => format!("{path}.{key}"),
            };
            seen.push(key);
            self.value(&full, depth + 1)?;
            if self.eat(b',').is_none() {
                return self.eat(b'}');
            }
        }
    }

    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let b = self.next()?;
            match b {
                b'"' => return String::from_utf8(out).ok(),
                0..=0x1f => return None,
                b'\\' => match self.next()? {
                    e @ (b'"' | b'\\' | b'/') => out.push(e),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'u' => {
                        let c = self.escape()?;
                        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                    _ => return None,
                },
                _ => out.push(b),
            }
        }
    }

    fn next(&mut self) -> Option<u8> {
        let b = *self.s.get(self.at)?;
        self.at += 1;
        Some(b)
    }

    /// Знак после `\u`, вместе со второй половиной суррогатной пары.
    fn escape(&mut self) -> Option<char> {
        let c = self.hex4()?;
        if !(0xd800..0xdc00).contains(&c) {
            return char::from_u32(c);
        }
        if (self.next()?, self.next()?) != (b'\\', b'u') {
            return None;
        }
        let low = self.hex4()?;
        if !(0xdc00..0xe000).contains(&low) {
            return None;
        }
        char::from_u32(0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00))
    }

    fn hex4(&mut self) -> Option<u32> {
        (0..4).try_fold(0, |n, _| {
            Some(n * 16 + char::from(self.next()?).to_digit(16)?)
        })
    }
}

fn is_json_number(w: &str) -> bool {
    let w = w.strip_prefix('-').unwrap_or(w);
    let (mantissa, exp) = match w.split_once(['e', 'E']) {
        Some((m, e)) => (m, Some(e.strip_prefix(['+', '-']).unwrap_or(e))),
        None => (w, None),
    };
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    let (whole, part) = match mantissa.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (mantissa, None),
    };
    digits(whole)
        && (whole.len() == 1 || !whole.starts_with('0'))
        && part.is_none_or(digits)
        && exp.is_none_or(digits)
}

#[cfg(test)]
mod tests {
    use super::super::policy::{Kind, Policy};
    use super::super::quota::Quotas;
    use super::*;
    use std::time::{Duration, Instant};

    const POLICY: &str = r#"
[app.shop]
listen = 7001
channels = ["pay"]

[channel.pay]
to = "https://api.pay.test"
overflow = "refuse"
secret = "pay_key"
header = "Authorization: Bearer {}"
forward = ["Idempotency-Key"]

[allow.refund]
channel = "pay"
request = "POST /v1/refunds"
body = "form"
fields = ["amount", "currency", "payment"]
max = ["amount=5000"]
values = ["currency=eur|usd"]
per_minute = 2
per_day = 3
day_total = ["amount=9000"]

[allow.mail]
channel = "pay"
request = "POST /v1/mail"
body = "json"
fields = ["to", "subject", "meta.tag"]
values = ["to=*@example.com"]
per_day = 100

[allow.payment]
channel = "pay"
request = "GET /v1/payments/*"

[allow.list]
channel = "pay"
request = "GET /v1/payments"
body = "query"
fields = ["limit"]
max = ["limit=100"]
"#;

    const FORM: Option<&str> = Some("application/x-www-form-urlencoded");
    const JSON: Option<&str> = Some("application/json; charset=utf-8");

    struct Bench {
        policy: Policy,
        quotas: Quotas,
        now: Instant,
        day: u64,
        /// Заголовки запроса программы.
        headers: Vec<(String, String)>,
    }

    impl Bench {
        fn new() -> Bench {
            Bench {
                policy: Policy::parse(POLICY).unwrap(),
                quotas: Quotas::default(),
                now: Instant::now(),
                day: 100,
                headers: Vec::new(),
            }
        }

        /// Имя правила или код отказа.
        fn ask(
            &mut self,
            method: Method,
            target: &str,
            kind: Option<&str>,
            body: &str,
        ) -> Result<String, u16> {
            let ask = Ask {
                method,
                target,
                content_type: kind,
                headers: &self.headers,
                body: body.as_bytes(),
            };
            let Kind::Refuse { rules, .. } = &self.policy.channels[0].kind else {
                panic!("not a refuse channel");
            };
            admit("pay", rules, &ask)
                .and_then(|(r, charge)| {
                    self.quotas.take(&charge, self.day, self.now)?;
                    Ok(r.name.clone())
                })
                .map_err(|d| d.status)
        }

        fn refund(&mut self, body: &str) -> Result<String, u16> {
            self.ask(Method::Post, "/v1/refunds", FORM, body)
        }

        fn refund_of(&mut self, n: u64) -> Result<String, u16> {
            self.refund(&format!("amount={n}&currency=eur"))
        }

        fn mail(&mut self, body: &str) -> Result<String, u16> {
            self.ask(Method::Post, "/v1/mail", JSON, body)
        }
    }

    #[test]
    fn only_named_requests_pass() {
        let mut b = Bench::new();
        assert_eq!(
            b.ask(Method::Get, "/v1/payments/p_1", None, ""),
            Ok("payment".into())
        );
        // Диапазон Google Sheets.
        assert_eq!(
            b.ask(Method::Get, "/v1/payments/Sheet1!A1:B2", None, ""),
            Ok("payment".into())
        );
        assert_eq!(
            b.ask(Method::Get, "/v1/payments?limit=100", None, ""),
            Ok("list".into())
        );
        for (method, target) in [
            (Method::Delete, "/v1/payments/p_1"),
            (Method::Get, "/v1/payments/p_1/lines"),
            (Method::Get, "/v1/payments/"),
            (Method::Get, "/v1/payments/.."),
            (Method::Get, "/v1/payments/%2e%2e"),
            (Method::Get, "/v1/payments/a%2fb"),
            (Method::Get, "//v1/payments/p_1"),
            (Method::Get, "/v1/payments/*"),
            (Method::Get, "/v1/payments/p_1?expand=all"),
            (Method::Get, "/v1/payments?limit=101"),
            (Method::Get, "/v1/payments?limit=1&all=1"),
            (Method::Get, "http://other.test/v1/payments/p_1"),
            (Method::Options, "*"),
        ] {
            assert_eq!(b.ask(method, target, None, ""), Err(403), "{target}");
        }
        assert_eq!(b.ask(Method::Get, "/v1/payments/p_1", JSON, "{}"), Err(403));
    }

    #[test]
    fn fields_are_checked_as_the_provider_reads_them() {
        let mut b = Bench::new();
        for (body, status) in [
            ("amount=5001&currency=eur", 403),
            ("currency=eur", 403),
            ("amount=100", 403),
            ("amount=100&currency=rub", 403),
            ("amount=100&currency=eur&destination=me", 403),
            ("amount=1&amount=5000&currency=eur", 400),
            ("amount=1&%61mount=5000&currency=eur", 400),
            ("amount=1;amount=5000&currency=eur", 400),
            ("amount=-1&currency=eur", 403),
            ("amount=1e3&currency=eur", 403),
            ("amount=+100&currency=eur", 403),
            ("amount=&currency=eur", 403),
            ("amount", 400),
        ] {
            assert_eq!(b.refund(body), Err(status), "{body}");
        }
        assert_eq!(
            b.refund("amount=50%30&currency=eur&payment=p_1"),
            Ok("refund".into())
        );
        assert_eq!(
            b.ask(Method::Post, "/v1/refunds", JSON, "amount=1&currency=eur"),
            Err(415)
        );
    }

    const UPLOAD: &str = r#"
[app.shop]
listen = 7001
channels = ["pay"]

[channel.pay]
to = "https://api.pay.test"
overflow = "refuse"
body_mib = 20

[allow.upload]
channel = "pay"
request = "POST /sendDocument"
body = "multipart"
fields = ["chat_id", "caption"]
files = ["document"]
values = ["chat_id=42"]
per_day = 100
"#;

    #[test]
    fn a_header_names_the_operation() {
        let mut b = Bench::new();
        let policy = "[app.a]\nlisten = 7001\nchannels = [\"pay\"]\n[channel.pay]\nto = \"https://db.test\"\noverflow = \"refuse\"\n[allow.get]\nchannel = \"pay\"\nrequest = \"POST /\"\nbody = \"json\"\ntype = \"application/x-amz-json-1.0\"\nheaders = [\"X-Amz-Target: DB.Get\"]\nfields = [\"Key.id.S\"]\nper_day = 9\n[allow.put]\nchannel = \"pay\"\nrequest = \"POST /\"\nbody = \"json\"\ntype = \"application/x-amz-json-1.0\"\nheaders = [\"x-amz-target: DB.Put\"]\nfields = [\"Item.id.S\"]\nper_day = 9\n[allow.soft]\nchannel = \"pay\"\nrequest = \"POST /\"\nbody = \"raw\"\nper_day = 9\n";
        b.policy = Policy::parse(policy).unwrap();
        const OWN: Option<&str> = Some("application/x-amz-json-1.0");
        let (get, put) = (
            r#"{"Key":{"id":{"S":"1"}}}"#,
            r#"{"Item":{"id":{"S":"1"}}}"#,
        );
        let mut post = |targets: &[&str], kind, body| {
            b.now += Duration::from_secs(60);
            b.headers = targets
                .iter()
                .map(|t| ("X-AMZ-Target".to_string(), t.to_string()))
                .collect();
            b.ask(Method::Post, "/", kind, body)
        };
        assert_eq!(post(&["DB.Get"], OWN, get), Ok("get".into()));
        assert_eq!(post(&["DB.Put"], OWN, put), Ok("put".into()));
        assert_eq!(post(&["DB.Put"], JSON, put), Ok("put".into()));
        // Без заголовка — первое правило, с его полями.
        assert_eq!(post(&[], JSON, get), Ok("get".into()));
        assert_eq!(post(&[], JSON, put), Err(403));
        assert_eq!(post(&["DB.Get"], OWN, put), Err(403));
        // Чужая операция и две сразу не доходят до правила без заголовка.
        assert_eq!(post(&["DB.Delete"], OWN, get), Err(403));
        assert_eq!(post(&["DB.Get", "DB.Put"], OWN, get), Err(403));
        assert_eq!(post(&["DB.Get"], Some("text/plain"), get), Err(415));

        for (from, to) in [
            // Тип — только там, где тело не разбирается по нему.
            ("body = \"json\"\n", "body = \"form\"\n"),
            ("type = \"application/x-amz-json-1.0\"", "type = \"json\""),
            (
                "type = \"application/x-amz-json-1.0\"",
                "type = \"a/b\\tc\"",
            ),
            // Секрет — в канале, свои заголовки шлюза — никому.
            ("X-Amz-Target: DB.Get", "X-Key: {k}"),
            ("X-Amz-Target: DB.Get", "Content-Type: text/plain"),
            ("X-Amz-Target: DB.Get", "Host: other.test"),
            // Дважды: в правиле и в канале.
            (
                "overflow = \"refuse\"",
                "overflow = \"refuse\"\nforward = [\"x-amz-target\"]",
            ),
            (
                "overflow = \"refuse\"",
                "overflow = \"refuse\"\nheaders = [\"X-Amz-Target: a\"]",
            ),
            (
                "overflow = \"refuse\"",
                "overflow = \"refuse\"\nsecret = \"k\"\nheader = \"X-Amz-Target: {}\"",
            ),
        ] {
            assert!(Policy::parse(&policy.replace(from, to)).is_err(), "{to}");
        }
        // Значение с JSON внутри — не секрет.
        let json = policy.replace("DB.Get", "{'path':'/a'}");
        assert!(Policy::parse(&json).is_ok());
    }

    /// Тип из правила: программа не сохранит страницу под видом картинки.
    #[test]
    fn a_raw_body_keeps_the_type_of_the_rule() {
        let mut b = Bench::new();
        b.policy = Policy::parse("[app.a]\nlisten = 7001\nchannels = [\"pay\"]\n[channel.pay]\nto = \"https://b.test\"\noverflow = \"refuse\"\n[allow.put]\nchannel = \"pay\"\nrequest = \"PUT /*\"\nbody = \"raw\"\ntype = \"image/jpeg\"\nper_day = 9\n").unwrap();
        let mut put = |kind| b.ask(Method::Put, "/a", kind, "x");
        assert_eq!(put(Some("image/jpeg")), Ok("put".into()));
        assert_eq!(put(None), Ok("put".into()));
        assert_eq!(put(Some("text/html")), Err(415));
    }

    /// Правило `rule` канала `pay`; ответ — код отказа.
    fn bench_of(rule: &str) -> Bench {
        let (head, _) = POLICY.split_once("[allow.refund]").unwrap();
        let mut b = Bench::new();
        b.policy = Policy::parse(&format!("{head}{rule}")).unwrap();
        b
    }

    #[test]
    fn nested_fields_may_be_allowed_together() {
        let mut b = bench_of(
            "[allow.a]\nchannel = \"pay\"\nrequest = \"POST /m\"\nbody = \"json\"\nfields = [\"content\", \"embeds.*\"]\nper_day = 100\n[allow.b]\nchannel = \"pay\"\nrequest = \"POST /f\"\nbody = \"form\"\nfields = [\"meta[*]\"]\nper_day = 100\n",
        );
        for (body, want) in [
            (
                r#"{"content":"a","embeds":[{"title":"b","fields":[{"name":"c"}]}]}"#,
                Ok("a"),
            ),
            (r#"{"embeds":[]}"#, Ok("a")),
            (r#"{"embedsx":1}"#, Err(403)),
            (r#"{"content":{"x":1}}"#, Err(403)),
            (r#"{"x":{"embeds":1}}"#, Err(403)),
        ] {
            let got = b.ask(Method::Post, "/m", JSON, body);
            assert_eq!(got, want.map(str::to_string), "{body}");
        }
        for (body, want) in [
            ("meta[a]=1&meta[b][c]=2", Ok("b")),
            ("meta=1", Err(403)),
            ("meta[a]x=1", Err(403)),
            ("metax[a]=1", Err(403)),
        ] {
            let got = b.ask(Method::Post, "/f", FORM, body);
            assert_eq!(got, want.map(str::to_string), "{body}");
        }
    }

    #[test]
    fn a_query_goes_beside_a_body() {
        let mut b = bench_of(
            "[allow.a]\nchannel = \"pay\"\nrequest = \"POST /m\"\nbody = \"json\"\nfields = [\"content\", \"?wait\"]\nvalues = [\"?wait=true\"]\nper_day = 100\n[allow.b]\nchannel = \"pay\"\nrequest = \"PUT /f\"\nbody = \"raw\"\nfields = [\"?part\"]\nmax = [\"?part=10\"]\nper_day = 100\n",
        );
        for (target, body, want) in [
            ("/m?wait=true", r#"{"content":"a"}"#, Ok("a")),
            ("/m?wait=false", r#"{"content":"a"}"#, Err(403)),
            ("/m", r#"{"content":"a"}"#, Err(403)),
            ("/m?wait=true&content=b", r#"{"content":"a"}"#, Err(403)),
            ("/m?wait=true&wait=true", r#"{"content":"a"}"#, Err(400)),
            ("/m", r#"{"content":"a","?wait":"true"}"#, Err(400)),
        ] {
            let got = b.ask(Method::Post, target, JSON, body);
            assert_eq!(got, want.map(str::to_string), "{target} {body}");
        }
        assert_eq!(b.ask(Method::Put, "/f?part=3", None, "x"), Ok("b".into()));
        assert_eq!(b.ask(Method::Put, "/f?part=11", None, "x"), Err(403));
    }

    #[test]
    fn an_encoded_path_is_compared_decoded() {
        let mut b = bench_of(
            "[allow.strict]\nchannel = \"pay\"\nrequest = \"PUT /r/delete\"\nper_day = 1\n[allow.any]\nchannel = \"pay\"\nrequest = \"PUT /r/*\"\nper_day = 100\n",
        );
        for (path, want) in [
            ("%F0%9F%91%8D", Ok("any")),
            ("a%20b%3a1", Ok("any")),
            ("%64elete", Ok("strict")),
            ("a%2Fb", Err(403)),
            ("a%5cb", Err(403)),
            ("%2e%2e", Err(403)),
            (".%2e", Err(403)),
            ("%2A", Err(403)),
            ("a%252Fb", Err(403)),
            ("a%3Fb", Err(403)),
            ("a%23b", Err(403)),
            ("a%3Bb", Err(403)),
            ("a%0Ab", Err(403)),
            ("a%00", Err(403)),
            ("%C2%85", Err(403)),
            ("%C0%AF", Err(403)),
            ("%FF", Err(403)),
            ("%4", Err(403)),
            ("%+4", Err(403)),
            ("%", Err(403)),
        ] {
            let got = b.ask(Method::Put, &format!("/r/{path}"), None, "");
            assert_eq!(got, want.map(str::to_string), "{path}");
        }
    }

    #[test]
    fn storage_takes_any_body_and_lists_its_root() {
        let mut b = Bench::new();
        let policy = "[app.a]\nlisten = 7001\nchannels = [\"pay\"]\n[channel.pay]\nto = \"https://b.test\"\noverflow = \"refuse\"\n[allow.put]\nchannel = \"pay\"\nrequest = \"PUT /*\"\nbody = \"raw\"\nper_day = 9\n[allow.list]\nchannel = \"pay\"\nrequest = \"GET /\"\nbody = \"query\"\nfields = [\"list-type\"]\n";
        b.policy = Policy::parse(policy).unwrap();
        let mut put = |target: &str, kind| b.ask(Method::Put, target, kind, "a=1;\n{");
        assert_eq!(put("/a.txt", Some("text/plain")), Ok("put".into()));
        assert_eq!(put("/a.txt", None), Ok("put".into()));
        // `*` — это имя: корень и чужие действия над файлом не подходят.
        assert_eq!(put("/", None), Err(403));
        assert_eq!(put("/a.txt?acl", None), Err(403));
        let mut get = |target| b.ask(Method::Get, target, None, "");
        assert_eq!(get("/?list-type=2"), Ok("list".into()));
        assert_eq!(get("/?list-type=2&x=1"), Err(403));
        for target in ["", "?list-type=2", "//", "/a.txt"] {
            assert_eq!(get(target), Err(403), "{target}");
        }
        let bad = policy.replace("\"raw\"", "\"raw\"\nfields = [\"a\"]");
        assert!(Policy::parse(&bad).is_err());
    }

    #[test]
    fn multipart_is_read_strictly() {
        let mut b = Bench::new();
        b.policy = Policy::parse(UPLOAD).unwrap();
        let mut ask = |kind: &str, body: &str| {
            b.now += Duration::from_secs(60);
            b.ask(Method::Post, "/sendDocument", Some(kind), body)
        };
        const KIND: &str = "multipart/form-data; boundary=XyZ";
        let part = |head: &str, value: &str| format!("--XyZ\r\n{head}\r\n\r\n{value}\r\n");
        let field = |name: &str, value: &str| {
            part(
                &format!("Content-Disposition: form-data; name=\"{name}\""),
                value,
            )
        };
        let file = "Content-Disposition: form-data; name=\"document\"; filename=\"a.txt\"\r\nContent-Type: text/plain";
        let chat = field("chat_id", "42");
        let good = format!("{chat}{}--XyZ--\r\n", part(file, "one\r\n\r\n--two"));
        assert_eq!(ask(KIND, &good), Ok("upload".into()));
        assert_eq!(
            ask("multipart/form-data; boundary=\"XyZ\"", &good),
            Ok("upload".into())
        );
        // Как шлёт aiohttp: тип первым, имя файла ещё и с кодировкой.
        let other = part(
            "Content-Type: text/plain\r\nContent-Disposition: form-data; name=\"document\"; filename=\"a.txt\"; filename*=utf-8''%D0%B0.txt",
            "x",
        );
        assert_eq!(
            ask(KIND, &format!("{chat}{other}--XyZ--")),
            Ok("upload".into())
        );

        let with = |more: &str| format!("{chat}{more}--XyZ--\r\n");
        let head = |head: &str| with(&part(head, "x"));
        for (body, status) in [
            // Не то поле, не тот файл, не то значение, нет обязательного.
            (with(&field("reply_markup", "{}")), 403),
            (with(&field("document", "id")), 403),
            (
                head("Content-Disposition: form-data; name=\"photo\"; filename=\"a\""),
                403,
            ),
            (
                head("Content-Disposition: form-data; name=\"caption\"; filename=\"a\""),
                403,
            ),
            (format!("{}--XyZ--", field("chat_id", "43")), 403),
            (format!("{}--XyZ--", part(file, "x")), 403),
            // То, что два разбора поняли бы по-разному.
            (with(&chat), 400),
            (with(&format!("{0}{0}", part(file, "x"))), 400),
            (format!("junk\r\n{good}"), 400),
            (format!("{good}junk"), 400),
            (chat.clone(), 400),
            (with(&part(file, "a\n--XyZ\nb")), 400),
            (with(&part(file, "a\r\n--XyZ \r\nb")), 400),
            (with("--XyZ\r\nno headers\r\n"), 400),
            (head("Content-Type: text/plain"), 400),
            (head(&format!("{file}\r\n{file}")), 400),
            (
                head(
                    "Content-Disposition: form-data; name=\"caption\"\r\nContent-Transfer-Encoding: base64",
                ),
                400,
            ),
            (
                head("Content-Disposition: form-data; name=\"caption\"; name=\"chat_id\""),
                400,
            ),
            (
                head("Content-Disposition: form-data; name=\"cap\\\"tion\""),
                400,
            ),
            (head("Content-Disposition: form-data; name=caption"), 400),
            (head("Content-Disposition: form-data; filename=\"a\""), 400),
            (
                head("Content-Disposition: attachment; name=\"caption\""),
                400,
            ),
            (String::new(), 400),
        ] {
            assert_eq!(ask(KIND, &body), Err(status), "{body}");
        }
        for kind in [
            "multipart/form-data",
            "multipart/form-data; boundary=",
            "multipart/form-data; boundary=a b",
            "multipart/form-data; boundary=XyZ; charset=utf-8",
            "multipart/form-data; boundary=\"XyZ",
        ] {
            assert_eq!(ask(kind, &good), Err(400), "{kind}");
        }
        assert_eq!(ask("text/plain", &good), Err(415));
        for (from, to) in [
            ("body = \"multipart\"", "body = \"form\""),
            ("body_mib = 20", "body_mib = 100"),
        ] {
            assert!(Policy::parse(&UPLOAD.replace(from, to)).is_err(), "{to}");
        }
    }

    #[test]
    fn json_is_read_strictly() {
        let mut b = Bench::new();
        for body in [
            r#"{"to":"a@example.com","subject":"Hi"}"#,
            r#"{"to":["a@example.com","b@example.com"],"meta":{"tag":1}}"#,
            r#" { "to" : "\u0061@example.com" , "subject" : "\ud83d\ude00" } "#,
        ] {
            assert_eq!(b.mail(body), Ok("mail".into()), "{body}");
        }
        for (body, status) in [
            (r#"{"to":"a@other.com"}"#, 403),
            (r#"{"to":["a@example.com","b@other.com"]}"#, 403),
            (r#"{"to":"x@other.com,a@example.com"}"#, 403),
            (r#"{"to":"<x@other.com> a@example.com"}"#, 403),
            (r#"{"to":"x@other.com\n@example.com"}"#, 403),
            (r#"{"to":"@example.com"}"#, 403),
            (r#"{"to":[]}"#, 403),
            (r#"{"to":{"email":"a@example.com"}}"#, 403),
            (r#"{"subject":"Hi"}"#, 403),
            (r#"{"to":"a@example.com","bcc":"x@other.com"}"#, 403),
            (r#"{"to":"a@example.com","to":"x@other.com"}"#, 400),
            (r#"{"to":"a@example.com","\u0074o":"x@other.com"}"#, 400),
            (r#"{"to":"a@example.com","meta.tag":1}"#, 400),
            (r#"{"to":"a@example.com","subject":"\ud83d"}"#, 400),
            (r#"{"to":"a@example.com",}"#, 400),
            (r#"{"to":"a@example.com"} {}"#, 400),
            (r#"{"to":"a@example.com","subject":01}"#, 400),
            (r#"{"to":"a@example.com","subject":NaN}"#, 400),
            (r#"{'to':'a@example.com'}"#, 400),
            (r#"["a@example.com"]"#, 400),
            ("", 400),
        ] {
            assert_eq!(b.mail(body), Err(status), "{body}");
        }
        let deep = format!("{{\"to\":{}1{}}}", "[".repeat(5000), "]".repeat(5000));
        assert_eq!(b.mail(&deep), Err(400));
    }

    #[test]
    fn quotas_hold_and_survive_a_restart() {
        let mut b = Bench::new();
        assert_eq!(b.refund_of(5000), Ok("refund".into()));
        assert!(b.quotas.is_dirty());
        // Сумма за день: отказ ничего не тратит.
        assert_eq!(b.refund_of(4001), Err(429));
        assert!(!b.quotas.is_dirty());
        assert_eq!(b.refund_of(1000), Ok("refund".into()));
        // Две в минуту.
        assert_eq!(b.refund_of(1), Err(429));
        b.now += Duration::from_secs(31);
        // После перезапуска потраченное за день — на месте.
        b.quotas = b.quotas.reopened();
        assert_eq!(b.refund_of(3001), Err(429));
        assert_eq!(b.refund_of(1), Ok("refund".into()));
        b.now += Duration::from_secs(600);
        assert_eq!(b.refund_of(1), Err(429), "three a day");
        // Часы назад не помогают, новый день — помогает.
        b.day = 99;
        assert_eq!(b.refund_of(1), Err(429));
        b.day = 101;
        assert_eq!(b.refund_of(5000), Ok("refund".into()));
        for damaged in [
            "",
            "pay/refund 1\n",
            "day 5\nhour a x\n",
            "day 5\npay/refund x\n",
            "day 5\nday 6\n",
        ] {
            assert!(Quotas::damaged(damaged), "{damaged:?}");
        }
    }

    #[test]
    fn mistakes_in_the_policy_are_errors() {
        for (from, to) in [
            ("per_day = 3\n", ""),
            ("max = [\"amount=5000\"]", "maximum = [\"amount=5000\"]"),
            ("max = [\"amount=5000\"]", "max = [\"amuont=5000\"]"),
            ("max = [\"amount=5000\"]", "max = [\"amount=5k\"]"),
            ("\"meta.tag\"]", "\"meta.*\", \"*\"]"),
            ("\"meta.tag\"]", "\"meta.*.tag\"]"),
            ("\"meta.tag\"]", "\"meta[*]\"]"),
            ("\"meta.tag\"]", "\".*\"]"),
            ("\"to\", \"subject\"", "\"to.*\", \"to\""),
            ("fields = [\"limit\"]", "fields = [\"limit\", \"?all\"]"),
            ("https://api.pay.test", "http://api.pay.test"),
            ("https://api.pay.test", "https://api.pay.test/v1/"),
            ("https://api.pay.test", "https://{pay_key}.test"),
            ("\"https://api.pay.test\"", "\"secret:pay_url\""),
            ("Bearer {}", "Bearer"),
            ("\"Idempotency-Key\"", "\"authorization\""),
            ("request = \"GET /v1/payments/*\"", "request = \"GET v1\""),
            ("listen = 7001", "listen = 70010"),
            ("[channel.pay]", "[channel.pya]"),
            ("overflow = \"refuse\"", "overflow = \"merge\""),
            ("channels = [\"pay\"]", "channels = [\"pay\", \"none\"]"),
            ("channels = [\"pay\"]", "channels = [\"pay\", \"pay\"]"),
            (
                "overflow = \"refuse\"",
                "overflow = \"refuse\"\nper_day = 1",
            ),
        ] {
            assert!(POLICY.contains(from), "{from}");
            assert!(Policy::parse(&POLICY.replace(from, to)).is_err(), "{to}");
        }
        assert!(Policy::parse("").is_err());
        assert!(Policy::parse(POLICY.split("[allow.refund]").next().unwrap()).is_err());
    }

    #[test]
    fn amounts() {
        assert_eq!(amount("12.50"), Some(12_500_000));
        assert_eq!(amount("0"), Some(0));
        for bad in [
            "",
            ".5",
            "1.",
            "01",
            "1.0000001",
            "-1",
            "1e3",
            "0x10",
            " 1",
            "99999999999999999999",
        ] {
            assert_eq!(amount(bad), None, "{bad}");
        }
    }
}
