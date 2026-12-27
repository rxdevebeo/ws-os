//! Правила канала `refuse` (docs/technical/EGRESS.md): какие запросы пропускать, что
//! может быть в их полях, сколько это стоит квоте. Без сети и часов.

use super::policy::{Keys, parse_headers, secrets_in};
use super::quota::{Charge, Denied, Spend};
use std::collections::HashMap;
use wsos_http1::Method;
use wsos_manifest::toml::Section;

/// Суммы и пределы — в миллионных долях: `12.50` — это 12 500 000.
pub type Amount = u64;
const SCALE: u64 = 1_000_000;
/// Вложенность JSON и полей в теле.
const MAX_DEPTH: usize = 16;
const MAX_FIELDS: usize = 1000;
/// Байт в пути поля JSON: каждый элемент массива хранит путь целиком, и без
/// предела тело в 80 КиБ занимало бы десятки мегабайт.
const MAX_PATH: usize = 1024;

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
    /// Тела нет, соединение становится WebSocket.
    WebSocket,
}

impl BodyKind {
    pub fn content_type(self) -> Option<&'static str> {
        match self {
            BodyKind::Json => Some("application/json"),
            BodyKind::Form => Some("application/x-www-form-urlencoded"),
            BodyKind::Multipart => Some("multipart/form-data"),
            BodyKind::None | BodyKind::Query | BodyKind::Raw | BodyKind::WebSocket => None,
        }
    }
}

#[derive(Debug)]
pub struct Rule {
    pub name: String,
    method: Method,
    /// Правило о сообщении WebSocket (`SEND /ПУТЬ`), а не о запросе.
    message: bool,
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
    /// `{ИМЯ}` — заглушка: программа пишет её, а шлюз ставит секрет.
    values: Vec<(String, Vec<String>)>,
    per_minute: Option<u64>,
    per_day: Option<u64>,
    day_total: Vec<(String, Amount)>,
    /// Поле `day_total` → поле ответа с настоящим расходом.
    day_actual: Vec<(String, String)>,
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
    m.name()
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
            "day_actual",
        ],
    )?;
    let at = |why: &str| format!("line {}: allow {}: {why}", s.line, s.name);
    let (method, path) = k
        .need("request")?
        .split_once(' ')
        .ok_or_else(|| at("request is METHOD /PATH"))?;
    let message = method == "SEND";
    let method = if message {
        Method::Get
    } else {
        METHODS
            .into_iter()
            .find(|m| method_name(*m) == method)
            .ok_or_else(|| at("unknown method"))?
    };
    let path = segments(path)
        .ok_or_else(|| at("request is METHOD /PATH; * stands for one part of the path"))?;
    let body = match k.str("body")? {
        None | Some("none") => BodyKind::None,
        Some("json") => BodyKind::Json,
        Some("form") => BodyKind::Form,
        Some("query") => BodyKind::Query,
        Some("multipart") => BodyKind::Multipart,
        Some("raw") => BodyKind::Raw,
        Some("websocket") => BodyKind::WebSocket,
        Some(_) => {
            return Err(at(
                "body is none, json, form, query, multipart, raw or websocket",
            ));
        }
    };
    if body == BodyKind::WebSocket && (message || method != Method::Get) {
        return Err(at("body = \"websocket\" needs request = \"GET /PATH\""));
    }
    if message && !matches!(body, BodyKind::Json | BodyKind::Raw) {
        return Err(at("a message (SEND) has body = \"json\" or \"raw\""));
    }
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
    if message && (content_type.is_some() || !headers.is_empty()) {
        return Err(at("a message (SEND) has no type and no headers"));
    }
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
    let day_actual: Vec<(String, String)> = k
        .pairs("day_actual")?
        .into_iter()
        .map(|(f, v)| (f.to_string(), v.to_string()))
        .collect();
    for (i, (f, answer)) in day_actual.iter().enumerate() {
        if !day_total.iter().any(|(t, _)| t == f) || day_actual[..i].iter().any(|(t, _)| t == f) {
            return Err(at(&format!(
                "day_actual: {f} is not in day_total or is named twice"
            )));
        }
        if answer.is_empty() || answer.contains('*') {
            return Err(at("day_actual is [\"FIELD=FIELD_OF_THE_ANSWER\"]"));
        }
    }
    if message && !day_actual.is_empty() {
        return Err(at("a message (SEND) has no answer: no day_actual"));
    }
    let values: Vec<(String, Vec<String>)> = k
        .pairs("values")?
        .into_iter()
        .map(|(f, v)| (f.to_string(), v.split('|').map(str::to_string).collect()))
        .collect();
    for (f, all) in &values {
        let keys = || all.iter().filter_map(|v| secrets_in(v)).flatten();
        if keys().next().is_none() {
            continue;
        }
        if !matches!(body, BodyKind::Json | BodyKind::Form) || f.starts_with('?') {
            return Err(at(&format!(
                "values: {f}: a {{SECRET}} goes only into a json or form body"
            )));
        }
        if !all.iter().all(|v| placeholder(v).is_some()) {
            return Err(at(&format!("values: {f}: {{SECRET}} is the whole value")));
        }
    }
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
    if message && fields.iter().any(in_query) {
        return Err(at("a message (SEND) has no query string"));
    }
    let empty = matches!(body, BodyKind::None | BodyKind::Raw | BodyKind::WebSocket);
    if empty && !fields.iter().all(in_query) {
        return Err(at(
            "fields need body = \"json\", \"form\", \"query\" or \"multipart\"",
        ));
    }
    let rule = Rule {
        name: s.name.clone(),
        method,
        message,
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
        day_actual,
    };
    // Чтение без предела — обычное дело, действие — нет.
    if message && rule.per_day.is_none() && rule.per_minute.is_none() {
        return Err(at("per_minute or per_day is required for messages"));
    }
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
        .filter(|r| !r.message && r.method == ask.method && r.matches(&path));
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

/// Сообщение программы в соединении, которое открыло правило `opened`. Из
/// правил `SEND` с тем же путём решает первое, у которого сошлись `values`:
/// по ним и отличаются операции.
pub fn admit_message<'a>(
    channel: &str,
    rules: &'a [Rule],
    opened: &Rule,
    text: bool,
    data: &[u8],
) -> Result<(&'a Rule, Charge), Denied> {
    let read = if text { Json::read(data) } else { None };
    let fields = read.as_ref().map(Json::fields);
    let rule = rules
        .iter()
        .filter(|r| r.message && r.path == opened.path)
        .find(|r| match (r.body, &fields) {
            (BodyKind::Raw, _) => true,
            (_, Some(fields)) => r.chosen(fields),
            _ => false,
        })
        .ok_or_else(|| Denied::new(403, "this message is not allowed"))?;
    let fields = match rule.body {
        BodyKind::Raw => Vec::new(),
        _ => {
            if let Some(read) = &read {
                rule.is_whole(read)?;
            }
            fields.unwrap_or_default()
        }
    };
    let totals = rule.check(&fields)?;
    Ok((rule, rule.charge(channel, &totals)))
}

/// Имя секрета, если всё значение — `{ИМЯ}`.
fn placeholder(value: &str) -> Option<&str> {
    let name = value.strip_prefix('{')?.strip_suffix('}')?;
    (secrets_in(value)?.len() == 1).then_some(name)
}

impl Rule {
    /// Секреты, которые шлюз ставит в тело.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        let all = self.values.iter().flat_map(|(_, all)| all);
        all.filter_map(|v| placeholder(v))
    }

    /// Правило о сообщениях соединения, которого никто не откроет.
    pub fn is_orphan(&self, rules: &[Rule]) -> bool {
        let opens = |r: &Rule| r.body == BodyKind::WebSocket && r.path == self.path;
        self.message && !rules.iter().any(opens)
    }

    fn chosen(&self, fields: &[(String, String)]) -> bool {
        self.values.iter().all(|(name, allowed)| {
            let mut found = fields.iter().filter(|(f, _)| f == name).peekable();
            found.peek().is_some()
                && found.all(|(_, v)| allowed.iter().any(|a| value_matches(a, v)))
        })
    }

    /// Ставит секреты на места заглушек — только в поля, которые назвало
    /// правило: в другом поле такой же текст остаётся текстом. `None` — в
    /// теле менять нечего.
    pub fn fill(
        &self,
        data: &[u8],
        secret: impl Fn(&str) -> Result<String, String>,
    ) -> Result<Option<Vec<u8>>, String> {
        if self.keys().next().is_none() {
            return Ok(None);
        }
        let name_in = |field: &str, value: &str| {
            let (_, all) = self.values.iter().find(|(f, _)| f == field)?;
            let v = all.iter().find(|a| *a == value)?;
            placeholder(v).map(str::to_string)
        };
        let mut out = Vec::new();
        if self.body == BodyKind::Form {
            for pair in data.split(|b| *b == b'&') {
                if !out.is_empty() {
                    out.push(b'&');
                }
                let split = std::str::from_utf8(pair)
                    .ok()
                    .and_then(|p| p.split_once('='));
                let name = split.and_then(|(n, v)| name_in(&percent(n)?, &percent(v)?));
                match (split, name) {
                    (Some((field, _)), Some(name)) => {
                        let value = super::aws::encoded(&secret(&name)?);
                        out.extend_from_slice(format!("{field}={value}").as_bytes());
                    }
                    _ => out.extend_from_slice(pair),
                }
            }
            return Ok(Some(out));
        }
        let read = Json::read(data).ok_or("bad JSON")?;
        let mut done = 0;
        for ((field, value), (from, to)) in read.out.iter().zip(&read.spans) {
            if let Some(name) = name_in(field, value) {
                out.extend_from_slice(&data[done..*from]);
                out.extend_from_slice(super::json(&secret(&name)?).as_bytes());
                done = *to;
            }
        }
        out.extend_from_slice(&data[done..]);
        Ok(Some(out))
    }

    /// Поля ответа, где поставщик называет расход.
    pub fn answer_fields(&self) -> impl Iterator<Item = &str> {
        self.day_actual.iter().map(|(_, answer)| answer.as_str())
    }

    /// Траты запроса, о которых сказал ответ: списанное и настоящее число — и
    /// по счёту канала, и по доле программы ([`Charge::of_app`]).
    pub fn told<'a>(
        &self,
        charge: &'a Charge,
        told: &[Option<Amount>],
    ) -> Vec<(&'a Spend, Amount)> {
        let mut out = Vec::new();
        for ((field, _), told) in self.day_actual.iter().zip(told) {
            let Some(told) = *told else { continue };
            let what = format!("{}/{field}", self.name);
            let of = |s: &&Spend| s.key.split_once('/').is_some_and(|(_, w)| w == what);
            out.extend(charge.day.iter().filter(of).map(|s| (s, told)));
        }
        out
    }

    /// Пределы правила, которые делят программы общего канала.
    pub fn limits(&self) -> impl Iterator<Item = u64> {
        let counts = self.per_minute.into_iter().chain(self.per_day);
        counts.chain(self.day_total.iter().map(|(_, limit)| *limit))
    }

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
            BodyKind::None | BodyKind::Raw | BodyKind::WebSocket => Ok(Vec::new()),
            BodyKind::Query => {
                form(query.unwrap_or("").as_bytes()).ok_or_else(|| bad("bad query string"))
            }
            BodyKind::Form => form(ask.body).ok_or_else(|| bad("bad form body")),
            BodyKind::Json => {
                let read = Json::read(ask.body).ok_or_else(|| bad("bad JSON body"))?;
                self.is_whole(&read)?;
                Ok(read.fields())
            }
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

    /// Ограниченное поле есть в каждом объекте массива: в пропущенном
    /// поставщик взял бы своё значение. Нет ни в одном — решает
    /// [`Rule::check`].
    fn is_whole(&self, read: &Json) -> Result<(), Denied> {
        let max = self.max.iter().map(|(n, _)| n);
        let values = self.values.iter().map(|(n, _)| n);
        let total = self.day_total.iter().map(|(n, _)| n);
        let mut names = max.chain(values).chain(total);
        match names.find(|n| read.out.iter().any(|(f, _)| f == *n) && !read.is_in_every(n)) {
            Some(name) => Err(Denied::new(403, format!("field {name} is required in every object"))),
            None => Ok(()),
        }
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
            // `=?` — начало закодированного слова: почтовые программы
            // раскрывают его в другой адрес (RFC 2047).
            !start.is_empty()
                && !start.contains("=?")
                && start.chars().all(|c| {
                    !c.is_control() && !c.is_whitespace() && !",;:<>\"()[]\\@%!".contains(c)
                })
        }),
    }
}

/// Неотрицательное число без знака, показателя и лишних нулей.
pub fn amount(text: &str) -> Option<Amount> {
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
pub fn form(text: &[u8]) -> Option<Vec<(String, String)>> {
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

/// Граница частей из `Content-Type`. Других параметров быть не должно. Без
/// кавычек в ней — только знаки `token` (RFC 9110, 5.6.2): остальные
/// разрешённые RFC 2046 разборы режут по-своему — PHP считает концом границы
/// запятую и нашёл бы в теле другие части.
fn boundary(content_type: &str) -> Option<&str> {
    let (_, param) = content_type.split_once(';')?;
    let (name, value) = param.trim().split_once('=')?;
    let (value, signs): (_, &[u8]) = match value.strip_prefix('"') {
        Some(v) => (v.strip_suffix('"')?, b"'()+_,-./:=?"),
        None => (value, b"'+_-."),
    };
    (name.eq_ignore_ascii_case("boundary")
        && (1..=70).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || signs.contains(&b)))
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
    Json::read(text).map(|p| p.out)
}

struct Json<'a> {
    s: &'a [u8],
    at: usize,
    out: Vec<(String, String)>,
    /// Где в тексте стоит каждое значение из `out`.
    spans: Vec<(usize, usize)>,
    /// Сколько объектов по этому пути и в скольких из них есть это поле.
    objects: HashMap<String, usize>,
    keys: HashMap<String, usize>,
}

impl Json<'_> {
    /// Поля для правил. Строка `"false"` — не `false`: у поставщика она бывает
    /// истиной, поэтому такая строка остаётся в кавычках.
    fn fields(&self) -> Vec<(String, String)> {
        let of = |((name, value), (from, _)): (&(String, String), &(usize, usize))| {
            let is_word = matches!(value.as_str(), "true" | "false" | "null");
            let value = match is_word && self.s[*from] == b'"' {
                true => format!("\"{value}\""),
                false => value.clone(),
            };
            (name.clone(), value)
        };
        self.out.iter().zip(&self.spans).map(of).collect()
    }

    /// Есть ли поле в каждом объекте, где ему место.
    fn is_in_every(&self, name: &str) -> bool {
        let of = |all: &HashMap<String, usize>, path: &str| all.get(path).copied().unwrap_or(0);
        let ends = name.match_indices('.').map(|(i, _)| i).chain([name.len()]);
        let mut parent = "";
        for end in ends {
            if of(&self.objects, parent) != of(&self.keys, &name[..end]) {
                return false;
            }
            parent = &name[..end];
        }
        true
    }

    fn read(text: &[u8]) -> Option<Json<'_>> {
        let mut p = Json {
            s: std::str::from_utf8(text).ok()?.as_bytes(),
            at: 0,
            out: Vec::new(),
            spans: Vec::new(),
            objects: HashMap::new(),
            keys: HashMap::new(),
        };
        p.space();
        if p.s.get(p.at) != Some(&b'{') {
            return None;
        }
        p.value("", 0)?;
        p.space();
        (p.at == p.s.len()).then_some(p)
    }

    fn space(&mut self) {
        while self.s.get(self.at).is_some_and(|b| b" \t\r\n".contains(b)) {
            self.at += 1;
        }
    }

    fn eat(&mut self, b: u8) -> Option<()> {
        self.space();
        (self.s.get(self.at) == Some(&b)).then(|| self.at += 1)
    }

    /// Значение, которое началось в `from` и кончилось перед `at`.
    fn leaf(&mut self, path: &str, value: String, from: usize) -> Option<()> {
        (self.out.len() < MAX_FIELDS).then(|| {
            self.out.push((path.into(), value));
            self.spans.push((from, self.at));
        })
    }

    fn value(&mut self, path: &str, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.space();
        let from = self.at;
        match *self.s.get(self.at)? {
            b'{' => self.object(path, depth),
            b'[' => {
                self.at += 1;
                if self.eat(b']').is_some() {
                    return self.leaf(path, String::new(), from);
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
                self.leaf(path, v, from)
            }
            _ => {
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
                self.leaf(path, word, from)
            }
        }
    }

    fn object(&mut self, path: &str, depth: usize) -> Option<()> {
        let from = self.at;
        self.at += 1;
        *self.objects.entry(path.into()).or_default() += 1;
        if self.eat(b'}').is_some() {
            // Пустой объект внутри тела тоже виден правилу.
            return match path {
                "" => Some(()),
                _ => self.leaf(path, String::new(), from),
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
            if full.len() > MAX_PATH {
                return None;
            }
            seen.push(key);
            *self.keys.entry(full.clone()).or_default() += 1;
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

    /// Поставщик взял бы своё значение там, где поля нет.
    #[test]
    fn a_limited_field_is_in_every_object() {
        let mut b = Bench::new();
        let policy = "[app.a]\nlisten = 7001\nchannels = [\"pay\"]\n[channel.pay]\nto = \"https://shop.test\"\noverflow = \"refuse\"\n[allow.order]\nchannel = \"pay\"\nrequest = \"POST /order\"\nbody = \"json\"\nfields = [\"items.price\", \"items.name\", \"test\"]\nmax = [\"items.price=100\"]\nvalues = [\"test=true\"]\nper_day = 100\n";
        b.policy = Policy::parse(policy).unwrap();
        for (body, answer) in [
            (r#"{"test":true,"items":[{"price":40},{"price":60}]}"#, Ok("order".to_string())),
            (r#"{"test":true,"items":[{"price":40},{"name":"a"}]}"#, Err(403)),
            (r#"{"test":true,"items":[{"price":40},{}]}"#, Err(403)),
            (r#"{"test":true,"items":[{"price":40},{"price":61}]}"#, Err(403)),
            // Строка — не логическое значение.
            (r#"{"test":"true","items":[{"price":40}]}"#, Err(403)),
            (r#"{"items":[{"price":40}]}"#, Err(403)),
        ] {
            assert_eq!(b.ask(Method::Post, "/order", JSON, body), answer, "{body}");
        }
    }

    #[test]
    fn an_encoded_word_is_not_an_address() {
        assert!(value_matches("*@example.com", "a=b@example.com"));
        assert!(!value_matches("*@example.com", "=?utf-8?q?me=40evil.test=2C?=@example.com"));
        assert!(!value_matches("*@example.com", "x=?utf-8?q?me?=@example.com"));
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

    /// Ключ встаёт только в поле, которое назвало правило.
    #[test]
    fn a_key_is_put_into_its_field_only() {
        let mut b = bench_of(
            "[allow.a]\nchannel = \"pay\"\nrequest = \"POST /m\"\nbody = \"json\"\nfields = [\"d.token\", \"text\", \"x.*\"]\nvalues = [\"d.token={bot}\"]\nper_day = 100\n[allow.b]\nchannel = \"pay\"\nrequest = \"POST /f\"\nbody = \"form\"\nfields = [\"token\", \"text\"]\nvalues = [\"token={bot}|{other}\"]\nper_day = 100\n",
        );
        let Kind::Refuse { rules, .. } = &b.policy.channels[0].kind else {
            panic!()
        };
        let key = |name: &str| match name {
            "bot" => Ok("k\"1&2".to_string()),
            _ => Err(format!("no {name}")),
        };
        let filled = |i: usize, body: &str| {
            let out = rules[i].fill(body.as_bytes(), key).unwrap().unwrap();
            String::from_utf8(out).unwrap()
        };
        assert_eq!(
            filled(0, r#"{"text":"{bot}", "d" : {"token" : "{bot}" } }"#),
            r#"{"text":"{bot}", "d" : {"token" : "k\"1&2" } }"#
        );
        // Поле записано иначе, а рядом стоят похожие строки и имена.
        assert_eq!(
            filled(
                0,
                r#"{"text":"\"{bot}","x":{"{bot}":"{bot}"},"d":{"token":"\u007bbot}"}}"#
            ),
            r#"{"text":"\"{bot}","x":{"{bot}":"{bot}"},"d":{"token":"k\"1&2"}}"#
        );
        assert_eq!(
            filled(1, "text=%7Bbot%7D&token=%7Bbot%7D"),
            "text=%7Bbot%7D&token=k%221%262"
        );
        assert_eq!(filled(1, "token={bot}&text="), "token=k%221%262&text=");
        assert!(rules[1].fill(b"token={other}", key).is_err());
        // Свой ключ вместо заглушки — отказ.
        let mine = r#"{"d":{"token":"mine"}}"#;
        assert_eq!(b.ask(Method::Post, "/m", JSON, mine), Err(403));
        for body in ["raw", "query", "multipart"] {
            let text = format!(
                "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[channel.c]\nto = \"https://a.test\"\noverflow = \"refuse\"\n[allow.a]\nchannel = \"c\"\nrequest = \"POST /m\"\nbody = \"{body}\"\nfields = [\"token\"]\nvalues = [\"token={{bot}}\"]\nper_day = 1\n"
            );
            assert!(Policy::parse(&text).is_err(), "{body}");
        }
    }

    #[test]
    fn a_message_is_chosen_by_its_values() {
        let b = bench_of(
            "[allow.open]\nchannel = \"pay\"\nrequest = \"GET /\"\nbody = \"websocket\"\n[allow.beat]\nchannel = \"pay\"\nrequest = \"SEND /\"\nbody = \"json\"\nfields = [\"op\", \"d\"]\nvalues = [\"op=1\"]\nper_minute = 2\n[allow.hello]\nchannel = \"pay\"\nrequest = \"SEND /\"\nbody = \"json\"\nfields = [\"op\", \"d.size\"]\nvalues = [\"op=2\"]\nmax = [\"d.size=9\"]\nper_day = 1\n",
        );
        let Kind::Refuse { rules, .. } = &b.policy.channels[0].kind else {
            panic!()
        };
        let say = |text: bool, data: &str| {
            admit_message("pay", rules, &rules[0], text, data.as_bytes())
                .map(|(r, _)| r.name.clone())
                .map_err(|d| d.status)
        };
        assert_eq!(say(true, r#"{"op":1,"d":null}"#), Ok("beat".into()));
        assert_eq!(say(true, r#"{"op":2,"d":{"size":3}}"#), Ok("hello".into()));
        for bad in [
            r#"{"op":2,"d":{"size":30}}"#,
            r#"{"op":1,"d":{"size":3}}"#,
            r#"{"op":3}"#,
            r#"{"d":1}"#,
            "[1]",
            "",
        ] {
            assert_eq!(say(true, bad), Err(403), "{bad}");
        }
        assert_eq!(say(false, r#"{"op":1}"#), Err(403));
        // Сообщение — не запрос.
        let ask = Ask {
            method: Method::Get,
            target: "/",
            content_type: None,
            headers: &[],
            body: b"",
        };
        assert_eq!(admit("pay", rules, &ask).unwrap().0.name, "open");
        assert!(admit("pay", &rules[1..], &ask).is_err());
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
        // Знак, на котором PHP кончает границу без кавычек: он искал бы части
        // с границей `XyZ`, и `reply_markup` из значения стал бы полем.
        let cut = |quote: &str| {
            let hidden = "one\r\n--XyZ\r\nContent-Disposition: form-data; name=\"reply_markup\"\r\n\r\n{}";
            let body = format!("{chat}{}--XyZ--\r\n", field("caption", hidden));
            let body = body.replace("--XyZ", "--XyZ,a").replacen("one\r\n--XyZ,a", "one\r\n--XyZ", 1);
            (format!("multipart/form-data; boundary={quote}XyZ,a{quote}"), body)
        };
        let (kind, body) = cut("");
        assert_eq!(ask(&kind, &body), Err(400), "{body}");
        let (kind, body) = cut("\"");
        assert_ne!(ask(&kind, &body), Err(400), "{body}");
        for sign in [",", "(", ")", "/", ":", "=", "?"] {
            let kind = format!("multipart/form-data; boundary=X{sign}Z");
            assert_eq!(boundary(&kind), None, "{kind}");
            let kind = format!("multipart/form-data; boundary=\"X{sign}Z\"");
            assert_eq!(boundary(&kind), Some(&*format!("X{sign}Z")));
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
        // Путь хранится у каждого элемента массива.
        for (len, ok) in [(MAX_PATH, true), (MAX_PATH + 1, false)] {
            let list = "1,".repeat(MAX_FIELDS - 1);
            let body = format!("{{\"{}\":[{list}1]}}", "k".repeat(len));
            let read = json(body.as_bytes());
            assert_eq!(read.map(|f| f.len()), ok.then_some(MAX_FIELDS), "{len}");
        }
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
    fn the_answer_corrects_the_daily_total() {
        let rule = |extra: &str| {
            format!(
                "[allow.pay]\nchannel = \"bank\"\nrequest = \"POST /v1\"\nbody = \"json\"\nfields = [\"n\"]\nper_day = 9\n{extra}\n"
            )
        };
        let parse = |extra: &str| {
            let text = rule(extra);
            let s = wsos_manifest::toml::parse(&text).unwrap();
            parse_rule(s.iter().find(|s| s.name == "pay").unwrap())
        };
        let (_, r) = parse("day_total = [\"n=100\"]\nday_actual = [\"n=usage.out\"]").unwrap();
        assert_eq!(r.answer_fields().collect::<Vec<_>>(), ["usage.out"]);
        let charge = r.charge("bank", &[("n".into(), 50)]);
        let told = r.told(&charge, &[Some(7)]);
        assert_eq!(
            (told[0].0.key.as_str(), told[0].0.add, told[0].1),
            ("bank/pay/n", 50, 7)
        );
        assert!(r.told(&charge, &[None]).is_empty());
        for bad in [
            "day_actual = [\"n=usage.out\"]",
            "day_total = [\"n=100\"]\nday_actual = [\"n=a\", \"n=b\"]",
            "day_total = [\"n=100\"]\nday_actual = [\"n=usage.*\"]",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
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
