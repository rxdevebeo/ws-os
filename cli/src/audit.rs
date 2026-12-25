//! `wsos audit`: состав выпуска (`release components`) против базы
//! уязвимостей OSV. Спрашивает компьютер владельца или CI: серверу для этого
//! нужен был бы лишний исходящий доступ, а взломанный сервер ответил бы, что
//! всё чисто.
//!
//! Наружу уходят имена и версии пакетов, больше ничего. Не ответила база или
//! сервер, не разобран состав — ошибка, а не «чисто».

use crate::console::Console;
use crate::json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use wsos_manifest::components::{self, Component};
use wsos_manifest::tls::{civil_from_days, days_from_civil};

const OSV: &str = "https://api.osv.dev";
/// Больше за один запрос база не берёт.
const BATCH: usize = 1000;
const PAGES: usize = 50;
/// Между ответами curl на несколько адресов.
const MARK: &str = "\u{1e}";

pub struct Options<'a> {
    pub hosts: Vec<&'a str>,
    /// Файл выпуска вместо сервера.
    pub release: Option<&'a Path>,
    pub accept: Option<&'a Path>,
    /// Начала имён, которые наружу не отправлять.
    pub private: Vec<&'a str>,
    /// Ошибка — только то, для чего уже есть исправление.
    pub fixable: bool,
}

/// Пакет: экосистема, имя, версия.
type Package = (String, String, String);

/// Уязвимость пакета.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hit {
    /// Все её имена, первое — для показа.
    ids: Vec<String>,
    severity: String,
    summary: String,
    fixed: Option<String>,
}

/// Проверка всех серверов; `false` — есть непринятые уязвимости.
pub fn audit(o: &Options) -> Result<bool, String> {
    let accepted = match o.accept {
        Some(path) => {
            let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            accept_list(&text).map_err(|e| format!("{}: {e}", path.display()))?
        }
        None => Vec::new(),
    };
    let mut lists: Vec<(String, Result<String, String>)> = Vec::new();
    if let Some(path) = o.release {
        lists.push((path.display().to_string(), of_file(path)));
    }
    for host in &o.hosts {
        lists.push((host.to_string(), Console::new(host).output(&["release", "components"])));
    }
    let mut ask = BTreeSet::new();
    for (_, text) in &lists {
        for c in text.iter().flat_map(|t| components::parse(t).unwrap_or_default()) {
            if c.known() && !private(&c, &o.private) {
                ask.insert(package(&c));
            }
        }
    }
    let hits = look_up(&ask.into_iter().collect::<Vec<_>>())?;
    let today = today();
    let (mut clean, mut failed) = (true, Vec::new());
    for (name, text) in &lists {
        let list = text.as_ref().map_err(String::clone).and_then(|t| Ok(components::parse(t)?));
        match list {
            Ok(list) => clean &= show(name, &list, &hits, &accepted, o, today),
            Err(e) => {
                say!("{name}: not checked");
                failed.push(format!("{name}: {e}"));
            }
        }
    }
    if failed.is_empty() { Ok(clean) } else { Err(failed.join("\n")) }
}

fn package(c: &Component) -> Package {
    (c.ecosystem.into(), c.name.into(), c.version.into())
}

fn private(c: &Component, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| c.name.starts_with(p))
}

/// Раздел `components` из файла выпуска.
fn of_file(path: &Path) -> Result<String, String> {
    let data = fs::read(path).map_err(|e| e.to_string())?;
    let table = wsos_manifest::bundle::sections(&data).ok_or("not a release file")?;
    let s = table
        .iter()
        .find(|s| s.name == components::SECTION)
        .ok_or("the release does not list its components")?;
    let end = s.offset.checked_add(s.len).ok_or("the release file is damaged")?;
    let part = data
        .get(s.offset as usize..end as usize)
        .ok_or("the release file is cut off")?;
    Ok(String::from_utf8_lossy(part).into_owned())
}

/// Принятая запись: имя уязвимости, пакет, последний день.
#[derive(Debug, PartialEq, Eq)]
struct Accepted {
    id: String,
    package: String,
    until: i64,
}

/// `ID ПАКЕТ ГГГГ-ММ-ДД причина`. Без срока и причины не принимается: иначе
/// решение пережило бы то, на чём оно держалось.
fn accept_list(text: &str) -> Result<Vec<Accepted>, String> {
    let mut out = Vec::new();
    for (i, l) in text.lines().enumerate() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let w: Vec<&str> = l.split_whitespace().collect();
        let bad = || format!("line {}: expected ID PACKAGE YYYY-MM-DD REASON", i + 1);
        let [id, package, until, _, ..] = w[..] else { return Err(bad()) };
        out.push(Accepted {
            id: id.into(),
            package: package.into(),
            until: day(until).ok_or_else(bad)?,
        });
    }
    Ok(out)
}

/// Номер дня от 1970-01-01.
fn day(text: &str) -> Option<i64> {
    let p: Vec<i64> = text.split('-').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    let [y, m, d] = p[..] else { return None };
    let n = days_from_civil(y, m, d);
    (civil_from_days(n) == (y, m, d)).then_some(n)
}

fn today() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| (d.as_secs() / 86_400) as i64)
}

/// Отчёт об одном сервере; `false` — есть непринятые уязвимости.
fn show(
    host: &str,
    list: &[Component],
    hits: &BTreeMap<Package, Vec<Hit>>,
    accepted: &[Accepted],
    o: &Options,
    today: i64,
) -> bool {
    let prefixes = &o.private;
    let (mut open, mut ready, mut taken) = (0, 0, 0);
    let mut lines = Vec::new();
    for c in list.iter().filter(|c| c.known() && !private(c, prefixes)) {
        for h in hits.get(&package(c)).into_iter().flatten() {
            let rule = accepted
                .iter()
                .filter(|a| a.package == c.name && h.ids.contains(&a.id))
                .max_by_key(|a| a.until);
            if rule.is_some_and(|a| a.until >= today) {
                taken += 1;
                continue;
            }
            open += 1;
            ready += usize::from(h.fixed.is_some());
            let severity = if h.severity.is_empty() { String::new() } else { format!(" {}", h.severity) };
            let fix = h
                .fixed
                .as_ref()
                .map_or("no fixed version yet".into(), |v| format!("fixed in {v}"));
            let late = if rule.is_some() { ", the acceptance has expired" } else { "" };
            let mut l = format!("  {} {} ({}): {}{severity}, {fix}{late}", c.name, c.version, c.layer, h.ids[0]);
            if !h.summary.is_empty() {
                l.push_str(&format!("\n      {}", h.summary));
            }
            lines.push((h.fixed.is_none(), l));
        }
    }
    let checked = list.iter().filter(|c| c.known() && !private(c, prefixes)).count();
    say!("{host}: {checked} components checked, {open} vulnerabilities ({ready} with a fix), {taken} accepted");
    // Сначала то, что можно исправить сейчас.
    lines.sort_by_key(|(waits, _)| *waits);
    for (_, l) in lines {
        say!("{l}");
    }
    let blind = |title: &str, names: Vec<&str>| {
        if names.is_empty() {
            return;
        }
        let more = match names.len().saturating_sub(10) {
            0 => String::new(),
            n => format!(" and {n} more"),
        };
        say!("  {title}: {}{more}", names[..names.len().min(10)].join(", "));
    };
    blind(
        "NOT checked, origin unknown",
        list.iter().filter(|c| !c.known()).map(|c| c.name).collect(),
    );
    blind(
        "not checked, --private",
        list.iter().filter(|c| c.known() && private(c, prefixes)).map(|c| c.name).collect(),
    );
    if !list.iter().any(|c| c.layer == "app") {
        say!("  the application names no packages: only the base is checked");
    }
    // Ни одного проверенного не по воле владельца — не «чисто».
    if checked == 0 && list.iter().all(|c| !c.known()) {
        say!("  nothing was checked");
        return false;
    }
    (if o.fixable { ready } else { open }) == 0
}

/// Уязвимости пакетов по базе OSV.
fn look_up(packages: &[Package]) -> Result<BTreeMap<Package, Vec<Hit>>, String> {
    let server = std::env::var("WSOS_OSV_URL").ok().filter(|s| !s.is_empty());
    let server = server.as_deref().unwrap_or(OSV).trim_end_matches('/');
    let mut ids: BTreeMap<&Package, Vec<String>> = BTreeMap::new();
    for part in packages.chunks(BATCH) {
        let mut left: Vec<(&Package, Option<String>)> = part.iter().map(|p| (p, None)).collect();
        // Длинный ответ приходит страницами: без остальных часть пропала бы.
        for page in 0.. {
            if left.is_empty() {
                break;
            }
            if page == PAGES {
                return Err(format!("{server}: the answer does not end"));
            }
            let answer = curl(&[format!("{server}/v1/querybatch")], Some(&query(&left)))?.remove(0);
            let answer = Value::parse(&answer).map_err(|e| format!("{server}: {e}"))?;
            let results = answer.get("results").items();
            if results.len() != left.len() {
                return Err(format!("{server}: {} answers to {} questions", results.len(), left.len()));
            }
            let mut next = Vec::new();
            for ((p, _), r) in left.iter().zip(results) {
                for v in r.get("vulns").items() {
                    let id = v.get("id").str().filter(|id| plain(id));
                    ids.entry(p).or_default().push(id.ok_or("a vulnerability without a name")?.into());
                }
                if let Some(token) = r.get("next_page_token").str() {
                    next.push((*p, Some(token.to_string())));
                }
            }
            left = next;
        }
    }
    let all: Vec<&String> = ids.values().flatten().collect::<BTreeSet<_>>().into_iter().collect();
    let mut details = BTreeMap::new();
    for part in all.chunks(100) {
        let urls: Vec<String> = part.iter().map(|id| format!("{server}/v1/vulns/{id}")).collect();
        for (id, text) in part.iter().zip(curl(&urls, None)?) {
            // Непонятное описание уязвимость не отменяет: останется имя.
            details.insert(id.as_str(), Value::parse(&text).unwrap_or(Value::Null));
        }
    }
    Ok(ids
        .iter()
        .map(|(p, ids)| ((*p).clone(), merge(p, ids, &details)))
        .collect())
}

fn plain(id: &str) -> bool {
    !id.is_empty() && id.len() < 100 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

fn query(packages: &[(&Package, Option<String>)]) -> String {
    let mut j = wsos_manifest::json::Json::answer();
    j.key("queries").arr(|j| {
        for ((eco, name, version), token) in packages {
            j.obj(|j| {
                j.key("package").obj(|j| {
                    j.key("ecosystem").str(eco).key("name").str(name);
                });
                j.key("version").str(version);
                if let Some(token) = token {
                    j.key("page_token").str(token);
                }
            });
        }
    });
    j.end()
}

/// Одна уязвимость приходит под разными именами (GHSA, GO, CVE): записи с
/// общим именем складываются.
fn merge(p: &Package, ids: &[String], details: &BTreeMap<&str, Value>) -> Vec<Hit> {
    let mut out: Vec<Hit> = Vec::new();
    for id in ids {
        let v = details.get(id.as_str()).unwrap_or(&Value::Null);
        if v.get("withdrawn").str().is_some() {
            continue;
        }
        let mut names = vec![id.clone()];
        for field in ["aliases", "upstream"] {
            names.extend(v.get(field).items().iter().filter_map(Value::str).filter(|s| plain(s)).map(String::from));
        }
        // ALPINE-CVE-…, UBUNTU-CVE-…, BIT-… — та же CVE.
        if let Some(i) = id.find("CVE-").filter(|&i| i > 0) {
            names.push(id[i..].into());
        }
        let mut hit = Hit {
            ids: Vec::new(),
            severity: one_line(v.get("database_specific").get("severity").str().unwrap_or_default(), 20),
            summary: one_line(v.get("summary").str().or(v.get("details").str()).unwrap_or_default(), 110),
            fixed: fixed(p, v),
        };
        while let Some(i) = out.iter().position(|h| h.ids.iter().any(|n| names.contains(n))) {
            let old = out.remove(i);
            names.extend(old.ids);
            if hit.severity.is_empty() {
                hit.severity = old.severity;
            }
            if !old.summary.is_empty() {
                hit.summary = old.summary;
            }
            hit.fixed = hit.fixed.or(old.fixed);
        }
        names.sort_by_key(|n| (!n.starts_with("CVE-"), n.clone()));
        names.dedup();
        hit.ids = names;
        out.push(hit);
    }
    out.sort_by(|a, b| b.ids[0].cmp(&a.ids[0]));
    out
}

/// Чужой текст — одной строкой, без управляющих знаков.
fn one_line(text: &str, most: usize) -> String {
    let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let clean: String = words.chars().filter(|c| !c.is_control()).collect();
    if clean.chars().count() <= most {
        return clean;
    }
    clean.chars().take(most).collect::<String>() + "…"
}

/// Наименьшая версия с исправлением выше нынешней.
fn fixed((eco, name, version): &Package, v: &Value) -> Option<String> {
    let mut all = Vec::new();
    for a in v.get("affected").items() {
        let of = a.get("package");
        if of.get("name").str() != Some(name) || of.get("ecosystem").str() != Some(eco) {
            continue;
        }
        for r in a.get("ranges").items().iter().filter(|r| r.get("type").str() != Some("GIT")) {
            all.extend(r.get("events").items().iter().filter_map(|e| e.get("fixed").str()));
        }
    }
    all.into_iter()
        .filter(|f| numbers(f) > numbers(version))
        .min_by_key(|f| numbers(f))
        .map(|f| one_line(f, 60))
}

/// Числа версии по порядку: для выбора подсказки, не для решения, уязвима ли
/// она, — это говорит база.
pub fn numbers(version: &str) -> Vec<u64> {
    version
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse().unwrap_or(u64::MAX))
        .collect()
}

/// Ответы на `urls` по порядку, одним запуском curl (одно соединение).
fn curl(urls: &[String], body: Option<&str>) -> Result<Vec<String>, String> {
    let mut c = Command::new("curl");
    c.args(["-sS", "--fail", "--retry", "2", "--connect-timeout", "10", "--max-time", "60"]);
    c.args(["--write-out", MARK]);
    if body.is_some() {
        c.args(["-H", "Content-Type: application/json", "--data-binary", "@-"]);
    }
    c.arg("--").args(urls);
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl: {e}"))?;
    let mut stdin = child.stdin.take().expect("stdin piped");
    let body = body.unwrap_or_default().to_string();
    // curl читает ввод целиком до запроса: ответа, который ждал бы чтения, ещё нет.
    let sent = stdin.write_all(body.as_bytes());
    drop(stdin);
    let out = child.wait_with_output().map_err(|e| format!("curl: {e}"))?;
    let why = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(format!("the vulnerability database did not answer: {}", why.trim()));
    }
    sent.map_err(|e| format!("curl: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut parts: Vec<String> = text.split(MARK).map(String::from).collect();
    parts.pop();
    if parts.len() != urls.len() {
        return Err(format!("the vulnerability database: {} answers to {} questions", parts.len(), urls.len()));
    }
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(eco: &str, name: &str, version: &str) -> Package {
        (eco.into(), name.into(), version.into())
    }

    #[test]
    fn one_vulnerability_under_several_names_is_one() {
        let ghsa = Value::parse(
            r#"{"aliases":["CVE-2024-1"],"summary":"bad\nthing","database_specific":{"severity":"HIGH"},
            "affected":[{"package":{"ecosystem":"npm","name":"other"},"ranges":[{"events":[{"fixed":"1.0.1"}]}]},
            {"package":{"ecosystem":"npm","name":"x"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.9.5"},{"fixed":"1.10.0"},{"fixed":"2.0.0"}]}]}]}"#,
        )
        .unwrap();
        let go = Value::parse(r#"{"aliases":["CVE-2024-1","GHSA-a"]}"#).unwrap();
        let gone = Value::parse(r#"{"withdrawn":"2024-01-01T00:00:00Z"}"#).unwrap();
        let details = BTreeMap::from([("GHSA-a", ghsa), ("GO-1", go), ("GHSA-gone", gone)]);
        let ids = ["GHSA-a", "GO-1", "GHSA-gone", "ALPINE-CVE-2024-2"].map(String::from);
        let got = merge(&pkg("npm", "x", "1.9.0"), &ids, &details);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].ids, ["CVE-2024-2", "ALPINE-CVE-2024-2"]);
        assert_eq!(got[1].ids, ["CVE-2024-1", "GHSA-a", "GO-1"]);
        assert_eq!((got[1].severity.as_str(), got[1].summary.as_str()), ("HIGH", "bad thing"));
        assert_eq!(got[1].fixed.as_deref(), Some("1.10.0"));
    }

    #[test]
    fn acceptance_needs_a_date_and_a_reason_and_expires() {
        for bad in ["CVE-1 x", "CVE-1 x 2026-12-31", "CVE-1 x 2026-02-30 why", "CVE-1 x soon why"] {
            assert!(accept_list(bad).is_err(), "{bad}");
        }
        let rules = accept_list("# note\n\nCVE-1 x 2026-12-31 not reachable here\n").unwrap();
        let until = day("2026-12-31").unwrap();
        let list = [Component { layer: "app", ecosystem: "npm", name: "x", version: "1" }];
        let hit = Hit { ids: vec!["CVE-1".into()], severity: String::new(), summary: String::new(), fixed: None };
        let hits = BTreeMap::from([(pkg("npm", "x", "1"), vec![hit])]);
        let mut o = Options { hosts: Vec::new(), release: None, accept: None, private: Vec::new(), fixable: false };
        assert!(show("h", &list, &hits, &rules, &o, until));
        assert!(!show("h", &list, &hits, &rules, &o, until + 1));
        assert!(!show("h", &list, &hits, &[], &o, until));
        // Исправления ещё нет: с --fixable это не повод будить.
        o.fixable = true;
        assert!(show("h", &list, &hits, &[], &o, until));
        o.fixable = false;
        o.private = vec!["x"];
        // Непринятое в скрытом от базы пакете — не найдено, но и не послано.
        assert!(show("h", &list, &hits, &[], &o, until));
    }

    #[test]
    fn the_query_carries_only_names_and_versions() {
        let p = pkg("npm", "@a/\"b", "1.0");
        let v = Value::parse(&query(&[(&p, Some("t".into()))])).unwrap();
        let q = &v.get("queries").items()[0];
        assert_eq!(q.get("package").get("name").str(), Some("@a/\"b"));
        assert_eq!((q.get("version").str(), q.get("page_token").str()), (Some("1.0"), Some("t")));
    }

    #[test]
    fn names_from_the_database_do_not_reach_other_addresses() {
        assert!(plain("GHSA-6g7w-8wpp-frhj") && plain("BIT-php-2024-1"));
        for bad in ["", "../x", "a b", "a?b", "a\n"] {
            assert!(!plain(bad), "{bad:?}");
        }
    }
}
