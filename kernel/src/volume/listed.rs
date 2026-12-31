//! Какие служебные файлы на томе были записаны. Файл, которого нет, и файл с
//! неверной подписью иначе выглядят одинаково — «ничего не настроено», а
//! часть файлов только запрещает: испорченный список отзывов снимал бы отзыв,
//! испорченные ключи первой загрузки снова спрашивали бы их у чужого диска
//! (аудит 25 декабря 2026, 12).
//!
//! Имена лежат в двух местах, оба подписаны: в [`FILE`] и в файле счётчика
//! загрузок. Один испорченный блок список не теряет.
//!
//! Подпись не отличает прежний файл от нынешнего. Поэтому на машине, где ключ
//! подписи запечатан в TPM, в [`FILE`] есть ещё номер и хеши файлов [`MARKED`],
//! а счётчик TPM помнит последний номер ([`fresh`]). Порядок записи: сначала
//! том с номером на единицу больше счётчика, потом счётчик. Обрыв между ними
//! оставляет номер впереди на единицу, и это годное состояние.

use alloc::string::String;
use alloc::vec::Vec;

/// Имя служебного файла со списком.
pub const FILE: &str = "index";
/// Начало строки со списком.
const NAMES: &str = "files ";
/// Начало строки с меткой `rules_reset`, при которой список записан.
const RESET: &str = "rules_reset ";
/// Начало строки с номером списка.
const NUMBER: &str = "number ";
/// Номер ещё не назначен: счётчик в TPM заводится.
const PENDING: &str = "pending";
/// Начало строки с хешем файла.
const MARK: &str = "mark ";

/// Файлы, без которых программы запускать нельзя: они только запрещают. Запись о
/// снимке миграции — тоже: без неё прежний код начал бы работать с данными,
/// которые брошенная миграция уже изменила.
const PROGRAMS: [&str; 6] =
    ["release-revoked", "epoch", "os-epoch", "format", "quarantine", "migrate"];
/// Без этих нельзя решать, кого пускать на консоль.
const LOGIN: [&str; 2] = ["keys", "ssh-first"];

/// Файлы, прежняя версия которых что-то разрешает: отзывы, границы отката,
/// карантин, ключи входа, принятые выпуски ключа кода.
pub const MARKED: [&str; 8] = [
    "release-revoked",
    "epoch",
    "os-epoch",
    "format",
    "quarantine",
    "keys",
    "ssh-first",
    "release-accepted",
];

pub type Hash = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Number {
    Pending,
    At(u64),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    pub names: Vec<String>,
    /// Метка `rules_reset`: с новой меткой изменения ключей входа не нужны.
    pub reset: String,
    /// Номер списка; `None` — счётчика в TPM у машины нет.
    pub number: Option<Number>,
    /// Хеши файлов [`MARKED`], которые есть на томе.
    pub marks: Vec<(String, Hash)>,
}

fn unhex(text: &str) -> Option<Hash> {
    let mut out = [0; 32];
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

impl Listed {
    /// Список из текста; `None` — строки со списком нет.
    pub fn parse(text: &[u8]) -> Option<Self> {
        let text = core::str::from_utf8(text).ok()?;
        let names = text.lines().find_map(|l| l.strip_prefix(NAMES))?;
        Some(Self {
            names: names.split(',').filter(|n| !n.is_empty()).map(String::from).collect(),
            reset: String::from(text.lines().find_map(|l| l.strip_prefix(RESET)).unwrap_or("")),
            number: text.lines().find_map(|l| l.strip_prefix(NUMBER)).and_then(|n| match n {
                PENDING => Some(Number::Pending),
                n => n.parse().ok().map(Number::At),
            }),
            marks: text
                .lines()
                .filter_map(|l| l.strip_prefix(MARK)?.split_once(' '))
                .filter_map(|(name, hash)| Some((String::from(name), unhex(hash)?)))
                .collect(),
        })
    }

    /// Оба списка пропали, и что в них было, неизвестно: вместо них — список
    /// нынешних файлов `valid` с именем самого [`FILE`]. По нему и после
    /// следующих записей и загрузок видно ([`lost`]), что потеря не принята.
    pub fn unknown<'a>(valid: impl IntoIterator<Item = &'a str>, reset: String) -> Self {
        let mut list = Self { reset, ..Self::default() };
        list.add(valid);
        list.names.push(String::from(FILE));
        list
    }

    /// Имена и метка сброса: вторая копия, в файле счётчика загрузок.
    pub fn render_names(&self) -> String {
        alloc::format!("{NAMES}{}\n{RESET}{}\n", self.names.join(","), self.reset)
    }

    pub fn render(&self) -> String {
        let mut s = self.render_names();
        match self.number {
            Some(Number::Pending) => s += &alloc::format!("{NUMBER}{PENDING}\n"),
            Some(Number::At(n)) => s += &alloc::format!("{NUMBER}{n}\n"),
            None => {}
        }
        for (name, hash) in &self.marks {
            s += &alloc::format!("{MARK}{name} ");
            for b in hash {
                s += &alloc::format!("{b:02x}");
            }
            s.push('\n');
        }
        s
    }

    /// Хеши нынешних файлов: `hash` — по имени, `None` — файла нет.
    pub fn mark(&mut self, hash: impl Fn(&str) -> Option<Hash>) {
        let marks = MARKED.iter().filter_map(|n| Some((String::from(*n), hash(n)?)));
        self.marks = marks.collect();
    }

    /// Новая метка: пропавшие ключи входа ей не нужны.
    pub fn set_reset(&mut self, reset: String, valid: impl Fn(&str) -> bool) {
        if self.reset != reset {
            self.names.retain(|n| !LOGIN.contains(&n.as_str()) || valid(n));
            self.reset = reset;
        }
    }

    /// Добавляет имена; `false` — все уже были.
    pub fn add<'a>(&mut self, names: impl IntoIterator<Item = &'a str>) -> bool {
        let before = self.names.len();
        for name in names {
            if name != FILE && !self.names.iter().any(|n| n == name) {
                self.names.push(String::from(name));
            }
        }
        self.names.len() > before
    }
}

/// Убирает список из текста: он относится к прежним файлам.
pub fn without(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in text.split_inclusive(|&b| b == b'\n') {
        if !line.starts_with(NAMES.as_bytes()) && !line.starts_with(RESET.as_bytes()) {
            out.extend_from_slice(line);
        }
    }
    out
}

/// Последний ли это том: `counter` — счётчик TPM (`None` — его нет или он ни
/// разу не увеличен), `starting` — TPM помнит, что счётчик ещё
/// заводится, `hash` — хеш годного файла. Ошибка — почему нет.
/// Испорченный и пропавший файл — забота [`lost`].
pub fn fresh(
    listed: Option<&Listed>,
    counter: Option<u64>,
    starting: bool,
    hash: impl Fn(&str) -> Option<Hash>,
) -> Result<(), String> {
    let number = listed.and_then(|l| l.number);
    let (listed, number) = match (listed, number, counter) {
        (_, None | Some(Number::Pending), None) => return Ok(()),
        (_, Some(Number::Pending), Some(_)) if starting => return Ok(()),
        (Some(l), Some(Number::At(n)), Some(_)) => (l, n),
        (_, None | Some(Number::Pending), Some(_)) => {
            return Err("the TPM remembers a newer state of the volume".into());
        }
        (_, Some(Number::At(_)), None) => {
            return Err("the TPM has lost its counter of the volume".into());
        }
        (None, Some(_), _) => unreachable!(),
    };
    let counter = counter.unwrap_or(0);
    if number != counter && Some(number) != counter.checked_add(1) {
        return Err(alloc::format!(
            "the volume is in state {number}, and the TPM remembers {counter}"
        ));
    }
    for name in MARKED {
        let Some(hash) = hash(name) else { continue };
        if !listed.marks.iter().any(|(n, h)| n == name && *h == hash) {
            return Err(alloc::format!("{name} is not the one written last"));
        }
    }
    Ok(())
}

/// Потерянное: файлы, которые были записаны, а теперь не читаются.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lost {
    pub programs: Vec<String>,
    pub login: Vec<String>,
}

/// Сверяет `listed` с годными файлами. `reset` — метка нынешнего манифеста.
/// `sealed` — список обязан быть: ключ подписи машина сделала сама и давно, а
/// другого ключа, как у образа с новым `vault/key`, у неё быть не может.
pub fn lost(
    listed: Option<&Listed>,
    valid: impl Fn(&str) -> bool,
    reset: &str,
    sealed: bool,
) -> Lost {
    let everything = || Lost {
        programs: Vec::from([String::from(FILE)]),
        login: missing(&LOGIN, |n| !valid(n)),
    };
    let Some(listed) = listed else {
        return if sealed { everything() } else { Lost::default() };
    };
    let was = |n: &str| listed.names.iter().any(|l| l == n);
    let mut lost = match was(FILE) {
        true => everything(),
        false => Lost {
            programs: missing(&PROGRAMS, |n| was(n) && !valid(n)),
            login: missing(&LOGIN, |n| was(n) && !valid(n)),
        },
    };
    if listed.reset != reset {
        lost.login.clear();
    }
    lost
}

fn missing(names: &[&str], gone: impl Fn(&str) -> bool) -> Vec<String> {
    names.iter().filter(|n| gone(n)).map(|n| String::from(*n)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(names: &[&str], reset: &str) -> Listed {
        let mut l = Listed { reset: reset.into(), ..Listed::default() };
        l.add(names.iter().copied());
        l
    }

    #[test]
    fn the_list_survives_other_lines() {
        let l = listed(&["keys", "epoch", "keys", FILE], "after-1");
        assert_eq!(l.names, ["keys", "epoch"]);
        let text = alloc::format!("# boot\nattempts 1\n{}", l.render());
        assert_eq!(Listed::parse(text.as_bytes()), Some(l));
        assert_eq!(without(text.as_bytes()), b"# boot\nattempts 1\n");
        assert_eq!(Listed::parse(b"attempts 1\n"), None);
        let empty = Listed::default();
        assert_eq!(Listed::parse(empty.render().as_bytes()), Some(empty));
    }

    #[test]
    fn a_written_file_cannot_disappear() {
        let l = listed(&["keys", "ssh-first", "release-revoked", "migrate", "tls"], "");
        assert_eq!(lost(Some(&l), |_| true, "", true), Lost::default());
        let got = lost(Some(&l), |_| false, "", false);
        assert_eq!(got.programs, ["release-revoked", "migrate"]);
        assert_eq!(got.login, ["keys", "ssh-first"]);
        // Не записанного файла не ждут.
        assert_eq!(lost(Some(&listed(&[], "")), |_| false, "", true), Lost::default());
    }

    #[test]
    fn number_and_marks_survive_the_text() {
        let mut l = listed(&["keys", "tls"], "r");
        l.number = Some(Number::At(7));
        l.mark(|n| (n == "keys").then_some([0xa5; 32]));
        assert_eq!(l.marks, [(String::from("keys"), [0xa5; 32])]);
        assert_eq!(Listed::parse(l.render().as_bytes()), Some(l.clone()));
        l.number = Some(Number::Pending);
        assert_eq!(Listed::parse(l.render().as_bytes()), Some(l.clone()));
        let names = Listed::parse(l.render_names().as_bytes()).unwrap();
        assert_eq!((names.number, names.marks.len()), (None, 0));
        assert_eq!(names.names, l.names);
    }

    /// Каждая подмена прежним видна, обрыв между томом и счётчиком — годен.
    #[test]
    fn an_older_volume_is_noticed() {
        let now = |n: &str| (n == "keys").then_some([2; 32]);
        let old = |n: &str| (n == "keys").then_some([1; 32]);
        let mut l = listed(&["keys"], "");
        l.number = Some(Number::At(7));
        l.mark(now);
        assert_eq!(fresh(Some(&l), Some(7), false, now), Ok(()));
        assert_eq!(fresh(Some(&l), Some(6), false, now), Ok(()));
        for counter in [None, Some(5), Some(8), Some(u64::MAX)] {
            assert!(fresh(Some(&l), counter, false, now).is_err(), "{counter:?}");
        }
        // Подменён один файл; подложен файл, которого не было.
        assert!(fresh(Some(&l), Some(7), false, old).is_err());
        let extra = |n: &str| (n == "ssh-first" || n == "keys").then_some([2; 32]);
        assert!(fresh(Some(&l), Some(7), false, extra).is_err());
        // Пропавший — дело `lost`.
        assert_eq!(fresh(Some(&l), Some(7), false, |_| None), Ok(()));
        // Списка нет или он без номера, а счётчик есть.
        assert!(fresh(None, Some(7), false, now).is_err());
        assert!(fresh(Some(&listed(&["keys"], "")), Some(7), false, now).is_err());
        assert_eq!(fresh(None, None, false, now), Ok(()));
        // Счётчик заводится: обрыв в любом месте годен.
        l.number = Some(Number::Pending);
        for (counter, starting) in [(None, false), (None, true), (Some(7), true)] {
            assert_eq!(fresh(Some(&l), counter, starting, now), Ok(()));
        }
        // Заведён: том без номера — прежняя копия.
        assert!(fresh(Some(&l), Some(7), false, now).is_err());
        // Отметка номера не заменяет.
        assert!(fresh(None, Some(7), true, now).is_err());
        l.number = Some(Number::At(5));
        assert!(fresh(Some(&l), Some(7), true, now).is_err());
    }

    /// Новая метка `rules_reset` отбрасывает ключи входа и без порчи, но не
    /// отзывы и эпохи.
    #[test]
    fn a_new_reset_mark_opens_the_console_only() {
        let l = listed(&["keys", "epoch"], "old");
        let got = lost(Some(&l), |_| false, "new", true);
        assert!(got.login.is_empty());
        assert_eq!(got.programs, ["epoch"]);
        let mut l = l;
        l.set_reset("new".into(), |_| false);
        assert_eq!(l.names, ["epoch"]);
    }

    /// Списка нет: у запечатанного ключа это потеря, у ключа образа — том
    /// прежнего ядра или новый `vault/key`.
    #[test]
    fn no_list_at_all() {
        assert_eq!(lost(None, |_| false, "", false), Lost::default());
        let got = lost(None, |n| n == "keys", "", true);
        assert_eq!(got.programs, [FILE]);
        assert_eq!(got.login, ["ssh-first"]);
    }

    /// Потеря списка помнится и после того, как записан новый.
    #[test]
    fn a_lost_list_is_not_forgotten() {
        let valid = |n: &str| n == "keys" || n == "tls";
        let mut l = Listed::unknown(["keys", "tls"], "r".into());
        let first = lost(None, valid, "r", true);
        assert_eq!(lost(Some(&l), valid, "r", true), first);
        // Следующие записи и вторая копия списка её не стирают.
        l.add(["epoch"]);
        l.set_reset("r".into(), valid);
        let copy = Listed::parse(l.render_names().as_bytes()).unwrap();
        for l in [Listed::parse(l.render().as_bytes()).unwrap(), copy] {
            assert_eq!(lost(Some(&l), valid, "r", false), first);
        }
        // Записанное после потери тоже не может пропасть молча.
        assert!(l.names.iter().any(|n| n == "tls") && l.names.iter().any(|n| n == "epoch"));
        // Новая метка открывает консоль, но не программы.
        let reset = lost(Some(&l), valid, "new", true);
        assert_eq!((reset.programs.len(), reset.login.len()), (1, 0));
    }
}
