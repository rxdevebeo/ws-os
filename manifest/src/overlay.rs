//! Изменения правил доступа во время работы — поверх манифеста образа.
//!
//! Белые списки портов и исходящие правила — данные эксплуатации: сервер БД
//! переехал, у администратора сменился адрес. Менять их новым образом
//! (сборка, запись, перезагрузка) — неделя на то, что должно занимать
//! минуту. Здесь — строки изменений, которые владелец даёт с консоли SSH
//! (ядро пишет их на том данных, `.wsos/rules`), и их применение к спискам
//! манифеста:
//!
//! ```text
//! allow ssh add 198.51.100.7          белый список SSH (22)
//! allow http del 203.0.113.0/24       белый список сервера ядра (8080)
//! allow app add 192.0.2.0/24          белый список внешнего порта программы
//! outbound app del 10.1.0.5:5432      исходящие программы или задания
//! outbound app add 10.1.0.5:5432      вернуть удалённое правило манифеста
//! noexec app                          файлы из /data и /tmp не запускаются
//! ```
//!
//! Белые списки портов — данные доступа к машине: их консоль меняет в обе
//! стороны. Исходящие — права программы: консоль их только сужает (`del`) и
//! возвращает правила манифеста действующего выпуска (`add` того, что в
//! манифесте есть); новое правило — только выпуском, подписью (решение от
//! 8 декабря 2026). Так украденный ключ консоли не откроет взломанной
//! программе новый адрес. Строки `add` в файле изменений, которых нет в
//! манифесте (сделанные до этого решения или под прежним манифестом), при
//! загрузке пропускаются с причиной [`NOT_IN_MANIFEST`]. Сервер БД переехал —
//! правило по имени (`db.internal:5432`) переезд переживает без правок; иначе
//! — выпуск.
//!
//! Изменения применяются по порядку к спискам манифеста ([`Lists`]). В
//! файле — отпечаток списков манифеста, к которому они делались
//! ([`Lists::fingerprint`]). После развёртывания с другим манифестом
//! изменения исходящих и портов программ применяются к новому (строка,
//! которая к нему не подходит, пропускается с сообщением), а изменения SSH и
//! сервера ядра — нет: их списки берутся из нового манифеста. Так новое
//! развёртывание всегда возвращает доступ, даже если изменением с консоли
//! владелец закрыл себе SSH. Все изменения сбрасывает новый образ с другой
//! меткой `rules_reset` в манифесте — так сбрасывают то, что поменял
//! злоумышленник с украденным ключом консоли. Чего изменения не умеют:
//! - открыть порт всем: последнюю сеть белого списка не удалить (порт без
//!   списка открыт всем — это решение манифеста, не консоли), и не добавить
//!   сеть шире /8 (IPv4) или /16 (IPv6): `0.0.0.0/0` или две половины
//!   `/1` открыли бы его так же (аудит 2026-12-14, п. 3.4);
//! - больше [`MAX_NETS`] сетей в списке и [`MAX_RULES`] исходящих правил;
//! - цели, которой нет в манифесте;
//! - исходящего правила, которого нет в манифесте.

use crate::{Cidr, MAX_NETS, Manifest, Rule};

/// Самая короткая длина префикса сети, которую добавляет консоль: IPv4, IPv6.
const MIN_PREFIX: [u8; 2] = [8, 16];
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// Наибольшее число исходящих правил программы.
pub const MAX_RULES: usize = 64;
/// Наибольшее число строк изменений.
pub const MAX_CHANGES: usize = 256;
/// Отказ `outbound … add` правилу, которого нет в манифесте.
pub const NOT_IN_MANIFEST: &str = "not in the manifest of the running release: the console only narrows outbound, a new rule comes with a release";

/// Чей белый список.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// SSH (порт 22).
    Ssh,
    /// Сервер ядра (8080).
    Http,
    /// Внешний порт программы (или порт TLS терминатора).
    Program(String),
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Ssh => f.write_str("ssh"),
            Target::Http => f.write_str("http"),
            Target::Program(n) => f.write_str(n),
        }
    }
}

/// Одно изменение.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Allow {
        target: Target,
        add: bool,
        net: Cidr,
    },
    Outbound {
        name: String,
        add: bool,
        rule: Rule,
    },
    /// Запретить запуск записанных файлов; снять запрет может только выпуск
    /// (или `rules reset`, если его нет в манифесте).
    NoExec { name: String },
}

impl Change {
    /// Разбирает строку `allow ЦЕЛЬ add|del СЕТЬ` или
    /// `outbound ИМЯ add|del ПРАВИЛО`.
    pub fn parse(line: &str) -> Result<Change, &'static str> {
        let mut w = line.split_whitespace();
        if let Some(rest) = line.trim().strip_prefix("noexec ") {
            let mut names = rest.split_whitespace();
            return match (names.next(), names.next()) {
                (Some(name), None) => Ok(Change::NoExec {
                    name: name.to_string(),
                }),
                _ => Err("usage: noexec NAME"),
            };
        }
        let (Some(kind), Some(target), Some(op), Some(value), None) =
            (w.next(), w.next(), w.next(), w.next(), w.next())
        else {
            return Err("usage: allow ssh|http|PROGRAM add|del NET, outbound NAME add|del RULE");
        };
        let add = match op {
            "add" => true,
            "del" => false,
            _ => return Err("add or del"),
        };
        match kind {
            "allow" => {
                let net = Cidr::parse(value)
                    .ok_or("network: a.b.c.d[/n] or 2001:db8::[/n] with zero host bits")?;
                let target = match target {
                    "ssh" => Target::Ssh,
                    "http" => Target::Http,
                    n => Target::Program(n.to_string()),
                };
                Ok(Change::Allow { target, add, net })
            }
            "outbound" => {
                let rule = Rule::parse(value).ok_or("rule: dns, dns:*, a.b.c.d[/n]:port, [2001:db8::/n]:port, port *, *:port or name.example:port, @NAME at the end for [network.NAME]")?;
                Ok(Change::Outbound {
                    name: target.to_string(),
                    add,
                    rule,
                })
            }
            _ => Err("allow or outbound"),
        }
    }
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let op = |add: bool| if add { "add" } else { "del" };
        match self {
            Change::Allow { target, add, net } => write!(f, "allow {target} {} {net}", op(*add)),
            Change::Outbound { name, add, rule } => {
                write!(f, "outbound {name} {} {rule}", op(*add))
            }
            Change::NoExec { name } => write!(f, "noexec {name}"),
        }
    }
}

impl Change {
    /// Об одной и той же ли строке списка речь (добавить её или убрать).
    pub fn same_item(&self, other: &Change) -> bool {
        match (self, other) {
            (
                Change::Allow { target, net, .. },
                Change::Allow {
                    target: t, net: n, ..
                },
            ) => target == t && net == n,
            (
                Change::Outbound { name, rule, .. },
                Change::Outbound {
                    name: n, rule: r, ..
                },
            ) => name == n && rule == r,
            (Change::NoExec { name }, Change::NoExec { name: n }) => name == n,
            _ => false,
        }
    }
}

/// Действующие списки: манифест и изменения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lists {
    pub ssh: Vec<Cidr>,
    pub http: Vec<Cidr>,
    /// Белые списки программ с внешним портом или TLS (пустой — открыт всем).
    pub programs: Vec<(String, Vec<Cidr>)>,
    /// Исходящие программ и заданий.
    pub outbound: Vec<(String, Vec<Rule>)>,
    /// Исходящие по манифесту: `add` возвращает только их. В отпечаток не
    /// входят (он — от действующих списков, как до этого поля).
    pub manifest_outbound: Vec<(String, Vec<Rule>)>,
    /// Программы и задания с `noexec` (в отпечаток тоже не входят).
    pub noexec: Vec<String>,
}

impl Lists {
    pub fn from_manifest(m: &Manifest) -> Lists {
        let outbound: Vec<(String, Vec<Rule>)> = m
            .programs
            .iter()
            .map(|p| &p.process)
            .chain(m.jobs.iter().map(|j| &j.process))
            .map(|p| (p.name.clone(), p.outbound.clone()))
            .collect();
        Lists {
            ssh: m.ssh_allow.clone(),
            http: m.http_allow.clone(),
            programs: m
                .programs
                .iter()
                .filter(|p| p.port.is_some() || p.tls)
                .map(|p| (p.process.name.clone(), p.allow.clone()))
                .collect(),
            manifest_outbound: outbound.clone(),
            outbound,
            noexec: m
                .processes()
                .filter(|p| p.noexec)
                .map(|p| p.name.clone())
                .collect(),
        }
    }

    /// Белый список цели.
    pub fn allow(&self, target: &Target) -> Option<&Vec<Cidr>> {
        match target {
            Target::Ssh => Some(&self.ssh),
            Target::Http => Some(&self.http),
            Target::Program(n) => self.programs.iter().find(|(p, _)| p == n).map(|(_, l)| l),
        }
    }

    /// Исходящие правила программы или задания.
    pub fn outbound(&self, name: &str) -> Option<&Vec<Rule>> {
        self.outbound
            .iter()
            .find(|(p, _)| p == name)
            .map(|(_, l)| l)
    }

    /// Пропускает ли белый список цели адрес (пустой — всех).
    pub fn admits(&self, target: &Target, ip: core::net::IpAddr) -> bool {
        self.allow(target)
            .is_none_or(|l| l.is_empty() || l.iter().any(|n| n.contains(ip)))
    }

    /// Уже ли всё так, как требует изменение (цель есть в манифесте).
    pub fn holds(&self, c: &Change) -> bool {
        match c {
            Change::Allow { target, add, net } => {
                self.allow(target).is_some_and(|l| l.contains(net) == *add)
            }
            Change::Outbound { name, add, rule } => {
                self.outbound(name).is_some_and(|l| l.contains(rule) == *add)
            }
            Change::NoExec { name } => self.noexec.contains(name),
        }
    }

    /// Применяет изменение; при ошибке списки не меняются.
    pub fn apply(&mut self, c: &Change) -> Result<(), &'static str> {
        match c {
            Change::Allow { target, add, net } => {
                let list = match target {
                    Target::Ssh => &mut self.ssh,
                    Target::Http => &mut self.http,
                    Target::Program(n) => {
                        &mut self
                            .programs
                            .iter_mut()
                            .find(|(p, _)| p == n)
                            .ok_or("no such program with an external port in the manifest")?
                            .1
                    }
                };
                let at = list.iter().position(|x| x == net);
                match (add, at) {
                    (true, Some(_)) => Err("already in the list"),
                    (true, None) if list.len() >= MAX_NETS => Err("list is full (64 networks)"),
                    (true, None) if net.prefix < MIN_PREFIX[usize::from(net.addr.is_ipv6())] => {
                        Err(
                            "network wider than /8 (IPv6: /16) opens the port to everyone: that is a manifest decision",
                        )
                    }
                    (true, None) => {
                        list.push(*net);
                        Ok(())
                    }
                    (false, None) => Err("not in the list"),
                    (false, Some(_)) if list.len() == 1 => Err(
                        "the last network: without a list the port is open to everyone; add another one first",
                    ),
                    (false, Some(i)) => {
                        list.remove(i);
                        Ok(())
                    }
                }
            }
            Change::NoExec { name } => {
                if self.outbound(name).is_none() {
                    return Err("no such program or job in the manifest");
                }
                if self.noexec.contains(name) {
                    return Err("already set");
                }
                self.noexec.push(name.clone());
                Ok(())
            }
            Change::Outbound { name, add, rule } => {
                let list = &mut self
                    .outbound
                    .iter_mut()
                    .find(|(p, _)| p == name)
                    .ok_or("no such program or job in the manifest")?
                    .1;
                let at = list.iter().position(|x| x == rule);
                match (add, at) {
                    (true, Some(_)) => Err("already in the list"),
                    (true, None) if list.len() >= MAX_RULES => Err("list is full (64 rules)"),
                    (true, None)
                        if !self
                            .manifest_outbound
                            .iter()
                            .any(|(p, l)| p == name && l.contains(rule)) =>
                    {
                        Err(NOT_IN_MANIFEST)
                    }
                    (true, None) => {
                        list.push(rule.clone());
                        Ok(())
                    }
                    (false, None) => Err("not in the list"),
                    (false, Some(i)) => {
                        list.remove(i);
                        Ok(())
                    }
                }
            }
        }
    }

    /// Отпечаток списков (FNV-1a их текста): с каким манифестом делались
    /// изменения.
    pub fn fingerprint(&self) -> u64 {
        // Текст — как `Debug` прежней структуры из четырёх списков: отпечатки
        // файлов, записанных до поля `manifest_outbound`, совпадают.
        #[derive(Debug)]
        #[allow(dead_code)]
        struct Lists<'a> {
            ssh: &'a Vec<Cidr>,
            http: &'a Vec<Cidr>,
            programs: &'a Vec<(String, Vec<Cidr>)>,
            outbound: &'a Vec<(String, Vec<Rule>)>,
        }
        let text = alloc::format!(
            "{:?}",
            Lists {
                ssh: &self.ssh,
                http: &self.http,
                programs: &self.programs,
                outbound: &self.outbound
            }
        );
        text.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
        })
    }

    /// Применяет текст файла изменений ([`render`]) по порядку. Возвращает
    /// применённые изменения и пропущенные строки с причиной. Если файл
    /// сделан для другого манифеста (отпечаток не совпал с этими списками),
    /// изменения SSH и сервера ядра пропускаются.
    pub fn replay(
        &mut self,
        text: &str,
        reset: Option<&str>,
    ) -> (Vec<Change>, Vec<(String, &'static str)>) {
        let base = self.fingerprint();
        let saved_reset = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("# reset "))
            .map(str::trim);
        if reset.is_some() && saved_reset != reset {
            let dropped = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'));
            return (
                Vec::new(),
                dropped
                    .map(|l| {
                        (
                            l.to_string(),
                            "rules_reset of the manifest is new: changes dropped",
                        )
                    })
                    .collect(),
            );
        }
        let same = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("# base "))
            .and_then(|h| u64::from_str_radix(h.trim(), 16).ok())
            == Some(base);
        let mut applied = Vec::new();
        let mut skipped = Vec::new();
        for line in text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            if applied.len() >= MAX_CHANGES {
                skipped.push((line.to_string(), "too many changes"));
                continue;
            }
            let parsed = Change::parse(line);
            if !same
                && matches!(
                    &parsed,
                    Ok(Change::Allow {
                        target: Target::Ssh | Target::Http,
                        ..
                    })
                )
            {
                skipped.push((
                    line.to_string(),
                    "the manifest changed: SSH and HTTP lists come from it",
                ));
                continue;
            }
            match parsed.and_then(|c| self.apply(&c).map(|()| c)) {
                Ok(c) => applied.push(c),
                Err(e) => skipped.push((line.to_string(), e)),
            }
        }
        (applied, skipped)
    }

    /// Применяет поверх `done` изменения `from`, сделанные отдельно. Отказ —
    /// такое здесь уже есть. Не поместились — уплотняются от списков манифеста
    /// `base`. `true` — что-то добавилось.
    pub fn carry(&mut self, base: &Lists, done: &mut Vec<Change>, from: &[Change]) -> bool {
        let before = done.len();
        for c in from {
            if self.apply(c).is_ok() {
                done.push(c.clone());
            }
        }
        let added = done.len() > before;
        if done.len() > MAX_CHANGES
            && let Some(short) = compact(base, self)
        {
            *done = short;
        }
        added
    }
}

/// Уплотнение файла изменений (FAILURES В7): кратчайший список от списков
/// манифеста `base` до действующих `current` в порядке, который
/// [`Lists::apply`] примет. История остаётся в защищённом журнале. `None` —
/// порядка нет или у списков разный состав программ.
pub fn compact(base: &Lists, current: &Lists) -> Option<Vec<Change>> {
    fn diff<T: Clone + PartialEq>(
        base: &[T],
        current: &[T],
        mut make: impl FnMut(bool, T) -> Change,
        ops: &mut Vec<Change>,
    ) {
        ops.extend(
            base.iter()
                .filter(|x| !current.contains(x))
                .map(|x| make(false, x.clone())),
        );
        ops.extend(
            current
                .iter()
                .filter(|x| !base.contains(x))
                .map(|x| make(true, x.clone())),
        );
    }
    let mut ops = Vec::new();
    let allow = |target: Target| {
        move |add, net| Change::Allow {
            target: target.clone(),
            add,
            net,
        }
    };
    diff(&base.ssh, &current.ssh, allow(Target::Ssh), &mut ops);
    diff(&base.http, &current.http, allow(Target::Http), &mut ops);
    if base.programs.len() != current.programs.len()
        || base.outbound.len() != current.outbound.len()
    {
        return None;
    }
    for ((name, b), (other, c)) in base.programs.iter().zip(&current.programs) {
        if name != other {
            return None;
        }
        diff(b, c, allow(Target::Program(name.clone())), &mut ops);
    }
    for ((name, b), (other, c)) in base.outbound.iter().zip(&current.outbound) {
        if name != other {
            return None;
        }
        diff(
            b,
            c,
            |add, rule| Change::Outbound {
                name: name.clone(),
                add,
                rule,
            },
            &mut ops,
        );
    }
    if base.noexec.iter().any(|n| !current.noexec.contains(n)) {
        return None;
    }
    let set = current.noexec.iter().filter(|n| !base.noexec.contains(n));
    ops.extend(set.map(|n| Change::NoExec { name: n.clone() }));
    let adds = |c: &Change| {
        matches!(
            c,
            Change::Allow { add: true, .. } | Change::Outbound { add: true, .. }
        )
    };
    order(base.clone(), ops, adds, Lists::apply)
}

/// Порядок изменений `ops` от состояния `state`, при котором каждое
/// принимается: на каждом шаге — первое принимаемое добавление, иначе
/// первое принимаемое удаление. `None` — ни одно не принимается.
pub(crate) fn order<S: Clone, C>(
    mut state: S,
    mut ops: Vec<C>,
    is_add: impl Fn(&C) -> bool,
    apply: impl Fn(&mut S, &C) -> Result<(), &'static str>,
) -> Option<Vec<C>> {
    let mut out = Vec::with_capacity(ops.len());
    while !ops.is_empty() {
        let fits = |c: &C| apply(&mut state.clone(), c).is_ok();
        let i = ops
            .iter()
            .position(|c| is_add(c) && fits(c))
            .or_else(|| ops.iter().position(|c| !is_add(c) && fits(c)))?;
        let c = ops.remove(i);
        apply(&mut state, &c).ok()?;
        out.push(c);
    }
    Some(out)
}

/// Текст файла изменений: отпечаток списков манифеста `base`
/// ([`Lists::fingerprint`]), метка `rules_reset` манифеста и строка на
/// изменение.
pub fn render(base: u64, reset: Option<&str>, changes: &[Change]) -> String {
    let mut s = alloc::format!(
        "# WS-OS: changes of access rules over the manifest (console: allow, outbound, noexec, rules)\n# base {base:016x}\n"
    );
    if let Some(r) = reset {
        s.push_str(&alloc::format!("# reset {r}\n"));
    }
    for c in changes {
        s.push_str(&c.to_string());
        s.push('\n');
    }
    s
}
