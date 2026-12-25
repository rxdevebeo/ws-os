//! Пути-ловушки (Ск4): известные места чужих систем,
//! которые перебирают сканеры. Путь — сигнал, только если программа ответила
//! на него 404: свой `/actuator/` или `/owa/` приложения сюда не попадает.
//!
//! [`Tally`] — счёт признаков по суткам UTC. Он хранится на томе
//! ([`Tally::encode`]), и перезагрузка продолжает начатый день.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::{IpAddr, Ipv6Addr};

/// Начала путей строчными буквами. Не больше 64: номера — биты маски.
pub const TRAPS: [&str; 32] = [
    "/.env",
    "/.git/",
    "/.aws/",
    "/.ssh/",
    "/.vscode/",
    "/.ds_store",
    "/.svn/",
    "/wp-login.php",
    "/wp-admin",
    "/wp-content/",
    "/wp-includes/",
    "/wp-json/",
    "/wordpress/",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/pma/",
    "/phpinfo",
    "/cgi-bin/",
    "/vendor/phpunit/",
    "/actuator/",
    "/boaform/",
    "/hnap1",
    "/owa/",
    "/autodiscover/",
    "/ecp/",
    "/solr/",
    "/geoserver/",
    "/manager/html",
    "/telescope/",
    "/_ignition/",
    "/server-status",
    "/config.json",
];

/// Номер ловушки для пути запроса (без параметров). Повторные `/` в начале —
/// обычная уловка сканеров — не мешают.
pub fn trap(path: &[u8]) -> Option<usize> {
    let slashes = path.iter().take_while(|&&b| b == b'/').count();
    let path = &path[slashes.saturating_sub(1)..];
    TRAPS.iter().position(|t| {
        path.get(..t.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(t.as_bytes()))
    })
}

/// Признак.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// SYN на порт без слушателя (Ск1).
    Port = 0,
    /// UDP на закрытый порт (Ск3).
    Udp = 1,
    /// Путь-ловушка с ответом 404 (Ск4).
    Path = 2,
    /// `Host` с чужим именем или адресом (Ск6).
    Host = 3,
}

pub const KINDS: usize = 4;
pub const NAMES: [&str; KINDS] = ["closed tcp port", "closed udp port", "trap path", "wrong host"];
/// Адресов в сутки помнится не больше: остальные — только счётом. Поток с
/// поддельными адресами памяти не займёт.
pub const ADDRESSES: usize = 4096;
/// Разных портов у адреса.
pub const PORTS: usize = 8;
/// Прошедших суток.
const DAYS: usize = 7;

/// Что видели от адреса за сутки.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Seen {
    pub events: [u32; KINDS],
    pub ports: [u16; PORTS],
    /// Виденные ловушки, по биту.
    pub traps: u64,
}

impl Seen {
    pub fn total(&self) -> u64 {
        self.events.iter().map(|&n| u64::from(n)).sum()
    }

    pub fn ports(&self) -> usize {
        self.ports.iter().filter(|&&p| p != 0).count()
    }

    /// Запоминает порт, пока есть место.
    pub fn port(&mut self, port: u16) {
        if port != 0
            && !self.ports.contains(&port)
            && let Some(free) = self.ports.iter_mut().find(|p| **p == 0)
        {
            *free = port;
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Totals {
    pub events: [u64; KINDS],
    pub addresses: [u32; KINDS],
    /// Запросов к ловушкам, которые обслуживала программа.
    pub reached: u64,
    /// События адресов, которым не хватило места.
    pub untracked: u64,
}

impl Totals {
    pub fn line(&self) -> String {
        let mut s = String::new();
        for (k, name) in NAMES.iter().enumerate() {
            let _ = write!(s, "{name}: {} from {} addresses, ", self.events[k], self.addresses[k]);
        }
        let _ = write!(s, "trap paths answered by a program: {}", self.reached);
        if self.untracked > 0 {
            let _ = write!(s, ", from addresses not tracked: {}", self.untracked);
        }
        s
    }

    fn add(&mut self, other: &Totals) {
        for k in 0..KINDS {
            self.events[k] = self.events[k].saturating_add(other.events[k]);
            self.addresses[k] = self.addresses[k].saturating_add(other.addresses[k]);
        }
        self.reached = self.reached.saturating_add(other.reached);
        self.untracked = self.untracked.saturating_add(other.untracked);
    }
}

#[derive(PartialEq, Eq, Debug)]
pub struct Day {
    /// Дней с 1970 года.
    pub day: u64,
    pub totals: Totals,
    pub seen: BTreeMap<IpAddr, Seen>,
    pub traps: [u32; TRAPS.len()],
}

impl Day {
    const fn new(day: u64) -> Self {
        Day {
            day,
            totals: Totals { events: [0; KINDS], addresses: [0; KINDS], reached: 0, untracked: 0 },
            seen: BTreeMap::new(),
            traps: [0; TRAPS.len()],
        }
    }

    /// Прибавляет другую часть тех же суток. Адрес, который был в обеих, — один.
    fn merge(&mut self, other: Day) {
        self.totals.add(&other.totals);
        for (mine, n) in self.traps.iter_mut().zip(other.traps) {
            *mine = mine.saturating_add(n);
        }
        for (addr, theirs) in other.seen {
            if self.seen.len() >= ADDRESSES && !self.seen.contains_key(&addr) {
                continue;
            }
            let seen = self.seen.entry(addr).or_default();
            for k in 0..KINDS {
                if seen.events[k] > 0 && theirs.events[k] > 0 {
                    self.totals.addresses[k] = self.totals.addresses[k].saturating_sub(1);
                }
                seen.events[k] = seen.events[k].saturating_add(theirs.events[k]);
            }
            for port in theirs.ports {
                seen.port(port);
            }
            seen.traps |= theirs.traps;
        }
    }
}

/// Прошедшие сутки: день и итог.
pub type Ended = (u64, Totals);

/// Счёт по суткам: нынешние и [`DAYS`] прошедших.
#[derive(PartialEq, Eq, Debug)]
pub struct Tally {
    pub today: Day,
    pub past: VecDeque<Ended>,
}

/// Начало файла: формат.
const MAGIC: &[u8] = b"scans 1\n";
/// Байт в записи об адресе.
const SEEN_LEN: usize = 16 + KINDS * 4 + PORTS * 2 + 8;
const TOTALS_LEN: usize = KINDS * 8 + KINDS * 4 + 16;

impl Tally {
    pub const fn new() -> Self {
        Tally { today: Day::new(0), past: VecDeque::new() }
    }

    /// Переходит к суткам `day`; итог прошедших — наружу.
    pub fn roll(&mut self, day: u64) -> Option<Ended> {
        if self.today.day == day {
            return None;
        }
        let old = core::mem::replace(&mut self.today, Day::new(day));
        // Нулевой день — до первого события или до сверки часов.
        if old.day == 0 || old.totals.events == [0; KINDS] {
            return None;
        }
        Some(self.close(old.day, old.totals))
    }

    /// Сутки кончились. Те же могли кончиться и раньше: часы шагнули назад.
    fn close(&mut self, day: u64, totals: Totals) -> Ended {
        let at = self.past.partition_point(|(d, _)| *d < day);
        let ended = match self.past.get_mut(at) {
            Some((d, t)) if *d == day => {
                t.add(&totals);
                (day, *t)
            }
            _ => {
                self.past.insert(at, (day, totals));
                (day, totals)
            }
        };
        while self.past.len() > DAYS {
            self.past.pop_front();
        }
        ended
    }

    /// Событие с адреса `addr`; `room` — есть ли память ещё на один адрес.
    pub fn event(&mut self, kind: Kind, addr: IpAddr, room: impl FnOnce() -> bool) -> Option<&mut Seen> {
        let k = kind as usize;
        let day = &mut self.today;
        day.totals.events[k] += 1;
        if !day.seen.contains_key(&addr) && !(day.seen.len() < ADDRESSES && room()) {
            day.totals.untracked += 1;
            return None;
        }
        let seen = day.seen.entry(addr).or_default();
        seen.events[k] = seen.events[k].saturating_add(1);
        if seen.events[k] == 1 {
            day.totals.addresses[k] += 1;
        }
        Some(seen)
    }

    /// Продолжает счёт прошлой загрузки: её сутки — те же, что идут, или уже
    /// кончились (их итог — наружу). Сутки этого счёта уже поставлены
    /// ([`Self::roll`]).
    pub fn restore(&mut self, saved: Tally) -> Option<Ended> {
        for (day, totals) in saved.past {
            self.close(day, totals);
        }
        if saved.today.day == self.today.day {
            self.today.merge(saved.today);
            return None;
        }
        (saved.today.totals.events != [0; KINDS]).then(|| self.close(saved.today.day, saved.today.totals))
    }

    /// Сколько байт займёт [`Self::encode`], с запасом.
    pub fn encoded_len(&self) -> usize {
        let traps: usize = TRAPS.iter().map(|t| t.len() + 5).sum();
        MAGIC.len() + 32 + traps + TOTALS_LEN + self.past.len() * (8 + TOTALS_LEN) + self.today.seen.len() * SEEN_LEN
    }

    /// Дописывает счёт в `out`: числа — little-endian, ловушки — именами (в
    /// другом выпуске у них другие номера).
    pub fn encode(&self, out: &mut Vec<u8>) {
        fn totals(out: &mut Vec<u8>, t: &Totals) {
            t.events.iter().for_each(|n| out.extend_from_slice(&n.to_le_bytes()));
            t.addresses.iter().for_each(|n| out.extend_from_slice(&n.to_le_bytes()));
            out.extend_from_slice(&t.reached.to_le_bytes());
            out.extend_from_slice(&t.untracked.to_le_bytes());
        }
        out.extend_from_slice(MAGIC);
        out.push(TRAPS.len() as u8);
        for (name, n) in TRAPS.iter().zip(self.today.traps) {
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&n.to_le_bytes());
        }
        out.push(self.past.len() as u8);
        for (day, t) in &self.past {
            out.extend_from_slice(&day.to_le_bytes());
            totals(out, t);
        }
        out.extend_from_slice(&self.today.day.to_le_bytes());
        totals(out, &self.today.totals);
        out.extend_from_slice(&(self.today.seen.len() as u32).to_le_bytes());
        for (addr, s) in &self.today.seen {
            let ip = match addr {
                IpAddr::V4(a) => a.to_ipv6_mapped(),
                IpAddr::V6(a) => *a,
            };
            out.extend_from_slice(&ip.octets());
            s.events.iter().for_each(|n| out.extend_from_slice(&n.to_le_bytes()));
            s.ports.iter().for_each(|n| out.extend_from_slice(&n.to_le_bytes()));
            out.extend_from_slice(&s.traps.to_le_bytes());
        }
    }

    /// Разбирает [`Self::encode`]; `None` — не тот формат или файл испорчен.
    pub fn parse(data: &[u8]) -> Option<Self> {
        let mut r = Reader(data.strip_prefix(MAGIC)?);
        let mut tally = Tally::new();
        // Номер ловушки в файле → номер здесь.
        let mut places = Vec::new();
        for _ in 0..r.take::<1>()?[0] {
            let len = r.take::<1>()?[0].into();
            let name = r.bytes(len)?;
            let place = TRAPS.iter().position(|t| t.as_bytes() == name);
            let n = u32::from_le_bytes(r.take()?);
            if let Some(i) = place {
                tally.today.traps[i] = n;
            }
            places.push(place);
        }
        for _ in 0..r.take::<1>()?[0] {
            let day = u64::from_le_bytes(r.take()?);
            let totals = r.totals()?;
            tally.close(day, totals);
        }
        tally.today.day = u64::from_le_bytes(r.take()?);
        tally.today.totals = r.totals()?;
        let count = u32::from_le_bytes(r.take()?) as usize;
        if count > ADDRESSES || r.0.len() != count * SEEN_LEN {
            return None;
        }
        for _ in 0..count {
            let addr = IpAddr::V6(Ipv6Addr::from(r.take::<16>()?)).to_canonical();
            let mut seen = Seen::default();
            for n in &mut seen.events {
                *n = u32::from_le_bytes(r.take()?);
            }
            for p in &mut seen.ports {
                *p = u16::from_le_bytes(r.take()?);
            }
            let traps = u64::from_le_bytes(r.take()?);
            for (bit, place) in places.iter().enumerate().take(64) {
                if let Some(i) = place
                    && traps >> bit & 1 == 1
                {
                    seen.traps |= 1 << i;
                }
            }
            tally.today.seen.insert(addr, seen);
        }
        Some(tally)
    }
}

impl Default for Tally {
    fn default() -> Self {
        Self::new()
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }

    fn totals(&mut self) -> Option<Totals> {
        let mut t = Totals::default();
        for n in &mut t.events {
            *n = u64::from_le_bytes(self.take()?);
        }
        for n in &mut t.addresses {
            *n = u32::from_le_bytes(self.take()?);
        }
        t.reached = u64::from_le_bytes(self.take()?);
        t.untracked = u64::from_le_bytes(self.take()?);
        Some(t)
    }
}
