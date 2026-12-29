//! Делёж мест терминатора между сетями клиентов: соединения потоков HTTP/2 с
//! входной точкой и сами соединения клиентов. Чистая логика, без сокетов.
//!
//! Твёрдого предела на сеть мало: он либо тесен одному честному клиенту, либо
//! несколько сетей вместе занимают всё (аудит 21 декабря 2026, Т-1). Поэтому
//! доля сети — не больше, чем осталось свободных мест: k сетей, берущих
//! сколько дают, получают по 1/(k+1), и столько же остаётся новым.

use std::collections::HashMap;
use std::hash::Hash;
use wsos_control::seats::{admits, part};
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

/// Соединений потоков HTTP/2 с входной точкой, всего и у одной сети.
/// Дескрипторов у процесса 1024: без предела их занял бы один адрес — 32
/// соединения по 48 потоков, — и терминатор не принял бы никого (аудит
/// 2026-12-20). Лишний поток — `REFUSED_STREAM`: клиент повторит.
pub const MAX_H2_UPS: usize = 640;
pub const MAX_H2_UPS_PER_IP: usize = 256;

/// Дольше — при полной таблице место можно отдать: столько соединение ждёт
/// следующего запроса (клиент откроет новое) или молчит посреди начатого.
/// Первое — коротко: иначе соединения с запросом раз в несколько секунд, по
/// одному с адреса, занимали бы всю таблицу, и новый клиент получал бы отказ.
const IDLE_BETWEEN: Duration = Duration::from_millis(250);
const IDLE_ANY: Duration = Duration::from_secs(30);
/// Начатым запросам и потокам, когда не ждёт никто, — три четверти мест, самым
/// давним; из остальной четверти уступает старший, но не раньше этого срока.
const BUSY_SPARED: Duration = Duration::from_secs(3);

fn v6_net(a: Ipv6Addr, prefix: u32) -> IpAddr {
    Ipv6Addr::from_bits(a.to_bits() >> (128 - prefix) << (128 - prefix)).into()
}

/// Кого считают пределы на адрес: адрес IPv4 или сеть /64 адреса IPv6 —
/// внутри своей /64 клиент меняет адрес сколько угодно.
pub fn client_net(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(a) => v6_net(a, 64),
    }
}

/// Одному клиенту провайдер выдаёт и /56, и /48 — от 256 сетей /64. Их сумма
/// делит места как один клиент, а твёрдый предел у неё шире, чем у /64: в
/// одной /48 бывают и разные клиенты мобильного оператора.
pub fn wide_net(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(a) => v6_net(a, 48),
    }
}

/// Соединения потоков HTTP/2: токен → соединение клиента и его адрес.
#[derive(Debug, Default)]
pub struct Owners {
    by_token: HashMap<usize, (usize, IpAddr, Option<usize>)>,
    /// Занято сайтами: потоков и соединений клиентов ([`Sites`]).
    sites: Sites,
    by_site: HashMap<usize, usize>,
    conns: HashMap<usize, usize>,
    /// Занято сетями, по /64 и по /48 (у IPv4 это один ключ).
    by_net: HashMap<IpAddr, usize>,
    by_wide: HashMap<IpAddr, usize>,
    /// Память всех соединений под ждущие байты.
    queued: usize,
}

fn count<K: Eq + Hash + Copy>(map: &mut HashMap<K, usize>, net: K, up: bool) {
    let n = map.entry(net).or_insert(0);
    *n = if up { *n + 1 } else { n.saturating_sub(1) };
    if *n == 0 {
        map.remove(&net);
    }
}

impl Owners {
    pub fn len(&self) -> usize {
        self.by_token.len()
    }

    /// Занято сайтом: соединений клиентов и сокетов.
    fn held(&self, site: usize) -> (usize, usize) {
        let of = |map: &HashMap<usize, usize>| map.get(&site).copied().unwrap_or(0);
        let conns = of(&self.conns);
        (conns, conns * Sockets::PER_CONN + of(&self.by_site))
    }

    /// Нет места ещё одному потоку клиента `ip` сайта `site` при `conns`
    /// соединениях клиентов. Доля сети не сдерживает сайт, чьих ответов ждут
    /// многие: по нескольку потоков с адреса — и свободных нет. Поэтому сайт
    /// берёт до трёх четвертей сокетов, считая и соединения, а в своей части
    /// последней четверти его не стесняют ни доля сети, ни чужие соединения.
    pub fn full(&self, ip: IpAddr, site: Option<usize>, conns: usize, sockets: Sockets) -> bool {
        let ups = self.by_token.len();
        if let Some(site) = site.filter(|_| self.sites.count > 1) {
            let count = self.sites.count;
            let own = self.by_site.get(&site).copied().unwrap_or(0);
            let named: usize = self.conns.values().sum();
            let busy = named * Sockets::PER_CONN + ups;
            let held = self.held(site).1;
            if !admits(MAX_H2_UPS, count, ups, own) || !admits(self.sites.sockets, count, busy, held) {
                return true;
            }
            if own < part(MAX_H2_UPS, count) && held < part(self.sites.sockets, count) {
                return ups >= MAX_H2_UPS || conns * Sockets::PER_CONN + ups >= self.sites.sockets;
            }
        }
        let free = sockets.streams(conns).saturating_sub(ups);
        let held = |map: &HashMap<IpAddr, usize>, net| map.get(&net).copied().unwrap_or(0);
        held(&self.by_net, client_net(ip)) >= free.min(MAX_H2_UPS_PER_IP)
            || held(&self.by_wide, wide_net(ip)) >= free
    }

    /// Соединение клиента назвало сайт (`up`) или закрылось.
    pub fn named(&mut self, site: usize, up: bool) {
        count(&mut self.conns, site, up);
    }

    pub fn insert(&mut self, token: usize, conn: usize, ip: IpAddr, site: Option<usize>) {
        if self.by_token.insert(token, (conn, ip, site)).is_none() {
            if let Some(site) = site {
                count(&mut self.by_site, site, true);
            }
            count(&mut self.by_net, client_net(ip), true);
            count(&mut self.by_wide, wide_net(ip), true);
        }
    }

    pub fn remove(&mut self, token: usize) {
        if let Some((_, ip, site)) = self.by_token.remove(&token) {
            if let Some(site) = site {
                count(&mut self.by_site, site, false);
            }
            count(&mut self.by_net, client_net(ip), false);
            count(&mut self.by_wide, wide_net(ip), false);
        }
    }

    /// Имена сайтов прочитаны заново; `site` — новые сайты соединений клиентов.
    pub fn resite(&mut self, sites: Sites, site: &HashMap<usize, usize>) {
        self.sites = sites;
        self.by_site.clear();
        self.conns.clear();
        for &of in site.values() {
            count(&mut self.conns, of, true);
        }
        for (conn, _, of) in self.by_token.values_mut() {
            *of = site.get(conn).copied();
            if let Some(site) = *of {
                count(&mut self.by_site, site, true);
            }
        }
    }

    /// У соединения было посчитано `counted` байт, стало `now`; возвращает
    /// сумму по всем.
    pub fn recount(&mut self, counted: &mut usize, now: usize) -> usize {
        self.queued = self.queued - *counted + now;
        *counted = now;
        self.queued
    }

    /// Соединение с наибольшим числом потоков у сети, у которой их больше
    /// всех, кроме `gone`. Сайт, который занимает не больше своей части, не
    /// уступает, пока есть другие.
    pub fn heaviest(&self, gone: &[usize]) -> Option<usize> {
        let mut nets: HashMap<IpAddr, usize> = HashMap::new();
        let mut conns: HashMap<(IpAddr, usize), usize> = HashMap::new();
        let modest = |site: &Option<usize>| site.is_some_and(|s| self.sites.modest(self.held(s)));
        let open = || self.by_token.values().filter(|(conn, ..)| !gone.contains(conn));
        let spare = open().all(|(.., site)| modest(site));
        for &(conn, ip, _) in open().filter(|(.., site)| spare || !modest(site)) {
            *nets.entry(wide_net(ip)).or_insert(0) += 1;
            *conns.entry((wide_net(ip), conn)).or_insert(0) += 1;
        }
        let (&net, _) = nets.iter().max_by_key(|(_, n)| **n)?;
        conns
            .iter()
            .filter(|((of, _), _)| *of == net)
            .max_by_key(|(_, n)| **n)
            .map(|((_, conn), _)| *conn)
    }

    pub fn get(&self, token: usize) -> Option<usize> {
        self.by_token.get(&token).map(|&(conn, ..)| conn)
    }
}

/// Сокеты, на которые хватает кучи ядра у процесса (`TLS_SOCKETS`). Кончится
/// она — ядро перестаёт сообщать о новых клиентах, и вытеснять было бы не для
/// кого: места надо освобождать раньше.
#[derive(Debug, Clone, Copy)]
pub struct Sockets(pub usize);

impl Sockets {
    /// Соединение клиента и его соединение с входной точкой.
    const PER_CONN: usize = 2;

    /// Сколько потоков HTTP/2 можно при `conns` соединениях клиентов: четверть
    /// сокетов — всегда новым соединениям.
    pub fn streams(self, conns: usize) -> usize {
        let taken = self.0 / 4 + conns * Self::PER_CONN;
        self.0.saturating_sub(taken).min(MAX_H2_UPS)
    }

    /// Сколько сокетов делят сайты.
    pub fn shared(self) -> usize {
        self.0 - self.spare()
    }

    fn spare(self) -> usize {
        (self.0 / 8).min(16)
    }

    /// Не хватит ещё одному клиенту. Запас — закрытым: их буферы ядро держит,
    /// пока клиент не подтвердит конец.
    pub fn tight(self, conns: usize, streams: usize) -> bool {
        (conns + 1) * Self::PER_CONN + streams + self.spare() > self.0
    }
}

/// Соединение клиента, как его видит вытеснение.
#[derive(Debug, Clone, Copy)]
pub struct Seat {
    /// Номер растёт: меньший — старше.
    pub id: usize,
    pub ip: IpAddr,
    /// Программа, чьё имя назвал клиент; `None` — ещё не назвал.
    pub site: Option<usize>,
    pub handshaking: bool,
    /// С какого времени ждёт запроса; `None` — запрос идёт. PING здесь не в
    /// счёт, в отличие от `active`.
    pub idle: Option<Instant>,
    /// Соединений с входной точкой у потоков HTTP/2.
    pub streams: usize,
    /// Когда начат запрос, который идёт.
    pub busy: Instant,
    /// Когда по нему последний раз шли данные.
    pub active: Instant,
}

/// Кому уступить рукопожатие, когда их бюджет исчерпан: самому давнему.
/// Честное кончается за два времени пути, а незаконченные из шестнадцати
/// сетей закрывали приём всем на срок рукопожатия (Т-2).
pub fn oldest_handshake(seats: &[Seat]) -> Option<usize> {
    seats.iter().filter(|s| s.handshaking).map(|s| s.id).min()
}

/// Хватит ли кучи ядра ещё одному клиенту ([`Sockets::tight`]).
#[derive(Debug, Clone, Copy)]
pub enum Heap {
    Enough,
    /// Нет; соединение, потоки которого её заняли, если дело в них.
    Short(Option<usize>),
}

/// Места между сайтами: сколько соединений клиентов и сокетов на всех и
/// сколько сайтов. Сокеты у соединений и потоков HTTP/2 общие: по отдельности
/// сайт сначала набрал бы потоков, а потом соединений.
#[derive(Debug, Default, Clone, Copy)]
pub struct Sites {
    pub conns: usize,
    pub sockets: usize,
    pub count: usize,
}

impl Sites {
    /// Занимает ли сайт не больше своей части: `held` — соединений и сокетов.
    fn modest(self, held: (usize, usize)) -> bool {
        self.count > 1 && held.0 <= part(self.conns, self.count) && held.1 <= part(self.sockets, self.count)
    }

    /// Клиент `ip` назвал имя сайта `site`; `seats` — остальные соединения.
    /// `None` — место за ним, `Some(Some(id))` — вместо соединения `id` того же
    /// сайта, `Some(None)` — отказ. Сайт, чьих ответов ждут многие, берёт до
    /// трёх четвертей мест: иначе его посетители, приходя снова, вытесняли бы
    /// и рукопожатия, и запросы соседних сайтов.
    pub fn place(self, seats: &[Seat], ip: IpAddr, site: usize, now: Instant) -> Option<Option<usize>> {
        let busy = taken(seats, |s| s.site.is_some());
        let own = taken(seats, |s| s.site == Some(site));
        if admits(self.conns, self.count, busy.0, own.0) && admits(self.sockets, self.count, busy.1, own.1) {
            return None;
        }
        let own: Vec<Seat> = seats.iter().filter(|s| s.site == Some(site)).copied().collect();
        Some(victim(&own, ip, now, Sites { count: 1, ..self }))
    }
}

/// Соединений и сокетов у тех, кого выбирает `of`.
fn taken(seats: &[Seat], of: impl Fn(&Seat) -> bool) -> (usize, usize) {
    let sockets = |s: &Seat| Sockets::PER_CONN + s.streams;
    seats.iter().filter(|s| of(s)).fold((0, 0), |n, s| (n.0 + 1, n.1 + sockets(s)))
}

/// Место новому клиенту `ip`: `None` — есть, `Some(None)` — отказ,
/// `Some(Some(id))` — уступает соединение `id`. Бюджет рукопожатий — раньше
/// полноты таблицы: давнее рукопожатие освобождает и то и другое, а наоборот
/// их число росло бы до размера таблицы.
pub fn place(
    seats: &[Seat],
    ip: IpAddr,
    now: Instant,
    max_conns: u64,
    max_handshakes: u64,
    heap: Heap,
    sites: Sites,
) -> Option<Option<usize>> {
    if seats.iter().filter(|s| s.handshaking).count() as u64 >= max_handshakes {
        Some(oldest_handshake(seats))
    } else if let Heap::Short(Some(streams)) = heap {
        Some(Some(streams))
    } else if matches!(heap, Heap::Short(_)) || seats.len() as u64 >= max_conns {
        Some(victim(seats, ip, now, sites).or_else(|| oldest_handshake(seats)))
    } else {
        None
    }
}

/// Кому уступить место нового клиента `ip` в полной таблице: старому
/// соединению (рукопожатие — раньше остальных) сети, которая держит больше
/// всех и больше нового клиента больше чем на одно; если таких нет — тому,
/// кто дольше всех ждёт следующего запроса, без них — дольше всех молчащему
/// посреди запроса, а если заняты все — старшему из тех, чей запрос начат
/// позже, чем у трёх четвертей: медленные запросы и потоки с многих адресов
/// не занимают последнюю четверть, и короткие запросы проходят. Начатый запрос
/// к сайту, который занимает не больше своей части, не уступает.
pub fn victim(seats: &[Seat], ip: IpAddr, now: Instant, sites: Sites) -> Option<usize> {
    let mut held: HashMap<IpAddr, usize> = HashMap::new();
    for s in seats {
        *held.entry(wide_net(s.ip)).or_insert(0) += 1;
    }
    let own = held.get(&wide_net(ip)).copied().unwrap_or(0);
    if let Some((&net, _)) = held.iter().max_by_key(|(_, n)| **n).filter(|(_, n)| **n > own + 1) {
        return seats
            .iter()
            .filter(|s| wide_net(s.ip) == net)
            .min_by_key(|s| (!s.handshaking, s.id))
            .map(|s| s.id);
    }
    let long = |since: Instant, limit| now.saturating_duration_since(since) >= limit;
    let open = || seats.iter().filter(|s| !s.handshaking);
    let yields = |s: &&Seat| s.site.is_none() || !sites.modest(taken(seats, |x| x.site == s.site));
    open()
        .filter_map(|s| s.idle.filter(|&t| long(t, IDLE_BETWEEN)).map(|t| (t, s.id)))
        .min()
        .or_else(|| open().filter(|s| long(s.active, IDLE_ANY)).filter(yields).map(|s| (s.active, s.id)).min())
        .or_else(|| {
            let mut busy: Vec<_> = open().filter(|s| s.idle.is_none()).collect();
            busy.sort_unstable_by_key(|s| (s.busy, s.id));
            let rest = busy.get(seats.len() * 3 / 4..).unwrap_or(&[]);
            let first = rest.iter().copied().find(yields).map(|s| (s.busy, s.id));
            first.filter(|&(t, _)| long(t, BUSY_SPARED))
        })
        .map(|(_, id)| id)
}

/// Чем занято соединение HTTP/1.1: ждёт запроса или обслуживает его. Границы
/// ответов терминатор не разбирает: запрос начат, когда клиент прислал байты,
/// а с последним байтом ответа соединение снова ждёт. Пауза посреди обычного
/// ответа выглядит так же, поэтому ответы, где она — норма (WebSocket, поток
/// событий), узнаются по заголовку и ждущими не считаются.
#[derive(Debug)]
pub struct Turn {
    since: Option<Instant>,
    begun: Instant,
    /// Заголовок ответа уже виден целиком.
    replied: bool,
    /// Его начало, пока он не весь.
    head: Vec<u8>,
    stream: bool,
}

/// Больше заголовок ответа не бывает: дальше вид ответа не ищется.
const MAX_HEAD: usize = 64 * 1024;

impl Turn {
    /// Рукопожатие закончено, запроса ещё не было.
    pub fn opened(now: Instant) -> Self {
        Self {
            since: Some(now),
            begun: now,
            replied: false,
            head: Vec::new(),
            stream: false,
        }
    }

    /// Клиент прислал байты запроса.
    pub fn asked(&mut self, now: Instant) {
        if self.since.take().is_some() && !self.stream {
            self.begun = now;
        }
        self.replied = false;
        self.head = Vec::new();
    }

    /// Программа прислала `data`.
    pub fn answered(&mut self, data: &[u8], now: Instant) {
        if !self.replied && !self.stream {
            self.look(data);
        }
        // Пришла часть заголовка — ответ ещё идёт.
        self.since = (self.replied || self.stream).then_some(now);
    }

    /// Вид ответа — по целому заголовку, как бы его ни разделило чтение.
    fn look(&mut self, data: &[u8]) {
        let mut data = data;
        loop {
            // Обычный заголовок приходит целиком и копии не требует.
            let had = self.head.len();
            if had > 0 {
                self.head.extend_from_slice(&data[..data.len().min(MAX_HEAD)]);
            }
            let seen = if had > 0 { &self.head[..] } else { data };
            let from = had.saturating_sub(3);
            let Some(end) = seen[from..].windows(4).position(|w| w == b"\r\n\r\n") else {
                self.replied = seen.len() >= MAX_HEAD;
                if self.replied {
                    self.head = Vec::new();
                } else if had == 0 {
                    self.head = data.to_vec();
                }
                return;
            };
            let end = from + end + 4;
            self.stream = is_stream(&seen[..end]);
            // 100 и 103 — ещё не ответ: он придёт следом.
            let interim = seen.get(8..10) == Some(b" 1") && !self.stream;
            self.head = Vec::new();
            data = &data[end - had..];
            if !interim {
                self.replied = true;
                return;
            }
            if data.is_empty() {
                return;
            }
        }
    }

    pub fn idle(&self) -> Option<Instant> {
        self.since.filter(|_| !self.stream)
    }

    /// Когда начат последний запрос.
    pub fn begun(&self) -> Instant {
        self.begun
    }
}

/// Ответ 101 или `text/event-stream`: `head` — его заголовок.
fn is_stream(head: &[u8]) -> bool {
    let kind = b"text/event-stream";
    head.get(8..12) == Some(b" 101") || head.windows(kind.len()).any(|w| w.eq_ignore_ascii_case(kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(n: usize) -> IpAddr {
        IpAddr::from([10, 0, (n >> 8) as u8, n as u8])
    }

    /// `net` — номер /64 внутри одной /48.
    fn v6(wide: u16, net: u16) -> IpAddr {
        IpAddr::from([0x2001, 0xdb8, wide, net, 0, 0, 0, 7])
    }

    /// Сеть берёт соединения, пока дают.
    fn grab(o: &mut Owners, token: &mut usize, ips: &[IpAddr]) {
        loop {
            let before = *token;
            for &ip in ips {
                if !o.full(ip, None, 0, Sockets(1 << 20)) {
                    o.insert(*token, 1, ip, None);
                    *token += 1;
                }
            }
            if *token == before {
                return;
            }
        }
    }

    const ONE: Sites = Sites { conns: 64, sockets: 1000, count: 1 };

    /// Сорок посетителей медленного сайта берут потоки, сколько дают, и новые
    /// соединения: странице соседа хватает, и соединение соседа не закрывают
    /// ради нового клиента.
    #[test]
    fn streams_of_a_slow_site_leave_room_for_a_page() {
        let all = Sockets(152);
        let fill = |count| {
            let mut o = Owners::default();
            o.resite(Sites { conns: 160, sockets: all.shared(), count }, &HashMap::new());
            let (mut token, mut conns) = (0, 0);
            for _ in 0..40 {
                // Соединение впускают по той же доле, что и поток (`Sites::place`).
                let held = o.held(0).1;
                if !admits(all.shared(), count, held, held) {
                    break;
                }
                conns += 1;
                o.named(0, true);
                // До шести потоков в соединении.
                for n in (0..conns).cycle().take(6 * conns) {
                    let own = o.by_token.values().filter(|t| t.0 == n).count();
                    if own < 6 && !o.full(v4(n), Some(0), conns, all) {
                        o.insert(token, n, v4(n), Some(0));
                        token += 1;
                    }
                }
            }
            o.named(1, true);
            (o, conns + 1)
        };
        // Без доли сайта первый же поток соседа получает отказ.
        let (o, conns) = fill(1);
        assert!(o.full(v4(99), Some(1), conns, all));
        let (mut o, conns) = fill(2);
        for token in 1000..1008 {
            assert!(!o.full(v4(99), Some(1), conns, all), "{token}");
            o.insert(token, 99, v4(99), Some(1));
        }
        // Потоков в соединении соседа больше, чем в любом другом, но сайт в
        // своей части.
        assert_ne!(o.heaviest(&[]), Some(99));
        o.resite(Sites { count: 1, ..o.sites }, &HashMap::from([(99, 0)]));
        assert_eq!(o.heaviest(&[]), Some(99));
        assert_eq!(o.held(0), (1, 10));
        o.named(0, false);
        for token in (0..1000).chain(1000..1008) {
            o.remove(token);
        }
        assert!(o.by_site.is_empty() && o.by_token.is_empty() && o.conns.is_empty());
    }

    /// Соединение, которому не хватает сокетов сайта, меняет своё же.
    #[test]
    fn streams_count_when_a_site_opens_a_connection() {
        let now = Instant::now() + Duration::from_secs(100);
        let sites = Sites { conns: 160, sockets: 136, count: 2 };
        let seat = |id: usize| Seat {
            id,
            ip: v4(id),
            site: Some(0),
            handshaking: false,
            idle: None,
            streams: 8,
            busy: now - Duration::from_secs(10),
            active: now,
        };
        let seats: Vec<Seat> = (0..11).map(seat).collect();
        assert!(sites.place(&seats[..10], v4(90), 0, now).is_none());
        assert!(sites.place(&seats, v4(90), 0, now).is_some());
        assert!(sites.place(&seats, v4(90), 1, now).is_none());
    }

    /// Два сайта, 64 места: медленного ждут, сколько бы его посетителей ни
    /// приходило, а место и начатый запрос соседа целы.
    #[test]
    fn a_slow_site_yields_only_its_own_seats() {
        let now = Instant::now() + Duration::from_secs(100);
        let sites = Sites { conns: 64, sockets: 1000, count: 2 };
        let seat = |id: usize, site, began: u64| Seat {
            id,
            ip: v4(id),
            site: Some(site),
            streams: 0,
            handshaking: false,
            idle: None,
            busy: now - Duration::from_secs(began),
            active: now - Duration::from_secs(began),
        };
        let mut seats = Vec::new();
        while sites.place(&seats, v4(900), 0, now).is_none() {
            seats.push(seat(seats.len(), 0, 1));
        }
        assert_eq!(seats.len(), 48);
        // Все начаты только что: лишнему посетителю отказ, соседу место есть.
        assert_eq!(sites.place(&seats, v4(900), 0, now), Some(None));
        assert_eq!(sites.place(&seats, v4(901), 1, now), None);
        // Запросы медленного сайта старше трёх секунд уступают своим же.
        for s in &mut seats {
            s.busy = now - Duration::from_secs(10);
        }
        let own = sites.place(&seats, v4(900), 0, now).flatten().unwrap();
        assert_eq!(seats[own].site, Some(0));
        // Таблица полна: сосед занимает не больше своей части и не уступает,
        // хотя его запросы начаты позже остальных.
        for id in 48..56 {
            seats.push(seat(id, 1, 5));
        }
        let spared = victim(&seats, v4(902), now, sites).unwrap();
        assert_eq!(seats[spared].site, Some(0));
        assert_eq!(seats[victim(&seats, v4(902), now, ONE).unwrap()].site, Some(0));
        for id in 56..64 {
            seats.push(seat(id, 1, 5));
        }
        // Занял больше части — уступает наравне со всеми.
        assert_eq!(seats[victim(&seats, v4(902), now, sites).unwrap()].site, Some(1));
    }

    #[test]
    fn greedy_networks_leave_room_for_others() {
        for nets in [1, 2, 3, 10, 100] {
            let (mut o, mut token) = (Owners::default(), 0);
            let ips: Vec<IpAddr> = (0..nets).map(v4).collect();
            grab(&mut o, &mut token, &ips);
            assert!(token <= MAX_H2_UPS_PER_IP * nets);
            let left = MAX_H2_UPS - token;
            assert!(left >= MAX_H2_UPS / (nets + 1), "{nets} сетей: осталось {left}");
            assert!(!o.full(v4(1000), None, 0, Sockets(1 << 20)));
        }
        // 256 сетей /64 одной /56 — один клиент.
        let (mut o, mut token) = (Owners::default(), 0);
        let ips: Vec<IpAddr> = (0..256).map(|n| v6(1, n)).collect();
        grab(&mut o, &mut token, &ips);
        assert!((MAX_H2_UPS / 2..=MAX_H2_UPS / 2 + 1).contains(&token));
        assert!(!o.full(v6(2, 0), None, 0, Sockets(1 << 20)) && o.full(v6(1, 300), None, 0, Sockets(1 << 20)));
    }

    #[test]
    fn owners_are_counted_and_forgotten() {
        let mut o = Owners::default();
        o.insert(7, 1, v6(1, 1), None);
        o.insert(7, 1, v6(1, 1), None);
        o.insert(8, 2, v6(1, 2), None);
        assert_eq!((o.get(7), o.get(8), o.get(9)), (Some(1), Some(2), None));
        assert_eq!((o.by_net.len(), o.by_wide.len()), (2, 1));
        for t in [7, 7, 8] {
            o.remove(t);
        }
        assert!(o.by_net.is_empty() && o.by_wide.is_empty() && o.by_token.is_empty());
    }

    #[test]
    fn handshakes_stay_in_budget_when_the_table_is_full() {
        let now = Instant::now() + Duration::from_secs(100);
        let seat = |id, handshaking| Seat {
            id,
            ip: v4(id),
            site: None,
            streams: 0,
            handshaking,
            idle: None,
            busy: now,
            active: now - Duration::from_secs(50),
        };
        // 6 мест, 2 рукопожатия — оба предела исчерпаны: уступает рукопожатие.
        let mut seats: Vec<Seat> = (0..6).map(|n| seat(n, n >= 4)).collect();
        assert_eq!(place(&seats, v4(99), now, 6, 2, Heap::Enough, ONE), Some(Some(4)));
        assert_eq!(place(&seats, v4(99), now, 7, 3, Heap::Enough, ONE), None);
        // Рукопожатий меньше предела — уступает молчащее соединение.
        seats[5].handshaking = false;
        assert_eq!(place(&seats, v4(99), now, 6, 2, Heap::Enough, ONE), Some(Some(0)));
        // Мест хватает, а кучи нет: уступает занявший её потоками, без таких —
        // молчащее соединение; рукопожатие сверх бюджета — раньше.
        assert_eq!(place(&seats, v4(99), now, 9, 2, Heap::Short(Some(3)), ONE), Some(Some(3)));
        assert_eq!(place(&seats, v4(99), now, 9, 2, Heap::Short(None), ONE), Some(Some(0)));
        assert_eq!(place(&seats, v4(99), now, 9, 1, Heap::Short(Some(3)), ONE), Some(Some(4)));
    }

    #[test]
    fn a_full_table_gives_up_the_right_connection() {
        let now = Instant::now() + Duration::from_secs(100);
        let seat = |id, ip, silent: u64| Seat {
            id,
            ip,
            site: None,
            streams: 0,
            handshaking: false,
            idle: None,
            busy: now,
            active: now - Duration::from_secs(silent),
        };
        // Сеть с тремя соединениями уступает давнее, но рукопожатие — раньше.
        let mut seats = vec![seat(1, v4(1), 0), seat(2, v4(2), 0), seat(3, v4(2), 0), seat(4, v4(2), 0)];
        assert_eq!(victim(&seats, v4(9), now, ONE), Some(2));
        seats[3].handshaking = true;
        assert_eq!(victim(&seats, v4(9), now, ONE), Some(4));
        assert_eq!(oldest_handshake(&seats), Some(4));
        // Самой этой сети место за счёт других не положено.
        assert_eq!(victim(&seats, v4(2), now, ONE), None);
        // Разные /64 одной /48 считаются вместе.
        let seats: Vec<Seat> = (0..5).map(|n| seat(n, v6(1, n as u16), 0)).collect();
        assert_eq!(victim(&seats, v4(9), now, ONE), Some(0));
        // По одному на сеть: уступает молчащее, ждущее запроса — раньше.
        let mut seats = vec![seat(1, v4(1), 0), seat(2, v4(2), 20), seat(3, v4(3), 31), seat(4, v4(4), 40)];
        assert_eq!(victim(&seats, v4(9), now, ONE), Some(4));
        seats[1].idle = Some(now - Duration::from_secs(1));
        assert_eq!(victim(&seats, v4(9), now, ONE), Some(2));
        // PING и редкие запросы места не держат: важно, кто ждёт дольше.
        seats[1].active = now;
        seats[0].idle = Some(now - Duration::from_secs(2));
        assert_eq!(victim(&seats, v4(9), now, ONE), Some(1));
        // Только что ответившие и занятые запросом не уступают.
        for s in &mut seats {
            s.active = now;
            s.idle = s.idle.map(|_| now - Duration::from_millis(100));
        }
        assert_eq!(victim(&seats, v4(9), now, ONE), None);
        assert_eq!(oldest_handshake(&seats), None);
    }

    #[test]
    fn single_connections_of_many_addresses_do_not_close_the_door() {
        // 160 адресов по соединению, запрос раз в 10 с.
        let now = Instant::now() + Duration::from_secs(100);
        let seats: Vec<Seat> = (0..160)
            .map(|n| {
                let last = now - Duration::from_millis(60 * n as u64);
                Seat {
                    id: n,
                    ip: v4(n),
                    site: None,
                    streams: 0,
                    handshaking: false,
                    idle: Some(last),
                    busy: last,
                    active: last,
                }
            })
            .collect();
        assert_eq!(victim(&seats, v4(999), now, ONE), Some(159));
    }

    #[test]
    fn a_connection_waits_only_between_requests() {
        let now = Instant::now();
        let mut t = Turn::opened(now);
        assert_eq!(t.idle(), Some(now));
        t.asked(now);
        assert_eq!(t.idle(), None);
        let later = now + Duration::from_secs(1);
        t.answered(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\ntext/event-stream", later);
        assert_eq!(t.idle(), Some(later));
        t.asked(now);
        t.answered(b"HTTP/1.1 200 OK\r\nContent-Type: Text/Event-Stream\r\n\r\n", later);
        t.answered(b"data: 1\n\n", later);
        assert_eq!(t.idle(), None);
        let mut ws = Turn::opened(now);
        ws.asked(now);
        ws.answered(b"HTTP/1.1 101 Switching Protocols\r\n\r\n", later);
        ws.asked(now);
        ws.answered(b"\x81\x02hi", later);
        assert_eq!(ws.idle(), None);
    }

    /// Вид ответа не зависит от того, как заголовок разделило чтение.
    #[test]
    fn a_stream_is_seen_however_its_head_is_cut() {
        let now = Instant::now();
        let events = b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n";
        let socket = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x81\x02hi";
        let plain = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok text/event-stream";
        for (answer, stream) in [(&events[..], true), (&socket[..], true), (&plain[..], false)] {
            for cut in 0..answer.len() {
                let mut t = Turn::opened(now);
                t.asked(now);
                for part in [&answer[..cut], &answer[cut..]].into_iter().filter(|p| !p.is_empty()) {
                    t.answered(part, now);
                }
                assert_eq!(t.idle().is_none(), stream, "cut at {cut}");
            }
            let mut t = Turn::opened(now);
            t.asked(now);
            for byte in answer {
                t.answered(&[*byte], now);
            }
            assert_eq!(t.idle().is_none(), stream);
        }
        // Заголовок не весь — ответа ещё ждут; бесконечного не копят.
        let mut t = Turn::opened(now);
        t.asked(now);
        t.answered(b"HTTP/1.1 200 OK\r\nContent-", now);
        assert_eq!(t.idle(), None);
        while t.idle().is_none() {
            t.answered(&[b'a'; 1000], now);
            assert!(t.head.len() < MAX_HEAD + 1000);
        }
        assert!(t.head.is_empty());
    }

    #[test]
    fn busy_connections_leave_a_quarter_for_new_clients() {
        // 160 адресов, у каждого идёт запрос: 120 давних мест не уступают, из
        // остальных — старший, и только если запрос идёт не первую секунду.
        let now = Instant::now() + Duration::from_secs(1000);
        let seats = |step: u64| -> Vec<Seat> {
            (0..160)
                .map(|n| Seat {
                    id: n,
                    ip: v4(n),
                    site: None,
                    streams: 0,
                    handshaking: false,
                    idle: None,
                    busy: now - Duration::from_millis(step * (160 - n as u64)),
                    active: now,
                })
                .collect()
        };
        assert_eq!(victim(&seats(1000), v4(999), now, ONE), Some(120));
        assert_eq!(victim(&seats(10), v4(999), now, ONE), None);
    }

    #[test]
    fn streams_and_connections_fit_the_kernel_heap() {
        // Куча 8 МиБ — 50 сокетов, 48 МиБ — 445.
        for all in [50, 445] {
            let s = Sockets(all);
            let (mut o, mut token) = (Owners::default(), 0);
            let ips: Vec<IpAddr> = (0..20).map(v4).collect();
            loop {
                let before = token;
                for (i, &ip) in ips.iter().enumerate() {
                    if !o.full(ip, None, ips.len().min(all / 8), s) {
                        o.insert(token, i, ip, None);
                        token += 1;
                    }
                }
                if token == before {
                    break;
                }
            }
            assert!(!s.tight(ips.len().min(all / 8), o.len()), "{all}");
        }
        assert!(Sockets(50).tight(22, 0) && !Sockets(50).tight(20, 0));
        assert_eq!(Sockets(usize::MAX / 8).streams(160), MAX_H2_UPS);
        assert_eq!(Sockets(50).streams(30), 0);
    }

    #[test]
    fn the_heaviest_network_gives_up_its_busiest_connection() {
        let mut o = Owners::default();
        for (token, conn, ip) in [(1, 1, 1), (2, 1, 1), (3, 2, 2), (4, 3, 2), (5, 3, 2)] {
            o.insert(token, conn, v4(ip), None);
        }
        assert_eq!(o.heaviest(&[]), Some(3));
        assert_eq!(o.heaviest(&[3]), Some(1));
        assert_eq!(o.heaviest(&[1, 2, 3]), None);
    }
}
