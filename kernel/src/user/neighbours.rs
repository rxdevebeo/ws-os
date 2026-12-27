//! Соседи на внутренних портах: кто пришёл на порт `listen`, порт экземпляра
//! или терминатора TLS с этой же машины и какую часть сервера занимает.
//!
//! Адрес у всех программ машины один, поэтому лимиты на адрес их не
//! различают (`net::tcp::is_trusted`), и одна взломанная программа молчащими
//! соединениями заняла бы сервер целиком. Ядро знает, чей сокет соединяется,
//! и считает соединения по программам:
//!
//! - **сокеты порта.** SYN программы, которая заняла свою часть пула, не
//!   получает свободного сокета, пока не останется места на соединения
//!   остальных; он повторяется, как при заполненной очереди ([`may_land`]);
//! - **куча сервера.** Соединение программы ждёт в очереди, если после него
//!   не хватит кучи на гарантию остальных ([`pick`]);
//! - **порядок.** `accept` отдаёт соединения программ по кругу, а не по
//!   времени прихода: поток коротких соединений не отодвигает чужие.
//!
//! Гарантия — до [`SEATS`] соединений каждой программе, которую к порту
//! пускает её `outbound`, а вместе — не больше четверти сервера: одна
//! программа с большим пулом соединений теряет не больше этой четверти.
//! Когда к порту ходит одна программа, ничего не меняется.
//!
//! Порт терминатора TLS открыт и снаружи. Там все соседи вместе занимают не
//! больше четверти сокетов и кучи, а клиенты снаружи в `accept` — ещё один
//! участник круга; их самих ограничивают лимиты на адрес.
//!
//! Здесь же сервер узнаёт имя программы на другом конце ([`Accepted::name`],
//! файл `/sys/wsos/peer/АДРЕС:ПОРТ`).

use crate::sync::IrqMutex;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Соединений, которые сервер оставляет каждой программе.
const SEATS: usize = 8;

/// Соединения одной программы с портом.
struct Client {
    name: Arc<str>,
    /// Заняли сокет порта и ждут `accept`.
    landed: usize,
    /// Приняты сервером и ещё не закрыты им.
    accepted: usize,
    /// Номер последнего `accept`: первым берут того, кого не брали дольше.
    served: u64,
}

#[derive(Default)]
struct Port {
    /// Сокетов порта, которые слушают или ждут `accept`.
    sockets: usize,
    /// Соединений программ, которые сервер ещё не принял: и тех, чей SYN
    /// только уйдёт.
    waiting: usize,
    /// Порт открыт и снаружи.
    public: bool,
    clients: Vec<Client>,
    turn: u64,
    /// Номер последнего `accept` соединения не от программы.
    outside: u64,
}

/// Соединение, которое начала программа этой машины.
struct Entry {
    id: u64,
    name: Arc<str>,
    landed: bool,
    accepted: bool,
}

struct State {
    ports: BTreeMap<u16, Port>,
    /// (порт сервера, порт клиента): порт клиента на машине один
    /// (`local_port_in_use`).
    entries: BTreeMap<(u16, u16), Entry>,
    /// Порты клиентов соединений, которые сервер принял и не закрыл. Клиента
    /// может уже не быть, но порт за ним: другая программа с тем же портом
    /// сошла бы у сервера за него.
    held: BTreeMap<u16, usize>,
    next: u64,
}

impl State {
    const fn new() -> Self {
        Self {
            ports: BTreeMap::new(),
            entries: BTreeMap::new(),
            held: BTreeMap::new(),
            next: 0,
        }
    }
}

static STATE: IrqMutex<State> = IrqMutex::new("neighbours", State::new());

/// Сколько мест из `room` оставить каждой из `others` программ: вместе — не
/// больше `room / part`, но хотя бы по одному.
fn guarantee(room: usize, others: usize, part: usize) -> usize {
    (room / (part * others.max(1))).clamp(1, SEATS)
}

impl Port {
    fn client(&mut self, name: &Arc<str>) -> &mut Client {
        let i = match self.clients.iter().position(|c| c.name == *name) {
            Some(i) => i,
            None => {
                self.clients.push(Client {
                    name: name.clone(),
                    landed: 0,
                    accepted: 0,
                    served: 0,
                });
                self.clients.len() - 1
            }
        };
        &mut self.clients[i]
    }

    /// Можно ли `name` занять ещё одно из `free` свободных мест, когда
    /// каждой обещано `seats`, а всем вместе — не больше `most`.
    fn fits(
        &self,
        name: &str,
        free: usize,
        (seats, most): (usize, usize),
        held: fn(&Client) -> usize,
    ) -> bool {
        let of = |c: &Client| if c.name.as_ref() == name { held(c) } else { 0 };
        if self.clients.iter().map(of).sum::<usize>() < seats {
            return true;
        }
        let others = self.clients.iter().filter(|c| c.name.as_ref() != name);
        let promised: usize = others.map(|c| seats.saturating_sub(held(c))).sum();
        free > promised.min(most)
    }

    /// Хватит ли `name` четверти от `all` мест — столько на открытом
    /// снаружи порту занимают все соседи вместе.
    fn fits_quarter(&self, name: &str, all: usize, held: fn(&Client) -> usize) -> bool {
        let taken: usize = self.clients.iter().map(held).sum();
        let most = all / 4;
        let seats = guarantee(all, self.clients.len(), 4);
        self.fits(name, most.saturating_sub(taken), (seats, most), held)
    }

    /// Хватит ли сокетов порта.
    fn lands(&self, name: &str) -> bool {
        if self.public {
            return self.fits_quarter(name, self.sockets, |c| c.landed);
        }
        let others = self.clients.iter().filter(|c| c.name.as_ref() != name).count();
        if others == 0 {
            return true;
        }
        let taken: usize = self.clients.iter().map(|c| c.landed).sum();
        let free = self.sockets.saturating_sub(taken);
        let most = self.sockets / 2;
        self.fits(name, free, (guarantee(self.sockets, others, 4), most), |c| c.landed)
    }

    /// Хватит ли кучи сервера: на `room` соединений её ещё есть.
    fn admits(&self, name: &str, room: usize) -> bool {
        let taken: usize = self.clients.iter().map(|c| c.accepted).sum();
        let all = room + taken;
        if self.public {
            return self.fits_quarter(name, all, |c| c.accepted);
        }
        let others = self.clients.iter().filter(|c| c.name.as_ref() != name).count();
        if others == 0 {
            return true;
        }
        self.fits(name, room, (guarantee(all, others, 4), all / 4), |c| c.accepted)
    }
}

/// Программа слушает `port`, сокетов у него `sockets`; `public` — порт открыт
/// и снаружи, `clients` — кого к нему пускает манифест.
pub fn listen(port: u16, sockets: usize, public: bool, clients: Vec<String>) {
    let mut s = STATE.lock();
    let p = s.ports.entry(port).or_default();
    p.sockets = sockets;
    p.public = public;
    // Ушедшие с выпуском — когда закрыты их соединения.
    p.clients.retain(|c| {
        c.landed + c.accepted > 0 || clients.iter().any(|n| n.as_str() == c.name.as_ref())
    });
    for name in clients {
        p.client(&Arc::from(name));
    }
}

/// Сколько соединений программ порт ещё не принял.
pub fn waiting(port: u16) -> usize {
    STATE.lock().ports.get(&port).map_or(0, |p| p.waiting)
}

/// Сокетов у порта теперь не больше `sockets`: очередь не вырастет дальше, и
/// доли программ считаются от того, что есть.
pub fn resize(port: u16, sockets: usize) {
    if let Some(p) = STATE.lock().ports.get_mut(&port) {
        p.sockets = sockets;
    }
}

/// Место соединения в счёте; снимается, когда сокет клиента удалён из сети.
pub struct Seat {
    key: (u16, u16),
    id: u64,
}

/// Порт клиента ещё за соединением, которое сервер не закрыл ([`is_held`]).
#[derive(Debug)]
pub struct PortHeld;

/// Программа `name` соединяется с порта `from` с портом `port` этой машины.
/// Раньше, чем уйдёт SYN. `Ok(None)` — порт не слушает программа, `Err` —
/// порт `from` ещё за прежним соединением ([`is_held`]).
pub fn connect(port: u16, from: u16, name: &str) -> Result<Option<Seat>, PortHeld> {
    let mut s = STATE.lock();
    let s = &mut *s;
    if s.held.contains_key(&from) {
        return Err(PortHeld);
    }
    let Some(p) = s.ports.get_mut(&port) else {
        return Ok(None);
    };
    let known = p.clients.iter().find(|c| c.name.as_ref() == name);
    let name = known.map_or_else(|| Arc::from(name), |c| c.name.clone());
    p.client(&name);
    let id = s.next;
    s.next += 1;
    let entry = Entry {
        id,
        name,
        landed: false,
        accepted: false,
    };
    if let Some(old) = s.entries.insert((port, from), entry) {
        p.leave(&old);
    }
    p.waiting += 1;
    Ok(Some(Seat {
        key: (port, from),
        id,
    }))
}

/// Держит ли порт клиента `from` соединение, которое сервер ещё не закрыл.
pub fn is_held(from: u16) -> bool {
    STATE.lock().held.contains_key(&from)
}

impl Port {
    /// Соединение ушло, не дождавшись `accept`.
    fn leave(&mut self, e: &Entry) {
        if e.accepted {
            return;
        }
        self.waiting -= 1;
        if e.landed {
            self.client(&e.name).landed -= 1;
        }
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut s = STATE.lock();
        // Порт клиента уже мог достаться другому соединению.
        if s.entries.get(&self.key).is_none_or(|e| e.id != self.id) {
            return;
        }
        if let Some(e) = s.entries.remove(&self.key)
            && let Some(p) = s.ports.get_mut(&self.key.0)
        {
            p.leave(&e);
        }
    }
}

/// Хук smoltcp: может ли SYN с порта `from` занять свободный сокет порта
/// `port`. Незнакомое соединение (ядра) — всегда. Для одного SYN зовётся
/// несколько раз.
pub fn may_land(port: u16, from: u16) -> bool {
    let mut s = STATE.lock();
    let s = &mut *s;
    let (Some(p), Some(e)) = (s.ports.get_mut(&port), s.entries.get_mut(&(port, from))) else {
        return true;
    };
    if e.landed {
        return true;
    }
    if !p.lands(&e.name) {
        return false;
    }
    e.landed = true;
    p.client(&e.name).landed += 1;
    true
}

/// Какое из ждущих соединений принять: порты клиентов `waiting` — в порядке
/// прихода, `room` — на сколько соединений у сервера есть куча. `None` —
/// всем ждать.
pub fn pick(port: u16, waiting: impl Iterator<Item = u16>, room: usize) -> Option<usize> {
    let mut s = STATE.lock();
    let s = &mut *s;
    let mut waiting = waiting.enumerate();
    let Some(p) = s.ports.get(&port).filter(|p| p.public || p.clients.len() > 1) else {
        return waiting.next().map(|(i, _)| i);
    };
    let mut best: Option<(u64, usize)> = None;
    for (i, from) in waiting {
        let served = match s.entries.get(&(port, from)) {
            None => p.outside,
            Some(e) if !p.admits(&e.name, room) => continue,
            Some(e) => {
                let c = p.clients.iter().find(|c| c.name == e.name);
                c.map_or(0, |c| c.served)
            }
        };
        if best.is_none_or(|(b, _)| served < b) {
            best = Some((served, i));
        }
    }
    best.map(|(_, i)| i)
}

/// Соединение, принятое сервером; снимается, когда сервер его закрыл.
pub struct Accepted {
    port: u16,
    /// Порт клиента.
    pub from: u16,
    pub name: Arc<str>,
}

/// Сервер принял соединение с порта `from`. `None` — его начало ядро.
pub fn accept(port: u16, from: u16) -> Option<Accepted> {
    let mut s = STATE.lock();
    let s = &mut *s;
    let p = s.ports.get_mut(&port)?;
    let Some(e) = s.entries.get_mut(&(port, from)) else {
        p.turn += 1;
        p.outside = p.turn;
        return None;
    };
    if e.accepted {
        return None;
    }
    p.leave(e);
    e.accepted = true;
    p.turn += 1;
    let turn = p.turn;
    let c = p.client(&e.name);
    c.accepted += 1;
    c.served = turn;
    *s.held.entry(from).or_default() += 1;
    Some(Accepted {
        port,
        from,
        name: e.name.clone(),
    })
}

impl Drop for Accepted {
    fn drop(&mut self) {
        let mut s = STATE.lock();
        if let Some(p) = s.ports.get_mut(&self.port) {
            p.client(&self.name).accepted -= 1;
        }
        if let Some(n) = s.held.get_mut(&self.from) {
            *n -= 1;
            if *n == 0 {
                s.held.remove(&self.from);
            }
        }
    }
}

/// Строки консоли (`ps`): кто сколько соединений держит на внутренних портах.
pub fn report(out: &mut String) {
    use core::fmt::Write;
    for (port, p) in &STATE.lock().ports {
        if p.clients.iter().all(|c| c.landed + c.accepted == 0) {
            continue;
        }
        let _ = write!(out, "port {port}:");
        for c in p.clients.iter().filter(|c| c.landed + c.accepted > 0) {
            let _ = write!(out, " {} {}", c.name, c.accepted);
            if c.landed > 0 {
                let _ = write!(out, " (+{} waiting)", c.landed);
            }
        }
        out.push('\n');
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::MutexGuard;

    /// Порты клиентов общие на всю машину ([`State::held`]), поэтому тесты
    /// идут по очереди, хотя порты серверов у них разные.
    fn setup() -> MutexGuard<'static, ()> {
        let guard = crate::testing::setup();
        *STATE.lock() = State::new();
        guard
    }

    fn internal(port: u16, sockets: usize, clients: &[&str]) {
        listen(port, sockets, false, clients.iter().map(|c| (*c).into()).collect());
    }

    /// Соединения `name` с портов `from`: которые заняли сокет.
    fn land(port: u16, name: &str, from: core::ops::Range<u16>) -> Vec<(u16, Seat)> {
        let all = from.map(|f| (f, connect(port, f, name).unwrap().unwrap()));
        all.filter(|(f, _)| may_land(port, *f)).collect()
    }

    #[test]
    fn one_client_takes_everything() {
        let _guard = setup();
        internal(1001, 8, &["shop"]);
        let all = land(1001, "shop", 100..200);
        assert_eq!(all.len(), 100, "the pool itself is the limit");
        let from = all.iter().map(|(f, _)| *f);
        assert_eq!(pick(1001, from, 1), Some(0));
    }

    #[test]
    fn waiting_counts_until_accept_or_departure() {
        let _guard = setup();
        internal(1010, 32, &["shop"]);
        let mut seats: Vec<Seat> =
            (100..104).map(|f| connect(1010, f, "shop").unwrap().unwrap()).collect();
        assert_eq!(waiting(1010), 4);
        assert!(may_land(1010, 100) && may_land(1010, 101));
        assert_eq!(waiting(1010), 4, "a socket of the queue is still waiting");
        let accepted = accept(1010, 100).unwrap();
        assert_eq!(waiting(1010), 3);
        // Принятое уже не в счёте, остальные уходят по одному.
        drop(seats.remove(0));
        assert_eq!(waiting(1010), 3);
        drop(seats.remove(0));
        assert_eq!(waiting(1010), 2);
        // Тот же порт клиента занял новое соединение: прежнее место снято.
        let again = connect(1010, 102, "shop").unwrap().unwrap();
        assert_eq!(waiting(1010), 2);
        drop((seats, again, accepted));
        assert_eq!(waiting(1010), 0);
        assert_eq!(waiting(1), 0);
    }

    #[test]
    fn silent_connections_leave_sockets_and_heap_to_the_other() {
        let _guard = setup();
        internal(1002, 32, &["hog", "calm"]);
        let hog = land(1002, "hog", 1000..1100);
        assert_eq!(hog.len(), 24, "eight sockets are kept for calm");
        // Повтор того же SYN и следующий вызов хука счёт не меняют.
        let extra = connect(1002, 1999, "hog").unwrap();
        assert!(may_land(1002, 1000) && !may_land(1002, 1999) && !may_land(1002, 1999));
        drop(extra);
        // Куча на 50 соединений: hog получает не больше трёх четвертей.
        let mut held = Vec::new();
        let mut room = 50;
        for (f, _) in &hog {
            assert_eq!(pick(1002, [*f].into_iter(), room), Some(0));
            held.push(accept(1002, *f).unwrap());
            room -= 1;
        }
        let more = land(1002, "hog", 2000..2100);
        for (f, _) in &more {
            if pick(1002, [*f].into_iter(), room).is_none() {
                break;
            }
            held.push(accept(1002, *f).unwrap());
            room -= 1;
        }
        assert_eq!((held.len(), room), (42, 8));
        // Место соседки — её, даже когда очередь полна чужих.
        let calm = land(1002, "calm", 3000..3008);
        assert_eq!(calm.len(), 8);
        let waiting = |calm: u16| [more[23].0, calm].into_iter();
        let mut seats = Vec::new();
        for (f, _) in &calm {
            assert_eq!(pick(1002, waiting(*f), room), Some(1));
            seats.push(accept(1002, *f).unwrap());
            room -= 1;
        }
        assert_eq!(room, 0);
        // Сервер закрыл соединения hog — их места снова общие.
        drop(held);
        assert!(pick(1002, waiting(0).take(1), 42).is_some());
        assert_eq!(&*seats[0].name, "calm");
        assert_eq!(seats[0].from, 3000);
    }

    #[test]
    fn neighbours_leave_a_public_port_to_the_outside() {
        let _guard = setup();
        let names = |n: &[&str]| n.iter().map(|c| (*c).into()).collect();
        // Одна соседка — и та не больше четверти.
        listen(1007, 32, true, names(&["hog"]));
        assert_eq!(land(1007, "hog", 100..200).len(), 8);
        listen(1008, 32, true, names(&["hog", "calm"]));
        let hog = land(1008, "hog", 1000..1100);
        let calm = land(1008, "calm", 2000..2100);
        assert_eq!((hog.len(), calm.len()), (4, 4));
        // Снаружи (порт 0) сокеты не считаются, в очереди — круг на всех.
        assert!(may_land(1008, 0));
        let mut held = Vec::new();
        let mut order = Vec::new();
        let mut queue: Vec<u16> = hog.iter().chain(&calm).map(|(f, _)| *f).collect();
        queue.extend([0; 4]);
        while let Some(i) = pick(1008, queue.iter().copied(), 40) {
            let a = accept(1008, queue.remove(i));
            order.push(a.as_ref().map_or('o', |a| a.name.chars().next().unwrap()));
            held.extend(a);
        }
        assert_eq!(order.iter().collect::<String>(), "hcohcohcohco");
        // Кучи осталось на 12 соединений: из 20 соседям — не больше пяти.
        let more = land(1008, "hog", 3000..3001);
        assert_eq!(pick(1008, [more[0].0, 0].into_iter(), 12), Some(1));
        assert_eq!(pick(1008, [more[0].0].into_iter(), 12), None);
        drop(held);
        assert_eq!(pick(1008, [more[0].0].into_iter(), 20), Some(0));
    }

    #[test]
    fn accept_goes_round_the_programs() {
        let _guard = setup();
        internal(1003, 32, &["hog", "calm"]);
        let hog = land(1003, "hog", 1000..1010);
        let calm = land(1003, "calm", 2000..2003);
        let mut queue: Vec<u16> = hog.iter().chain(&calm).map(|(f, _)| *f).collect();
        let mut order = Vec::new();
        let mut held = Vec::new();
        while let Some(i) = pick(1003, queue.iter().copied(), 40) {
            let a = accept(1003, queue.remove(i)).unwrap();
            order.push(a.name.as_ref() == "calm");
            held.push(a);
        }
        assert_eq!(order[..6], [false, true, false, true, false, true]);
        assert_eq!(order.len(), 13);
    }

    #[test]
    fn a_port_used_again_belongs_to_the_new_program() {
        let _guard = setup();
        internal(1004, 4, &["a", "b"]);
        let sit = |name| connect(1004, 500, name).map(Option::unwrap);
        let old = sit("a").unwrap();
        assert!(may_land(1004, 500));
        let server = accept(1004, 500).unwrap();
        assert!(accept(1004, 500).is_none());
        drop(old);
        // Клиент ушёл, а сервер ещё читает: под тем же портом к нему никто
        // не придёт.
        assert!(is_held(500) && sit("b").is_err());
        drop(server);
        let gone = sit("a").unwrap();
        assert!(may_land(1004, 500));
        let new = sit("b").unwrap();
        drop(gone);
        assert!(may_land(1004, 500));
        let next = accept(1004, 500).unwrap();
        assert_eq!(&*next.name, "b");
        drop((next, new));
        assert!(!is_held(500));
        assert!(accept(1004, 500).is_none());
        let s = STATE.lock();
        let left = |c: &Client| c.landed + c.accepted;
        assert_eq!(s.ports[&1004].clients.iter().map(left).sum::<usize>(), 0);
        assert!(!s.entries.contains_key(&(1004, 500)));
    }

    /// Один порт клиента у двух серверов: занят, пока не закрыли оба.
    #[test]
    fn a_client_port_is_held_until_the_last_server_closes() {
        let _guard = setup();
        internal(1006, 4, &["a"]);
        internal(1007, 4, &["a"]);
        let seats = [1006, 1007].map(|port| connect(port, 600, "a").unwrap().unwrap());
        assert!(may_land(1006, 600) && may_land(1007, 600));
        let mut text = String::new();
        report(&mut text);
        assert_eq!(text, "port 1006: a 0 (+1 waiting)\nport 1007: a 0 (+1 waiting)\n");
        let (one, two) = (accept(1006, 600).unwrap(), accept(1007, 600).unwrap());
        text.clear();
        report(&mut text);
        assert_eq!(text, "port 1006: a 1\nport 1007: a 1\n");
        drop(seats);
        drop(one);
        assert!(is_held(600) && connect(1006, 600, "a").is_err());
        drop(two);
        assert!(!is_held(600));
        text.clear();
        report(&mut text);
        assert!(text.is_empty(), "{text}");
    }

    #[test]
    fn many_programs_do_not_take_the_pool_from_each_other() {
        let _guard = setup();
        // Сокетов меньше, чем программ: половина пула остаётся любой.
        internal(1005, 4, &["a", "b", "c", "d", "e", "f"]);
        assert_eq!(land(1005, "a", 100..110).len(), 2);
        // Ядро и порты без программ не считаются.
        assert!(may_land(1005, 9999) && may_land(1, 1));
        assert!(matches!(connect(1, 1, "a"), Ok(None)));
        assert_eq!(pick(1005, [9999].into_iter(), 0), Some(0));
        // Выпуск убрал программу: места ей больше не держат.
        internal(1006, 8, &["a", "b"]);
        internal(1006, 8, &["a"]);
        assert_eq!(land(1006, "a", 200..208).len(), 8);
    }
}
