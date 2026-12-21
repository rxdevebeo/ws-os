//! Сеть глазами программы — диагностика без оболочки и без curl на машине:
//! `resolve ИМЯ`, `connect ПРОГРАММА ХОСТ:ПОРТ`, `probe ПРОГРАММА URL`.
//!
//! Прав эти команды не добавляют: соединение открывается, только если его
//! открыла бы сама программа, по тем же действующим правилам `outbound`
//! (`rules`), а имя — только если программе можно к DNS. Иначе ответ —
//! какое правило нужно, и в сеть ничего не уходит. Имя проверяется по
//! адресам, которые ядро получило только что: петля, link-local и групповые
//! адреса из DNS по имени не разрешены, как и программе.
//!
//! TLS в ядре нет, поэтому у `https://` проверяется только соединение TCP.

use crate::net::{self, resolve, tcp};
use crate::time::uptime_us;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::{IpAddr, SocketAddr};
use core::task::Poll;
use embassy_futures::select::{Either, select};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::State;
use wsos_manifest::{Process, Rule, scope};

const CONNECT_MS: u64 = 5000;
const ANSWER_MS: u64 = 10_000;
/// Адресов имени, к которым пробуем соединиться.
const MAX_ADDRS: usize = 4;
/// Заголовки ответа: больше не читаем, столько строк показываем.
const MAX_HEAD: usize = 16 * 1024;
const MAX_LINES: usize = 40;
const MAX_LINE: usize = 200;

pub const USAGE: &str =
    "usage: resolve NAME | connect PROGRAM HOST:PORT | probe PROGRAM http://HOST[:PORT]/PATH";

pub async fn command(line: &str) -> Result<String, String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        ["resolve", name] => resolve_text(&host_name(name)?).await,
        ["connect", program, target] => {
            let (host, port) = host_port(target, None)?;
            crate::audit::record("netdiag", line.trim());
            let mut t = String::new();
            open(&mut t, program, &host, port).await?;
            Ok(t)
        }
        ["probe", program, url] => probe(program, url).await,
        _ => Err(String::from(USAGE)),
    }
}

/// Имя строчными, без точки в конце; только буквы, цифры, `-`, `_`, `.`.
fn host_name(name: &str) -> Result<String, String> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    if name.len() <= 253 && name.split('.').all(label) {
        Ok(name)
    } else {
        Err(String::from("not a host name"))
    }
}

/// `хост:порт`, `[v6]:порт`; без порта — `default`.
fn host_port(text: &str, default: Option<u16>) -> Result<(String, u16), String> {
    let bad = || String::from("expected HOST:PORT (IPv6: [ADDR]:PORT)");
    let (host, port) = match text.strip_prefix('[') {
        Some(rest) => {
            let (host, port) = rest.split_once(']').ok_or_else(bad)?;
            host.parse::<core::net::Ipv6Addr>().map_err(|_| bad())?;
            (host, port)
        }
        None => {
            let (host, port) = text.split_at(text.find(':').unwrap_or(text.len()));
            (host, port)
        }
    };
    let port = match port.strip_prefix(':') {
        Some(p) => p.parse().ok().filter(|&p| p > 0).ok_or_else(bad)?,
        None if port.is_empty() => default.ok_or_else(bad)?,
        None => return Err(bad()),
    };
    let host = match host.parse::<IpAddr>() {
        Ok(_) => String::from(host),
        Err(_) => host_name(host)?,
    };
    Ok((host, port))
}

fn ms(from_us: u64) -> u64 {
    (uptime_us() - from_us) / 1000
}

async fn resolve_text(name: &str) -> Result<String, String> {
    let servers = net::dns_servers();
    if servers.is_empty() {
        return Err(String::from("no DNS servers (dns in the manifest, DHCP)"));
    }
    let mut t = String::new();
    for server in servers {
        for (kind, label) in [(resolve::A, "A"), (resolve::AAAA, "AAAA")] {
            let started = uptime_us();
            let reply = resolve::ask(server, name, kind).await;
            let _ = write!(t, "{server} {label:<4} ");
            let _ = match reply {
                None => write!(t, "no answer"),
                Some(r) if r.rcode != 0 => write!(t, "{}", rcode(r.rcode)),
                Some(r) if r.addrs.is_empty() => write!(t, "no records"),
                Some(r) => {
                    let list: Vec<String> = r
                        .addrs
                        .iter()
                        .map(|(a, ttl)| alloc::format!("{a} (ttl {ttl})"))
                        .collect();
                    write!(t, "{}", list.join(" "))
                }
            };
            let _ = writeln!(t, ", {} ms", ms(started));
        }
    }
    Ok(t)
}

fn rcode(code: u8) -> String {
    match code {
        1 => String::from("FORMERR"),
        2 => String::from("SERVFAIL"),
        3 => String::from("NXDOMAIN: no such name"),
        5 => String::from("REFUSED"),
        n => alloc::format!("error {n}"),
    }
}

/// Процесс программы или задания `name` в манифесте.
fn process(name: &str) -> Result<&'static Process, String> {
    let m = crate::apps::get().ok_or("no manifest: no programs")?;
    m.programs
        .iter()
        .map(|p| &p.process)
        .chain(m.jobs.iter().map(|j| &j.process))
        .find(|p| p.name == name)
        .ok_or_else(|| alloc::format!("no program or job {name}"))
}

/// Правило, по которому программе можно на `ip:port`. `named` — имя, от
/// которого получен адрес.
fn allowed(p: &Process, ip: IpAddr, port: u16, named: Option<&str>) -> Option<String> {
    if p.profile.is_unrestricted() {
        return Some(String::from("profile unrestricted"));
    }
    let names =
        |host: &str, a: IpAddr| a == ip && scope(a).is_none() && named.is_some_and(|n| n == host);
    crate::rules::outbound_rule(&p.name, |r: &Rule| {
        net::links::allows(r, ip, port, &net::dns_servers(), &names)
    })
}

/// Соединение от имени программы; ход пишется в `t`.
async fn open(t: &mut String, program: &str, host: &str, port: u16) -> Result<Socket, String> {
    let p = process(program)?;
    let (addrs, named) = match host.parse::<IpAddr>() {
        Ok(ip) => (alloc::vec![ip.to_canonical()], None),
        Err(_) => {
            let servers = net::dns_servers();
            let Some(&server) = servers.iter().find(|s| allowed(p, **s, 53, None).is_some()) else {
                return Err(alloc::format!(
                    "{program} may not ask DNS: no \"dns\" in its outbound (rules)"
                ));
            };
            if !p.profile.is_unrestricted()
                && crate::rules::with_outbound(&p.name, crate::apps::live(), |r| Rule::may_ask(r, host)) == Some(false)
            {
                return Err(alloc::format!(
                    "{program} may not ask DNS about {host}: no such name in its outbound (rules)"
                ));
            }
            let started = uptime_us();
            let addrs = resolve::addresses(server, host).await;
            if addrs.is_empty() {
                return Err(alloc::format!(
                    "{host}: no address from {server} in {} ms (see: resolve {host})",
                    ms(started)
                ));
            }
            let list: Vec<String> = addrs.iter().map(|a| alloc::format!("{a}")).collect();
            let _ = writeln!(
                t,
                "dns      {} from {server}, {} ms",
                list.join(" "),
                ms(started)
            );
            (addrs, Some(host))
        }
    };
    for &ip in addrs.iter().take(MAX_ADDRS) {
        let to = SocketAddr::new(ip, port);
        if net::own::is_own(ip) || ip.is_unspecified() {
            let _ = writeln!(
                t,
                "{to}: an address of this machine, not checked (see ps, net)"
            );
            continue;
        }
        let Some(rule) = allowed(p, ip, port, named) else {
            let _ = writeln!(
                t,
                "{to}: not allowed, {program} gets EACCES: no such rule in its outbound (rules)"
            );
            continue;
        };
        let _ = writeln!(t, "rule     {rule}");
        if net::source_for(ip).is_none() {
            let why = net::links::why_unreachable(ip).unwrap_or_else(|| "no route".into());
            let _ = writeln!(t, "{to}: {why} (see net)");
            continue;
        }
        let started = uptime_us();
        match connect(to).await {
            Ok(s) => {
                let _ = writeln!(t, "connect  {to}, {} ms", ms(started));
                return Ok(s);
            }
            Err(why) => {
                let _ = writeln!(t, "{to}: {why}, {} ms", ms(started));
            }
        }
    }
    Err(String::from(t.trim_end()))
}

/// Сокет ядра; сбрасывается, когда не нужен (и если сеанс SSH закрыт
/// посреди проверки).
pub struct Socket(SocketHandle);

impl Drop for Socket {
    fn drop(&mut self) {
        tcp::abort_detached(self.0);
    }
}

pub async fn connect(to: SocketAddr) -> Result<Socket, String> {
    let local = crate::user::socket::ephemeral_port().map_err(|_| "no free local port")?;
    let s = tcp::connect_to(to, local, MAX_HEAD, 4096)
        .map(Socket)
        .ok_or("no memory for a socket")?;
    let work = core::future::poll_fn(|cx| {
        tcp::with_socket(s.0, |s| match s.state() {
            State::SynSent | State::SynReceived => {
                s.register_recv_waker(cx.waker());
                s.register_send_waker(cx.waker());
                Poll::Pending
            }
            State::Established | State::CloseWait => Poll::Ready(Ok(())),
            _ => Poll::Ready(Err("connection refused")),
        })
    });
    match select(work, crate::timer::sleep_ms(CONNECT_MS)).await {
        Either::First(r) => r?,
        Either::Second(()) => return Err(String::from("no answer (a firewall or a dead host?)")),
    }
    Ok(s)
}

async fn probe(program: &str, url: &str) -> Result<String, String> {
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(String::from("URL: printable ASCII only"));
    }
    let (rest, tls) = match (url.strip_prefix("http://"), url.strip_prefix("https://")) {
        (Some(r), _) => (r, false),
        (_, Some(r)) => (r, true),
        _ => return Err(String::from(USAGE)),
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    if authority.contains('@') {
        return Err(String::from("URL: no user and password here"));
    }
    let (host, port) = host_port(authority, Some(if tls { 443 } else { 80 }))?;
    // Без пути: в строке запроса бывают ключи.
    crate::audit::record(
        "netdiag",
        &alloc::format!("probe {program} {host} port {port}"),
    );
    let mut t = String::new();
    let socket = open(&mut t, program, &host, port).await?;
    if tls {
        t.push_str("tls      not checked: only the TCP connection (no TLS in the kernel)\n");
        return Ok(t);
    }
    let slash = if path.starts_with('/') { "" } else { "/" };
    let request = alloc::format!(
        "GET {slash}{path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: wsos-probe\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    let started = uptime_us();
    let head = match select(
        exchange(&socket, request.as_bytes(), MAX_HEAD, |got| {
            got.windows(4).any(|w| w == b"\r\n\r\n")
        }),
        crate::timer::sleep_ms(ANSWER_MS),
    )
    .await
    {
        Either::First(h) => h,
        Either::Second(()) => {
            return Err(alloc::format!("{t}no answer to GET in {} ms", ms(started)));
        }
    };
    let _ = writeln!(t, "answer   {} ms", ms(started));
    if !head.starts_with(b"HTTP/") {
        return Err(alloc::format!(
            "{t}not an HTTP answer ({} bytes, then closed)",
            head.len()
        ));
    }
    for (i, l) in head.split(|&b| b == b'\n').enumerate() {
        let l = l.strip_suffix(b"\r").unwrap_or(l);
        if l.is_empty() {
            break;
        }
        if i == MAX_LINES {
            t.push_str("  ...\n");
            break;
        }
        // Чужой текст: управляющие символы до терминала не доходят.
        t.push_str("  ");
        t.extend(l.iter().take(MAX_LINE).map(|&b| match b {
            b' '..=b'~' => b as char,
            _ => '?',
        }));
        t.push_str(if l.len() > MAX_LINE { "...\n" } else { "\n" });
    }
    Ok(t)
}

/// Отправляет запрос и читает ответ, пока не скажет `done`, до `max` байт
/// или закрытия соединения.
pub async fn exchange(
    socket: &Socket,
    request: &[u8],
    max: usize,
    done: impl Fn(&[u8]) -> bool,
) -> Vec<u8> {
    let mut sent = 0;
    let mut got = Vec::new();
    core::future::poll_fn(|cx| {
        tcp::with_socket(socket.0, |s| {
            if sent < request.len() && s.can_send() {
                sent += s.send_slice(&request[sent..]).unwrap_or(0);
            }
            while s.can_recv() && got.len() < max {
                let room = max - got.len();
                let _ = s.recv(|d| {
                    let n = d.len().min(room);
                    got.extend_from_slice(&d[..n]);
                    (n, ())
                });
            }
            let ended = got.len() >= max || done(&got);
            if ended || !s.may_recv() {
                return Poll::Ready(());
            }
            s.register_recv_waker(cx.waker());
            s.register_send_waker(cx.waker());
            Poll::Pending
        })
    })
    .await;
    got
}
