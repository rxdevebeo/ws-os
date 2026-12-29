//! Вопрос программе входа (`wsos_gateway::auth`): отдельный обмен от имени
//! самой машины, как обновление кэша.

use crate::client::{Env, LOOPBACK, Listed};
use crate::io::Conn;
use crate::{clock, sys};
use alloc::string::String;
use alloc::vec::Vec;
use embassy_futures::select::{Either, select};
use wsos_gateway::auth::{self, Verdict};
use wsos_gateway::ring3::Op;
use wsos_gateway::{Env as _, Flight as _, Instance as _, Outcome, Trace as _, Upstream as _};
use wsos_http1::{Body, Method};

/// На весь вопрос: вошедший посетитель ждёт его перед каждым запросом.
const TIMEOUT_US: u64 = 10_000_000;
/// Тело ответа, которое стоит дочитать, чтобы оставить соединение.
const MAX_BODY: u64 = 16 * 1024;

/// Спрашивает программу на порту `target`. `port` — порт входной точки.
pub async fn ask(port: u16, target: u16, question: &[u8], names: &[String]) -> Verdict {
    let fd = sys::call(Op::Local, 0, port.into(), &mut []);
    let Ok(fd) = u32::try_from(fd) else {
        return Verdict::Broken;
    };
    let Some(listed) = Listed::new(Conn::new(fd), false) else {
        return Verdict::Broken;
    };
    let env = Env::of(&listed, port);
    let Some(mut trace) = env.trace(Method::Get, false) else {
        return Verdict::Broken;
    };
    trace.request(LOOPBACK, b"/");
    let late = clock::sleep_until(clock::now_us() + TIMEOUT_US);
    let verdict = match select(exchange(&env, target, question, names), late).await {
        Either::First(Some(verdict)) => verdict,
        _ => Verdict::Broken,
    };
    trace.finish(None, verdict != Verdict::Broken);
    verdict
}

async fn exchange(env: &Env, target: u16, question: &[u8], names: &[String]) -> Option<Verdict> {
    let mut ticket = env.acquire(target, LOOPBACK, false).await.ok()?;
    ticket.set_outcome(Outcome::Failed);
    let port = env.instance(target).await.port();
    let mut fresh = false;
    loop {
        let up = match env.idle_take(port).filter(|_| !fresh) {
            Some(up) => up,
            None => {
                fresh = true;
                env.connect(port).await.ok()?
            }
        };
        let sent = clock::now_us();
        let Some((verdict, keep)) = answer(&up, question, names).await else {
            up.reset();
            // Свободное соединение могла закрыть сама программа.
            if !fresh {
                fresh = true;
                continue;
            }
            return None;
        };
        if verdict != Verdict::Broken {
            ticket.set_outcome(Outcome::Ok { rtt_us: clock::now_us() - sent });
        }
        if keep {
            env.idle_put(port, up, false);
        }
        return Some(verdict);
    }
}

/// Решение и можно ли оставить соединение.
async fn answer(up: &crate::upstream::Channel, question: &[u8], names: &[String]) -> Option<(Verdict, bool)> {
    let mut rest = question;
    while !rest.is_empty() {
        let n = up.write(rest).await.ok()?;
        rest = &rest[n..];
    }
    let mut buf = Vec::new();
    let mut chunk = [0; 2048];
    let mut scan = wsos_http1::HeadScan::default();
    let end = loop {
        if let Some(end) = scan.scan(&buf).ok()? {
            break end;
        }
        let n = up.read(&mut chunk).await.ok().filter(|&n| n != 0)?;
        buf.extend_from_slice(&chunk[..n]);
    };
    let response = auth::parse(&buf[..end])?;
    let verdict = auth::verdict(&response, &buf[..end], names);
    let mut left = match response.body {
        Body::None => 0,
        Body::Length(n) if n <= MAX_BODY => n,
        _ => return Some((verdict, false)),
    };
    let extra = (buf.len() - end) as u64;
    if response.upstream_close || response.informational() || extra > left {
        return Some((verdict, false));
    }
    left -= extra;
    while left > 0 {
        let want = chunk.len().min(left as usize);
        match up.read(&mut chunk[..want]).await {
            Ok(n) if n != 0 => left -= n as u64,
            _ => return Some((verdict, false)),
        }
    }
    Some((verdict, true))
}
