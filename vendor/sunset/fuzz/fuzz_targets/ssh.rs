//! SSH-сервер ядра до входа: байты анонимного клиента — строка версии, KEX,
//! NEWKEYS, запросы входа (без шифра после NEWKEYS, `fuzz-cleartext`).
//! События обрабатываются как в `kernel/src/ssh.rs`: ключ хоста ed25519,
//! вход только по одному разрешённому ключу, после входа — один канал
//! сеанса, pty, shell или exec. Подпись под `cfg(fuzzing)` sunset не
//! проверяет (`fuzz_fake_verify`: всё, кроме начала `bad`), так что фаззер
//! проходит и в каналы — данные консоли сюда не идут.
//! `tools/fuzz.sh ssh 60`.

#![no_main]

use sunset::{ChanFail, Event, PubKey, Runner, ServEvent, SignKey};

/// Ключ хоста и разрешённый ключ — постоянные: фаззеру нужна воспроизводимость.
const HOST_SEED: [u8; 32] = [7; 32];
const AUTHORIZED: [u8; 32] = [9; 32];
/// Как `config::SSH_PACKET_BUFFER` ядра.
const BUF: usize = 6000;
const MAX_AUTH_FAILURES: u32 = 6;

libfuzzer_sys::fuzz_target!(|data: &[u8]| run(data));

fn run(mut data: &[u8]) {
    let mut inbuf = vec![0u8; BUF];
    let mut outbuf = vec![0u8; BUF];
    let mut runner = Runner::new_server(&mut inbuf, &mut outbuf);
    let host_key = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&HOST_SEED));
    let mut out = vec![0u8; BUF];
    let mut auth = Auth { failures: 0, authenticated: false, channel: None, started: false };
    // Ограничение шагов: прогресс без входа не должен крутиться вечно.
    for _ in 0..10_000 {
        loop {
            // Ответы сервера уходят в никуда.
            while runner.output(&mut out) > 0 {}
            match step(&mut runner, &host_key, &mut auth) {
                Step::Idle => break,
                Step::Again => {}
                Step::Stop => return,
            }
        }
        if data.is_empty() {
            if runner.is_input_ready() {
                runner.close_input();
                continue;
            }
            return;
        }
        match runner.input(data) {
            Ok(0) if runner.is_input_ready() => return,
            Ok(n) => data = &data[n..],
            Err(_) => return,
        }
    }
}

struct Auth {
    failures: u32,
    authenticated: bool,
    channel: Option<sunset::ChanHandle>,
    started: bool,
}

enum Step {
    Idle,
    Again,
    Stop,
}

/// Одно событие sunset и ответ на него, как в `events()` ядра.
fn step(runner: &mut Runner<'_, sunset::Server>, host_key: &SignKey, auth: &mut Auth) -> Step {
    let ev = match runner.progress() {
        Ok(Event::Serv(ev)) => ev,
        Ok(Event::None) => return Step::Idle,
        Ok(_) => return Step::Again,
        Err(e) => {
            trace(&e);
            return Step::Stop;
        }
    };
    trace(&ev);
    let r = match ev {
        ServEvent::Hostkeys(h) => h.hostkeys(&[host_key]),
        ServEvent::FirstAuth(_) => Ok(()),
        ServEvent::PasswordAuth(_) => {
            auth.failures += 1;
            Ok(())
        }
        ServEvent::PubkeyAuth(a) => match a.pubkey() {
            Ok(PubKey::Ed25519(k)) if k.key.0 == AUTHORIZED => a.allow(),
            _ => {
                auth.failures += 1;
                Ok(())
            }
        },
        ServEvent::Authenticated => {
            auth.authenticated = true;
            Ok(())
        }
        ServEvent::OpenSession(o) => {
            if auth.authenticated && auth.channel.is_none() {
                o.accept().map(|c| auth.channel = Some(c))
            } else {
                o.reject(ChanFail::SSH_OPEN_ADMINISTRATIVELY_PROHIBITED)
            }
        }
        ServEvent::SessionPty(p) => p.succeed(),
        ServEvent::SessionShell(s) if !auth.started => {
            auth.started = true;
            s.succeed()
        }
        ServEvent::SessionShell(s) => s.fail(),
        ServEvent::SessionExec(e) => {
            let ok = !auth.started && e.command().is_ok_and(|c| c.len() <= 400);
            if ok {
                auth.started = true;
                e.succeed()
            } else {
                e.fail()
            }
        }
        ServEvent::SessionSubsystem(e) => e.fail(),
        ServEvent::SessionEnv(e) => e.fail(),
        ServEvent::Defunct => return Step::Stop,
        ServEvent::PollAgain => Ok(()),
    };
    if r.is_err() || auth.failures >= MAX_AUTH_FAILURES { Step::Stop } else { Step::Again }
}

/// `SSH_FUZZ_TRACE=1` — события и ошибки в stderr (проверка корпуса).
fn trace(what: &dyn core::fmt::Debug) {
    if std::env::var_os("SSH_FUZZ_TRACE").is_some() {
        eprintln!("{what:?}");
    }
}
