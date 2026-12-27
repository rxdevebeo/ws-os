//! Шлюз исходящего HTTP (docs/technical/EGRESS.md). Приложение пишет в именованный
//! канал на петле, а куда он ведёт, с каким ключом и сколько можно — в файле
//! правил из выпуска: `wsos-out /app/out.toml`.
//!
//! Окружение:
//! - `OUT_STATE` — каталог квот, очереди и адресов (`/data/out`);
//! - `OUT_SECRETS` — каталог секретов (`/run/secrets`);
//! - `OUT_HOST` — имя машины в сообщениях; без него — её адрес;
//! - `OUT_CA_FILE` — PEM дополнительного корня. Публичные корни встроены.

#[path = "../https.rs"]
mod https;
#[path = "../out/mod.rs"]
mod out;

use https::{Http, Res};
use out::klog::{Cursor, Export, LOG, Watch};
use out::merge::Merge;
use out::owner::Owner;
use out::policy::{Kind, Policy};
use out::server::{self, Gate};
use out::sink::Sink;
use out::token::Tokens;
use out::{Core, quota::Store};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Потоков отправки у канала `queue`: с одним адресом и со многими.
const WORKERS: usize = 4;
const DYNAMIC_WORKERS: usize = 8;
/// Как часто смотреть лог ядра, таблицы алертов и решения владельца.
const TICK: Duration = Duration::from_secs(1);
/// Пауза после неудачного чтения лога.
const PAUSE: Duration = Duration::from_secs(10);

fn main() {
    if let Err(e) = run() {
        println!("wsos-out: {e}");
        std::process::exit(1);
    }
}

fn run() -> Res<()> {
    let var = |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.into());
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: wsos-out /app/out.toml")?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let policy = Policy::parse(&text).map_err(|e| format!("{path}: {e}"))?;
    let log = var("OUT_LOG", LOG);
    let owner = var("OUT_OWNER", out::owner::FILE);
    // Владелец не узнал бы о новых адресах, а ядро не отдало бы лог.
    for (needed, file) in [(policy.reads_log(), &log), (policy.has_dynamic(), &owner)] {
        if needed && let Err(e) = std::fs::read(file) {
            return Err(format!("{file}: {e}: the program needs notify = true"));
        }
    }
    let state = var("OUT_STATE", "/data/out");
    if let Err(e) = std::fs::create_dir_all(&state) {
        // Без тома алерты уходят, предел в час живёт до перезагрузки.
        if policy.needs_volume() {
            return Err(format!(
                "{state}: {e}: queues and daily limits need a volume"
            ));
        }
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Ok(path) = std::env::var("OUT_CA_FILE") {
        let pem = std::fs::read(&path).map_err(|e| format!("OUT_CA_FILE {path}: {e}"))?;
        https::add_roots(&mut roots, &pem)?;
    }
    let host = std::env::var("OUT_HOST").ok().filter(|h| !h.is_empty());
    let core = Core {
        tokens: Tokens::new(policy.tokens.len() + policy.roles.len()),
        customers: Default::default(),
        metadata: "http://169.254.169.254".into(),
        policy,
        store: Store::open(format!("{state}/quotas")),
        http: Http::new("wsos-out", roots)?.reusing(),
        identities: Mutex::default(),
        owner: Owner::new(owner),
        state: state.clone(),
        secrets: var("OUT_SECRETS", "/run/secrets"),
        named: host.is_some(),
        warned: Mutex::default(),
        host: Mutex::new(host.unwrap_or_default()),
    };
    if let Some(e) = &core.store.broken {
        core.owner.warn(&format!(
            "quotas cannot be read, channels with daily limits do not work: {e}"
        ));
    }
    let mut gate = Gate::new(core, &state);
    // Предел самого шлюза (`outbound_conns_min`) сообщает ядро.
    gate.share_dials(std::env::var("OUT_CONNS_MIN").ok().and_then(|n| n.parse().ok()));
    let gate = Arc::new(gate);
    // Порты — до потоков: занятый порт виден сразу.
    let mut listeners = Vec::new();
    for (i, app) in gate.core.policy.apps.iter().enumerate() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, app.listen))
            .map_err(|e| format!("port {}: {e}", app.listen))?;
        println!("wsos-out: {}: port {}", app.name, app.listen);
        listeners.push((i, listener));
    }
    let names: Vec<&str> = gate
        .core
        .policy
        .channels
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    println!("wsos-out: channels: {}", names.join(", "));
    for (i, listener) in listeners {
        let gate = gate.clone();
        std::thread::spawn(move || server::accept(&gate, i, &listener));
    }
    if !(gate.core.policy.tokens.is_empty() && gate.core.policy.roles.is_empty()) {
        let gate = gate.clone();
        std::thread::spawn(move || {
            loop {
                gate.core.refresh_tokens();
                std::thread::sleep(TICK);
            }
        });
    }
    for (i, q) in gate.queues.iter().enumerate() {
        let workers = if q.targets.is_some() {
            DYNAMIC_WORKERS
        } else {
            WORKERS
        };
        for _ in 0..workers {
            let gate = gate.clone();
            std::thread::spawn(move || gate.queues[i].work(&gate.core));
        }
    }
    for i in 0..gate.merges.len() {
        let gate = gate.clone();
        std::thread::spawn(move || {
            let merge = &gate.merges[i];
            let name = &gate.core.policy.channels[merge.channel].name;
            let mut sink = Sink::new(name);
            loop {
                merge.step(&gate.core, &mut sink, Instant::now());
                std::thread::sleep(TICK);
            }
        });
    }
    read_log(&gate, &log);
    loop {
        for d in gate.core.owner.decisions() {
            gate.core.owner.done(d.id, &gate.decide(&d));
        }
        gate.core.owner.status(&gate.status());
        std::thread::sleep(TICK);
    }
}

/// Потоки чтения лога: один на алерты ядра, по одному на канал лога.
fn read_log(gate: &Arc<Gate>, log: &str) {
    let channels = &gate.core.policy.channels;
    let exports: Vec<usize> = (0..channels.len())
        .filter(|&i| matches!(channels[i].kind, Kind::Lines { .. }))
        .collect();
    let watched = channels
        .iter()
        .any(|c| matches!(c.kind, Kind::Merge { kernel: true, .. }));
    let readers = exports.len() + usize::from(watched);
    let cursor = Arc::new(Cursor::new(log, readers));
    for (reader, &channel) in exports.iter().enumerate() {
        let (gate, cursor) = (gate.clone(), cursor.clone());
        std::thread::spawn(move || {
            let mut export = Export::new(&gate.core, channel, reader);
            loop {
                match export.step(&gate.core, &cursor) {
                    Ok(true) => {}
                    Ok(false) => std::thread::sleep(TICK),
                    Err(e) => {
                        println!("wsos-out: {e}");
                        std::thread::sleep(PAUSE);
                    }
                }
            }
        });
    }
    if watched {
        let (gate, cursor, reader) = (gate.clone(), cursor, exports.len());
        std::thread::spawn(move || {
            let kernel: Vec<&Merge> = gate
                .merges
                .iter()
                .filter(|m| m.with(None, |_| ()).is_some())
                .collect();
            let mut watch = Watch::new(reader, reader == 0);
            loop {
                let pause = match watch.scan(&gate.core, &cursor, &kernel) {
                    Ok(()) => TICK,
                    Err(e) => {
                        println!("wsos-out: {e}");
                        PAUSE
                    }
                };
                std::thread::sleep(pause);
            }
        });
    }
}
