//! Права манифеста простыми словами: что машина и каждая программа смогут, а
//! чего нет. Для человека, который не знает ключей; точное сравнение прав —
//! `Manifest::rights_diff`.

use wsos_manifest::{Manifest, Process, Rule};

/// О ком и что.
pub type Group = (String, Vec<String>);

fn rule(r: &Rule) -> String {
    let text = r.to_string();
    match r {
        Rule::Dns => "ask DNS for the names it may connect to".into(),
        Rule::DnsAny => "send any DNS query, so data can leave inside of names".into(),
        Rule::Addr { net: None, port: Some(p) } => format!("connect to any address on port {p}"),
        Rule::Addr { net: Some(n), port: Some(p) } if n.is_host() && n.addr.is_loopback() => {
            format!("connect to port {p} of this machine")
        }
        _ => format!("connect to {}", text.strip_suffix(":*").map_or(text.clone(), |a| format!("{a}, any port"))),
    }
}

fn process(m: &Manifest, p: &Process, out: &mut Vec<String>) {
    if p.profile.is_unrestricted() {
        out.push("WARNING: no protection at all: profile \"unrestricted\" turns off the system call filter, outbound rules and port limits".into());
    }
    if p.outbound.is_empty() {
        out.push("Cannot connect anywhere: not to the internet, not to other programs".into());
    } else {
        out.push("Outside its own process it may only:".into());
        out.extend(p.outbound.iter().map(|r| format!("  {}", rule(r))));
    }
    let mut secrets: Vec<&str> = p.secrets.iter().map(String::as_str).collect();
    secrets.extend(p.secret_env.iter().map(|(_, s)| s.as_str()));
    secrets.sort_unstable();
    secrets.dedup();
    if !secrets.is_empty() {
        out.push(format!("Reads the secrets {}", secrets.join(", ")));
    }
    let keeps = if m.volume { "kept after a restart" } else { "lost on a reboot: volume is off" };
    out.push(match (&p.data, p.data_read_only) {
        (Some(of), true) => format!("Reads the files of {of} in /data, cannot change them"),
        (Some(of), false) => format!("Shares the files in /data with {of}, {keeps}"),
        (None, _) if p.area != p.name => format!("Shares the files in /data with {}, {keeps}", p.area),
        (None, _) => format!("Has files of its own in /data, {keeps}"),
    });
    for (on, text) in [(p.files, "/files"), (p.db, "/db")] {
        if on {
            out.push(format!("Has files on the separate disk in {text}"));
        }
    }
    if !p.writable.is_empty() {
        out.push(format!("Writes to its own copy of {}", p.writable.join(", ")));
    }
    if p.machine_stats {
        out.push("Sees the statistics of the whole machine".into());
    }
    if p.budget.memory_mib > 0 {
        out.push(format!("Takes at most {} MiB of memory", p.budget.memory_mib));
    }
}

/// Все группы: машина, программы, задания.
pub fn rights(m: &Manifest) -> Vec<Group> {
    let mut machine = Vec::new();
    for s in &m.servers {
        let names: Vec<String> = s.names.iter().map(|n| n.to_string()).collect();
        let names = if names.is_empty() { "any name".to_string() } else { names.join(", ") };
        machine.push(format!("Answers for {names} (server {})", s.name));
    }
    machine.push(if m.ssh_allow.is_empty() {
        format!("The SSH console on port {} is open to every address, with a key", m.ssh_port)
    } else {
        let from: Vec<String> = m.ssh_allow.iter().map(|c| c.to_string()).collect();
        format!("The SSH console on port {} is open only to {}", m.ssh_port, from.join(", "))
    });
    if !m.volume {
        machine.push("Nothing is kept after a reboot: volume is off".into());
    }
    let mut out = vec![("machine".to_string(), machine)];
    let (exposed, writes) = (m.exposed_code(), m.may_run_written());
    for p in &m.programs {
        let mut t = Vec::new();
        if let Some(port) = p.port {
            t.push(if m.servers.is_empty() {
                format!("Answers visitors on port {port}, through the gateway")
            } else {
                format!("Gets requests from the gateway on port {port}")
            });
        }
        if p.tls {
            t.push(format!("Accepts HTTPS connections on port {} and holds the TLS key", m.tls_port));
        }
        if p.acme {
            t.push("Gets certificates for the sites".into());
        }
        if p.notify {
            t.push("Reads the log of the whole machine to send it on".into());
        }
        if !p.listen.is_empty() {
            let ports: Vec<String> = p.listen.iter().map(u16::to_string).collect();
            t.push(format!("Listens on {} for programs of this machine only", ports.join(", ")));
        }
        if p.control.is_some() {
            t.push("WARNING: controls the limits of the machine".into());
        }
        process(m, &p.process, &mut t);
        let name = p.process.name.as_str();
        if writes.contains(&name) {
            t.push("Can run code that it wrote itself: noexec = true forbids that".into());
        }
        if exposed.contains(&name) {
            t.push("Its code is visible to the other programs: name it in code to hide it".into());
        }
        if p.seal {
            t.push("Gives up what only the start needs once it listens (seal)".into());
        } else if p.port.is_some() || p.tls {
            t.push("Keeps the rights of its start while it runs: seal = true takes them away".into());
        }
        out.push((format!("program {name}"), t));
    }
    for j in &m.jobs {
        let mut t = Vec::new();
        process(m, &j.process, &mut t);
        out.push((format!("job {}", j.process.name), t));
    }
    out
}
