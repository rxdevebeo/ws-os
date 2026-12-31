//! Сравнение прав двух манифестов (этап 15): что выкатка расширяет или
//! сужает. Строки — для вывода `release set` и записи в защищённый журнал.
//! Расширение — `+`, сужение — `-`, изменение без ясного направления — `~`.

use crate::{Job, Manifest, Process, Program, Rule, toml};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Выпуск, подписанный ключом только для кода (`release/code.pub`), не меняет
/// ничего, кроме файлов: его манифест значит то же, что работающий. Сравнение
/// полное, а не по [`Manifest::rights_diff`]: поле, которого тот не знает,
/// было бы обходом, а поднятая эпоха выпусков закрыла бы откат. Работающий
/// манифест не разобрать — отказ.
pub fn code_only(running: Option<&[u8]>, new: &Manifest) -> Result<(), String> {
    let running = running
        .and_then(|b| core::str::from_utf8(b).ok())
        .and_then(|t| Manifest::parse(t).ok())
        .ok_or("the running manifest is not readable, there is nothing to compare with")?;
    if running == *new {
        return Ok(());
    }
    let diff = running.rights_diff(new);
    if diff.is_empty() {
        return Err(String::from("the manifest changes settings"));
    }
    Err(format!("the manifest changes rights:\n  {}", diff.join("\n  ")))
}

/// Настройки самой машины: вход, сеть, шифрование, журнал. Манифест приложения
/// о них не знает.
const MACHINE: [&str; 24] = [
    "volume",
    "audit",
    "ssh_port",
    "ssh_allow",
    "ssh_keys",
    "http_allow",
    "trusted_proxies",
    "tpm",
    "encrypt",
    "release_target",
    "release_epoch",
    "tls_port",
    "ntp",
    "ipv4_address",
    "ipv4_gateway",
    "ipv4_extra",
    "ipv6_address",
    "ipv6_gateway",
    "ipv6_extra",
    "slaac",
    "slaac_router",
    "dns",
    "dhcp",
    "acme_directory",
];

/// Строки настроек машины ([`MACHINE`] и частные сети), которые в работающем
/// манифесте есть, а в новом не названы вовсе: манифест заменяется целиком, и
/// первая выкатка приложения молча снимала бы то, с чем машину установили.
/// Настройка, заданная иначе, — не потеря. У частной сети, которая осталась,
/// сравниваются её ключи. `None` — работающий не разобрать.
pub fn lost_settings(running: &str, new: &str) -> Option<Vec<String>> {
    let (old, new) = (toml::parse(running).ok()?, toml::parse(new).ok()?);
    let text = |line: usize| running.lines().nth(line - 1).unwrap_or("").trim().into();
    let mut out = Vec::new();
    let named = |key: &str| new[0].entries.iter().any(|e| e.key == key);
    for e in &old[0].entries {
        // Значение, которое и так по умолчанию, не теряется.
        let usual = e.value
            == match e.key.as_str() {
                "ssh_port" => toml::Value::Int(22),
                "tls_port" => toml::Value::Int(443),
                key => toml::Value::Bool(matches!(key, "dhcp" | "slaac")),
            };
        if MACHINE.contains(&e.key.as_str()) && !named(&e.key) && !usual {
            out.push(text(e.line));
        }
    }
    for s in old.iter().filter(|s| s.kind == "network") {
        let same = new.iter().find(|n| n.kind == s.kind && n.name == s.name);
        let kept = |key: &str| same.is_some_and(|n| n.entries.iter().any(|e| e.key == key));
        let lost: Vec<String> = s.entries.iter().filter(|e| !kept(&e.key)).map(|e| text(e.line)).collect();
        if same.is_none() || !lost.is_empty() {
            out.push(text(s.line));
            out.extend(lost);
        }
    }
    Some(out)
}

impl Manifest {
    /// Различия прав программ между `self` (работающий манифест) и `new`.
    /// Пустой список — права не менялись (менялось что-то иное).
    pub fn rights_diff(&self, new: &Manifest) -> Vec<String> {
        let mut out = Vec::new();
        for n in &new.programs {
            match self
                .programs
                .iter()
                .find(|p| p.process.name == n.process.name)
            {
                None => {
                    out.push(format!("+ program {}", n.process.name));
                    let mut none = n.clone();
                    none.process = new_process(&n.process, &mut out);
                    none.listen.clear();
                    none.allow.clear();
                    (none.port, none.control) = (None, None);
                    (none.tls, none.acme, none.notify) = (false, false, false);
                    none.config.clear();
                    program_diff(&none, n, &mut out);
                }
                Some(o) => program_diff(o, n, &mut out),
            }
        }
        for o in &self.programs {
            if !new
                .programs
                .iter()
                .any(|p| p.process.name == o.process.name)
            {
                out.push(format!("- program {}", o.process.name));
            }
        }
        // Задания — те же права процесса, что у программ (аудит
        // 2026-12-14, п. 3.4: раньше их не было видно).
        for n in &new.jobs {
            match self.jobs.iter().find(|j| j.process.name == n.process.name) {
                None => {
                    out.push(format!("+ job {}", n.process.name));
                    let none = new_process(&n.process, &mut out);
                    process_diff(&none, &n.process, &mut out);
                    // Запуск по часам и запросы к базе — тоже права.
                    if let Some(s) = &n.schedule {
                        out.push(format!("+ schedule {}: {s}", n.process.name));
                    }
                    if let Some(sql) = n.sql {
                        out.push(format!("+ sql {}: {}", n.process.name, sql.name()));
                    }
                }
                Some(o) => {
                    unseen_job(o, n, &mut out);
                    process_diff(&o.process, &n.process, &mut out);
                    budget_diff(
                        &n.process.name,
                        o.process.budget,
                        n.process.budget,
                        &mut out,
                    );
                    cpu_diff(&n.process.name, o.process.budget, n.process.budget, &mut out);
                    if o.schedule != n.schedule {
                        let show = |j: &crate::Job| match &j.schedule {
                            Some(s) => format!("{s}"),
                            None => String::from("none"),
                        };
                        out.push(format!(
                            "~ schedule {}: {} -> {}",
                            n.process.name,
                            show(o),
                            show(n)
                        ));
                    }
                }
            }
        }
        for o in &self.jobs {
            if !new.jobs.iter().any(|j| j.process.name == o.process.name) {
                out.push(format!("- job {}", o.process.name));
            }
        }
        self.unseen(new, &mut out);
        if self.ssh_port != new.ssh_port {
            out.push(format!("~ ssh_port: {} -> {}", self.ssh_port, new.ssh_port));
        }
        if self.ssh_allow != new.ssh_allow {
            out.push(String::from("~ ssh_allow"));
        }
        if self.ssh_keys != new.ssh_keys {
            out.push(String::from("~ ssh_keys"));
        }
        if self.http_allow != new.http_allow {
            out.push(String::from("~ http_allow"));
        }
        // Кому входная точка верит адрес клиента и как она маршрутизирует.
        if self.trusted_proxies != new.trusted_proxies {
            out.push(String::from("~ trusted_proxies"));
        }
        if self.servers != new.servers {
            out.push(String::from("~ servers, locations, proxy_pass"));
        }
        // Общие ключи машины, что меняют защиту (аудит 2026-12-16, M14):
        // новая метка сброса снимает правила, секреты и отзывы с консоли;
        // без аудита журнал не пишется; сеть, время и УЦ — откуда машина
        // берёт адреса, имена, время и сертификаты.
        if self.rules_reset != new.rules_reset {
            out.push(String::from(
                "~ rules_reset: console rules, secrets, env, config edits and key revocations are dropped",
            ));
        }
        if self.tpm_required != new.tpm_required {
            // Снятая защита — не сужение прав: `wsos deploy` переспросит.
            out.push(String::from(match new.tpm_required {
                true => "+ tpm = \"required\"",
                false => "~ tpm = \"required\" is removed: the machine starts without the TPM",
            }));
        }
        if self.encrypt != new.encrypt {
            out.push(String::from(match new.encrypt {
                true => "+ encrypt = true: programs do not start if the data disks are not encrypted",
                false => "~ encrypt = true is removed: encrypted disks stay encrypted, new ones are not",
            }));
        }
        if self.release_target != new.release_target {
            out.push(String::from("~ release_target"));
        }
        if self.audit != new.audit {
            out.push(String::from(match new.audit {
                true => "+ audit journal",
                false => "~ audit journal is turned off",
            }));
        }
        if self.network != new.network {
            out.push(String::from("~ network (addresses, gateway, dns, slaac)"));
        }
        if self.links != new.links {
            out.push(String::from("~ private networks ([network.*]: adapter, addresses, routes)"));
        }
        if self.ntp != new.ntp {
            out.push(String::from("~ ntp"));
        }
        if self.acme_directory != new.acme_directory {
            out.push(String::from("~ acme_directory"));
        }
        if self.tls_port != new.tls_port {
            out.push(format!("~ tls_port: {} -> {}", self.tls_port, new.tls_port));
        }
        out
    }
}

/// Бюджет процесса: что выросло (`+`) и что сократилось (`-`).
fn budget_diff(name: &str, ob: crate::Budget, nb: crate::Budget, out: &mut Vec<String>) {
    for (what, a, b) in [
        ("kernel_heap_kib", ob.kernel_heap_kib, nb.kernel_heap_kib),
        ("threads", ob.threads, nb.threads),
        ("fds", ob.fds, nb.fds),
    ] {
        if a != b {
            let sign = if b > a { '+' } else { '-' };
            out.push(format!("{sign} {what} {name}: {a} -> {b}"));
        }
    }
    // 0 — без предела (у памяти и места — доля общего): больше любого числа.
    for (what, a, b) in [
        ("memory_mib", ob.memory_mib, nb.memory_mib),
        ("outbound_kib_s", ob.outbound_kib_s, nb.outbound_kib_s),
        ("response_kib_s", ob.response_kib_s, nb.response_kib_s),
        ("outbound_conns", ob.outbound_conns, nb.outbound_conns),
        (
            "outbound_conns_min",
            ob.outbound_conns_min,
            nb.outbound_conns_min,
        ),
        ("tmp_mib", ob.tmp_mib, nb.tmp_mib),
        ("data_mib", ob.data_mib, nb.data_mib),
        ("data_files", ob.data_files, nb.data_files),
    ] {
        limit_diff(what, name, a, b, out);
    }
}

/// Предел, где 0 — «без предела».
fn limit_diff(what: &str, name: &str, a: u32, b: u32, out: &mut Vec<String>) {
    if a != b {
        let wider = b == 0 || a != 0 && b > a;
        let sign = if wider { '+' } else { '-' };
        out.push(format!("{sign} {what} {name}: {} -> {}", show(a), show(b)));
    }
}

/// Предел, где 0 — «нет».
fn show(v: u32) -> String {
    match v {
        0 => String::from("no limit"),
        v => format!("{v}"),
    }
}

/// Общее у программ и заданий: команда, окружение, секреты.
/// Права программы или задания, которых раньше не было: одно имя не говорит,
/// куда новая программа ходит и что читает.
///
/// Возврат — тот же процесс без прав: с ним сравнивать дальше.
fn new_process(n: &Process, out: &mut Vec<String>) -> Process {
    out.push(format!("+ profile {}: {}", n.name, n.profile.name));
    if jit(n) {
        out.push(jit_line(n));
    }
    // Заданные лимиты: умолчания говорили бы об одном и том же у каждой.
    // Кучу фоновой программе выбирает разбор, а не манифест.
    let usual = crate::Budget { kernel_heap_kib: n.budget.kernel_heap_kib, ..crate::Budget::DEFAULT };
    budget_diff(&n.name, usual, n.budget, out);
    cpu_diff(&n.name, usual, n.budget, out);
    let mut none = n.clone();
    none.secrets.clear();
    none.outbound.clear();
    none.writable.clear();
    none.area = n.name.clone();
    (none.files, none.db, none.machine_stats) = (false, false, false);
    none.data_read_only = false;
    none
}

/// `~ ЧТО: было -> стало`, если менялось.
fn changed<T: PartialEq + core::fmt::Debug>(what: &str, a: &T, b: &T, out: &mut Vec<String>) {
    if a != b {
        out.push(format!("~ {what}: {a:?} -> {b:?}"));
    }
}

// Разбор структур — целиком, без `..`: новое поле не соберётся, пока здесь
// не решено, показывать ли его (аудит 21 декабря 2026, П-3). `_` — уже
// сравнивается в другом месте этого файла.

impl Manifest {
    fn unseen(&self, new: &Manifest, out: &mut Vec<String>) {
        let Manifest {
            cache_mib,
            gateway,
            trace_sample,
            log_mib,
            access_log_mib,
            volume,
            signals,
            data_format,
            release_epoch,
            tls_port: _,
            ssh_port: _,
            ssh_allow: _,
            ssh_keys: _,
            http_allow: _,
            trusted_proxies: _,
            audit: _,
            precompress: _,
            ntp: _,
            rules_reset: _,
            network: _,
            links: _,
            programs: _,
            jobs: _,
            servers: _,
            acme_directory: _,
            release_target: _,
            wsos: _,
            tpm_required: _,
            encrypt: _,
        } = self;
        for name in crate::signals::NAMES {
            let (a, b) = (signals.get(name), new.signals.get(name));
            for (key, _, _) in crate::signals::KEYS {
                let (a, b) = (a.and_then(|p| p.get(key)), b.and_then(|p| p.get(key)));
                if a != b {
                    let show = |v: Option<u32>| v.map_or(String::from("none"), |v| format!("{v}"));
                    out.push(format!("~ signal {name}: {key} {} -> {}", show(a), show(b)));
                }
            }
        }
        if *gateway != new.gateway {
            out.push(String::from("~ gateway limits (gateway_*)"));
        }
        changed("volume", volume, &new.volume, out);
        changed("data_format", data_format, &new.data_format, out);
        changed("release_epoch", release_epoch, &new.release_epoch, out);
        changed("cache_mib", cache_mib, &new.cache_mib, out);
        changed("trace_sample", trace_sample, &new.trace_sample, out);
        changed("log_mib", log_mib, &new.log_mib, out);
        changed("access_log_mib", access_log_mib, &new.access_log_mib, out);
    }
}

fn unseen_job(o: &Job, n: &Job, out: &mut Vec<String>) {
    let name = &n.process.name;
    let Job {
        when,
        timeout_s,
        exclusive,
        retries,
        sql,
        process: _,
        schedule: _,
    } = o;
    // `Before` — номер программы, а не её имя: сдвиг номеров — не изменение;
    // чьи данные видит задание, скажет область `/data`.
    if core::mem::discriminant(when) != core::mem::discriminant(&n.when) {
        out.push(format!(
            "~ start {name}: before a program, by console or by schedule"
        ));
    }
    changed(&format!("timeout_s {name}"), timeout_s, &n.timeout_s, out);
    changed(&format!("exclusive {name}"), exclusive, &n.exclusive, out);
    changed(&format!("retries {name}"), retries, &n.retries, out);
    if *sql != n.sql {
        let say = |s: Option<crate::Sql>| s.map_or("off", crate::Sql::name);
        // `run` заданию с `sql` закрыт, и обратно: права ключей другие.
        let sign = if n.sql.is_some() { "+" } else { "~" };
        out.push(format!("{sign} sql {name}: {} -> {}", say(*sql), say(n.sql)));
    }
}

fn unseen_program(o: &Program, n: &Program, out: &mut Vec<String>) {
    let name = &n.process.name;
    let Program {
        restart,
        restart_always,
        stop_timeout_s,
        start_timeout_s,
        health,
        ready,
        stop_first,
        process: _,
        port: _,
        instances: _,
        listen: _,
        tls: _,
        control: _,
        seal: _,
        allow: _,
        acme: _,
        notify: _,
        seal_keep: _,
        config,
        config_check,
        config_check_error,
        files_sandbox,
    } = o;
    if *files_sandbox != n.files_sandbox {
        let (sign, what) = if n.files_sandbox { ('-', "cannot") } else { ('+', "can") };
        out.push(format!("{sign} files_sandbox {name}: files of visitors {what} run in the browser as the site"));
    }
    changed(&format!("restart {name}"), restart, &n.restart, out);
    changed(
        &format!("restart_always {name}"),
        restart_always,
        &n.restart_always,
        out,
    );
    changed(
        &format!("stop_timeout_s {name}"),
        stop_timeout_s,
        &n.stop_timeout_s,
        out,
    );
    changed(
        &format!("start_timeout_s {name}"),
        start_timeout_s,
        &n.start_timeout_s,
        out,
    );
    changed(&format!("health {name}"), health, &n.health, out);
    changed(&format!("ready {name}"), ready, &n.ready, out);
    changed(&format!("stop_first {name}"), stop_first, &n.stop_first, out);
    for p in n.config.iter().filter(|p| !config.contains(p)) {
        out.push(format!("+ config {name}: {p} can be changed from the console"));
    }
    for p in config.iter().filter(|p| !n.config.contains(p)) {
        out.push(format!("- config {name}: {p}"));
    }
    if *config_check != n.config_check || *config_check_error != n.config_check_error {
        out.push(format!("~ config_check {name}"));
    }
}

/// Чьи данные видит процесс и после кого он стартует.
fn unseen_process(o: &Process, n: &Process, out: &mut Vec<String>) {
    let name = &n.name;
    let Process {
        area,
        after,
        // Из него получается `area`.
        data: _,
        data_read_only,
        // Из `code` всех программ.
        foreign_code: _,
        name: _,
        command: _,
        profile: _,
        outbound: _,
        outbound_conns_to: _,
        env: _,
        secrets: _,
        secret_env: _,
        budget: _,
        code: _,
        workdir,
        log_files,
        log_files_mib,
        writable: _,
        files: _,
        db: _,
        machine_stats: _,
        noexec: _,
    } = o;
    if *area != n.area {
        let sign = if n.area == n.name { '-' } else { '+' };
        out.push(format!(
            "{sign} data {name}: /data, /files and /db of {area} -> {}",
            n.area
        ));
    }
    if *data_read_only != n.data_read_only {
        let (sign, what) = if n.data_read_only {
            ('-', "only reads")
        } else {
            ('+', "can change")
        };
        out.push(format!(
            "{sign} data {name}: {what} /data, /files and /db of {}",
            n.area
        ));
    }
    changed(&format!("after {name}"), after, &n.after, out);
    changed(&format!("workdir {name}"), workdir, &n.workdir, out);
    changed(&format!("log_files {name}"), log_files, &n.log_files, out);
    changed(&format!("log_files_mib {name}"), log_files_mib, &n.log_files_mib, out);
}

fn process_diff(o: &Process, n: &Process, out: &mut Vec<String>) {
    let name = &n.name;
    unseen_process(o, n, out);
    if o.command != n.command {
        out.push(format!("~ command {name}"));
    }
    if o.env != n.env {
        out.push(format!("~ env {name}"));
    }
    for s in &n.secrets {
        if !o.secrets.contains(s) {
            out.push(format!("+ secret {name}: {s}"));
        }
    }
    for s in &o.secrets {
        if !n.secrets.contains(s) {
            out.push(format!("- secret {name}: {s}"));
        }
    }
    if o.secret_env != n.secret_env {
        out.push(format!("~ secret_env {name}"));
    }
    for r in &n.outbound {
        if !o.outbound.contains(r) {
            out.push(format!("+ outbound {name}: {r}"));
        }
    }
    for r in &o.outbound {
        if !n.outbound.contains(r) {
            out.push(format!("- outbound {name}: {r}"));
        }
    }
    // Предел у правила: снят или вырос — прав больше.
    let limit = |p: &Process, r: &Rule| {
        p.outbound_conns_to
            .iter()
            .find(|(x, _)| x == r)
            .map_or(0, |(_, n)| *n)
    };
    for r in n.outbound.iter().filter(|r| o.outbound.contains(r)) {
        let (a, b) = (limit(o, r), limit(n, r));
        if a != b {
            let wider = b == 0 || a != 0 && b > a;
            let sign = if wider { '+' } else { '-' };
            out.push(format!(
                "{sign} outbound_conns_to {name} {r}: {} -> {}",
                show(a),
                show(b)
            ));
        }
    }
    for p in &n.writable {
        if !o.writable.contains(p) {
            out.push(format!("+ writable {name}: {p} (own copy)"));
        }
    }
    for p in &o.writable {
        if !n.writable.contains(p) {
            out.push(format!("- writable {name}: {p}"));
        }
    }
    // Код, снятый с защиты, видят соседи; новый — наоборот, скрыт от них.
    for p in &o.code {
        if !n.code.contains(p) {
            out.push(format!("+ code {name}: {p} is visible to other programs"));
        }
    }
    for p in &n.code {
        if !o.code.contains(p) {
            out.push(format!("- code {name}: {p} is hidden from other programs"));
        }
    }
    if o.files != n.files {
        let sign = if n.files { '+' } else { '-' };
        out.push(format!("{sign} files {name}: the file store /files"));
    }
    if o.db != n.db {
        let sign = if n.db { '+' } else { '-' };
        out.push(format!("{sign} db {name}: the database store /db"));
    }
    let (ob, nb) = (o.budget, n.budget);
    for (had, has, what, a, b) in [
        (o.files, n.files, "files_mib", ob.files_mib, nb.files_mib),
        (o.files, n.files, "files_count", ob.files_count, nb.files_count),
        (o.db, n.db, "db_mib", ob.db_mib, nb.db_mib),
    ] {
        match (had, has) {
            (true, true) => limit_diff(what, name, a, b, out),
            // Хранилища не было или не стало: 0 — его отсутствие.
            _ if a == b => {}
            (_, true) => out.push(format!("+ {what} {name}: 0 -> {b}")),
            _ => out.push(format!("- {what} {name}: {a} -> 0")),
        }
    }
    if o.machine_stats != n.machine_stats {
        let sign = if n.machine_stats { '+' } else { '-' };
        out.push(format!(
            "{sign} machine_stats {name}: counters, journal and bans of the machine"
        ));
    }
    if o.noexec != n.noexec {
        let (sign, what) = if n.noexec { ('-', "cannot") } else { ('+', "can") };
        out.push(format!(
            "{sign} exec {name}: files it writes {what} run as code"
        ));
    }
    let renamed = o.profile.name != n.profile.name;
    if renamed {
        out.push(format!(
            "~ profile {name}: {} -> {}",
            o.profile.name, n.profile.name
        ));
    }
    // У сред со своим JIT это право даёт имя профиля; снятый ключ при новом
    // профиле ничего о новом не говорит.
    if jit(o) != jit(n) && (jit(n) || !renamed) {
        out.push(jit_line(n));
    }
    if o.profile.file_locks != n.profile.file_locks {
        let (sign, what) = if n.profile.file_locks { ('+', "can") } else { ('-', "cannot") };
        out.push(format!("{sign} file_locks {name}: it {what} lock files"));
    }
}

/// Программа с ключом `jit`: у других профилей его не бывает.
fn jit(p: &Process) -> bool {
    p.profile.name == "python" && p.profile.exec
}

fn jit_line(p: &Process) -> String {
    let (sign, what) = if jit(p) { ('+', "can") } else { ('-', "cannot") };
    format!("{sign} jit {}: it {what} make executable memory", p.name)
}

fn program_diff(o: &Program, n: &Program, out: &mut Vec<String>) {
    let name = &n.process.name;
    process_diff(&o.process, &n.process, out);
    unseen_program(o, n, out);
    for (what, a, b) in [
        ("tls", o.tls, n.tls),
        ("acme", o.acme, n.acme),
        ("control", o.control.is_some(), n.control.is_some()),
    ] {
        if a != b {
            let sign = match (b, what) {
                (true, _) => '+',
                // Без TLS запросы идут открыто: это не сужение.
                (false, "tls") => '~',
                (false, _) => '-',
            };
            out.push(format!("{sign} {what} {name}{}", if sign == '~' { ": turned off" } else { "" }));
        }
    }
    if o.control != n.control && o.control.is_some() && n.control.is_some() {
        out.push(format!("~ control {name}"));
    }
    if o.seal && !n.seal {
        out.push(format!("+ seal off {name}"));
    } else if !o.seal && n.seal {
        out.push(format!("- seal off {name}"));
    }
    for k in &n.seal_keep {
        if !o.seal_keep.contains(k) {
            out.push(format!("+ seal_keep {name}: {k} after start"));
        }
    }
    for k in &o.seal_keep {
        if !n.seal_keep.contains(k) {
            out.push(format!("- seal_keep {name}: {k}"));
        }
    }
    if o.notify != n.notify {
        let sign = if n.notify { '+' } else { '-' };
        out.push(format!("{sign} notify {name}: reads the whole log"));
    }
    if o.port != n.port {
        out.push(format!("~ port {name}: {:?} -> {:?}", o.port, n.port));
    }
    for p in &n.listen {
        if !o.listen.contains(p) {
            out.push(format!("+ listen {name}: {p}"));
        }
    }
    for p in &o.listen {
        if !n.listen.contains(p) {
            out.push(format!("- listen {name}: {p}"));
        }
    }
    if o.allow != n.allow {
        out.push(format!("~ allow {name}"));
    }
    let (ob, nb) = (o.process.budget, n.process.budget);
    budget_diff(name, ob, nb, out);
    cpu_diff(name, ob, nb, out);
    instances_diff(o, n, out);
}

/// Доля процессора: у программ и заданий.
fn cpu_diff(name: &str, ob: crate::Budget, nb: crate::Budget, out: &mut Vec<String>) {
    // cpu_percent 0 — по умолчанию ядра (все ядра без запаса): больше любого числа.
    if ob.cpu_percent != nb.cpu_percent {
        let more = |p: u32| if p == 0 { u32::MAX } else { p };
        let sign = if more(nb.cpu_percent) > more(ob.cpu_percent) {
            '+'
        } else {
            '-'
        };
        let show = |p: u32| {
            if p == 0 {
                String::from("default")
            } else {
                format!("{p}")
            }
        };
        out.push(format!(
            "{sign} cpu_percent {name}: {} -> {}",
            show(ob.cpu_percent),
            show(nb.cpu_percent)
        ));
    }
}

fn instances_diff(o: &Program, n: &Program, out: &mut Vec<String>) {
    let name = &n.process.name;
    if o.instances != n.instances {
        out.push(format!(
            "~ instances {name}: {} -> {}",
            o.instances, n.instances
        ));
    }
}
