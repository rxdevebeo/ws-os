//! Правила доступа во время работы (поверх манифеста): белые списки портов
//! и исходящие правила программ меняет владелец с консоли SSH, без нового
//! образа. Логика изменений и их файла — `wsos_manifest::overlay` (тесты на
//! хосте); здесь — действующие списки ядра, файл на томе и команды консоли.
//!
//! - Файл — служебный файл тома `.wsos/rules` (`volume.rs`): переживает
//!   перезагрузку и новое развёртывание. Без тома изменения действуют до
//!   перезагрузки (консоль об этом говорит).
//! - Изменение исходящих действует сразу и для работающих программ: ядро
//!   смотрит правила по имени программы при каждом `connect`. Консоль
//!   исходящие только сужает: `add` — лишь правило манифеста действующего
//!   выпуска (вернуть удалённое); строки `add` с тома, которых в манифесте
//!   нет, при загрузке не применяются — строка в лог и запись `rules`.
//! - Каждое изменение — запись `rules` в защищённом журнале.
//! - Новая метка `rules_reset` в манифесте нового образа отбрасывает все
//!   изменения при загрузке (сброс без консоли).
//! - Команда, после которой SSH не пустил бы адрес самого сеанса,
//!   отклоняется.
//! - Изменение доступа к SSH (FAILURES С3: правило проверено только по
//!   адресу текущего сеанса, а у владельца динамический адрес) действует
//!   сразу, но на том пишется только после `rules confirm` — новым сеансом,
//!   то есть уже через новое правило. Без подтверждения за [`CONFIRM_MS`]
//!   (или после перезагрузки) правила возвращаются к тем, что были до
//!   первого неподтверждённого изменения SSH, вместе с изменениями,
//!   сделанными после него.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::IpAddr;
use wsos_manifest::commands::{Code, Refusal};
use wsos_manifest::overlay::{self, Change, Lists, Target};
use wsos_manifest::{Cidr, Rule};

/// Файл изменений на томе.
pub const FILE: &str = "rules";
/// Срок подтверждения изменения доступа к SSH, мс.
pub const CONFIRM_MS: u64 = 10 * 60_000;

/// Неподтверждённое изменение доступа к SSH: правила до него.
struct Pending {
    lists: Lists,
    changes: Vec<Change>,
    /// Номер (откат по сроку — только своего).
    id: u64,
    until_us: u64,
    /// Последний сеанс SSH, открытый до изменения: подтвердить может только
    /// следующий — он вошёл уже через новое правило.
    session: u64,
}

static PENDING_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

struct State {
    /// Списки манифеста (для `rules` и `rules reset`).
    base: Lists,
    /// Действующие списки.
    lists: Lists,
    /// Изменения по порядку (то, что в файле, если нет `pending`).
    changes: Vec<Change>,
    /// Изменения, которые к манифесту пробного выпуска не подошли: откат
    /// вернёт и их.
    parked: Vec<Change>,
    pending: Option<Pending>,
}

static STATE: IrqMutex<Option<State>> = IrqMutex::new("rules", None);

/// Списки поколений не в работе, у которых манифест другой (подмена на ходу):
/// новое запускается, прежнее дорабатывает.
static OTHERS: IrqMutex<Vec<(u32, Lists)>> = IrqMutex::new("rules of generations", Vec::new());

/// `f` от списков программы `name` поколения: своих или тех, что в работе.
/// Программа, которую подмена не трогала (`replace`), — по действующим.
fn with_lists<R>(name: &str, generation: u32, f: impl FnOnce(&Lists) -> Option<R>) -> Option<R> {
    {
        let others = OTHERS.lock();
        if let Some((_, l)) = others.iter().find(|(g, _)| *g == generation)
            && !crate::apps::kept(name, generation)
        {
            return f(l);
        }
    }
    let st = STATE.lock();
    f(&st.as_ref()?.lists)
}

impl State {
    /// Состояние для манифеста `m` с теми же изменениями консоли. `back` —
    /// возврат к манифесту, при котором они сделаны: тогда подходят и
    /// изменения SSH, иначе списки SSH и сервера ядра — из `m`, как после
    /// перезагрузки.
    fn moved(&self, m: &wsos_manifest::Manifest, back: bool) -> (State, Vec<(String, &'static str)>) {
        let base = Lists::from_manifest(m);
        let reset = m.rules_reset.as_deref();
        let from = if back { &base } else { &self.base };
        let changes = self.pending.as_ref().map_or(&self.changes, |p| &p.changes);
        let all: Vec<Change> = self.parked.iter().chain(changes).cloned().collect();
        let text = overlay::render(from.fingerprint(), reset, &all);
        let mut lists = base.clone();
        let (changes, skipped) = lists.replay(&text, reset);
        let parked = skipped
            .iter()
            .filter_map(|(line, _)| Change::parse(line).ok())
            .collect();
        let state = State {
            base,
            lists,
            changes,
            parked,
            pending: None,
        };
        (state, skipped)
    }
}

/// Ждёт ли подтверждения изменение доступа к SSH.
pub fn unconfirmed() -> bool {
    let st = STATE.lock();
    st.as_ref().is_some_and(|st| st.pending.is_some())
}

/// Поколение `generation` с манифестом `m` сейчас запустится: его процессы
/// живут по своим спискам, пока оно не в работе.
pub fn stage(generation: u32, m: &wsos_manifest::Manifest, back: bool) {
    let lists = {
        let st = STATE.lock();
        let Some(st) = st.as_ref() else { return };
        st.moved(m, back).0.lists
    };
    let mut others = OTHERS.lock();
    others.retain(|(g, _)| *g != generation);
    others.push((generation, lists));
}

/// Поколения `generation` больше нет (остановлено или не запустилось).
pub fn forget(generation: u32) {
    OTHERS.lock().retain(|(g, _)| *g != generation);
}

/// Поколение `generation` с манифестом `m` в работе; у прежнего `old` —
/// прежние списки, пока оно дорабатывает.
pub fn adopt(m: &wsos_manifest::Manifest, generation: u32, old: u32, back: bool) {
    let lists = {
        let mut st = STATE.lock();
        let Some(st) = st.as_mut() else { return };
        let (next, skipped) = st.moved(m, back);
        for (line, why) in &skipped {
            log!("rules", "not in effect with the new manifest: \"{line}\": {why}");
        }
        let lists = next.lists.clone();
        let before = core::mem::replace(st, next);
        let mut others = OTHERS.lock();
        others.retain(|(g, _)| *g != generation && *g != old);
        others.push((old, before.lists));
        lists
    };
    crate::net::tcp::set_trusted_proxies(m.trusted_proxies.clone());
    apply(&lists);
}

/// Выпуск подтверждён: возврата к прежнему манифесту нет.
pub fn settled() {
    if let Some(st) = STATE.lock().as_mut() {
        st.parked.clear();
    }
}

/// Списки манифеста и изменения с тома; применяет их. Зовётся до запуска
/// программ и ещё раз — когда открылся ключ хранилища: сделанное с консоли без
/// него остаётся поверх изменений с тома. `true` — такое есть, и на том его
/// надо записать.
pub fn init(m: &wsos_manifest::Manifest) -> bool {
    crate::keys::record_boot();
    crate::net::tcp::set_trusted_proxies(m.trusted_proxies.clone());
    let base = Lists::from_manifest(m);
    let mut lists = base.clone();
    let mut changes = Vec::new();
    if let Some(text) = crate::volume::kernel_file(FILE) {
        let text = String::from_utf8_lossy(&text);
        let (applied, skipped) = lists.replay(&text, m.rules_reset.as_deref());
        if !skipped.is_empty() && applied.is_empty() && m.rules_reset.is_some() {
            crate::audit::record(
                "rules",
                "changes dropped: rules_reset of the manifest is new",
            );
        }
        for (line, why) in &skipped {
            log!("rules", "skipped \"{line}\": {why}");
            // Расширение исходящих с консоли (до решения о сужении или
            // украденным ключом) — не применяется, и это видно в журнале.
            if *why == overlay::NOT_IN_MANIFEST {
                crate::audit::record(
                    "rules",
                    &alloc::format!("not applied: {line}: not in the manifest"),
                );
            }
        }
        log!(
            "rules",
            "{} changes over the manifest from the volume, {} skipped",
            applied.len(),
            skipped.len()
        );
        changes = applied;
    }
    // Подтверждённое, а за ним — всё, вместе с ждущим подтверждения.
    let (before, waiting) = STATE.lock().as_ref().map_or_else(Default::default, |st| match &st.pending {
        Some(p) => (
            p.changes.clone(),
            Some((st.changes.clone(), p.id, p.until_us, p.session)),
        ),
        None => (st.changes.clone(), None),
    });
    let carried = lists.carry(&base, &mut changes, &before);
    // Изменение доступа к SSH ждёт и дальше: срок и сеанс прежние, а откат
    // вернёт и то, что пришло с тома (аудит 25 декабря 2026, CON-6).
    let mut pending = None;
    if let Some((all, id, until_us, session)) = waiting {
        let confirmed = (lists.clone(), changes.clone());
        // Подтверждённое из `all` уже применено; после уплотнения его там не
        // отделить, и список идёт целиком.
        let rest = all.strip_prefix(before.as_slice()).unwrap_or(&all);
        lists.carry(&base, &mut changes, rest);
        if lists.ssh != confirmed.0.ssh {
            pending = Some(Pending {
                lists: confirmed.0,
                changes: confirmed.1,
                id,
                until_us,
                session,
            });
        }
    }
    apply(&lists);
    // Мест на 8080 немного, и при живых программах он нужен только владельцу:
    // здоровье отвечает и входная точка. Без программ это порт сайта.
    if lists.http.is_empty()
        && crate::config::BUILTIN_HTTP
        && !crate::config::TEST_ROUTES
        && m.programs.iter().any(|p| p.port.is_some())
    {
        log!(
            "rules",
            "WARNING: port {} is open to everyone and a few addresses can take all its connections: set http_allow; monitor /.wsos/healthz on the port of a program",
            crate::config::HTTP_PORT
        );
    }
    *STATE.lock() = Some(State {
        base,
        lists,
        changes,
        parked: Vec::new(),
        pending,
    });
    carried
}

/// Действующие белые списки — фильтру кадров.
fn apply(l: &Lists) {
    use crate::net::filter::set_allow;
    set_allow(crate::config::ssh_port(), l.ssh.clone());
    set_allow(crate::config::HTTP_PORT, l.http.clone());
    let Some(m) = crate::apps::get() else { return };
    for p in &m.programs {
        let Some(list) = l.allow(&Target::Program(p.process.name.clone())) else {
            continue;
        };
        if let Some(port) = p.port {
            set_allow(port, list.clone());
        } else if p.tls {
            set_allow(m.tls_port, list.clone());
        }
    }
}

/// Разрешает ли исходящее правило программы или задания; `None` — такого
/// имени в манифесте нет (решают правила процесса).
pub fn outbound_allows(
    p: &crate::apps::Policy,
    ip: IpAddr,
    port: u16,
    dns: &[IpAddr],
) -> Option<bool> {
    with_outbound(&p.name, p.generation, |rules| {
        rules
            .iter()
            .any(|r| crate::net::links::allows(r, ip, port, dns, &crate::net::names::resolves))
    })
}

/// `f` от действующих исходящих правил программы или задания `name`
/// поколения `generation`; `None` — такого имени в его манифесте нет.
pub fn with_outbound<R>(name: &str, generation: u32, f: impl FnOnce(&[Rule]) -> R) -> Option<R> {
    with_lists(name, generation, |l| Some(f(l.outbound(name)?)))
}

/// Нельзя ли программе или заданию запускать файлы, в которые она пишет
/// (`noexec` манифеста или консоли).
pub fn noexec(p: &crate::apps::Policy) -> bool {
    with_lists(&p.name, p.generation, |l| Some(l.noexec.contains(&p.name))).unwrap_or(false)
}

/// Первое действующее исходящее правило программы или задания `name`,
/// которое подходит (`netdiag`).
pub fn outbound_rule(name: &str, fits: impl Fn(&Rule) -> bool) -> Option<String> {
    let st = STATE.lock();
    let rules = st.as_ref()?.lists.outbound(name)?;
    rules
        .iter()
        .find(|r| fits(r))
        .map(|r| alloc::format!("{r}"))
}

/// Есть ли имя `host` в действующих правилах `outbound` какой-нибудь
/// программы (списки с консоли и поколений, которые запускаются).
pub fn names_host(host: &str) -> bool {
    let named = |l: &Lists| {
        l.outbound
            .iter()
            .flat_map(|(_, l)| l.iter())
            .any(|r| matches!(r.base(), Rule::Name { host: h, .. } if h.eq_ignore_ascii_case(host)))
    };
    OTHERS.lock().iter().any(|(_, l)| named(l))
        || STATE.lock().as_ref().is_some_and(|st| named(&st.lists))
}

/// Текст команды `rules`: действующие списки, отличия от манифеста, файл.
pub fn text() -> String {
    let mut t = String::new();
    let st = STATE.lock();
    let Some(st) = st.as_ref() else {
        return String::from("no manifest: no rules\n");
    };
    let nets = |l: &Vec<Cidr>| {
        if l.is_empty() {
            String::from("open to everyone")
        } else {
            l.iter()
                .map(|n| alloc::format!("{n}"))
                .collect::<Vec<_>>()
                .join(" ")
        }
    };
    let _ = writeln!(t, "allow ssh      {}", nets(&st.lists.ssh));
    let _ = writeln!(t, "allow http     {}", nets(&st.lists.http));
    for (name, l) in &st.lists.programs {
        let _ = writeln!(t, "allow {name:<8} {}", nets(l));
    }
    for (name, l) in &st.lists.outbound {
        let rules: Vec<String> = l.iter().map(|r| alloc::format!("{r}")).collect();
        let _ = writeln!(
            t,
            "outbound {name:<5} {}",
            if rules.is_empty() {
                String::from("none")
            } else {
                rules.join(" ")
            }
        );
    }
    if !st.lists.noexec.is_empty() {
        let _ = writeln!(t, "noexec         {}", st.lists.noexec.join(" "));
    }
    if st.changes.is_empty() {
        let _ = writeln!(t, "no changes over the manifest");
    } else {
        let _ = writeln!(t, "changes over the manifest ({}):", st.changes.len());
        for c in &st.changes {
            let _ = writeln!(t, "  {c}");
        }
    }
    if let Some(p) = &st.pending {
        let left = p.until_us.saturating_sub(crate::time::uptime_us()) / 1_000_000;
        let _ = writeln!(
            t,
            "SSH access change not confirmed: rules confirm within {left} s (from a new session), otherwise the rules return to: allow ssh {}",
            nets(&p.lists.ssh)
        );
    }
    if !crate::volume::mounted() {
        let _ = writeln!(t, "no data volume: changes last until reboot");
    }
    t
}

/// `rules --json`.
pub fn json() -> String {
    let mut j = wsos_manifest::json::Json::answer();
    let st = STATE.lock();
    let Some(st) = st.as_ref() else {
        j.key("manifest").bool(false);
        return j.end();
    };
    let nets = |l: &Vec<Cidr>| -> Vec<String> { l.iter().map(|n| alloc::format!("{n}")).collect() };
    j.key("manifest").bool(true);
    // Пустой список — открыто всем.
    j.key("allow").obj(|j| {
        j.key("ssh").strs(nets(&st.lists.ssh));
        j.key("http").strs(nets(&st.lists.http));
    });
    j.key("programs").arr(|j| {
        for (name, l) in &st.lists.programs {
            j.obj(|j| {
                j.key("name").str(name).key("allow").strs(nets(l));
            });
        }
    });
    // Пустой список — наружу нельзя никуда.
    j.key("outbound").arr(|j| {
        for (name, l) in &st.lists.outbound {
            let rules = l.iter().map(|r| alloc::format!("{r}"));
            j.obj(|j| {
                j.key("name").str(name).key("rules").strs(rules);
            });
        }
    });
    j.key("noexec").strs(&st.lists.noexec);
    j.key("changes")
        .strs(st.changes.iter().map(|c| alloc::format!("{c}")));
    j.key("confirm_within_s");
    match &st.pending {
        Some(p) => {
            j.num(p.until_us.saturating_sub(crate::time::uptime_us()) / 1_000_000);
        }
        None => {
            j.null();
        }
    }
    j.key("kept").bool(crate::volume::mounted());
    j.end()
}

/// Команда консоли `rules confirm`: изменение доступа к SSH остаётся и
/// пишется на том.
async fn confirm(session: u64) -> Result<String, String> {
    {
        let mut st = STATE.lock();
        let st = st.as_mut().ok_or("no manifest: no rules")?;
        let Some(p) = &st.pending else {
            return Err(String::from("no SSH access change awaits confirmation"));
        };
        if session <= p.session {
            return Err(String::from(
                "refused: this session was open before the change and proves nothing: run rules confirm from a new connection",
            ));
        }
        st.pending = None;
    }
    crate::audit::record("rules", "SSH access change confirmed");
    log!("rules", "SSH access change confirmed");
    let mut out = String::from("SSH access change confirmed\n");
    out.push_str(&save().await);
    Ok(out)
}

/// Файл изменений на момент записи: команда, пришедшая следом, не будет
/// затёрта этой. Пока ждёт подтверждение SSH — правила до него.
pub fn file() -> Vec<u8> {
    let reset = crate::apps::get().and_then(|m| m.rules_reset.as_deref());
    let st = STATE.lock();
    let Some(st) = st.as_ref() else {
        return Vec::new();
    };
    let changes = st.pending.as_ref().map_or(&st.changes, |p| &p.changes);
    overlay::render(st.base.fingerprint(), reset, changes).into_bytes()
}

/// Действующие списки и кратчайший путь к ним от манифеста `m`
/// (`state export`).
pub fn current(m: &wsos_manifest::Manifest) -> Result<(Lists, Vec<Change>), Refusal> {
    let st = STATE.lock();
    let st = st.as_ref().ok_or("no manifest: no rules")?;
    same_manifest(st, m)?;
    let changes = overlay::compact(&st.base, &st.lists).unwrap_or_else(|| st.changes.clone());
    Ok((st.lists.clone(), changes))
}

/// Между чтением манифеста и правилами его мог сменить выпуск на ходу.
fn same_manifest(st: &State, m: &wsos_manifest::Manifest) -> Result<(), Refusal> {
    if st.base == Lists::from_manifest(m) {
        Ok(())
    } else {
        Err(Code::Busy.with("a release is being switched: try again"))
    }
}

/// Записать изменения на том; строка — что вышло.
async fn save() -> String {
    if !crate::volume::mounted() {
        return String::from("in effect until reboot: no data volume\n");
    }
    match crate::volume::write_kernel_file(FILE, file).await {
        Ok(()) => String::from("saved on the data volume\n"),
        Err(e) => alloc::format!(
            "in effect, but not saved on the volume (error {e}): lasts until reboot\n"
        ),
    }
}

/// Откат неподтверждённого изменения SSH `id` по сроку.
async fn revert_later(id: u64) {
    crate::timer::sleep_ms(CONFIRM_MS).await;
    let lists = {
        let mut st = STATE.lock();
        let Some(st) = st.as_mut() else { return };
        if st.pending.as_ref().is_none_or(|p| p.id != id) {
            return;
        }
        let p = st.pending.take().unwrap_or_else(|| unreachable!());
        st.lists = p.lists;
        st.changes = p.changes;
        st.lists.clone()
    };
    apply(&lists);
    log!(
        "rules",
        "WARNING: SSH access change not confirmed in {} s: rules returned to what they were before it",
        CONFIRM_MS / 1000
    );
    crate::audit::record("rules", "SSH access change not confirmed: reverted");
}

/// Команда консоли `allow …`, `outbound …`, `noexec …` или `rules reset`; `peer` —
/// адрес сеанса SSH, `session` — его номер. Возвращает текст ответа или
/// ошибку.
pub async fn command(line: &str, peer: Option<IpAddr>, session: u64) -> Result<String, String> {
    if line.trim() == "rules confirm" {
        return confirm(session).await;
    }
    let (lists, changes, summary) = {
        let st = STATE.lock();
        let st = st.as_ref().ok_or("no manifest: no rules")?;
        if line.trim() == "rules reset" {
            (
                st.base.clone(),
                Vec::new(),
                String::from("rules reset to the manifest"),
            )
        } else {
            let c = Change::parse(line).map_err(String::from)?;
            // Повтор добавления — не ошибка: скрипт может прийти дважды.
            let adds = !matches!(
                c,
                Change::Allow { add: false, .. } | Change::Outbound { add: false, .. }
            );
            if adds && st.lists.holds(&c) {
                return Ok(alloc::format!("{c}\nalready so: nothing to change\n"));
            }
            let mut lists = st.lists.clone();
            lists.apply(&c).map_err(String::from)?;
            let mut changes = st.changes.clone();
            changes.push(c.clone());
            // Журнал полон (FAILURES В7): кратчайший путь от манифеста;
            // история — в защищённом журнале.
            if changes.len() > overlay::MAX_CHANGES {
                changes = overlay::compact(&st.base, &lists)
                    .ok_or("too many changes and they do not compact: rules reset, then put them into the manifest")?;
                log!(
                    "rules",
                    "changes compacted to {} over the manifest",
                    changes.len()
                );
            }
            (lists, changes, alloc::format!("{c}"))
        }
    };
    let waiting = install(None, lists, changes, peer).map_err(|e| e.text)?;
    crate::audit::record("rules", &summary);
    log!("rules", "{summary}");
    let mut out = alloc::format!("{summary}\n");
    if waiting {
        let _ = writeln!(
            out,
            "SSH access changed: in effect now; check it from a new session and run rules confirm within {} s — otherwise (or after a reboot) the rules return to what they were before the SSH change",
            CONFIRM_MS / 1000
        );
    } else {
        out.push_str(&save().await);
    }
    Ok(out)
}

/// Правила `lists` из файла состояния, разобранного над манифестом `m`
/// (`state apply`); на том и в журнал их пишет вызывающий. `true` — ждут
/// `rules confirm`.
pub fn put(
    m: &wsos_manifest::Manifest,
    lists: Lists,
    changes: Vec<Change>,
    peer: Option<IpAddr>,
) -> Result<bool, Refusal> {
    install(Some(m), lists, changes, peer)
}

/// Вводит списки в действие. `true` — изменение доступа к SSH ждёт
/// подтверждения.
fn install(
    m: Option<&wsos_manifest::Manifest>,
    lists: Lists,
    changes: Vec<Change>,
    peer: Option<IpAddr>,
) -> Result<bool, Refusal> {
    // Не закрыть себе SSH.
    if let Some(ip) = peer
        && !lists.admits(&Target::Ssh, ip)
    {
        return Err(Code::Failed.with(alloc::format!(
            "refused: SSH would not admit this session's address {ip}"
        )));
    }
    // Доступ к SSH изменился относительно подтверждённого — ждать
    // подтверждения; вернулся к нему — ждать нечего.
    let (waiting, started) = {
        let mut st = STATE.lock();
        let st = st.as_mut().ok_or("no manifest: no rules")?;
        if let Some(m) = m {
            same_manifest(st, m)?;
        }
        let mut started = None;
        let changed = lists.ssh != st.lists.ssh;
        match &mut st.pending {
            None if changed => {
                let id = PENDING_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
                st.pending = Some(Pending {
                    lists: st.lists.clone(),
                    changes: st.changes.clone(),
                    id,
                    until_us: crate::time::uptime_us() + CONFIRM_MS * 1000,
                    session: crate::ssh::sessions(),
                });
                started = Some(id);
            }
            Some(p) if p.lists.ssh == lists.ssh => st.pending = None,
            // Проверено было прежнее правило, а не это.
            Some(p) if changed => p.session = crate::ssh::sessions(),
            _ => {}
        }
        st.lists = lists.clone();
        st.changes = changes;
        (st.pending.is_some(), started)
    };
    if let Some(id) = started {
        crate::executor::spawn(revert_later(id));
    }
    apply(&lists);
    Ok(waiting)
}
