//! Проверка разбора на произвольном входе (фаззер и тесты): разбор не
//! паникует, а принятый манифест соблюдает инварианты, на которые
//! полагается ядро.

use crate::{Manifest, When, profile};

pub fn run(data: &[u8]) {
    // Подпись выпуска приходит с консоли раньше манифеста: граница не паникует
    // и не вылезает за блок слота.
    if let Ok(Some(split)) = crate::release::split_signature(data) {
        assert!(split.stored <= crate::release::MAX_SIGNATURE);
        assert!(split.stored <= split.payload_at && split.payload_at <= data.len());
    }
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    // Подпись и строка ключа — тоже до манифеста: разбор и обратная запись.
    let _ = crate::release::SshSig::parse(text);
    for line in text.lines() {
        if let Ok(key) = crate::keys::Key::parse(line) {
            assert_eq!(crate::keys::Key::parse(&alloc::format!("{key}")), Ok(key));
        }
    }
    let Ok(m) = Manifest::parse(text) else { return };
    assert!(m.programs.len() <= crate::MAX_PROGRAMS && m.jobs.len() <= crate::MAX_JOBS);
    assert!(m.programs.iter().filter(|p| p.tls).count() <= 1);
    // Порты не пересекаются и не заняты ядром; каждый порт экземпляра
    // принадлежит ровно одной программе.
    let mut ports = alloc::vec::Vec::new();
    for (i, p) in m.programs.iter().enumerate() {
        assert!(p.instances >= 1 && p.instances <= crate::MAX_INSTANCES);
        assert!(p.instances == 1 || p.port.is_some());
        assert!(!(p.tls && p.port.is_some()));
        assert!(
            p.process
                .command
                .first()
                .is_some_and(|c| c.starts_with('/'))
        );
        for k in 0..p.instances {
            if let Some(port) = p.instance_port(k) {
                assert_eq!(m.instance_of(port), Some((i, k)));
                assert!(p.may_listen(port, m.tls_port));
                ports.push(port);
            }
        }
        ports.extend(&p.listen);
        if p.tls {
            ports.push(m.tls_port);
        }
        check_profile(&p.process.profile);
    }
    for j in &m.jobs {
        if let When::Before(i) = j.when {
            assert!(i < m.programs.len());
        }
        assert!(j.when != When::Schedule || j.schedule.is_some());
        if let Some(s) = &j.schedule {
            let next = s.next_after(0).expect("a schedule has a next time");
            assert!(next > 0 && next % 60 == 0);
            assert_eq!(s.next_after(next - 1), Some(next));
            assert!(s.next_after(next).is_some_and(|n| n > next));
        }
        check_profile(&j.process.profile);
    }
    let n = ports.len();
    ports.sort_unstable();
    ports.dedup();
    assert_eq!(ports.len(), n, "ports overlap");
    assert!(!ports.contains(&m.ssh_port) && !ports.contains(&8080));
    assert!(m.servers.is_empty() || !ports.contains(&80));
    // Домены: у каждого сервера есть действие, proxy_pass ведёт к программе
    // с портом, default_server — не больше одного; выбор не паникует.
    assert!(m.servers.len() <= crate::server::MAX_SERVERS);
    assert!(m.servers.iter().filter(|s| s.default).count() <= 1);
    let tls = m.programs.iter().any(|p| p.tls);
    let names = crate::server::Names::of(&m.servers);
    for s in &m.servers {
        assert!(s.directives.action.is_some());
        assert!(tls || s.certificate == crate::server::Certificate::Off);
        let actions = core::iter::once(&s.directives)
            .chain(s.locations.iter().map(|l| &l.directives))
            .filter_map(|d| d.action.as_ref());
        for a in actions {
            if let crate::server::Action::Proxy(i) = a {
                assert!(m.programs.get(*i).is_some_and(|p| p.port.is_some()));
            }
            // Файлы: каталог внутри /app, выбранный файл — внутри него.
            if let crate::server::Action::Files(f) = a {
                use crate::files::{Entry, Found, Last};
                assert!(f.root.starts_with("/app/") && !f.root.contains("/../"));
                if let Last::Program(i) = f.last {
                    assert!(m.programs.get(i).is_some_and(|p| p.port.is_some()));
                }
                for path in [&b"/"[..], b"/a", b"/admin/x", b"/\xff", b"/.env"] {
                    let found = f.resolve(path, |p| {
                        assert!(p.starts_with(&f.root));
                        if p.ends_with('l') {
                            Entry::File
                        } else {
                            Entry::Dir
                        }
                    });
                    if let Found::File { path, .. } = found {
                        assert!(path.starts_with(&f.root));
                    }
                }
            }
        }
        for path in [&b"/"[..], b"/a", b"/admin/x"] {
            let _ = s.route(path);
        }
        for n in &s.names {
            let host = alloc::format!("{n}").replace('*', "x");
            assert!(names.select(Some(&host)).is_some());
        }
    }
}

fn check_profile(p: &profile::Profile) {
    if p.is_unrestricted() {
        return;
    }
    for n in profile::NEVER {
        let nr = profile::number(n).expect("NEVER names are known");
        assert!(!p.contains(u64::from(nr)), "{n} in profile {}", p.name);
    }
}
