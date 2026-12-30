//! Новый манифест без перезагрузки (подмена выпуска, `kernel/src/swap.rs`):
//! что из различий двух манифестов на ходу не применить.
//!
//! Программы, задания, домены, исходящие, окружение, секреты, пороги и
//! лимиты новое поколение берёт из своего манифеста. Остальное ядро читает
//! один раз при загрузке — тут нужен `reboot`.

use crate::{Job, Manifest, Process, Program, When};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

impl Manifest {
    /// Порты программ, которые входная точка держит снаружи: с доменами её
    /// порт один.
    pub fn public_ports(&self) -> Vec<u16> {
        if self.servers.is_empty() {
            self.programs.iter().filter_map(|p| p.port).collect()
        } else {
            Vec::new()
        }
    }

    /// Программы, которых подмена на `new` не касается: две версии рядом не
    /// живут (`replace = "stop-first"`), а менять нечего. Команда с файлами
    /// `/app` и файлы `config` меняются с выпуском. Задание `before` идёт
    /// перед запуском программы: новое или другое без её перезапуска не
    /// выполнилось бы.
    pub fn kept_programs(&self, new: &Manifest) -> Vec<String> {
        let in_app = |p: &Process| p.command.iter().chain(&p.env).any(|t| t.contains("/app"));
        let jobs_done = |o: usize, n: usize| {
            let mut wanted = new.jobs_before(n).peekable();
            (wanted.peek().is_none() || self.data_format == new.data_format)
                && wanted.all(|j| !in_app(&j.process) && self.jobs_before(o).any(|was| was.process == j.process))
        };
        new.programs
            .iter()
            .enumerate()
            .filter(|(_, n)| n.stop_first && n.port.is_none() && n.instances == 1)
            .filter(|(_, n)| n.config.is_empty() && !in_app(&n.process))
            .filter(|&(i, n)| self.programs.iter().position(|o| o == n).is_some_and(|o| jobs_done(o, i)))
            .map(|(_, n)| n.process.name.clone())
            .collect()
    }

    /// Задания `before` программы с номером `program`.
    fn jobs_before(&self, program: usize) -> impl Iterator<Item = &Job> {
        self.jobs.iter().filter(move |j| j.when == When::Before(program))
    }

    /// Программы `new`, которым мешает прежняя: то же имя или те же порты
    /// `listen`. Пусто — новые поднимаются рядом со старыми.
    pub fn replaced_in_place(&self, new: &Manifest) -> Vec<String> {
        let kept = self.kept_programs(new);
        let clash = |o: &Program, n: &Program| {
            let named = o.process.name == n.process.name && (o.stop_first || n.stop_first);
            named || n.listen.iter().any(|p| o.listen.contains(p))
        };
        new.programs
            .iter()
            .filter(|n| !n.tls && !kept.contains(&n.process.name))
            .filter(|n| self.programs.iter().any(|o| !o.tls && clash(o, n)))
            .map(|n| n.process.name.clone())
            .collect()
    }

    /// Почему `new` не применить на ходу поверх `self`; пусто — можно.
    pub fn live_obstacles(&self, new: &Manifest) -> Vec<String> {
        // Разбор без `..`: новый ключ манифеста не попадёт сюда незаметно.
        let Manifest {
            tls_port,
            ssh_port,
            cache_mib,
            audit,
            ntp,
            log_mib,
            access_log_mib,
            volume,
            tpm_required,
            encrypt,
            rules_reset,
            network,
            links,
            // Применяются переключением поколения.
            programs: _,
            jobs: _,
            servers: _,
            gateway: _,
            ssh_allow: _,
            http_allow: _,
            trusted_proxies: _,
            trace_sample: _,
            signals: _,
            acme_directory: _,
            // Сверяются отдельно: до запуска и в `release set`.
            data_format: _,
            release_epoch: _,
            release_target: _,
            wsos: _,
            // Только для сборки выпуска.
            precompress: _,
            // Только для первой загрузки.
            ssh_keys: _,
        } = self;
        let mut out = Vec::new();
        for (name, changed) in [
            ("tls_port", *tls_port != new.tls_port),
            ("ssh_port", *ssh_port != new.ssh_port),
            ("cache_mib", *cache_mib != new.cache_mib),
            ("audit", *audit != new.audit),
            ("ntp", *ntp != new.ntp),
            ("log_mib", *log_mib != new.log_mib),
            ("access_log_mib", *access_log_mib != new.access_log_mib),
            ("volume", *volume != new.volume),
            ("tpm", *tpm_required != new.tpm_required),
            ("encrypt", *encrypt != new.encrypt),
            ("rules_reset", *rules_reset != new.rules_reset),
            ("network settings", *network != new.network),
            ("private networks", *links != new.links),
        ] {
            if changed {
                out.push(format!("{name} changed"));
            }
        }
        if self.servers.is_empty() != new.servers.is_empty() {
            out.push(String::from("domains ([server.X]) turned on or off"));
        } else {
            let ports = new.public_ports();
            for port in self.public_ports() {
                if !ports.contains(&port) {
                    out.push(format!("port {port} is no longer served"));
                }
            }
        }
        // Терминатор TLS не перезапускается: его порт открыт снаружи.
        fn tls(m: &Manifest) -> Vec<&Program> {
            m.programs.iter().filter(|p| p.tls).collect()
        }
        // Без доменов он знает порт первой программы.
        fn upstream(m: &Manifest) -> Option<u16> {
            let used = m.servers.is_empty() && m.programs.iter().any(|p| p.tls);
            m.programs.iter().find_map(|p| p.port).filter(|_| used)
        }
        if tls(self) != tls(new) || upstream(self) != upstream(new) {
            out.push(String::from("the TLS terminator changed"));
        }
        if self.files_areas().is_empty() && !new.files_areas().is_empty() {
            out.push(String::from("files = true appeared"));
        }
        if self.db_areas().is_empty() && !new.db_areas().is_empty() {
            out.push(String::from("db = true appeared"));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "[program.web]\ncommand = [\"/bin/web\"]\nprofile = \"bun\"\nport = 3000\n";

    fn obstacles(old: &str, new: &str) -> Vec<String> {
        let parse = |t: &str| Manifest::parse(t).unwrap_or_else(|e| panic!("{}: {}", e.line, e.msg));
        parse(old).live_obstacles(&parse(new))
    }

    #[test]
    fn programs_apply_live() {
        for more in [
            "env = [\"A=1\"]\n",
            "outbound = [\"10.0.0.1:5432\"]\n",
            "memory_mib = 300\n",
            "instances = 3\n",
            "seal = true\n",
            "allow = [\"10.0.0.0/8\"]\n",
            "[program.api]\ncommand = [\"/bin/api\"]\nprofile = \"bun\"\nport = 4000\n",
            "[job.x]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\nschedule = \"0 3 * * *\"\n",
        ] {
            let new = format!("{BASE}{more}");
            assert_eq!(obstacles(BASE, &new), Vec::<String>::new(), "{more}");
        }
        let limits = format!("gateway_rate_per_ip = 50\nssh_allow = [\"10.0.0.0/8\"]\n{BASE}");
        assert_eq!(obstacles(BASE, &limits), Vec::<String>::new());
    }

    #[test]
    fn databases_are_replaced_in_place() {
        let db = "[program.db]\ncommand = [\"/bin/mariadbd\"]\nprofile = \"mariadb\"\nlisten = [\"3306\"]\n";
        let parse = |t: &str| Manifest::parse(t).unwrap_or_else(|e| panic!("{}: {}", e.line, e.msg));
        let old = parse(&format!("{BASE}{db}"));
        let same = parse(&format!("{BASE}env = [\"A=1\"]\n{db}"));
        assert!(old.programs[1].stop_first && !old.programs[0].stop_first);
        assert_eq!(old.kept_programs(&same), ["db"]);
        assert!(old.replaced_in_place(&same).is_empty());
        assert!(old.live_obstacles(&same).is_empty());
        let other = parse(&format!("{BASE}{db}memory_mib = 600\n"));
        assert!(old.kept_programs(&other).is_empty());
        assert_eq!(old.replaced_in_place(&other), ["db"]);
        // Задание before перед программой: новое, другое или из файлов выпуска
        // без её перезапуска не прошло бы.
        let job = "[job.convert]\ncommand = [\"/bin/convert\"]\nprofile = \"mariadb\"\nbefore = \"db\"\n";
        let with = parse(&format!("{BASE}{db}{job}"));
        assert_eq!(old.replaced_in_place(&with), ["db"]);
        assert_eq!(with.kept_programs(&with), ["db"]);
        assert_eq!(with.kept_programs(&old), ["db"], "the job is gone: nothing to run");
        let changed = parse(&format!("{BASE}{db}{}", job.replace("convert\"]", "convert\", \"2\"]")));
        assert_eq!(with.replaced_in_place(&changed), ["db"]);
        let script = parse(&format!("{BASE}{db}{}", job.replace("convert\"]", "convert\", \"/app/1.sql\"]")));
        assert_eq!(script.replaced_in_place(&script), ["db"]);
        let format = parse(&format!("volume = true\ndata_format = 2\n{BASE}{db}{job}"));
        assert_eq!(with.replaced_in_place(&format), ["db"]);
        // Задание другой программы её не касается.
        let web = parse(&format!("{BASE}{db}{}", job.replace("\"db\"", "\"web\"")));
        assert_eq!(old.kept_programs(&web), ["db"]);
        // Настройки из выпуска: их файл мог смениться.
        let conf = db.replace("mariadbd\"", "mariadbd\", \"--defaults-file=/app/my.cnf\"");
        let conf = parse(&format!("{BASE}{conf}"));
        assert_eq!(conf.replaced_in_place(&conf), ["db"]);
        // Тот же порт под другим именем; новая и снятая — рядом.
        let renamed = parse(&format!("{BASE}{}", db.replace("program.db", "program.sql")));
        assert_eq!(old.replaced_in_place(&renamed), ["sql"]);
        let alone = parse(BASE);
        assert!(alone.replaced_in_place(&old).is_empty());
        assert!(old.replaced_in_place(&alone).is_empty());
        for (more, ok) in [
            ("replace = \"stop-first\"\n", true),
            ("replace = \"overlap\"\n", true),
            ("replace = \"later\"\n", false),
            ("listen = [\"5000\"]\nreplace = \"overlap\"\n", false),
        ] {
            assert_eq!(Manifest::parse(&format!("{BASE}{more}")).is_ok(), ok, "{more}");
        }
    }

    #[test]
    fn boot_settings_need_a_reboot() {
        for (more, what) in [
            ("cache_mib = 8\n", "cache_mib"),
            ("volume = true\n", "volume"),
            ("audit = true\n", "audit"),
            ("rules_reset = \"2\"\n", "rules_reset"),
            ("log_mib = 4\nvolume = true\n", "log_mib"),
        ] {
            let got = obstacles(BASE, &format!("{more}{BASE}"));
            assert!(got.iter().any(|g| g.starts_with(what)), "{more}: {got:?}");
        }
        let moved = BASE.replace("3000", "3001");
        assert_eq!(obstacles(BASE, &moved), ["port 3000 is no longer served"]);
    }

    #[test]
    fn domains_change_live_but_do_not_appear() {
        let site = |name: &str| {
            format!(
                "{BASE}[server.a]\nserver_name = [\"{name}\"]\nproxy_pass = \"web\"\nssl_certificate = \"off\"\n"
            )
        };
        assert_eq!(obstacles(&site("a.test"), &site("b.test")), Vec::<String>::new());
        assert_eq!(obstacles(BASE, &site("a.test")).len(), 1);
        // С доменами порт программы наружу не открыт.
        assert_eq!(
            obstacles(&site("a.test"), &site("a.test").replace("3000", "3001")),
            Vec::<String>::new()
        );
    }
}
