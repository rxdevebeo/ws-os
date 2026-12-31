use super::*;

fn post(ui: &Ui, path: &str, body: &str) -> Answer {
    let session = ui.state().session.clone().unwrap_or_default();
    let r = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost:1\r\nOrigin: http://localhost:1\r\nX-Wsos-Session: {session}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    ui.api(&Request::read(r.as_bytes()).unwrap())
}

fn get(ui: &Ui, path: &str) -> Answer {
    let session = ui.state().session.clone().unwrap_or_default();
    let r = format!("GET {path} HTTP/1.1\r\nHost: localhost:1\r\nX-Wsos-Session: {session}\r\n\r\n");
    ui.api(&Request::read(r.as_bytes()).unwrap())
}

fn json(a: Answer) -> Value {
    Value::parse(&a.unwrap()).unwrap()
}

/// Проект в своём каталоге с открытым сеансом.
fn ui(name: &str) -> Ui {
    let dir = std::env::temp_dir().join(format!("wsos-ui-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let state = State { link: "first".into(), printed: Instant::now(), session: None, tasks: [const { None }; SLOTS] };
    // Список серверов — свой, не настоящий.
    let panel = panel::Panel::new(Some(dir.join("config/servers")));
    let ui = Ui { dir, program: "wsos".into(), name: "wsos".into(), port: 1, panel, state: Mutex::new(state) };
    post(&ui, "/api/login", "{\"token\":\"first\"}").unwrap();
    ui
}

fn quote(s: &str) -> String {
    let mut j = Json::default();
    j.str(s);
    j.end().trim_end().trim_end_matches('}').to_string()
}

#[test]
fn an_old_link_opens_nothing_and_a_new_one_is_printed() {
    let ui = ui("old-link");
    let session = ui.state().session.clone();
    let old = ui.state().link.clone();
    let login = |token: &str| post(&ui, "/api/login", &format!("{{\"token\":\"{token}\"}}"));
    let Some(before) = Instant::now().checked_sub(LINK_TTL) else { return };
    ui.state().printed = before;
    // Чужой токен ссылку не меняет.
    assert_eq!(login("other").unwrap_err().0, 401);
    assert_eq!(ui.state().link, old);
    assert!(login(&old).unwrap_err().1.contains("expired"));
    // Открытая страница работает дальше.
    assert_eq!(ui.state().session, session);
    let next = ui.state().link.clone();
    assert_ne!(next, old);
    login(&next).unwrap();
    assert_ne!(ui.state().session, session);
}

#[test]
fn a_link_works_once_and_closes_the_session_before() {
    let ui = ui("login");
    let first = ui.state().session.clone();
    assert_eq!(post(&ui, "/api/login", "{\"token\":\"first\"}").unwrap_err().0, 401);
    assert_eq!(post(&ui, "/api/login", "{}").unwrap_err().0, 401);
    assert_eq!(ui.state().session, first);
    let next = ui.state().link.clone();
    assert_eq!(next.len(), 32);
    post(&ui, "/api/login", &format!("{{\"token\":\"{next}\"}}")).unwrap();
    assert_ne!(ui.state().session, first);
    ui.state().session = None;
    for path in ["/api/schema", "/api/project", "/api/state", "/api/servers"] {
        assert_eq!(get(&ui, path).unwrap_err().0, 401, "{path}");
    }
    for path in [
        "/api/view", "/api/save", "/api/init", "/api/run", "/api/stop", "/api/command", "/api/servers/change",
        "/api/servers/ask", "/api/servers/history", "/api/servers/live",
    ] {
        assert_eq!(post(&ui, path, "{}").unwrap_err().0, 401, "{path}");
    }
    fs::remove_dir_all(&ui.dir).unwrap();
}

#[test]
fn a_project_from_the_wizard_to_an_edit() {
    let ui = ui("project");
    let p = json(get(&ui, "/api/project"));
    assert_eq!(p.get("revision"), &Value::Null);
    let Value::Arr(scenarios) = p.get("scenarios") else { panic!() };
    assert_eq!(scenarios.len(), 7);
    let e = post(&ui, "/api/init", "{\"scenario\":\"static\",\"memory\":\"64\"}").unwrap_err();
    assert!(e.1.contains("--memory"), "{}", e.1);
    post(&ui, "/api/init", "{\"scenario\":\"bun\",\"domain\":\"\",\"database\":\"sqlite\"}").unwrap();
    let p = json(get(&ui, "/api/project"));
    assert_eq!(p.get("error"), &Value::Null);
    let (text, mark) = (p.get("text").str().unwrap(), p.get("revision").str().unwrap());

    let change = "{\"op\":\"set\",\"section\":\"program.app\",\"key\":\"outbound\",\"value\":[\"1.1.1.1:443\"]}";
    let v = json(post(&ui, "/api/edit", &format!("{{\"text\":{},\"change\":{change}}}", quote(text))));
    let new = v.get("text").str().unwrap();
    assert!(new.contains("\noutbound = [\"1.1.1.1:443\"]"));
    let Value::Arr(changes) = v.get("changes") else { panic!() };
    assert!(changes.iter().any(|c| c.str().unwrap().starts_with("+ outbound")), "{changes:?}");
    // Правка черновика файл не меняет.
    assert_eq!(fs::read_to_string(ui.manifest()).unwrap(), text);

    let save = |text: &str, mark: &str| post(&ui, "/api/save", &format!("{{\"text\":{},\"revision\":\"{mark}\"}}", quote(text)));
    assert_eq!(save("[program.x]\n", mark).unwrap_err().0, 400);
    let saved = json(save(new, mark));
    assert_eq!(fs::read_to_string(ui.manifest()).unwrap(), new);
    // Файл уже другой: чужая правка не теряется.
    assert_eq!(save(text, mark).unwrap_err().0, 409);
    assert_eq!(saved.get("revision"), json(get(&ui, "/api/state")).get("revision"));

    // Концы строк Windows остаются.
    fs::write(ui.manifest(), text.replace('\n', "\r\n")).unwrap();
    let p = json(get(&ui, "/api/project"));
    assert_eq!(p.get("text").str(), Some(text));
    save(new, p.get("revision").str().unwrap()).unwrap();
    assert_eq!(fs::read_to_string(ui.manifest()).unwrap(), new.replace('\n', "\r\n"));
    let names: Vec<_> = fs::read_dir(&ui.dir).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert!(!names.iter().any(|n| n == ".wsos.toml.new"), "{names:?}");
    fs::remove_dir_all(&ui.dir).unwrap();
}

#[test]
fn errors_name_their_line() {
    let ui = ui("errors");
    let v = json(post(&ui, "/api/view", "{\"text\":\"volume = true\\n[program.a]\\nport = 0\\n\"}"));
    assert_eq!(v.get("error").get("line"), &Value::Num("2".into()));
    assert_ne!(v.get("sections"), &Value::Null);
    let v = json(post(&ui, "/api/view", "{\"text\":\"volume = \\n\"}"));
    assert_eq!(v.get("sections"), &Value::Null);
    assert_eq!(v.get("error").get("line"), &Value::Num("1".into()));
    fs::remove_dir_all(&ui.dir).unwrap();
}

#[test]
fn only_listed_commands_run() {
    let of = |body: &str| plan(&Value::parse(body).unwrap());
    let words = |body: &str| of(body).unwrap().args.join(" ");
    assert_eq!(words("{\"what\":\"dev\",\"host\":\"x\"}"), "dev --manifest wsos.toml");
    assert_eq!(
        words("{\"what\":\"deploy\",\"host\":\"a@b\",\"live\":true,\"check\":\"https://b/\",\"key\":\"C:\\\\k y\"}"),
        "deploy a@b --manifest wsos.toml --app . --live --check https://b/ --key C:\\k y --same-rights"
    );
    // Сборка Next.js — другой каталог выпуска.
    let next = |body: &str| with_app(of(body).unwrap(), ".next/standalone").args.join(" ");
    assert_eq!(next("{\"what\":\"dev\"}"), "dev --manifest wsos.toml --app .next/standalone");
    assert!(next("{\"what\":\"deploy\",\"host\":\"b\"}").contains("--app .next/standalone --same-rights"));
    assert_eq!(next("{\"what\":\"status\",\"host\":\"b\"}"), "status b");
    // Без согласия новые права не подписываются.
    assert!(!words("{\"what\":\"deploy\",\"host\":\"b\",\"accept_rights\":true}").contains("--same-rights"));
    for bad in [
        "{}",
        "{\"what\":\"sign\"}",
        "{\"what\":\"deploy\"}",
        "{\"what\":\"status\",\"host\":\"--json\"}",
        "{\"what\":\"status\",\"host\":\"-oProxyCommand=x\"}",
        "{\"what\":\"status\",\"host\":\"a b\"}",
        "{\"what\":\"deploy\",\"host\":\"a\",\"check\":\"file:///etc/passwd\"}",
        "{\"what\":\"deploy\",\"host\":\"a\",\"check\":\"https://a/ --untested\"}",
    ] {
        assert!(of(bad).is_err(), "{bad}");
    }
    assert_eq!((shell("a@b"), shell("C:\\My dir")), ("a@b".into(), "\"C:\\My dir\"".into()));
}

#[test]
fn a_command_runs_and_stops() {
    let start = |args: &[&str]| {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let program = Path::new(if cfg!(windows) { "ping" } else { "sh" });
        Task::start(0, "x", program, &args, &std::env::temp_dir()).unwrap()
    };
    let wait = |t: &Task| {
        for _ in 0..100 {
            if !t.running() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("still running");
    };
    let long: &[&str] = if cfg!(windows) { &["-n", "60", "127.0.0.1"] } else { &["-c", "echo here; sleep 60 & wait"] };
    let t = start(long);
    while t.since(0).2.is_empty() {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(t.running());
    t.stop();
    wait(&t);
    assert_eq!(t.since(0).0, Some(-1));
    let (_, from, log) = t.since(0);
    let end = from + log.len() as u64;
    assert_eq!(t.since(end + 100), (t.since(0).0, end, String::new()));
    let none = Task::start(0, "x", Path::new("/no/such/file"), &[], &std::env::temp_dir());
    assert!(none.is_err());
}

#[test]
fn rights_are_said_in_plain_words() {
    let m = Manifest::parse(
        "[program.app]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nport = 3000\n\
         outbound = [\"dns\", \"api.example.com:443\", \"127.0.0.1:3306\", \"*:25\"]\nsecrets = [\"key\"]\n\
         [program.quiet]\ncommand = [\"/app/q\"]\nprofile = \"go\"\n",
    )
    .unwrap();
    let all = words::rights(&m);
    let of = |who: &str| all.iter().find(|(w, _)| w == who).unwrap().1.join("\n");
    let app = of("program app");
    for part in [
        "Answers visitors on port 3000",
        "ask DNS for the names",
        "connect to api.example.com:443",
        "connect to port 3306 of this machine",
        "connect to any address on port 25",
        "Reads the secrets key",
        "lost on a reboot",
    ] {
        assert!(app.contains(part), "{part}: {app}");
    }
    assert!(of("program quiet").contains("Cannot connect anywhere"));
    assert!(of("machine").contains("open to every address"));
}

/// Опасное и общее человек должен увидеть до выкатки.
#[test]
fn dangerous_and_shared_rights_are_said_too() {
    let text = "volume = true\nssh_allow = [\"192.0.2.0/24\"]\n\
        [program.app]\ncommand = [\"/app/a\"]\nprofile = \"native\"\nport = 3000\nfiles = true\n\
        outbound = [\"dns:*\", \"203.0.113.5:*\"]\nmachine_stats = true\nlisten = [\"7000\"]\n\
        [program.open]\ncommand = [\"/app/b\"]\nprofile = \"unrestricted\"\ndata = \"app\"\n\
        [program.ctl]\ncommand = [\"/app/c\"]\nprofile = \"native\"\ncontrol = \"shadow\"\n\
        [job.reader]\ncommand = [\"/app/r\"]\nprofile = \"native\"\ndata = \"app\"\ndata_read_only = true\nconsole = true\n";
    let m = Manifest::parse(text).unwrap_or_else(|e| panic!("line {}: {}", e.line, e.msg));
    let all = words::rights(&m);
    let says = |who: &str, parts: &[&str]| {
        let said = all.iter().find(|(w, _)| w == who).unwrap_or_else(|| panic!("no {who}")).1.join("\n");
        for part in parts {
            assert!(said.contains(part), "{part}: {said}");
        }
    };
    says("machine", &["is open only to 192.0.2.0/24"]);
    says(
        "program app",
        &[
            "send any DNS query, so data can leave",
            "connect to 203.0.113.5, any port",
            "Has files on the separate disk in /files",
            "Sees the statistics of the whole machine",
            "Listens on 7000 for programs of this machine only",
            "kept after a restart",
        ],
    );
    says("program open", &["WARNING: no protection at all", "Shares the files in /data with app, kept after a restart"]);
    says("program ctl", &["WARNING: controls the limits of the machine"]);
    says("job reader", &["Reads the files of app in /data, cannot change them"]);
}

#[test]
fn every_kind_of_edit_reaches_the_draft() {
    let ui = ui("edits");
    let edit = |text: &str, change: &str| post(&ui, "/api/edit", &format!("{{\"text\":{},\"change\":{change}}}", quote(text)));
    let new = |a: Answer| json(a).get("text").str().unwrap().to_string();
    let set = |text: &str, key: &str, value: &str| {
        edit(text, &format!("{{\"op\":\"set\",\"section\":\"program.app\",\"key\":\"{key}\",\"value\":{value}}}"))
    };
    let draft = "[program.app]\ncommand = [\"/app/a\"]\nprofile = \"go\"\n";
    let text = new(set(draft, "port", "3000"));
    let text = new(set(&text, "noexec", "true"));
    let text = new(set(&text, "profile", "\"native\""));
    for line in ["port = 3000\n", "noexec = true\n", "profile = \"native\"\n"] {
        assert!(text.contains(line), "{line}: {text}");
    }
    for value in ["1.5", "[1]", "{}", "null"] {
        assert_eq!(set(&text, "port", value).unwrap_err().0, 400, "{value}");
    }
    let text = new(edit(&text, "{\"op\":\"unset\",\"section\":\"program.app\",\"key\":\"port\"}"));
    assert!(!text.contains("port"), "{text}");
    let text = new(edit(&text, "{\"op\":\"add\",\"kind\":\"job\",\"name\":\"nightly\"}"));
    assert!(text.contains("[job.nightly]"), "{text}");
    let text = new(edit(&text, "{\"op\":\"remove\",\"section\":\"job.nightly\"}"));
    assert!(!text.contains("nightly"), "{text}");
    assert_eq!(edit(&text, "{\"op\":\"rename\"}").unwrap_err().0, 400);

    // Команда для терминала — та же, что запустит страница.
    let said = json(post(&ui, "/api/command", "{\"what\":\"rights\",\"host\":\"wsos@b\"}"));
    let command = said.get("command").str().unwrap();
    assert!(command.starts_with("cd ") && command.ends_with("\nwsos rights wsos@b --manifest wsos.toml"), "{command}");
    assert_eq!(post(&ui, "/api/command", "{\"what\":\"reboot\"}").unwrap_err().0, 400);
    assert!(matches!(json(get(&ui, "/api/schema")).get("sections"), Value::Arr(s) if !s.is_empty()));
    assert_eq!(post(&ui, "/api/view", "not json").unwrap_err().0, 400);
    // Чужой по виду файл страница не показывает и не перезаписывает.
    fs::write(ui.manifest(), [0xff, 0xfe]).unwrap();
    assert!(get(&ui, "/api/project").unwrap_err().1.contains("not UTF-8"));
    assert!(post(&ui, "/api/save", "{\"text\":\"\",\"revision\":\"\"}").is_err());
    assert_eq!(fs::read(ui.manifest()).unwrap(), [0xff, 0xfe]);
    fs::remove_dir_all(&ui.dir).unwrap();
}

/// Поле, добавленное в таблицу, должно появиться в форме само: страница не
/// называет ни одного ключа и умеет каждый тип значения таблицы.
#[test]
fn the_page_knows_types_and_no_keys() {
    let page = include_str!("page.js");
    let data = Value::parse(&schema::json()).unwrap();
    let Value::Arr(sections) = data.get("sections") else { panic!() };
    for s in sections {
        let Value::Arr(keys) = s.get("keys") else { panic!() };
        for k in keys {
            let kind = k.get("type").str().unwrap();
            assert!(page.contains(&format!("\n    {kind}: ")), "no editor for type {kind}");
            let key = k.get("key").str().unwrap();
            // Слова с `_` в странице других значений не имеют.
            assert!(!key.contains('_') || !page.contains(key), "the page names the key {key}");
        }
    }
    // Страница не собирает разметку из чужого текста.
    for risky in ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("] {
        assert!(!page.contains(risky), "{risky}");
        assert!(!include_str!("panel.js").contains(risky), "panel.js: {risky}");
    }
}
