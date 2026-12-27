use super::*;

fn value(text: &str) -> Value {
    Value::parse(text).unwrap()
}

fn panel(name: &str) -> (Panel, PathBuf) {
    let dir = std::env::temp_dir().join(format!("wsos-panel-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    (Panel::new(Some(dir.join("new/servers"))), dir)
}

#[test]
fn addresses() {
    let of = |w: &str| address(w).map(|(h, p)| format!("{h} {p:?}"));
    assert_eq!(of("web").as_deref(), Some("web None"));
    assert_eq!(of("wsos@203.0.113.5").as_deref(), Some("wsos@203.0.113.5 None"));
    assert_eq!(of("wsos@example.com:2222").as_deref(), Some("wsos@example.com Some(2222)"));
    assert_eq!(of("[2001:db8::1]").as_deref(), Some("2001:db8::1 None"));
    assert_eq!(of("a@[2001:db8::1]:22").as_deref(), Some("a@2001:db8::1 Some(22)"));
    for bad in ["", "-oProxyCommand=x", "a@-x", "-l@b", "@b", "a@b@c", "a b", "a;b", "$(a)", "a:0", "a:x", "a/b"] {
        assert_eq!(of(bad), None, "{bad}");
    }
}

#[test]
fn the_list_keeps_what_a_person_wrote() {
    let (panel, dir) = panel("list");
    let change = |op: &str, name: &str| panel.change(&value(&format!("{{\"op\":\"{op}\",\"name\":\"{name}\"}}")));
    change("add", "wsos@a").unwrap();
    let path = panel.file().unwrap().clone();
    fs::write(&path, "# mine\nwsos@a  # shop\nb:2222").unwrap();
    assert!(change("add", "wsos@a").unwrap_err().1.contains("already"));
    assert!(change("add", "-oProxyCommand=x").is_err());
    assert!(change("rename", "b:2222").is_err());
    change("add", "c").unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "# mine\nwsos@a  # shop\nb:2222\nc\n");
    assert_eq!(panel.names().unwrap(), ["wsos@a", "b:2222", "c"]);
    let kept = panel.servers().unwrap();
    change("remove", "wsos@a").unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "# mine\nb:2222\nc\n");
    // За убранным больше не следят, остальные — те же.
    let left = panel.servers().unwrap();
    assert!(kept[0].1.gone.load(Ordering::SeqCst));
    assert!(Arc::ptr_eq(&kept[1].1, &left[0].1));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_list_has_an_end_and_a_place() {
    let (some, dir) = panel("full");
    let add = |p: &Panel, name: &str| p.change(&value(&format!("{{\"op\":\"add\",\"name\":\"{name}\"}}")));
    for i in 0..MAX_SERVERS {
        add(&some, &format!("s{i}")).unwrap();
    }
    assert!(add(&some, "more").unwrap_err().1.contains("at most 32"));
    // Дописанные руками лишние строки соединений не добавят.
    let path = some.file().unwrap().clone();
    let text = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("s0\n{text}more\n")).unwrap();
    assert_eq!(some.names().unwrap().len(), MAX_SERVERS);
    assert!(some.change(&value(r#"{"op":"add"}"#)).unwrap_err().1.contains("which server"));
    // Вместо списка — каталог: ошибка, а не пустой список.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(some.state().is_err() && add(&some, "a").is_err());
    fs::remove_dir_all(dir).unwrap();

    let nowhere = Panel::new(None);
    for refused in [nowhere.state(), add(&nowhere, "a")] {
        assert!(refused.unwrap_err().1.contains("XDG_CONFIG_HOME"));
    }
}

#[test]
fn a_wrong_name_in_the_list_is_said_and_not_called() {
    let (panel, dir) = panel("wrong");
    let path = panel.file().unwrap().clone();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "-oProxyCommand=x\n").unwrap();
    let state = value(&panel.state().unwrap());
    let Value::Arr(servers) = state.get("servers") else { panic!() };
    assert!(servers[0].get("error").str().unwrap().contains("expected HOST"));
    let server = panel.servers().unwrap().remove(0).1;
    assert!(!lock(&server.live).running);
    assert!(panel.live(&value(r#"{"what":"requests","name":"-oProxyCommand=x"}"#)).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn only_reading_is_asked() {
    let of = |text: &str| question(&value(text)).map(|q| format!("{q:?}"));
    assert_eq!(
        of(r#"{"what":"log","lines":200,"program":"app","since":"1h","grep":"a b"}"#).unwrap(),
        r#"Log("log 200 --program app --since 1h --json --grep a b")"#
    );
    assert_eq!(of(r#"{"what":"requests","lines":5}"#).unwrap(), r#"Log("log requests 5 --json")"#);
    assert!(of(r#"{"what":"data","program":"app","path":"a/b.db","table":"t"}"#).is_ok());
    for bad in [
        r#"{}"#,
        r#"{"what":"reboot"}"#,
        r#"{"what":"log"}"#,
        r#"{"what":"log","lines":0}"#,
        r#"{"what":"log","lines":1001}"#,
        r#"{"what":"log","lines":5,"program":"a --grep"}"#,
        r#"{"what":"log","lines":5,"grep":"a\nreboot"}"#,
        r#"{"what":"data"}"#,
        r#"{"what":"data","program":"../x"}"#,
        r#"{"what":"data","program":"."}"#,
        r#"{"what":"data","program":"app","path":"a/../../b"}"#,
    ] {
        assert!(of(bad).is_err(), "{bad}");
    }
    // Сервер не из списка не спрашивают.
    let (panel, _) = panel("ask");
    assert!(panel.ask(&value(r#"{"what":"programs","name":"b"}"#)).unwrap_err().1.contains("list"));
    assert!(panel.file_bytes(&value(r#"{"program":"a","path":"x","name":"b"}"#)).is_err());
}

#[test]
fn programs_of_the_system_are_known_by_their_file() {
    let text = "[program.front]\ncommand = [\"/bin/wsos-tls\"]\nprofile = \"tls\"\ntls = true\n\
        [program.tls]\ncommand = [\"/app/tls\"]\nprofile = \"native\"\n";
    let manifest = wsos_manifest::Manifest::parse(text).unwrap();
    // Имя выбирает владелец: своя программа `tls` — не системная.
    assert_eq!(system(&manifest), BTreeMap::from([("front".to_string(), "HTTPS of the sites")]));
}

#[test]
fn the_past_of_the_server_becomes_points() {
    let csv = "window,uptime_ms,rps,p50_us,p95_us,p99_us,gw_limit,cpu_idle_pct,forecast_rps,forecast_p95_us\n\
        1,1000,2.500,10,20,30,64,99,,\n2,11000,0.000,0,0,0,64,99,,\n3,99000,1.000,1,1,1,64,99,,\nx,NaN\n";
    assert_eq!(
        past(csv, 21_000.0, 100_000),
        [r#"{"t":80000,"rps":2.5,"p50":10,"p95":20,"p99":30}"#, r#"{"t":90000,"rps":0,"p50":null,"p95":null,"p99":null}"#]
    );
}

#[test]
fn only_known_streams_and_texts_are_asked() {
    let of = |text: &str| feed(&value(text)).map(|(words, _)| words.join(" "));
    assert_eq!(of(r#"{"what":"requests"}"#).unwrap(), "trace watch 3 --json");
    assert_eq!(of(r#"{"what":"log","program":"app"}"#).unwrap(), "log -f 200 --program app --json");
    for bad in [r#"{}"#, r#"{"what":"reboot"}"#, r#"{"what":"log","program":"a b"}"#, r#"{"what":"log","grep":"a\nreboot"}"#] {
        assert!(of(bad).is_err(), "{bad}");
    }
    for (name, words) in TEXTS {
        let asked = format!("{:?}", question(&value(&format!(r#"{{"what":"text","text":"{name}"}}"#))).unwrap());
        assert_eq!(asked, format!("Text({words:?})"));
    }
    assert!(question(&value(r#"{"what":"text","text":"reboot"}"#)).is_err());
}

#[test]
fn the_history_does_not_grow_without_end() {
    let mut live = Live::new();
    for _ in 0..POINTS + EVENTS {
        live.point("{}".into());
        live.event("bad", "x");
    }
    assert_eq!((live.points.len(), live.events.len()), (POINTS, EVENTS));
}

#[test]
fn a_refusal_is_said_in_its_words() {
    assert_eq!(reason(r#"{"schema":1,"ok":false,"error":{"code":"denied","text":"no right"}}"#), "no right");
    assert_eq!(reason("log 5: exit status: 255"), "log 5: exit status: 255");
}
