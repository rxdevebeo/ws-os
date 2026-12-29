use wsos_manifest::tls::{ACME_MAX_LIFE_S, CLOCK_SKEW_S, CertInfo, bundle, cert_info, date, days_from_civil, pem_blocks};

const CERT: &str = include_str!("fixtures/tls-cert.pem");
const KEY: &str = include_str!("fixtures/tls-key.pem");
const CN_CERT: &str = include_str!("fixtures/cn-cert.pem");
const CN_KEY: &str = include_str!("fixtures/cn-key.pem");
const RSA_CERT: &str = include_str!("fixtures/rsa-cert.pem");
const RSA_KEY: &str = include_str!("fixtures/rsa-key.pem");
const NOW: i64 = 1_796_461_470; // 2026-12-05 09:04:30, notBefore фикстур

#[test]
fn certificate_info() {
    let der = &pem_blocks(CERT).unwrap()[0].der;
    let i = cert_info(der).unwrap();
    assert_eq!(i.not_before, NOW);
    assert_eq!(i.not_after, 1_804_237_470);
    assert_eq!(i.names, ["wsos.test", "www.wsos.test"]);
    // Без subjectAltName — CN; срок после 2049 — GeneralizedTime.
    let i = cert_info(&pem_blocks(CN_CERT).unwrap()[0].der).unwrap();
    assert_eq!(i.names, ["cn-only.test"]);
    assert_eq!(i.not_after, 4_388_461_470);
    assert_eq!(date(i.not_after), "2109-01-24");
    assert_eq!(date(0), "1970-01-01");
    assert_eq!(days_from_civil(2000, 3, 1), 11_017);
}

#[test]
fn bundle_checks() {
    let b = bundle(&format!("{CERT}{KEY}"), NOW).unwrap();
    assert_eq!(b.info.names[0], "wsos.test");
    assert!(b.cert_pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
    assert!(b.key_pem.contains("PRIVATE KEY-----\n"));
    // Пересобранный PEM разбирается в те же байты.
    assert_eq!(
        pem_blocks(&b.cert_pem).unwrap()[0].der,
        pem_blocks(CERT).unwrap()[0].der
    );
    // Цепочка: два сертификата, ключ в начале.
    let b = bundle(&format!("{KEY}{CERT}{CN_CERT}"), NOW).unwrap();
    assert_eq!(pem_blocks(&b.cert_pem).unwrap().len(), 2);
    assert!(bundle(CERT, NOW).unwrap_err().contains("PRIVATE KEY"));
    assert!(bundle(KEY, NOW).unwrap_err().contains("CERTIFICATE"));
    assert!(bundle(&format!("{CERT}{KEY}{KEY}"), NOW).is_err());
    assert!(
        bundle(&format!("{CERT}{KEY}"), 1_804_237_470)
            .unwrap_err()
            .contains("expired")
    );
    // Ещё не действует: начало срока позже часов больше чем на допуск.
    assert!(
        bundle(&format!("{CERT}{KEY}"), NOW - CLOCK_SKEW_S - 1)
            .unwrap_err()
            .contains("not valid yet")
    );
    assert!(bundle(&format!("{CERT}{KEY}"), NOW - CLOCK_SKEW_S).is_ok());
    // Без проверки срока (выбор при загрузке).
    assert!(bundle(&format!("{CERT}{KEY}"), i64::MIN).is_ok());
    assert!(bundle("-----BEGIN CERTIFICATE-----\nAAAA\n", NOW).is_err());
    assert!(bundle(&format!("{}{KEY}", CERT.replace("MII", "MI!")), NOW).is_err());
    // Ключ от другого сертификата, того же вида и другого.
    for (cert, key) in [(CERT, CN_KEY), (CERT, RSA_KEY), (RSA_CERT, KEY)] {
        assert!(
            bundle(&format!("{cert}{key}"), i64::MIN)
                .unwrap_err()
                .contains("does not belong")
        );
    }
    for (cert, key) in [(CERT, KEY), (CN_CERT, CN_KEY), (RSA_CERT, RSA_KEY)] {
        assert!(bundle(&format!("{cert}{key}"), i64::MIN).unwrap().key_checked);
    }
    let garbage = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
    assert!(bundle(&format!("{garbage}{KEY}"), NOW).is_err());
}

/// Ключ в прежних видах (`openssl ec`, `openssl rsa -traditional`) сверяется с
/// сертификатом так же, как PKCS#8: чужой не должен дойти до HTTPS.
#[test]
fn traditional_keys_are_checked_too() {
    use wsos_manifest::keys::base64_encode;
    // Ключ внутри PKCS#8: последняя OCTET STRING, в которой лежит SEQUENCE.
    let inner = |pem: &str, label: &str| {
        let der = pem_blocks(pem).unwrap().remove(0).der;
        let whole = |at: usize| match der[at + 1] {
            n @ ..=0x7f => at + 2 + usize::from(n) == der.len(),
            0x81 => at + 3 + usize::from(der[at + 2]) == der.len(),
            0x82 => at + 4 + usize::from(u16::from_be_bytes([der[at + 2], der[at + 3]])) == der.len(),
            _ => false,
        };
        let at = (1..der.len() - 4).find(|&at| der[at] == 0x30 && whole(at)).unwrap();
        let body = base64_encode(&der[at..], true);
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    };
    let (ec, cn) = (inner(KEY, "EC PRIVATE KEY"), inner(CN_KEY, "EC PRIVATE KEY"));
    let rsa = inner(RSA_KEY, "RSA PRIVATE KEY");
    for (cert, key) in [(CERT, &ec), (CN_CERT, &cn), (RSA_CERT, &rsa)] {
        assert!(bundle(&format!("{cert}{key}"), i64::MIN).unwrap().key_checked);
    }
    for (cert, key) in [(CERT, &cn), (CERT, &rsa), (RSA_CERT, &ec)] {
        let refused = bundle(&format!("{cert}{key}"), i64::MIN).unwrap_err();
        assert!(refused.contains("does not belong"), "{refused}");
    }
}

#[test]
fn unusable_bundles_are_refused() {
    let locked = KEY.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
    let refused = bundle(&format!("{CERT}{locked}"), NOW).unwrap_err();
    assert!(refused.contains("encrypted"), "{refused}");
    let huge = format!("{CERT}{KEY}{}", "\n".repeat(64 * 1024));
    assert!(bundle(&huge, NOW).unwrap_err().contains("64 KiB"));
    // Ключ не попадает в лог вместе с пакетом.
    let b = bundle(&format!("{CERT}{KEY}"), NOW).unwrap();
    let shown = format!("{b:?}");
    let secret = KEY.lines().nth(1).unwrap();
    assert!(b.key_pem.contains(secret) && !shown.contains(secret), "{shown}");
}

#[test]
fn der_fuzz_does_not_panic() {
    let der = pem_blocks(CERT).unwrap().remove(0).der;
    for i in 0..der.len() {
        let _ = cert_info(&der[..i]);
        let mut d = der.clone();
        d[i] ^= 0xff;
        let _ = cert_info(&d);
    }
}

#[test]
fn non_ascii_time_is_rejected_without_panic() {
    // UTCTime «1é…»: длина в байтах верная, но срез по байтам попал бы
    // внутрь символа (паника в ядре при `tls set`).
    let mut der = pem_blocks(CERT).unwrap().remove(0).der;
    let at = der.windows(2).position(|w| w == [0x17, 0x0d]).unwrap() + 2;
    der[at + 1] = 0xc3;
    der[at + 2] = 0xa9;
    assert!(cert_info(&der).is_none());
    // Знак тоже не цифра.
    der[at + 1] = b'+';
    der[at + 2] = b'1';
    assert!(cert_info(&der).is_none());
}

#[test]
fn validity_interval() {
    let i = cert_info(&pem_blocks(CERT).unwrap()[0].der).unwrap();
    assert!(i.valid_at(NOW));
    assert!(i.valid_at(NOW - CLOCK_SKEW_S));
    assert!(!i.valid_at(NOW - CLOCK_SKEW_S - 1));
    assert!(i.valid_at(i.not_after - 1));
    assert!(!i.valid_at(i.not_after));
    assert!(!i.valid_at(i64::MAX));
    assert!(!i.valid_at(i64::MIN) || i.not_before <= i64::MIN + CLOCK_SKEW_S);
}

#[test]
fn certificate_names_cover_server_names() {
    use wsos_manifest::tls::covers;
    assert!(covers("shop.test", "shop.test"));
    assert!(covers("Shop.Test", "shop.test"));
    assert!(covers("*.shop.test", "www.shop.test"));
    assert!(!covers("*.shop.test", "a.b.shop.test"));
    assert!(!covers("*.shop.test", "shop.test"));
    assert!(covers("*.shop.test", "*.shop.test"));
    assert!(!covers("www.shop.test", "*.shop.test"));
    assert!(!covers("shop.test", "blog.test"));
}

#[test]
fn certificate_set_round_trip_and_pick() {
    use wsos_manifest::tls::set::{Entry, names, parse, pick, render};
    let b = bundle(&format!("{CERT}{KEY}"), NOW).unwrap();
    let entry = |server: &str, default: bool, names: &[&str]| Entry {
        server: server.into(),
        default,
        names: names.iter().map(|n| n.to_string()).collect(),
        cert_pem: b.cert_pem.clone(),
        key_pem: b.key_pem.clone(),
    };
    let entries = vec![
        entry("", true, &[]),
        entry("shop", false, &["shop.test", "*.shop.test"]),
        entry("deep", false, &["*.a.shop.test"]),
    ];
    let text = render(&entries);
    assert_eq!(parse(&text).unwrap(), entries);
    assert_eq!(pick(&names(&entries), Some("shop.test")), Some(1));
    assert_eq!(pick(&names(&entries), Some("SHOP.test.")), Some(1));
    assert_eq!(pick(&names(&entries), Some("x.shop.test")), Some(1));
    assert_eq!(pick(&names(&entries), Some("x.a.shop.test")), Some(2));
    assert_eq!(pick(&names(&entries), Some("other.test")), Some(0));
    assert_eq!(pick(&names(&entries), None), Some(0));
    assert_eq!(pick(&names(&entries[1..]), Some("other.test")), None);
    for bad in ["junk\n", "server a\nname x\n", "server a\nend\n"] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

/// Имена сайтов идут комментариями: набор с ними читает и прежний терминатор.
#[test]
fn sites_travel_with_the_set() {
    use wsos_manifest::tls::set::{parse, parse_sites, pick, render_with, sites};
    let m = wsos_manifest::Manifest::parse(
        "[program.a]\ncommand = [\"/a\"]\nprofile = \"bun\"\nport = 3000\n\
         [program.b]\ncommand = [\"/b\"]\nprofile = \"bun\"\nport = 3100\n\
         [server.one]\nserver_name = [\"a.test\", \"*.a.test\"]\nproxy_pass = \"a\"\n\
         [server.two]\nserver_name = [\"b.test\"]\nproxy_pass = \"b\"\n\
         [server.three]\nserver_name = [\"c.test\"]\nproxy_pass = \"a\"\n",
    )
    .unwrap();
    let text = render_with(&sites(&m), &[]);
    assert_eq!(parse(&text).unwrap(), []);
    let (names, count) = parse_sites(&text);
    assert_eq!(count, 2);
    let site = |name| pick(&names, Some(name));
    assert_eq!((site("A.test."), site("x.a.test"), site("c.test")), (Some(0), Some(0), Some(0)));
    assert_eq!((site("b.test"), site("other.test")), (Some(1), None));
    assert_eq!(parse_sites("# site\n# site x\n# site x y\njunk\n").1, 0);
}

#[test]
fn ticket_keys() {
    use wsos_manifest::tls::tickets::{KEY, Keys, ROTATE_S, parse, render};
    let key = |b: u8| [b; KEY];
    let mut k = Keys::new();
    assert!(k.due(5) && k.text(5, None).is_empty());
    assert_eq!(parse(&k.text(5, Some(key(1)))), [key(1)]);
    // До срока — тот же ключ, какой бы новый ни предложили.
    assert!(!k.due(5 + ROTATE_S - 1));
    assert_eq!(parse(&k.text(5 + ROTATE_S - 1, Some(key(9)))), [key(1)]);
    // Смена: прежний ещё открывает билеты.
    let t = 5 + ROTATE_S;
    assert!(k.due(t));
    assert_eq!(parse(&k.text(t, None)), [key(1)]);
    assert_eq!(parse(&k.text(t, Some(key(2)))), [key(2), key(1)]);
    assert_eq!(parse(&k.text(t + ROTATE_S, Some(key(3)))), [key(3), key(2)]);
    // Долго не читали: старые ключи не возвращаются.
    let t = t + 10 * ROTATE_S;
    assert_eq!(parse(&k.text(t, Some(key(4)))), [key(4)]);
    assert!(k.text(t + 2 * ROTATE_S, None).is_empty());
    assert_eq!(parse(&k.text(t, Some(key(5)))), [key(5)]);
    k.forget();
    assert!(k.text(t, None).is_empty());

    assert_eq!(parse(&render(&[key(0xab), key(0)])), [key(0xab), key(0)]);
    for bad in ["zz", &"g".repeat(2 * KEY), &"a".repeat(2 * KEY - 1), "\n"] {
        assert!(parse(bad).is_empty(), "{bad:?}");
    }
}

/// От клиента ACME не принимается то, чего УЦ по ACME не выдаёт.
#[test]
fn acme_certificates_come_from_a_ca() {
    let own = cert_info(&pem_blocks(CERT).unwrap()[0].der).unwrap();
    assert!(own.not_from_acme().unwrap().contains("self-signed"));
    let mut issued = CertInfo {
        self_issued: false,
        ..own
    };
    assert_eq!(issued.not_from_acme(), None);
    issued.not_after = issued.not_before + ACME_MAX_LIFE_S + 1;
    assert!(issued.not_from_acme().unwrap().contains("400 days"));
}

/// Закрытые сайты: имена всех серверов, ключи — у закрытых; без закрытых в
/// файле терминатора ничего не меняется.
#[test]
fn access_lists_name_every_server() {
    use wsos_manifest::tls::set::{access, key_sum, parse_access, parse_sites, pick, sites};
    let text = |keys: &str| {
        format!(
            "[program.app]\ncommand = [\"/bin/x\"]\nprofile = \"native\"\nport = 5000\n\
             [program.tls]\ncommand = [\"/bin/t\"]\nprofile = \"tls\"\ntls = true\n\
             [server.main]\ndefault_server = true\nserver_name = [\"*.a.example\"]\nproxy_pass = \"app\"\n\
             [server.admin]\nserver_name = [\"admin.a.example\"]\nproxy_pass = \"app\"\n{keys}"
        )
    };
    let open = wsos_manifest::Manifest::parse(&text("")).unwrap();
    assert_eq!(access(&open), "");
    let (one, two) = ("a1".repeat(32), "B2".repeat(32));
    let m = wsos_manifest::Manifest::parse(&text(&format!("ssl_client_keys = [\"{one}\", \"{two}\"]\n"))).unwrap();
    assert_eq!(m.servers[1].client_keys, [[0xa1; 32], [0xb2; 32]]);
    let (names, lists) = parse_access(&sites(&m));
    let keys = |sni| pick(&names, sni).map(|i| lists[i].clone());
    assert_eq!(keys(Some("ADMIN.a.example.")), Some(vec![[0xa1; 32], [0xb2; 32]]));
    assert_eq!(keys(Some("www.a.example")), Some(vec![]));
    assert_eq!(keys(None), Some(vec![]));
    assert_eq!(parse_sites(&sites(&m)).1, parse_sites(&sites(&open)).1);
    // Испорченная строка сайт не открывает.
    assert_eq!(parse_access("# access a.b zz\n").1, [[[0u8; 32]]]);
    for bad in ["", "a1", &"a1".repeat(33), &"zz".repeat(32), &"ё".repeat(32)] {
        assert_eq!(key_sum(bad), None);
        assert!(wsos_manifest::Manifest::parse(&text(&format!("ssl_client_keys = [\"{bad}\"]\n"))).is_err());
    }
}
