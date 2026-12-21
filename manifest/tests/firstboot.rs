//! Ключи первой загрузки: ответы служб метаданных, диск, файл тома.
use wsos_manifest::firstboot::*;
use wsos_manifest::keys::{Key, MAX_COMMENT};
use wsos_manifest::{Manifest, firstboot};

const A: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBwfqd+Uy+LNRz1Q0S7EwdKXs8jvSZlC6G3r/CXihWhv";
const B: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ4dftxNF6EwxUhXipYJQTLPU7eF2EFUHfulhdCD2Bco";
const RSA: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ== old";

fn found(body: &str, users: bool) -> (Vec<String>, usize) {
    let mut f = Found::default();
    f.add(body.as_bytes(), users);
    assert!(f.keys.iter().all(|k| k.permanent()));
    (f.keys.iter().map(Key::to_string).collect(), f.skipped)
}

#[test]
fn manifest_names_sources() {
    let m = Manifest::parse("ssh_keys = [\"disk\", \"metadata\"]\n").unwrap();
    assert_eq!(m.ssh_keys, [Source::Disk, Source::Metadata]);
    assert!(Manifest::parse("").unwrap().ssh_keys.is_empty());
    // Выпуск, который меняет источники, показывает это до установки.
    assert_eq!(m.rights_diff(&Manifest::parse("").unwrap()), ["~ ssh_keys"]);
    for bad in ["[]", "[\"aws\"]", "[\"disk\", \"disk\"]"] {
        let e = Manifest::parse(&format!("ssh_keys = {bad}\n")).unwrap_err();
        assert_eq!(
            (e.line, e.msg),
            (1, "ssh_keys: \"metadata\", \"disk\" or both")
        );
    }
}

#[test]
fn answers_of_clouds() {
    let two = (vec![format!("{A} me@x"), B.to_string()], 1);
    // Hetzner: формат в описаниях разный — массив JSON, список YAML, строки.
    assert_eq!(
        found(&format!("[\"{A} me@x\", \"{RSA}\",\n \"{B}\"]"), false),
        two
    );
    assert_eq!(
        found(&format!("- {A} me@x\n- \"{RSA}\"\n- '{B}'\n"), false),
        two
    );
    // DigitalOcean.
    assert_eq!(
        found(&format!("{A} me@x\r\n{RSA}\n\n{B}\n{A} again\n"), false),
        two
    );
    // Google: имя пользователя впереди, временные ключи — мимо.
    assert_eq!(
        found(
            &format!(
                "ann:{A} me@x\nbob:{B}\neve:{B} google-ssh {{\"expireOn\":\"2026-12-04T20:12:00+0000\"}}\n"
            ),
            true
        ),
        two
    );
    // Azure: массив объектов, путь файла ключей — не ключ.
    assert_eq!(
        found(
            &format!(
                r#"[{{"keyData":"{A} me@x\r\n","path":"/home/azureuser/.ssh/authorized_keys"}},{{"keyData":"{RSA}","path":"/x"}},{{"keyData":"{B}","path":"/y"}}]"#
            ),
            false
        ),
        two
    );
    // OpenStack: только public_keys, не прочие поля.
    let doc = format!(
        r#"{{"meta": {{"note": "{B}", "public_keys": "{B}"}}, "name": "a\"b", "public_keys": {{"my\/key": "{A} me\u0040x\n{RSA}", "k2": "{B}"}}, "keys": [{{"data": "{B} evil"}}]}}"#
    );
    assert_eq!(found(&doc, false), two);
    assert_eq!(
        found(&doc.replace("\"public_keys\": {", "\"other\": {"), false),
        (vec![], 0)
    );
    assert_eq!(
        found("{\"public_keys\": null, \"x\": [\"y\"]}", false),
        (vec![], 0)
    );
}

#[test]
fn restrictions_are_not_dropped() {
    for l in [
        format!("from=\"10.0.0.1\" {A}"),
        format!("command=\"true\" {A}"),
        format!("role=deploy {A}"),
        format!("ann:{A}"),
        format!("cert-authority {A}"),
        "ssh-ed25519 AAAA x".to_string(),
        "<html>not found</html>".to_string(),
    ] {
        assert_eq!(found(&l, false), (vec![], 1), "{l}");
    }
    assert_eq!(found(&format!("# {A}\n"), false), (vec![], 0));
}

#[test]
fn comment_is_cleaned_and_tagged() {
    let mut f = Found::default();
    f.add(
        format!("{A} я\u{1b}[31mevil {}", "x".repeat(99)).as_bytes(),
        false,
    );
    let keys = f.named("metadata hetzner");
    assert!(keys[0].comment.starts_with("[31mevil xx"));
    assert!(keys[0].comment.ends_with("x (metadata hetzner)"));
    assert_eq!(keys[0].comment.len(), MAX_COMMENT);
    // То, что записано на том, читается обратно.
    assert_eq!(saved(&render(None, &keys), None).unwrap(), keys);
    let mut f = Found::default();
    f.add(A.as_bytes(), false);
    assert_eq!(f.named("disk x")[0].comment, "(disk x)");
}

#[test]
fn http_answers() {
    let ok = b"HTTP/1.1 200 OK\r\nContent-length: 3\r\n\r\nabcd";
    assert!(complete(ok) && !complete(&ok[..ok.len() - 2]) && !complete(&ok[..20]));
    assert_eq!(
        answer(ok),
        Ok(Answer {
            status: 200,
            body: b"abc"
        })
    );
    assert_eq!(answer(&ok[..ok.len() - 2]), Err("the answer is cut short"));
    assert_eq!(
        answer(b"HTTP/1.1 200 OK\r\nContent-"),
        Err("the answer is cut short")
    );
    let close = b"HTTP/1.0 404 Not Found\r\n\r\nno";
    assert!(!complete(close));
    assert_eq!(
        answer(close),
        Ok(Answer {
            status: 404,
            body: b"no"
        })
    );
    assert!(answer(b"SSH-2.0-x\r\n\r\n").is_err() && complete(b"SSH-2.0-x\r\n\r\n"));
    assert!(answer(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").is_err());
    assert!(answer(&vec![b'x'; MAX_ANSWER]).is_err());
}

#[test]
fn ec2() {
    assert_eq!(
        ec2_paths(b"0=my-key\n12=b\nbad\nx=1\n../../=2\n"),
        [
            "/latest/meta-data/public-keys/0/openssh-key",
            "/latest/meta-data/public-keys/12/openssh-key"
        ]
    );
    assert_eq!(
        ec2_header(b"AQAE==\n").unwrap(),
        "X-aws-ec2-metadata-token: AQAE==\r\n"
    );
    // Чужой ответ не добавит своих заголовков.
    for bad in [&b"a\r\nX: y"[..], b"", b"a b", &[b'a'; 513], b"\xff"] {
        assert!(ec2_header(bad).is_none());
    }
}

#[test]
fn key_disk() {
    let mut block = [0u8; 4096];
    let text = format!("{DISK_MAGIC}\n# comment\n{A} me\n{RSA}\n{B}");
    block[..text.len()].copy_from_slice(text.as_bytes());
    let f = disk(&block).unwrap();
    assert_eq!((f.keys.len(), f.skipped), (2, 1));
    assert!(disk(&[0; 4096]).is_none() && disk(b"").is_none());
    assert!(disk(format!("{DISK_MAGIC}!\n{A}\n").as_bytes()).is_none());
    // Текст до конца блока: обрезанная строка не берётся.
    let f = disk(format!("{DISK_MAGIC}\n{A}\n{B}").as_bytes()).unwrap();
    assert_eq!((f.keys.len(), f.skipped), (1, 0));
}

#[test]
fn new_reset_label_forgets() {
    let keys = vec![Key::parse(A).unwrap()];
    let text = render(Some("one"), &keys);
    assert_eq!(saved(&text, Some("one")), Some(keys.clone()));
    assert_eq!(saved(&text, None), Some(keys.clone()));
    assert_eq!(saved(&text, Some("two")), None);
    assert_eq!(saved(&render(None, &keys), Some("one")), None);
}

/// Испорченные ответы не роняют разбор.
#[test]
fn garbage_does_not_panic() {
    let doc = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: 400\r\n\r\n{{\"a\": [\"\\u00e9я\"], \"public_keys\": {{\"k\": \"{A} x\\n\"}}}}"
    );
    let mut seed = 1u32;
    let mut next = || {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        (seed >> 8) as usize
    };
    for _ in 0..20_000 {
        let mut b = doc.as_bytes().to_vec();
        for _ in 0..1 + next() % 4 {
            let at = next() % b.len();
            match next() % 3 {
                0 => b[at] = b"\"\\{}[]:\n\0\xd1"[next() % 10],
                1 => b.truncate(at.max(1)),
                _ => b[at] = next() as u8,
            }
        }
        let _ = (complete(&b), answer(&b).is_ok(), firstboot::disk(&b));
        let mut f = Found::default();
        f.add(&b[b.len().min(43)..], next() % 2 == 0);
        let _ = (ec2_paths(&b), ec2_header(&b), f.named("x"));
    }
}
