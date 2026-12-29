//! Порядок входа и то, чего монитор не даёт захваченному процессу SSH.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use wsos_sshmon::*;

struct Host {
    host: SigningKey,
    allowed: [u8; 32],
}

impl Keys for Host {
    fn host_key(&self) -> [u8; 32] {
        self.host.verifying_key().to_bytes()
    }
    fn sign(&self, hash: &[u8; 32]) -> [u8; 64] {
        self.host.sign(hash).to_bytes()
    }
    fn authorized(&self, key: &[u8; 32]) -> bool {
        *key == self.allowed
    }
    fn verify(
        &self,
        key: &[u8; 32],
        data: &[u8],
        signature: &[u8; 64],
        stamp: Option<&[u8; 5]>,
    ) -> bool {
        assert!(stamp.is_none());
        VerifyingKey::from_bytes(key).is_ok_and(|k| {
            k.verify_strict(data, &Signature::from_bytes(signature))
                .is_ok()
        })
    }
}

fn setup() -> (Host, SigningKey) {
    let client = SigningKey::from_bytes(&[7; 32]);
    let host = Host {
        host: SigningKey::from_bytes(&[1; 32]),
        allowed: client.verifying_key().to_bytes(),
    };
    (host, client)
}

fn sign_in(client: &SigningKey, session: &[u8; 32], user: &[u8]) -> ([u8; 32], [u8; 64]) {
    let key = client.verifying_key().to_bytes();
    let data = SignedData::new(session, user, &key, false).unwrap();
    (key, client.sign(data.bytes()).to_bytes())
}

/// Соединение, которое ещё ничего не передало.
const NEW: Spent = Spent { bytes: 0, seconds: 0 };

const SHELL: Request = Request::Start {
    pty: false,
    command: None,
};

#[test]
fn login_then_console() {
    let (host, client) = setup();
    let mut m = Monitor::new();
    let h = [9; 32];
    let Ok(Step::Reply(Reply::Signature(s))) = m.request(Request::Sign(&h), &host, NEW) else {
        panic!("no signature");
    };
    assert!(host.verify(&host.host_key(), &h, &s, None));
    let (key, signature) = sign_in(&client, &h, b"wsos");
    assert_eq!(
        m.request(Request::Query(&key), &host, NEW),
        Ok(Step::Reply(Reply::Verdict(true)))
    );
    // Разрешённый ключ без подписи — ещё не вход.
    let login = Request::Login {
        key: &key,
        signature: &signature,
        stamp: None,
        user: b"wsos",
    };
    assert_eq!(m.request(login, &host, NEW), Ok(Step::LoggedIn(key)));
    // Смена ключей шифра после входа — можно.
    assert!(m.request(Request::Sign(&[8; 32]), &host, NEW).is_ok());
    assert!(m.request(SHELL, &host, NEW).is_ok());
    assert!(m.request(SHELL, &host, NEW).is_err());
    assert!(m.request(login, &host, NEW).is_err());
}

#[test]
fn captured_process_cannot_open_console() {
    let (host, client) = setup();
    let h = [9; 32];
    let (key, good) = sign_in(&client, &h, b"wsos");
    // Без входа и только с вопросом о разрешённом ключе.
    assert!(Monitor::new().request(SHELL, &host, NEW).is_err());
    let mut m = Monitor::new();
    m.request(Request::Sign(&h), &host, NEW).unwrap();
    m.request(Request::Query(&key), &host, NEW).unwrap();
    assert!(m.request(SHELL, &host, NEW).is_err());
    // Вход до обмена ключами: сеанса нет, проверять нечего.
    let login = Request::Login {
        key: &key,
        signature: &good,
        stamp: None,
        user: b"wsos",
    };
    assert!(Monitor::new().request(login, &host, NEW).is_err());
    // Подпись из другого сеанса, чужое имя, испорченная подпись, чужой ключ.
    let other = SigningKey::from_bytes(&[3; 32]);
    let (other_key, other_sig) = sign_in(&other, &h, b"wsos");
    let mut bad = good;
    bad[5] ^= 1;
    for (session, key, signature, user) in [
        ([8; 32], key, good, &b"wsos"[..]),
        (h, key, good, b"root"),
        (h, key, bad, b"wsos"),
        (h, other_key, other_sig, b"wsos"),
        (h, key, other_sig, b"wsos"),
    ] {
        let mut m = Monitor::new();
        m.request(Request::Sign(&session), &host, NEW).unwrap();
        let login = Request::Login {
            key: &key,
            signature: &signature,
            stamp: None,
            user,
        };
        assert_eq!(m.request(login, &host, NEW), Ok(Step::Failed));
        assert!(m.request(SHELL, &host, NEW).is_err());
    }
}

#[test]
fn one_host_signature_before_login() {
    let (host, _) = setup();
    let mut m = Monitor::new();
    assert!(m.request(Request::Sign(&[1; 32]), &host, NEW).is_ok());
    assert!(m.request(Request::Sign(&[2; 32]), &host, NEW).is_err());
}

/// Запросы с ответом «да» стоят ядру работы, а отказов среди них нет.
#[test]
fn answered_requests_are_counted() {
    let (host, client) = setup();
    let mut m = Monitor::new();
    assert!(m.request(Request::HostKey, &host, NEW).is_ok());
    assert!(m.request(Request::HostKey, &host, NEW).is_err());
    let key = client.verifying_key().to_bytes();
    for _ in 0..MAX_QUERIES {
        assert!(m.request(Request::Query(&key), &host, NEW).is_ok());
    }
    assert!(m.request(Request::Query(&key), &host, NEW).is_err());
}

/// После входа — смены ключей, но не без счёта (аудит 2026-12-16, M13).
#[test]
fn host_signatures_after_login_are_counted() {
    let (host, client) = setup();
    let mut m = Monitor::new();
    let h = [9; 32];
    assert!(m.request(Request::Sign(&h), &host, NEW).is_ok());
    let (key, signature) = sign_in(&client, &h, b"wsos");
    let login = Request::Login {
        key: &key,
        signature: &signature,
        stamp: None,
        user: b"wsos",
    };
    assert_eq!(m.request(login, &host, NEW), Ok(Step::LoggedIn(key)));
    let mut sign = |spent| m.request(Request::Sign(&[1; 32]), &host, spent).map(|_| ());
    let refused = Err("too many host signatures");
    // Сразу после входа — только запас.
    for i in 1..FREE_SIGNATURES {
        assert_eq!(sign(NEW), Ok(()), "{i}");
    }
    assert_eq!(sign(NEW), refused);
    // Отказ завершает соединение; дальше — новое, с тем же порядком входа.
    let mut m = Monitor::new();
    assert!(m.request(Request::Sign(&h), &host, NEW).is_ok());
    assert_eq!(m.request(login, &host, NEW), Ok(Step::LoggedIn(key)));
    let mut sign = |spent| m.request(Request::Sign(&[1; 32]), &host, spent).map(|_| ());
    // Клиент с `RekeyLimit 32K` и с обменом раз в минуту не упирается.
    let mut spent = NEW;
    for i in 1..MAX_SIGNATURES {
        if i % 2 == 0 {
            spent.bytes += BYTES_PER_SIGNATURE;
        } else {
            spent.seconds += SECONDS_PER_SIGNATURE;
        }
        assert_eq!(sign(spent), Ok(()), "{i}");
    }
    let forever = Spent { bytes: u64::MAX, seconds: u64::MAX };
    assert_eq!(sign(forever), refused);
}

#[test]
fn monitor_reports_host_key_and_refuses_unknown_keys() {
    let (host, client) = setup();
    let mut m = Monitor::new();
    assert_eq!(
        m.request(Request::HostKey, &host, NEW),
        Ok(Step::Reply(Reply::HostKey(host.host_key())))
    );
    let unknown = SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes();
    assert_eq!(m.request(Request::Query(&unknown), &host, NEW), Ok(Step::Failed));
    assert_eq!(m.request(Request::Refused, &host, NEW), Ok(Step::Failed));
    // Отказ до входа не ломает последующий вход и после входа — тоже отказ.
    m.request(Request::Sign(&[9; 32]), &host, NEW).unwrap();
    assert_eq!(m.request(Request::Refused, &host, NEW), Ok(Step::Failed));
    let (key, signature) = sign_in(&client, &[9; 32], b"wsos");
    assert_eq!(
        m.request(
            Request::Login {
                key: &key,
                signature: &signature,
                stamp: None,
                user: b"wsos",
            },
            &host,
            NEW
        ),
        Ok(Step::LoggedIn(key))
    );
    assert!(
        m.request(Request::Query(&key), &host, NEW)
            .unwrap_err()
            .contains("authentication after login")
    );
}

#[test]
fn login_names_are_bounded_and_shell_frames_are_exact() {
    let long = [b'u'; MAX_USER + 1];
    assert!(
        Request::Login {
            key: &[0; 32],
            signature: &[0; 64],
            stamp: None,
            user: &long,
        }
        .encode()
        .is_none()
    );
    let f = Request::Login {
        key: &[0; 32],
        signature: &[0; 64],
        stamp: None,
        user: &[b'u'; MAX_USER],
    }
    .encode()
    .unwrap();
    let (header, payload): (&[u8; HEADER], &[u8]) = f.bytes().split_first_chunk().unwrap();
    let mut extended = payload.to_vec();
    extended.push(b'u');
    assert_eq!(Request::decode(header[0], &extended), None);
    let shell = SHELL.encode().unwrap();
    let (header, payload): (&[u8; HEADER], &[u8]) = shell.bytes().split_first_chunk().unwrap();
    assert_eq!(
        Request::decode(header[0], &[payload[0], 0]),
        None,
        "shell with trailing bytes"
    );
}

#[test]
fn frames_round_trip() {
    let command = "x".repeat(MAX_COMMAND);
    let user = [b'u'; MAX_USER];
    for r in [
        Request::HostKey,
        Request::Sign(&[1; 32]),
        Request::Query(&[2; 32]),
        Request::Login {
            key: &[3; 32],
            signature: &[4; 64],
            stamp: None,
            user: &user,
        },
        Request::Refused,
        SHELL,
        Request::Start {
            pty: true,
            command: Some(&command),
        },
        Request::Start {
            pty: false,
            command: Some(""),
        },
    ] {
        let f = r.encode().unwrap();
        let (header, payload) = f.bytes().split_first_chunk().unwrap();
        assert_eq!(payload_len(header), Some(payload.len()));
        assert_eq!(Request::decode(header[0], payload), Some(r));
    }
    for r in [
        Reply::HostKey([1; 32]),
        Reply::Signature([2; 64]),
        Reply::Verdict(true),
        Reply::Verdict(false),
        Reply::Exit(258),
    ] {
        let f = r.encode();
        let (header, payload) = f.bytes().split_first_chunk().unwrap();
        assert_eq!(payload_len(header), Some(payload.len()));
        assert_eq!(Reply::decode(header[0], payload), Some(r));
    }
}

#[test]
fn bad_frames_are_rejected() {
    assert_eq!(payload_len(&[1, 0xff, 0xff]), None);
    let long = "x".repeat(MAX_COMMAND + 1);
    let request = Request::Start {
        pty: false,
        command: Some(&long),
    };
    assert!(request.encode().is_none());
    // Любой вид и длина: разбор не паникует и не теряет байтов.
    let junk = [1; MAX_PAYLOAD];
    for kind in 0..=255 {
        for len in 0..=junk.len() {
            if let Some(r) = Request::decode(kind, &junk[..len]) {
                assert_eq!(r.encode().map(|f| f.bytes().len()), Some(HEADER + len));
            }
            Reply::decode(kind, &junk[..len]);
        }
    }
}

#[test]
fn signed_data_holds_longest_user() {
    let d = SignedData::new(&[0; 32], &[b'u'; MAX_USER], &[0; 32], false).unwrap();
    assert_eq!(d.bytes().len(), 143 + MAX_USER);
    assert!(SignedData::new(&[0; 32], &[b'u'; MAX_USER + 1], &[0; 32], false).is_none());
}

/// Подписываемые данные аппаратного ключа — по RFC 4252 и `PROTOCOL.u2f`, а
/// флаги и счётчик доходят до ядра как есть.
#[test]
fn hardware_login_frame_and_data() {
    let data = SignedData::new(&[9; 32], &[b'u'; MAX_USER], &[7; 32], true).unwrap();
    let mut want = Vec::new();
    let string = |out: &mut Vec<u8>, b: &[u8]| {
        out.extend((b.len() as u32).to_be_bytes());
        out.extend(b);
    };
    let name = b"sk-ssh-ed25519@openssh.com";
    let mut blob = Vec::new();
    string(&mut blob, name);
    string(&mut blob, &[7; 32]);
    string(&mut blob, b"ssh:");
    string(&mut want, &[9; 32]);
    want.push(50);
    string(&mut want, &[b'u'; MAX_USER]);
    string(&mut want, b"ssh-connection");
    string(&mut want, b"publickey");
    want.push(1);
    string(&mut want, name);
    string(&mut want, &blob);
    assert_eq!(data.bytes(), want);

    let login = Request::Login {
        key: &[7; 32],
        signature: &[8; 64],
        stamp: Some(&[5, 0, 0, 1, 2]),
        user: b"wsos",
    };
    let frame = login.encode().unwrap();
    let bytes = frame.bytes();
    assert_eq!(Request::decode(bytes[0], &bytes[HEADER..]), Some(login));
    // Обрезанный кадр не становится входом обычным ключом.
    assert_eq!(Request::decode(bytes[0], &bytes[HEADER..HEADER + 98]), None);
}
