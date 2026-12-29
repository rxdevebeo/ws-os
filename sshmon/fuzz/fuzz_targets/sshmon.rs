//! Кадры и порядок запросов SSH-процесса: разбор любого вида и содержимого не
//! паникует, собранный кадр разбирается обратно, а `Monitor` не пускает вход
//! после входа, вторую консоль и вторую подпись до входа.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wsos_sshmon::{
    HEADER, Keys, MAX_COMMAND, MAX_PAYLOAD, MAX_USER, Monitor, Reply, Request, SignedData, Spent, Step,
    payload_len,
};

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn u8(&mut self) -> u8 {
        let b = self.bytes.get(self.at).copied().unwrap_or(0);
        self.at = self.at.saturating_add(1).min(self.bytes.len());
        b
    }

    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        for b in &mut out {
            *b = self.u8();
        }
        out
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let end = self.at.saturating_add(n).min(self.bytes.len());
        let s = &self.bytes[self.at..end];
        self.at = end;
        s
    }
}

struct TestKeys {
    allow: bool,
    verify: bool,
}

impl Keys for TestKeys {
    fn host_key(&self) -> [u8; 32] {
        [7; 32]
    }

    fn sign(&self, hash: &[u8; 32]) -> [u8; 64] {
        let mut signature = [0; 64];
        signature[..32].copy_from_slice(hash);
        signature[32..].fill(9);
        signature
    }

    fn authorized(&self, _key: &[u8; 32]) -> bool {
        self.allow
    }

    fn verify(
        &self,
        _key: &[u8; 32],
        _data: &[u8],
        _signature: &[u8; 64],
        _stamp: Option<&[u8; 5]>,
    ) -> bool {
        self.verify
    }
}

fuzz_target!(|data: &[u8]| {
    let mut r = Reader::new(data);

    // Заголовок кадра и разбор запроса: что разобралось, то собирается обратно.
    if let Some(head) = data.get(..HEADER) {
        if let Some(len) = payload_len(&head.try_into().unwrap()) {
            assert!(len <= MAX_PAYLOAD);
        }
    }
    let kind = r.u8();
    let len = usize::from(r.u16()) % 256;
    let payload = r.take(len);
    if let Some(request) = Request::decode(kind, payload) {
        let frame = request.encode().expect("decoded request encodes");
        let head: [u8; HEADER] = frame.bytes()[..HEADER].try_into().unwrap();
        assert_eq!(payload_len(&head), Some(frame.bytes().len() - HEADER));
        assert_eq!(
            Request::decode(frame.bytes()[0], &frame.bytes()[HEADER..]),
            Some(request)
        );
    }
    if let Some(reply) = Reply::decode(kind, payload) {
        let frame = reply.encode();
        let head: [u8; HEADER] = frame.bytes()[..HEADER].try_into().unwrap();
        assert_eq!(payload_len(&head), Some(frame.bytes().len() - HEADER));
        assert_eq!(
            Reply::decode(frame.bytes()[0], &frame.bytes()[HEADER..]),
            Some(reply)
        );
    }

    // Подписываемые данные: имя не длиннее предела и попадает в буфер целиком.
    let session: [u8; 32] = r.array();
    let key: [u8; 32] = r.array();
    let user_len = usize::from(r.u8()) % (MAX_USER + 8);
    let user = r.take(user_len);
    let hardware = r.u8() & 1 != 0;
    match SignedData::new(&session, user, &key, hardware) {
        Some(signed) => {
            assert!(user.len() <= MAX_USER);
            assert_eq!(&signed.bytes()[4..36], &session);
            assert!(signed.bytes().len() >= 143 + user.len());
            // Аппаратному ключу — своё имя и приложение: данные длиннее.
            assert_eq!(
                signed.bytes().len(),
                143 + user.len() + if hardware { 38 } else { 0 }
            );
        }
        None => assert!(user.len() > MAX_USER),
    }

    // Порядок запросов одного соединения.
    let keys = TestKeys {
        allow: data.first().is_some_and(|b| b & 1 != 0),
        verify: data.first().is_some_and(|b| b & 2 != 0),
    };
    let mut monitor = Monitor::new();
    let mut session_seen = false;
    let mut logged_in = false;
    let mut started = false;

    for _ in 0..64 {
        let h: [u8; 32] = r.array();
        let k: [u8; 32] = r.array();
        let signature: [u8; 64] = r.array();
        let stamp: [u8; 5] = r.array();
        let stamp = (r.u8() & 1 != 0).then_some(&stamp);
        let user_len = usize::from(r.u8()) % (MAX_USER + 8);
        let user = r.take(user_len);
        let command_len = usize::from(r.u8()) % (MAX_COMMAND + 8);
        let command_bytes = r.take(command_len);
        let command = core::str::from_utf8(command_bytes).ok();
        let request = match r.u8() % 8 {
            0 => Request::HostKey,
            1 => Request::Sign(&h),
            2 => Request::Query(&k),
            3 => Request::Login {
                key: &k,
                signature: &signature,
                stamp,
                user,
            },
            4 => Request::Refused,
            5 => Request::Start {
                pty: r.u8() & 1 != 0,
                command: None,
            },
            6 => Request::Start {
                pty: r.u8() & 1 != 0,
                command,
            },
            _ => Request::Start {
                pty: r.u8() & 1 != 0,
                command: Some(""),
            },
        };

        let before_login = matches!(
            request,
            Request::Query(_) | Request::Login { .. } | Request::Refused
        );
        let was_logged = logged_in;
        let was_started = started;
        let had_session = session_seen;
        let spent = Spent {
            bytes: u64::from(r.u16()) << (r.u8() % 48),
            seconds: u64::from(r.u16()),
        };
        let result = monitor.request(request, &keys, spent);

        if was_logged && before_login {
            assert!(result.is_err());
        }
        if !had_session && matches!(request, Request::Login { .. }) {
            assert!(result.is_err());
        }
        if was_started && matches!(request, Request::Start { .. }) {
            assert!(result.is_err());
        }
        if had_session && !was_logged && matches!(request, Request::Sign(_)) {
            assert!(result.is_err());
        }

        match &result {
            Ok(Step::LoggedIn(got)) => {
                assert!(!was_logged);
                assert!(had_session);
                assert!(keys.allow && keys.verify);
                if let Request::Login { key, .. } = request {
                    assert_eq!(got, key);
                }
                logged_in = true;
            }
            Ok(Step::Start { .. }) => {
                assert!(was_logged);
                assert!(!was_started);
                started = true;
            }
            Ok(Step::Failed) => assert!(before_login),
            Ok(Step::Reply(_)) | Err(_) => {}
        }
        if matches!(request, Request::Sign(_))
            && matches!(result, Ok(Step::Reply(Reply::Signature(_))))
        {
            session_seen = true;
        }
    }
});
