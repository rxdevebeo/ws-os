//! Запечатывание на настоящем TPM 2.0 — программном (swtpm). Путь к нему — в
//! переменной `SWTPM` (tools/test-tpm.sh); без неё тест только сообщает, что
//! пропущен, а с `REQUIRE_TPM=1` (CI) падает.
#![cfg(unix)]

use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::task::{Context, Poll, Waker};
use wsos_tpm::{
    Count, OLD_PCRS, PCRS, RECORD_LEN, Transport, advance, count, make_counter, old_policy, policy,
    record, release_pcr, seal, set_record, start, started, starting, unseal,
};

struct Tpm {
    child: Child,
    dir: PathBuf,
    socket: RefCell<UnixStream>,
    /// Всё, что прошло «по шине».
    wire: RefCell<Vec<u8>>,
    /// Команда, в ответе на которую портится последний байт.
    spoil: Cell<u32>,
}

impl Tpm {
    fn start(swtpm: &str, state: &Path) -> Tpm {
        std::fs::create_dir_all(state).unwrap();
        let path = state.join("sock");
        let _ = std::fs::remove_file(&path);
        let child = Command::new(swtpm)
            .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
            .arg("--tpmstate")
            .arg(format!("dir={}", state.display()))
            .arg("--server")
            .arg(format!("type=unixio,path={}", path.display()))
            .spawn()
            .unwrap();
        let socket = (0..100)
            .find_map(|_| {
                std::thread::sleep(std::time::Duration::from_millis(50));
                UnixStream::connect(&path).ok()
            })
            .expect("swtpm не отвечает");
        Tpm {
            child,
            dir: state.into(),
            socket: RefCell::new(socket),
            wire: RefCell::default(),
            spoil: Cell::new(0),
        }
    }

    /// Удаляет счётчик, как это сделала бы чужая система на этой машине.
    fn undefine(&self) {
        let mut c = vec![0x80, 2];
        c.extend((10 + 8 + 13u32).to_be_bytes());
        c.extend(0x122u32.to_be_bytes());
        c.extend(0x4000_0001u32.to_be_bytes());
        c.extend(0x0180_5753u32.to_be_bytes());
        c.extend([0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0, 0, 0]);
        let answer = wait(self.exchange(&c, false)).unwrap();
        assert_eq!(answer[6..10], [0; 4]);
    }

    /// Дополняет PCR событием и возвращает его новое значение.
    fn event(&self, index: u32, data: &[u8]) {
        let mut c = vec![0x80, 2];
        c.extend((10 + 4 + 13 + 2 + data.len() as u32).to_be_bytes());
        c.extend(0x13cu32.to_be_bytes());
        c.extend(index.to_be_bytes());
        c.extend([0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0, 0, 0]);
        c.extend((data.len() as u16).to_be_bytes());
        c.extend(data);
        let answer = wait(self.exchange(&c, false)).unwrap();
        assert_eq!(answer[6..10], [0; 4]);
    }
}

impl Drop for Tpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(self.dir.join("sock"));
    }
}

impl Transport for Tpm {
    async fn exchange(&self, command: &[u8], _: bool) -> Result<Vec<u8>, String> {
        let mut s = self.socket.borrow_mut();
        s.write_all(command).map_err(|e| e.to_string())?;
        let mut answer = vec![0; 10];
        s.read_exact(&mut answer).map_err(|e| e.to_string())?;
        let len = u32::from_be_bytes(answer[2..6].try_into().unwrap()) as usize;
        answer.resize(len, 0);
        s.read_exact(&mut answer[10..]).map_err(|e| e.to_string())?;
        self.wire.borrow_mut().extend(command.iter().chain(&answer));
        if command[6..10] == self.spoil.get().to_be_bytes() {
            *answer.last_mut().unwrap() ^= 1;
        }
        Ok(answer)
    }
    async fn pause(&self) {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    fn random(&self, out: &mut [u8]) -> Result<(), String> {
        let mut f = std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
        f.read_exact(out).map_err(|e| e.to_string())
    }
}

/// Все ожидания здесь завершаются сразу.
fn wait<T>(f: impl Future<Output = T>) -> T {
    let mut f = std::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("ожидание"),
    }
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

fn swtpm() -> Option<String> {
    let path = std::env::var("SWTPM").ok();
    if path.is_none() {
        let required = std::env::var("REQUIRE_TPM").is_ok_and(|v| v == "1");
        assert!(!required, "REQUIRE_TPM=1, а SWTPM не задан");
        eprintln!("пропущен: нет SWTPM");
    }
    path
}

/// Счётчик переживает перезагрузку, а удалённый и созданный заново не
/// возвращается к прежним значениям.
#[test]
fn the_counter_never_goes_back() {
    let Some(swtpm) = swtpm() else { return };
    let base = std::env::temp_dir().join(format!("wsos-tpm-count-{}", std::process::id()));
    let tpm = Tpm::start(&swtpm, &base);
    assert_eq!(wait(count(&tpm)), Ok(Count::Absent));
    assert!(wait(advance(&tpm)).is_err());
    wait(make_counter(&tpm)).unwrap();
    assert_eq!(wait(count(&tpm)), Ok(Count::Unused));
    let first = wait(advance(&tpm)).unwrap();
    assert_eq!(wait(advance(&tpm)), Ok(first + 1));
    assert_eq!(wait(count(&tpm)), Ok(Count::At(first + 1)));
    drop(tpm);
    let tpm = Tpm::start(&swtpm, &base);
    assert_eq!(wait(count(&tpm)), Ok(Count::At(first + 1)));
    tpm.undefine();
    assert_eq!(wait(count(&tpm)), Ok(Count::Absent));
    wait(make_counter(&tpm)).unwrap();
    assert!(wait(advance(&tpm)).unwrap() > first + 1);
    drop(tpm);
    let _ = std::fs::remove_dir_all(&base);
}

/// Отметка переживает перезагрузку, повтор её не портит, а удалённой нет.
#[test]
fn the_start_mark_comes_and_goes() {
    let Some(swtpm) = swtpm() else { return };
    let base = std::env::temp_dir().join(format!("wsos-tpm-start-{}", std::process::id()));
    let tpm = Tpm::start(&swtpm, &base);
    assert_eq!(wait(starting(&tpm)), Ok(false));
    wait(started(&tpm)).unwrap();
    for _ in 0..2 {
        wait(start(&tpm)).unwrap();
        assert_eq!(wait(starting(&tpm)), Ok(true));
    }
    wait(make_counter(&tpm)).unwrap();
    let first = wait(advance(&tpm)).unwrap();
    drop(tpm);
    let tpm = Tpm::start(&swtpm, &base);
    assert_eq!(wait(starting(&tpm)), Ok(true));
    wait(started(&tpm)).unwrap();
    assert_eq!(wait(starting(&tpm)), Ok(false));
    assert_eq!(wait(count(&tpm)), Ok(Count::At(first)));
    drop(tpm);
    let _ = std::fs::remove_dir_all(&base);
}

/// Запись заменяется целиком и переживает перезагрузку; счётчику не мешает.
#[test]
fn the_record_survives_a_reboot() {
    let Some(swtpm) = swtpm() else { return };
    let base = std::env::temp_dir().join(format!("wsos-tpm-record-{}", std::process::id()));
    let tpm = Tpm::start(&swtpm, &base);
    assert_eq!(wait(record(&tpm)), Ok(None));
    wait(make_counter(&tpm)).unwrap();
    let first = wait(advance(&tpm)).unwrap();
    for fill in [1, 2] {
        wait(set_record(&tpm, &[fill; RECORD_LEN])).unwrap();
        assert_eq!(wait(record(&tpm)), Ok(Some([fill; RECORD_LEN])));
    }
    drop(tpm);
    let tpm = Tpm::start(&swtpm, &base);
    assert_eq!(wait(record(&tpm)), Ok(Some([2; RECORD_LEN])));
    assert_eq!(wait(count(&tpm)), Ok(Count::At(first)));
    drop(tpm);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn seals_and_unseals() {
    let Some(swtpm) = swtpm() else { return };
    let base = std::env::temp_dir().join(format!("wsos-tpm-{}", std::process::id()));
    let secret = *b"0123456789abcdef-vault-key-value";
    let zero = [0; 32];
    let nine = sha(&[&zero, &sha(&[b"image"])]);
    let kernel = [7; 32];
    let image = policy(&[zero, zero, zero, nine, release_pcr(None)]);
    let release = policy(&[zero, zero, zero, nine, release_pcr(Some(&kernel))]);
    let tpm = Tpm::start(&swtpm, &base.join("a"));
    tpm.event(9, b"image");
    let blobs = wait(seal(&tpm, &secret, &[image, release])).unwrap();
    assert_eq!(blobs.len(), 2);
    // Ядро не измерено: не открывается ничего (аудит 2026-12-23, В-1).
    assert!(wait(unseal(&tpm, &blobs[0], &PCRS)).is_err());
    let refused = wait(unseal(&tpm, &blobs[1], &PCRS)).unwrap_err();
    assert!(refused.contains("0x15e"), "{refused}");

    // Ядро выпуска измерено: открывается его копия, копия образа — нет.
    let mut data = wsos_tpm::RELEASE_TAG.to_vec();
    data.extend(kernel);
    tpm.event(11, &data);
    assert_eq!(**wait(unseal(&tpm, &blobs[1], &PCRS)).unwrap(), secret);
    assert!(wait(unseal(&tpm, &blobs[0], &PCRS)).is_err());

    // Ключа нет ни в одной команде и ни в одном ответе.
    let wire = tpm.wire.borrow();
    assert!(wire.len() > 1000);
    assert!(!wire.windows(8).any(|w| secret.windows(8).any(|s| s == w)));
    drop(wire);

    // Объекты и сессии сняты: у TPM их помещаются единицы. И после ошибок.
    for i in 0..12 {
        assert!(wait(unseal(&tpm, &blobs[0], &PCRS)).is_err(), "{i}");
        wait(unseal(&tpm, &blobs[1], &PCRS)).unwrap();
        wait(seal(&tpm, &secret, &[image])).unwrap();
    }
    // Подделанный ответ и испорченный блок.
    tpm.spoil.set(0x15e);
    let forged = wait(unseal(&tpm, &blobs[1], &PCRS)).unwrap_err();
    assert!(forged.contains("forged"), "{forged}");
    tpm.spoil.set(0x153);
    assert!(
        wait(seal(&tpm, &secret, &[image]))
            .unwrap_err()
            .contains("forged")
    );
    tpm.spoil.set(0);
    let mut bad = blobs[1].clone();
    bad[40] ^= 1;
    assert!(wait(unseal(&tpm, &bad, &PCRS)).is_err());
    assert!(wait(unseal(&tpm, &blobs[1][..50], &PCRS)).is_err());
    drop(tpm);

    // Перезагрузка: регистры снова нулевые, ключ хранения тот же.
    let tpm = Tpm::start(&swtpm, &base.join("a"));
    assert!(wait(unseal(&tpm, &blobs[0], &PCRS)).is_err());
    tpm.event(9, b"image");
    assert!(wait(unseal(&tpm, &blobs[0], &PCRS)).is_err());
    // Ядро образа измерило себя: открывается его копия, копия выпуска — нет.
    tpm.event(11, &wsos_tpm::IMAGE_TAG);
    assert_eq!(**wait(unseal(&tpm, &blobs[0], &PCRS)).unwrap(), secret);
    assert!(wait(unseal(&tpm, &blobs[1], &PCRS)).is_err());
    drop(tpm);

    // Другой TPM с теми же значениями регистров.
    let tpm = Tpm::start(&swtpm, &base.join("b"));
    tpm.event(9, b"image");
    tpm.event(11, &wsos_tpm::IMAGE_TAG);
    assert!(wait(unseal(&tpm, &blobs[0], &PCRS)).is_err());
    drop(tpm);
    std::fs::remove_dir_all(&base).unwrap();
}

/// Драйвер UEFI, измеренный до загрузчика, закрывает ключ; копию прежнего ядра,
/// которая драйверов не называла, — нет, и открыть её можно только по-старому.
#[test]
fn a_uefi_driver_locks_the_key() {
    let Some(swtpm) = swtpm() else { return };
    let base = std::env::temp_dir().join(format!("wsos-tpm-drivers-{}", std::process::id()));
    let secret = [5; 32];
    let zero = [0; 32];
    let nine = sha(&[&zero, &sha(&[b"image"])]);
    let values = [zero, zero, zero, nine, release_pcr(None)];
    let boot = |driver: bool| {
        let tpm = Tpm::start(&swtpm, &base);
        if driver {
            tpm.event(2, b"driver");
        }
        tpm.event(9, b"image");
        tpm.event(11, &wsos_tpm::IMAGE_TAG);
        tpm
    };
    let tpm = boot(false);
    let blobs = wait(seal(&tpm, &secret, &[policy(&values), old_policy(&values)])).unwrap();
    assert_eq!(**wait(unseal(&tpm, &blobs[0], &PCRS)).unwrap(), secret);
    assert_eq!(**wait(unseal(&tpm, &blobs[1], &OLD_PCRS)).unwrap(), secret);
    assert!(wait(unseal(&tpm, &blobs[0], &OLD_PCRS)).is_err());
    assert!(wait(unseal(&tpm, &blobs[1], &PCRS)).is_err());
    drop(tpm);
    let tpm = boot(true);
    assert!(wait(unseal(&tpm, &blobs[0], &PCRS)).is_err());
    assert!(wait(unseal(&tpm, &blobs[0], &OLD_PCRS)).is_err());
    assert_eq!(**wait(unseal(&tpm, &blobs[1], &OLD_PCRS)).unwrap(), secret);
    drop(tpm);
    std::fs::remove_dir_all(&base).unwrap();
}
