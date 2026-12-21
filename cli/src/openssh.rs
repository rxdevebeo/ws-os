//! Форматы OpenSSH без `ssh-keygen`: закрытый ключ ed25519 без парольной
//! фразы (`PROTOCOL.key`), открытый ключ одной строкой и подпись файла
//! (`PROTOCOL.sshsig`). Файлы взаимозаменяемы с `ssh-keygen -t ed25519 -N ''`
//! и `ssh-keygen -Y sign`: ключ, созданный здесь, годится для `ssh -i`, а
//! подпись проверяет ядро (`kernel/src/release.rs`) и
//! `ssh-keygen -Y check-novalidate`.

use sha2::Digest;
use std::io::Read;
use wsos_manifest::keys::{base64_decode, base64_encode};
use wsos_manifest::release::{Hash, SshSig};

const KEY_MAGIC: &[u8] = b"openssh-key-v1\0";
const KEY_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const KEY_END: &str = "-----END OPENSSH PRIVATE KEY-----";
const SIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const SIG_END: &str = "-----END SSH SIGNATURE-----";
const ED25519: &[u8] = b"ssh-ed25519";

/// Ключ ed25519: зерно закрытого (32 байта) и комментарий.
pub struct PrivateKey {
    seed: [u8; 32],
    pub comment: String,
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        // Без зависимости zeroize: зерно не остаётся в освобождённой памяти.
        for b in &mut self.seed {
            // SAFETY: запись в собственный массив; volatile — чтобы
            // компилятор не выбросил запись перед освобождением.
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Result<u32, String> {
        let (n, rest) = self
            .0
            .split_first_chunk::<4>()
            .ok_or("OpenSSH key is truncated")?;
        self.0 = rest;
        Ok(u32::from_be_bytes(*n))
    }

    fn string(&mut self) -> Result<&'a [u8], String> {
        let n = self.u32()? as usize;
        let (s, rest) = self
            .0
            .split_at_checked(n)
            .ok_or("OpenSSH key is truncated")?;
        self.0 = rest;
        Ok(s)
    }
}

/// Двоичный открытый ключ SSH: `ssh-ed25519` и 32 байта.
pub fn public_blob(key: &[u8; 32]) -> Vec<u8> {
    let mut b = Vec::with_capacity(51);
    put_string(&mut b, ED25519);
    put_string(&mut b, key);
    b
}

/// Строка открытого ключа, как в `.pub` и `authorized_keys`.
pub fn public_line(key: &[u8; 32], comment: &str) -> String {
    let b64 = base64_encode(&public_blob(key), true);
    if comment.is_empty() {
        format!("ssh-ed25519 {b64}\n")
    } else {
        format!("ssh-ed25519 {b64} {comment}\n")
    }
}

/// Отпечаток SHA256, как у `ssh-keygen -l`.
pub fn fingerprint(key: &[u8; 32]) -> String {
    let digest = sha2::Sha256::digest(public_blob(key));
    format!("SHA256:{}", base64_encode(&digest, false))
}

/// То же для ключа из файла `.pub`: у аппаратного в отпечаток входит приложение.
pub fn key_fingerprint(key: &wsos_manifest::keys::Key) -> String {
    let digest = sha2::Sha256::digest(key.blob());
    format!("SHA256:{}", base64_encode(&digest, false))
}

/// Текст в рамке PEM: base64 по 70 знаков, как у OpenSSH.
fn armor(begin: &str, end: &str, data: &[u8]) -> String {
    let b64 = base64_encode(data, true);
    let mut s = String::with_capacity(b64.len() + b64.len() / 70 + begin.len() + end.len() + 3);
    s.push_str(begin);
    s.push('\n');
    for line in b64.as_bytes().chunks(70) {
        s.push_str(core::str::from_utf8(line).unwrap_or_default());
        s.push('\n');
    }
    s.push_str(end);
    s.push('\n');
    s
}

fn unarmor(text: &str, begin: &str, end: &str) -> Option<Vec<u8>> {
    let body = text.split(begin).nth(1)?.split(end).next()?;
    let b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    base64_decode(&b64)
}

/// Случайные байты из генератора ОС.
pub fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| format!("OS random number generator: {e}"))?;
    Ok(b)
}

impl PrivateKey {
    /// Новый ключ из генератора ОС.
    pub fn generate(comment: &str) -> Result<PrivateKey, String> {
        Ok(PrivateKey {
            seed: random::<32>()?,
            comment: comment.to_string(),
        })
    }

    pub fn public(&self) -> [u8; 32] {
        wsos_vault::ed25519_public(&self.seed)
    }

    /// Зерно в hex: формат `ssh/host_ed25519` в секретах образа
    /// (`tools/ssh-keys.py host-seed`).
    pub fn seed_hex(&self) -> String {
        self.seed.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Файл закрытого ключа OpenSSH без шифрования.
    pub fn to_openssh(&self) -> Result<String, String> {
        let public = self.public();
        let check = u32::from_ne_bytes(random::<4>()?);
        let mut private = Vec::with_capacity(160);
        private.extend_from_slice(&check.to_be_bytes());
        private.extend_from_slice(&check.to_be_bytes());
        put_string(&mut private, ED25519);
        put_string(&mut private, &public);
        let mut both = [0u8; 64];
        both[..32].copy_from_slice(&self.seed);
        both[32..].copy_from_slice(&public);
        put_string(&mut private, &both);
        // zeroize — запись, которую компилятор не выбросит (проход 3, L2).
        wsos_vault::Zeroize::zeroize(&mut both);
        put_string(&mut private, self.comment.as_bytes());
        // Дополнение 1, 2, 3… до кратного размеру блока (8 у "none").
        let mut pad = 1u8;
        while private.len() % 8 != 0 {
            private.push(pad);
            pad += 1;
        }
        let mut data = Vec::with_capacity(private.len() + 128);
        data.extend_from_slice(KEY_MAGIC);
        put_string(&mut data, b"none");
        put_string(&mut data, b"none");
        put_string(&mut data, b"");
        data.extend_from_slice(&1u32.to_be_bytes());
        put_string(&mut data, &public_blob(&public));
        put_string(&mut data, &private);
        wsos_vault::Zeroize::zeroize(&mut private);
        let text = armor(KEY_BEGIN, KEY_END, &data);
        wsos_vault::Zeroize::zeroize(&mut data);
        Ok(text)
    }

    /// Разбирает закрытый ключ OpenSSH (`ssh-keygen -t ed25519 -N ''`).
    pub fn from_openssh(text: &str) -> Result<PrivateKey, String> {
        let data = unarmor(text, KEY_BEGIN, KEY_END).ok_or("not an OpenSSH private key")?;
        let rest = data
            .strip_prefix(KEY_MAGIC)
            .ok_or("not an OpenSSH private key")?;
        let mut r = Reader(rest);
        if r.string()? != b"none" {
            return Err("the key is protected by a passphrase; a key without one is needed".into());
        }
        let _kdf = r.string()?;
        let _kdfopts = r.string()?;
        if r.u32()? != 1 {
            return Err("the file holds more than one key".into());
        }
        let _public = r.string()?;
        let mut p = Reader(r.string()?);
        if p.u32()? != p.u32()? {
            return Err("OpenSSH key is damaged (check numbers differ)".into());
        }
        match p.string()? {
            name if name == ED25519 => {}
            name if name == wsos_manifest::hardware::NAME.as_bytes() => {
                return Err("the key is in a hardware device: ssh-keygen signs with it".into());
            }
            _ => return Err("an ssh-ed25519 key is required".into()),
        }
        let public: [u8; 32] = p
            .string()?
            .try_into()
            .map_err(|_| "ed25519 key has the wrong length")?;
        let both = p.string()?;
        let seed: [u8; 32] = both
            .get(..32)
            .and_then(|s| s.try_into().ok())
            .ok_or("ed25519 key has the wrong length")?;
        let comment = String::from_utf8_lossy(p.string()?).into_owned();
        let key = PrivateKey { seed, comment };
        if key.public() != public {
            return Err("the public key does not match the private key".into());
        }
        Ok(key)
    }

    /// Подпись потока `data` для пространства имён `namespace` (sha512), как
    /// `ssh-keygen -Y sign -n NAMESPACE`.
    pub fn sign(&self, namespace: &str, data: impl Read) -> Result<String, String> {
        let digest = hash_stream(Hash::Sha512, data)?;
        let public = self.public();
        let template = SshSig {
            key: public,
            namespace: namespace.to_string(),
            hash: Hash::Sha512,
            signature: [0; 64],
            stamp: None,
        };
        let signature = wsos_vault::ed25519_sign(&self.seed, &template.signed_data(&digest));
        let mut sig = Vec::with_capacity(83);
        put_string(&mut sig, ED25519);
        put_string(&mut sig, &signature);
        let mut blob = Vec::with_capacity(200);
        blob.extend_from_slice(b"SSHSIG");
        blob.extend_from_slice(&1u32.to_be_bytes());
        put_string(&mut blob, &public_blob(&public));
        put_string(&mut blob, namespace.as_bytes());
        put_string(&mut blob, b"");
        put_string(&mut blob, b"sha512");
        put_string(&mut blob, &sig);
        Ok(armor(SIG_BEGIN, SIG_END, &blob))
    }
}

/// Открытый ключ из строки `ssh-ed25519 AAAA… [комментарий]` или
/// `sk-ssh-ed25519@openssh.com AAAA…`.
pub fn parse_public(text: &str) -> Result<wsos_manifest::keys::Key, String> {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or("empty public key file")?;
    wsos_manifest::keys::Key::parse(line).map_err(String::from)
}

fn hash_stream(hash: Hash, mut data: impl Read) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; 1 << 16];
    let mut h256 = sha2::Sha256::new();
    let mut h512 = sha2::Sha512::new();
    loop {
        let n = data.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break;
        }
        match hash {
            Hash::Sha256 => h256.update(&buf[..n]),
            Hash::Sha512 => h512.update(&buf[..n]),
        }
    }
    Ok(match hash {
        Hash::Sha256 => h256.finalize().to_vec(),
        Hash::Sha512 => h512.finalize().to_vec(),
    })
}

/// Проверка подписи так же, как ядро: ключ, пространство имён, подпись.
pub fn verify(
    sig_text: &str,
    key: &wsos_manifest::keys::Key,
    namespace: &str,
    data: impl Read,
) -> Result<(), String> {
    let sig = SshSig::parse(sig_text).map_err(String::from)?;
    if sig.key != key.key {
        return Err(format!(
            "signed by another key ({}), not {}",
            fingerprint(&sig.key),
            key_fingerprint(key)
        ));
    }
    if sig.namespace != namespace {
        return Err(format!(
            "signature namespace is {}, not {namespace}",
            sig.namespace
        ));
    }
    let digest = hash_stream(sig.hash, data)?;
    let signed = wsos_manifest::hardware::signed(
        key.kind,
        sig.stamp,
        &sig.signed_data(&digest),
        |d| sha2::Sha256::digest(d).into(),
    )?;
    if wsos_vault::ed25519_verify(&sig.key, &signed, &sig.signature) {
        Ok(())
    } else {
        Err("signature does not match".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trusted(k: &PrivateKey) -> wsos_manifest::keys::Key {
        wsos_manifest::keys::Key::admin(k.public(), "")
    }

    #[test]
    fn private_key_round_trip() {
        let k = PrivateKey::generate("wsos-dev test").unwrap();
        let text = k.to_openssh().unwrap();
        assert!(text.starts_with(KEY_BEGIN));
        let back = PrivateKey::from_openssh(&text).unwrap();
        assert_eq!(back.public(), k.public());
        assert_eq!(back.comment, "wsos-dev test");
    }

    /// Подпись устройства FIDO2: `signed` — приложение, флаги и счётчик под
    /// подписью, `sent` — флаги и счётчик, которые стоят в ней рядом.
    fn device(k: &PrivateKey, data: &[u8], signed: (&str, [u8; 5]), sent: [u8; 5]) -> String {
        const NAME: &[u8] = wsos_manifest::hardware::NAME.as_bytes();
        let mut head = b"SSHSIG".to_vec();
        for part in [&b"wsos-release"[..], b"", b"sha512"] {
            put_string(&mut head, part);
        }
        put_string(&mut head, &sha2::Sha512::digest(data));
        let mut m = sha2::Sha256::digest(signed.0).to_vec();
        m.extend(signed.1);
        m.extend(sha2::Sha256::digest(&head));
        let mut sig = Vec::new();
        put_string(&mut sig, NAME);
        put_string(&mut sig, &wsos_vault::ed25519_sign(&k.seed, &m));
        sig.extend(sent);
        let mut public = Vec::new();
        put_string(&mut public, NAME);
        put_string(&mut public, &k.public());
        put_string(&mut public, b"ssh:");
        let mut blob = b"SSHSIG\0\0\0\x01".to_vec();
        for part in [&public[..], b"wsos-release", b"", b"sha512", &sig] {
            put_string(&mut blob, part);
        }
        armor(SIG_BEGIN, SIG_END, &blob)
    }

    #[test]
    fn hardware_signatures() {
        use wsos_manifest::hardware::Kind;
        const TOUCH: [u8; 5] = [1, 0, 0, 0, 7];
        const PIN: [u8; 5] = [5, 0, 0, 0, 7];
        let k = PrivateKey::generate("").unwrap();
        let data = b"release image bytes";
        let check = |kind, sig: &str, data: &[u8]| {
            let mut key = trusted(&k);
            key.kind = kind;
            verify(sig, &key, "wsos-release", data)
        };
        let good = device(&k, data, ("ssh:", TOUCH), TOUCH);
        check(Kind::Touch, &good, data).unwrap();
        check(Kind::Pin, &device(&k, data, ("ssh:", PIN), PIN), data).unwrap();
        assert!(check(Kind::Touch, &good, b"other bytes").is_err());
        assert!(check(Kind::Pin, &good, data).unwrap_err().contains("PIN"));
        // Без касания — отказ, даже если подпись верна.
        let idle = device(&k, data, ("ssh:", [0, 0, 0, 0, 7]), [0, 0, 0, 0, 7]);
        assert!(check(Kind::Touch, &idle, data).unwrap_err().contains("touching"));
        // Приписанные флаги, другой счётчик, чужое приложение.
        for (signed, sent) in [
            (("ssh:", [0, 0, 0, 0, 7]), TOUCH),
            (("ssh:", TOUCH), PIN),
            (("ssh:", TOUCH), [1, 0, 0, 0, 8]),
            (("https://example.com", TOUCH), TOUCH),
        ] {
            let sig = device(&k, data, signed, sent);
            assert!(check(Kind::Touch, &sig, data).is_err(), "{signed:?} {sent:?}");
        }
        // Вид ключа решает доверенная запись, а не подпись.
        assert!(check(Kind::File, &good, data).is_err());
        let plain = k.sign("wsos-release", &data[..]).unwrap();
        assert!(check(Kind::Touch, &plain, data).is_err());
    }

    #[test]
    fn sign_verify_and_reject() {
        let k = PrivateKey::generate("").unwrap();
        let data = b"release image bytes";
        let sig = k.sign("wsos-release", &data[..]).unwrap();
        verify(&sig, &trusted(&k), "wsos-release", &data[..]).unwrap();
        // Тот же разбор, что у ядра.
        let parsed = SshSig::parse(&sig).unwrap();
        assert_eq!(parsed.key, k.public());
        assert_eq!(parsed.hash, Hash::Sha512);
        assert!(verify(&sig, &trusted(&k), "wsos-release", &b"other bytes"[..]).is_err());
        assert!(verify(&sig, &trusted(&k), "file", &data[..]).is_err());
        let other = PrivateKey::generate("").unwrap();
        assert!(verify(&sig, &trusted(&other), "wsos-release", &data[..]).is_err());
    }

    #[test]
    fn public_line_parses_back() {
        let k = PrivateKey::generate("").unwrap();
        let line = public_line(&k.public(), "wsos-dev console");
        assert_eq!(parse_public(&line).unwrap().key, k.public());
        assert!(fingerprint(&k.public()).starts_with("SHA256:"));
    }

    /// Совместимость с OpenSSH: ключ `ssh-keygen` подписывает здесь, подпись
    /// отсюда проверяет `ssh-keygen -Y check-novalidate`, и наоборот.
    #[test]
    fn interoperates_with_ssh_keygen() {
        use std::process::{Command, Stdio};
        if Command::new("ssh-keygen")
            .arg("-?")
            .stderr(Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skip: no ssh-keygen");
            return;
        }
        let dir = std::env::temp_dir().join(format!("wsos-cli-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = dir.join("release.img");
        std::fs::write(&data, b"payload").unwrap();

        // Наш ключ и наша подпись — проверка OpenSSH.
        let ours = PrivateKey::generate("ours").unwrap();
        let sig = dir.join("ours.sig");
        std::fs::write(&sig, ours.sign("wsos-release", &b"payload"[..]).unwrap()).unwrap();
        let ok = Command::new("ssh-keygen")
            .args(["-Y", "check-novalidate", "-n", "wsos-release", "-s"])
            .arg(&sig)
            .stdin(std::fs::File::open(&data).unwrap())
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(ok.success(), "ssh-keygen rejected our signature");

        // Наш файл ключа подписывает в OpenSSH.
        let key = dir.join("ours_key");
        #[cfg(not(windows))]
        std::fs::write(&key, ours.to_openssh().unwrap()).unwrap();
        #[cfg(windows)]
        {
            use crate::windows::{PrivateFile, private_file};
            use std::io::Write;
            private_file(&key, PrivateFile::New)
                .unwrap()
                .write_all(ours.to_openssh().unwrap().as_bytes())
                .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let ok = Command::new("ssh-keygen")
            .args(["-q", "-Y", "sign", "-n", "wsos-release", "-f"])
            .arg(&key)
            .arg(&data)
            .stdin(Stdio::null())
            .status()
            .unwrap();
        assert!(ok.success(), "ssh-keygen did not sign with our key");
        let theirs_sig = std::fs::read_to_string(dir.join("release.img.sig")).unwrap();
        verify(&theirs_sig, &trusted(&ours), "wsos-release", &b"payload"[..]).unwrap();

        // Ключ ssh-keygen читается здесь.
        let theirs = dir.join("theirs");
        let ok = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "theirs", "-f"])
            .arg(&theirs)
            .status()
            .unwrap();
        assert!(ok.success());
        let k = PrivateKey::from_openssh(&std::fs::read_to_string(&theirs).unwrap()).unwrap();
        let public =
            parse_public(&std::fs::read_to_string(theirs.with_extension("pub")).unwrap()).unwrap();
        assert_eq!(k.public(), public.key);
        assert_eq!(k.comment, "theirs");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
