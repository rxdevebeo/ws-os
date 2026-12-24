//! Ключи разработки (этап 19): каталог `.wsos` проекта приложения.
//!
//! ```text
//! .wsos/
//!   .gitignore                    «*»: ключи не попадают в репозиторий
//!   keys/release_ed25519[.pub]    подпись выпусков (WSOS_RELEASE_KEY)
//!   keys/console_ed25519[.pub]    вход в консоль SSH (ssh -i, WSOS_SSH_KEY)
//!   keys/ssh/host_ed25519[.pub]   ключ хоста консоли   } WSOS_SSH_DIR
//!   keys/ssh/authorized_keys      кому разрешён вход   } для tools/build.sh
//!   keys/image-secrets/           секреты образа: release/ed25519.pub,
//!                                 ssh/host_ed25519 (зерно, hex),
//!                                 ssh/authorized_keys (копия: ядро образа
//!                                 wsos-dev собрано без ключей), vault/key и
//!                                 audit/key (hex, создаются один раз: том
//!                                 .wsos/data.img читается и после перезапуска) — SECRETS
//!   secrets/                      секреты программ: program/ИМЯ/СЕКРЕТ
//! ```
//!
//! Ключи создаются при первом запуске и дальше не меняются: существующий
//! закрытый ключ читается, а не перезаписывается. Производные файлы
//! (открытые ключи, секреты образа) пишутся заново из закрытых;
//! `authorized_keys` — только если его нет (в него можно дописать свои).
//! Боевой образ эти ключи не принимает: у него свой `release/ed25519.pub` и
//! свои ключи консоли.

use crate::openssh::{self, PrivateKey};
use std::fs;
use std::path::{Path, PathBuf};

/// Каталог `.wsos` по умолчанию — в текущем каталоге (проект приложения).
pub const DEFAULT_DIR: &str = ".wsos";

pub struct DevKeys {
    pub dir: PathBuf,
    pub release: PrivateKey,
    pub console: PrivateKey,
    pub host: PrivateKey,
    /// Какие закрытые ключи созданы этим запуском.
    pub created: Vec<&'static str>,
}

impl DevKeys {
    pub fn keys_dir(&self) -> PathBuf {
        self.dir.join("keys")
    }

    pub fn release_key(&self) -> PathBuf {
        self.keys_dir().join("release_ed25519")
    }

    pub fn console_key(&self) -> PathBuf {
        self.keys_dir().join("console_ed25519")
    }

    pub fn ssh_dir(&self) -> PathBuf {
        self.keys_dir().join("ssh")
    }

    pub fn image_secrets(&self) -> PathBuf {
        self.keys_dir().join("image-secrets")
    }
}

pub(crate) fn private_dir(path: &Path) -> Result<(), String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    #[cfg(windows)]
    return crate::windows::private_dir(path).map_err(err);
    #[cfg(not(windows))]
    {
        fs::create_dir_all(path).map_err(err)?;
        // Подсунутый в репозитории симлинк-каталог не должен уводить права
        // 0700 в его цель (аудит 2026-12-15).
        let meta = fs::symlink_metadata(path).map_err(err)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "{}: expected a real directory, not a symbolic link",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::OpenOptionsExt;
                const O_NOFOLLOW: i32 = 0o400_000;
                const O_DIRECTORY: i32 = 0o200_000;
                let dir = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(O_NOFOLLOW | O_DIRECTORY)
                    .open(path)
                    .map_err(err)?;
                dir.set_permissions(fs::Permissions::from_mode(0o700))
                    .map_err(err)?;
            }
            #[cfg(not(target_os = "linux"))]
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(err)?;
        }
        Ok(())
    }
}

/// Запись файла: закрытый — только владельцу (0600), создаётся сразу с этими
/// правами, без окна, когда его могут прочесть другие.
pub(crate) fn write(path: &Path, text: &str, secret: bool) -> Result<(), String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    #[cfg(windows)]
    if secret {
        let mut file = crate::windows::private_file(path, crate::windows::PrivateFile::Replace)
            .map_err(err)?;
        return std::io::Write::write_all(&mut file, text.as_bytes()).map_err(err);
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if secret { 0o600 } else { 0o644 });
    }
    // Символьная ссылка на месте ключа (чужой репозиторий) не уводит запись
    // в её цель (аудит 2026-12-14, п. 3.5): отказ заранее, а в Linux ещё и
    // O_NOFOLLOW на случай подмены между проверкой и открытием.
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "{}: a symbolic link, not a key file",
            path.display()
        ));
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0o400_000;
        opts.custom_flags(O_NOFOLLOW);
    }
    let mut f = opts.open(path).map_err(err)?;
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        // Файл мог существовать с другими правами.
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(err)?;
    }
    #[cfg(not(unix))]
    let _ = secret;
    std::io::Write::write_all(&mut f, text.as_bytes()).map_err(err)
}

/// Существующий закрытый ключ или новый.
fn load_or_create(
    path: &Path,
    comment: &str,
    name: &'static str,
    created: &mut Vec<&'static str>,
) -> Result<PrivateKey, String> {
    #[cfg(not(windows))]
    let text = fs::read_to_string(path);
    #[cfg(windows)]
    let text = crate::windows::private_file(path, crate::windows::PrivateFile::Existing).and_then(
        |mut file| {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut file, &mut text)?;
            Ok(text)
        },
    );
    match text {
        Ok(text) => PrivateKey::from_openssh(&text).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = PrivateKey::generate(comment)?;
            #[cfg(not(windows))]
            write(path, &key.to_openssh()?, true)?;
            #[cfg(windows)]
            {
                use crate::windows::{PrivateFile, private_file};
                use std::io::Write;
                let err = |e| format!("{}: {e}", path.display());
                let mut file = private_file(path, PrivateFile::New).map_err(err)?;
                if let Err(e) = file.write_all(key.to_openssh()?.as_bytes()) {
                    drop(file);
                    let _ = fs::remove_file(path);
                    return Err(err(e));
                }
            }
            created.push(name);
            Ok(key)
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Создаёт недостающие ключи в `dir` и обновляет производные файлы.
pub fn ensure(dir: &Path) -> Result<DevKeys, String> {
    private_dir(dir)?;
    let ignore = dir.join(".gitignore");
    if !ignore.exists() {
        write(
            &ignore,
            "# WS-OS development keys and secrets (wsos keys): keep out of the repository.\n*\n",
            false,
        )?;
    }
    let keys = dir.join("keys");
    private_dir(&keys)?;
    private_dir(&keys.join("ssh"))?;
    private_dir(&dir.join("secrets"))?;
    let mut created = Vec::new();
    let release = load_or_create(
        &keys.join("release_ed25519"),
        "wsos-dev release",
        "release",
        &mut created,
    )?;
    let console = load_or_create(
        &keys.join("console_ed25519"),
        "wsos-dev console",
        "console",
        &mut created,
    )?;
    let host = load_or_create(
        &keys.join("ssh/host_ed25519"),
        "wsos-dev host",
        "host",
        &mut created,
    )?;
    let dk = DevKeys {
        dir: dir.to_path_buf(),
        release,
        console,
        host,
        created,
    };
    for (path, key) in [
        (dk.release_key(), &dk.release),
        (dk.console_key(), &dk.console),
        (dk.ssh_dir().join("host_ed25519"), &dk.host),
    ] {
        let mut pub_path = path.into_os_string();
        pub_path.push(".pub");
        write(
            Path::new(&pub_path),
            &openssh::public_line(&key.public(), &key.comment),
            false,
        )?;
    }
    let authorized = dk.ssh_dir().join("authorized_keys");
    if !authorized.exists() {
        write(
            &authorized,
            &openssh::public_line(&dk.console.public(), &dk.console.comment),
            false,
        )?;
    }
    let image = dk.image_secrets();
    private_dir(&image)?;
    private_dir(&image.join("release"))?;
    private_dir(&image.join("ssh"))?;
    write(
        &image.join("release/ed25519.pub"),
        &openssh::public_line(&dk.release.public(), &dk.release.comment),
        false,
    )?;
    write(
        &image.join("ssh/host_ed25519"),
        &format!("{}\n", dk.host.seed_hex()),
        true,
    )?;
    let lines =
        fs::read_to_string(&authorized).map_err(|e| format!("{}: {e}", authorized.display()))?;
    write(&image.join("ssh/authorized_keys"), &lines, false)?;
    // Ключи тома и журнала: случайные, один раз. Новый vault/key сделал бы
    // секреты на томе прошлых запусков нечитаемыми.
    for name in ["vault", "audit"] {
        private_dir(&image.join(name))?;
        let path = image.join(name).join("key");
        if !path.exists() {
            let key: [u8; 32] = openssh::random()?;
            let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
            write(&path, &format!("{hex}\n"), true)?;
        }
    }
    Ok(dk)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wsos-devkeys-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    /// Чужой проект с подложенной ссылкой: ни ключ, ни права по ней не уходят.
    #[cfg(unix)]
    #[test]
    fn a_planted_link_gets_neither_a_key_nor_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let d = std::env::temp_dir().join(format!("wsos-devkeys-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("victim")).unwrap();
        fs::set_permissions(d.join("victim"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink("victim", d.join("keys")).unwrap();
        assert!(private_dir(&d.join("keys")).unwrap_err().contains("not a symbolic link"));
        let mode = |name: &str| fs::metadata(d.join(name)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("victim"), 0o755);

        fs::write(d.join("file"), "mine").unwrap();
        symlink("file", d.join("key")).unwrap();
        for secret in [false, true] {
            assert!(write(&d.join("key"), "new", secret).unwrap_err().contains("a symbolic link"));
        }
        assert_eq!(fs::read(d.join("file")).unwrap(), b"mine");
        // Ключ на месте открытого файла закрывается от других.
        fs::set_permissions(d.join("file"), fs::Permissions::from_mode(0o644)).unwrap();
        write(&d.join("file"), "key", true).unwrap();
        assert_eq!(mode("file"), 0o600);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn creates_once_and_keeps_keys() {
        let dir = temp("once");
        let first = ensure(&dir).unwrap();
        assert_eq!(first.created, ["release", "console", "host"]);
        let release = first.release.public();
        // Своя строка в authorized_keys переживает повторный запуск.
        let authorized = first.ssh_dir().join("authorized_keys");
        let mut text = fs::read_to_string(&authorized).unwrap();
        text.push_str("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOr extra\n");
        fs::write(&authorized, &text).unwrap();

        let second = ensure(&dir).unwrap();
        assert!(second.created.is_empty());
        assert_eq!(second.release.public(), release);
        assert_eq!(fs::read_to_string(&authorized).unwrap(), text);
        // Секреты образа — от тех же ключей, в форматах ядра.
        let pubkey =
            fs::read_to_string(second.image_secrets().join("release/ed25519.pub")).unwrap();
        assert_eq!(openssh::parse_public(&pubkey).unwrap().key, release);
        let seed = fs::read_to_string(second.image_secrets().join("ssh/host_ed25519")).unwrap();
        assert_eq!(seed.trim(), second.host.seed_hex());
        // Ключи консоли — и в секретах образа (ядро wsos-dev без вшитых).
        assert_eq!(
            fs::read_to_string(second.image_secrets().join("ssh/authorized_keys")).unwrap(),
            text
        );
        assert_eq!(
            fs::read_to_string(dir.join(".gitignore"))
                .unwrap()
                .lines()
                .last(),
            Some("*")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(second.release_key())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn broken_key_is_an_error_not_replaced() {
        let dir = temp("broken");
        ensure(&dir).unwrap();
        let path = dir.join("keys/release_ed25519");
        fs::write(&path, "garbage").unwrap();
        assert!(ensure(&dir).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "garbage");
        let _ = fs::remove_dir_all(&dir);
    }
}
