//! `wsos update`: тот же выпуск на новой базе. Приложение, манифест, сайт и
//! ядро берутся из файла выпуска, который работает на сервере (SHA-256
//! сходится), а не из рабочего каталога: там уже может быть другой код, и
//! исправление библиотеки выкатило бы его заодно.
//!
//! Порядок: разница пакетов — `wsos dev test` — выкатка с `--check`, которая
//! при сбое сама возвращает прежний выпуск.

use crate::bundle;
use crate::console::Console;
use crate::json::Value;
use crate::{audit, devkeys, safefs};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use wsos_manifest::components;

/// Части выпуска, разложенные по файлам.
pub struct Parts {
    pub manifest: PathBuf,
    /// Готовый архив слоя приложения.
    pub app: PathBuf,
    pub site: Option<PathBuf>,
    pub kernel: Option<PathBuf>,
    sha256: String,
}

/// Файл выпуска последней выкатки.
pub fn last_release(dir: &Path) -> PathBuf {
    dir.join("deploy/release.img")
}

pub fn work_dir(dir: &Path) -> Result<PathBuf, String> {
    let work = dir.join("update");
    devkeys::private_dir(dir)?;
    devkeys::private_dir(&work)?;
    Ok(work)
}

/// Разделы, которые `console::deploy` соберёт заново из частей и новой базы.
/// Выпуск с другим разделом (`secrets` у `wsos bundle`) молча потерял бы его.
const KNOWN: &[&str] = &[
    "manifest",
    "rootfs",
    "site",
    "kernel",
    "kernel.ref",
    "base",
    wsos_manifest::bundle::BASE_TIMES,
    components::SECTION,
    wsos_manifest::configs::SECTION,
    wsos_manifest::needs::SECTION,
    "id",
];

pub fn unpack(release: &Path, work: &Path) -> Result<Parts, String> {
    let err = |e: &str| format!("{}: {e}", release.display());
    let data = fs::read(release).map_err(|e| err(&format!("{e} (--release: the file of the release the server runs)")))?;
    let table = wsos_manifest::bundle::sections(&data).ok_or_else(|| err("not a release file"))?;
    if let Some(s) = table.iter().find(|s| !KNOWN.contains(&s.name.as_str())) {
        return Err(err(&format!("wsos update does not carry the section {:?} over: build the release again and use wsos deploy", s.name)));
    }
    let part = |name: &str, file: &str| -> Result<Option<PathBuf>, String> {
        let Some(s) = table.iter().find(|s| s.name == name) else {
            return Ok(None);
        };
        let end = s.offset.checked_add(s.len).ok_or_else(|| err("the file is damaged"))?;
        let bytes = data
            .get(s.offset as usize..end as usize)
            .ok_or_else(|| err("the file is cut off"))?;
        let path = work.join(file);
        safefs::place(&path, &[bytes], true).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Some(path))
    };
    let need = |found: Option<PathBuf>, what: &str| {
        found.ok_or_else(|| err(&format!("the release has no {what}")))
    };
    Ok(Parts {
        manifest: need(part("manifest", "wsos.toml")?, "manifest")?,
        app: need(part("rootfs", "app.cpio")?, "application")?,
        site: part("site", "site.img")?,
        kernel: part("kernel", "release.kernel")?,
        sha256: bundle::hex(&Sha256::digest(&data)),
    })
}

/// Что работает на сервере: SHA-256 выпуска (начало) и база.
fn running(host: &str, state: &Value) -> Result<(String, Option<String>), String> {
    let Some(slot) = state.get("running").str() else {
        return Err(format!("{host} runs its image, not a release: use wsos deploy"));
    };
    if state.get("trial").is_true() {
        return Err(format!(
            "a release is on trial on {host}: wsos confirm {host} or wsos rollback {host} first"
        ));
    }
    let sha = state
        .get("slots")
        .items()
        .iter()
        .find(|s| s.get("slot").str() == Some(slot))
        .and_then(|s| s.get("sha256").str())
        .filter(|s| s.len() >= 16)
        .ok_or_else(|| format!("{host} does not say which release it runs"))?;
    Ok((sha.into(), state.get("base").str().map(String::from)))
}

/// Пакет базы: экосистема без выпуска дистрибутива (`Alpine:v3.24` и
/// `Alpine:v3.25` — один `openssl`) и имя.
type Packages<'a> = BTreeMap<(&'a str, &'a str), BTreeSet<&'a str>>;

fn packages(text: &str) -> Result<Packages<'_>, String> {
    let mut out = Packages::new();
    for c in components::parse(text)?.into_iter().filter(|c| c.layer == "base") {
        let family = c.ecosystem.split(':').next().unwrap_or_default();
        out.entry((family, c.name)).or_default().insert(c.version);
    }
    Ok(out)
}

/// Разница баз: строки и пакеты, которые стали старше.
fn difference(old: &Packages, new: &Packages) -> (Vec<String>, Vec<String>) {
    let list = |v: &BTreeSet<&str>| v.iter().copied().collect::<Vec<_>>().join(", ");
    let newest = |v: &BTreeSet<&str>| v.iter().map(|v| audit::numbers(v)).max().unwrap_or_default();
    let (mut lines, mut older) = (Vec::new(), Vec::new());
    for (key @ (_, name), was) in old {
        match new.get(key) {
            None => lines.push(format!("- {name} {}", list(was))),
            Some(now) if now != was => {
                let back = newest(now) < newest(was);
                let mark = if back { " (OLDER)" } else { "" };
                lines.push(format!("~ {name} {} -> {}{mark}", list(was), list(now)));
                if back {
                    older.push((*name).to_string());
                }
            }
            Some(_) => {}
        }
    }
    for ((_, name), now) in new.iter().filter(|(key, _)| !old.contains_key(key)) {
        lines.push(format!("+ {name} {}", list(now)));
    }
    (lines, older)
}

/// Что меняет новая база. `None` — на сервере она и работает.
pub struct Plan {
    /// Начало SHA-256 новой базы.
    pub base: String,
}

pub fn plan(host: &str, parts: &Parts, release: &Path, base: &Path, allow_older: bool) -> Result<Option<Plan>, String> {
    let console = Console::new(host);
    let state = console.ask(&["release"]).map_err(|e| format!("{host}: {e}"))?;
    let (sha, runs) = running(host, &state)?;
    if !parts.sha256.starts_with(&sha) {
        return Err(format!(
            "{host} runs the release {sha}, and {} is {}: name the file of the running release with --release, or use wsos deploy with the code you want there",
            release.display(),
            &parts.sha256[..sha.len().min(64)]
        ));
    }
    let new = bundle::base_archive(base)?;
    let ours = String::from_utf8_lossy(&bundle::base_ref(&new.archive))[..12].to_string();
    if runs.as_deref() == Some(&ours) {
        say!("{host} already runs the base {ours}: nothing to update");
        return Ok(None);
    }
    let text = new.components.ok_or_else(|| {
        format!(
            "{}.components is missing: without the list of packages it is not known what the new base changes (tools/base-id.sh writes it)",
            base.display()
        )
    })?;
    let now = packages(&text)?;
    say!("{host}: base {} -> {ours}, the application and the manifest stay", runs.as_deref().unwrap_or("-"));
    let mut older = Vec::new();
    match console.output(&["release", "components"]).and_then(|t| Ok((packages(&t)?.len(), t))) {
        Ok((n, t)) if n > 0 => {
            let (lines, back) = difference(&packages(&t)?, &now);
            for l in &lines {
                say!("  {l}");
            }
            if lines.is_empty() {
                say!("  the same packages, built differently");
            }
            older = back;
        }
        // Выпуск, собранный до появления списка: сравнить не с чем.
        _ => say!("  the running release does not list its packages: no comparison; the new base has {}", now.len()),
    }
    if !older.is_empty() && !allow_older {
        return Err(format!(
            "the new base is older in {}: update the sources of the base and build it again (--allow-older: deploy it anyway)",
            older.join(", ")
        ));
    }
    Ok(Some(Plan { base: ours }))
}

/// Путь страницы из `--check`: ту же страницу проверяет `wsos dev test`.
pub fn page(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    rest.find('/').map(|i| &rest[i..])
}

/// После выкатки: работает новая база, а файл нового выпуска — на месте
/// прежнего, для следующего обновления.
pub fn finish(host: &str, plan: &Plan, work: &Path, dir: &Path) -> Result<(), String> {
    let state = Console::new(host).ask(&["release"]).map_err(|e| format!("{host}: {e}"))?;
    if state.get("base").str() != Some(&plan.base) {
        return Err(format!(
            "{host} runs the base {}, not {}: see wsos doctor {host}",
            state.get("base").str().unwrap_or("of its image"),
            plan.base
        ));
    }
    let deploy = dir.join("deploy");
    devkeys::private_dir(&deploy)?;
    let new = last_release(dir);
    // Контейнер — последним: он и говорит, что остальное на месте.
    for suffix in [".sig", ".base", ".base.components", ""] {
        let from = bundle::suffixed(&work.join("release.img"), suffix);
        if from.exists() {
            fs::rename(&from, bundle::suffixed(&new, suffix)).map_err(|e| format!("{}: {e}", from.display()))?;
        }
    }
    clear(work);
    say!("{host} is updated: base {}. Its release file: {}", plan.base, new.display());
    Ok(())
}

/// Убрать разложенные части: код приложения и манифест.
pub fn clear(work: &Path) {
    for name in ["wsos.toml", "app.cpio", "site.img", "release.kernel"] {
        let _ = fs::remove_file(work.join(name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn difference_of_bases() {
        let old = "components 1\nbase Alpine:v3.24 openssl 3.5.9-r0\nbase Alpine:v3.24 zlib 1.3.2-r0\n\
                   base Alpine:v3.24 musl 1.2.6-r1\nbase ? bin/x -\napp npm hono 4.6.1\n";
        let new = "components 1\nbase Alpine:v3.25 openssl 3.5.10-r0\nbase Alpine:v3.25 zlib 1.3.1-r0\n\
                   base Alpine:v3.25 musl 1.2.6-r1\nbase Alpine:v3.25 brotli 1.2.0-r0\n";
        let (lines, older) = difference(&packages(old).unwrap(), &packages(new).unwrap());
        assert_eq!(
            lines,
            [
                "- bin/x -",
                "~ openssl 3.5.9-r0 -> 3.5.10-r0",
                "~ zlib 1.3.2-r0 -> 1.3.1-r0 (OLDER)",
                "+ brotli 1.2.0-r0",
            ]
        );
        assert_eq!(older, ["zlib"]);
        assert!(packages("junk").is_err());
    }

    #[test]
    fn running_release() {
        let v = |t: &str| Value::parse(t).unwrap();
        let slots = r#""slots":[{"slot":"A","sha256":"00"},{"slot":"B","sha256":"0123456789abcdef"}]"#;
        let state = v(&format!(r#"{{"running":"B","trial":false,"base":"abc",{slots}}}"#));
        assert_eq!(running("h", &state).unwrap(), ("0123456789abcdef".into(), Some("abc".into())));
        let trial = v(&format!(r#"{{"running":"B","trial":true,{slots}}}"#));
        assert!(running("h", &trial).unwrap_err().contains("on trial"));
        // Обрезанная сумма подошла бы к чужому файлу.
        let short = v(&format!(r#"{{"running":"A","trial":false,{slots}}}"#));
        assert!(running("h", &short).unwrap_err().contains("does not say"));
        assert!(running("h", &v(r#"{"running":null}"#)).unwrap_err().contains("not a release"));
    }

    #[test]
    fn release_with_another_section_is_refused() {
        let work = std::env::temp_dir().join(format!("wsos-update-{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();
        let file = work.join("r.img");
        let build = |extra: &[&'static str]| {
            let mut s = vec![("rootfs", b"layer".to_vec()), ("manifest", b"m".to_vec())];
            s.extend(extra.iter().map(|n| (*n, b"x".to_vec())));
            fs::write(&file, bundle::container(&mut s).unwrap()).unwrap();
        };
        build(&["secrets"]);
        assert!(unpack(&file, &work).err().unwrap().contains("\"secrets\" over"));
        build(&[]);
        let parts = unpack(&file, &work).unwrap();
        assert_eq!(fs::read(&parts.app).unwrap(), b"layer");
        assert!(parts.site.is_none() && parts.kernel.is_none());
        clear(&work);
        assert!(!parts.app.exists() && !parts.manifest.exists());
        fs::write(&file, "junk").unwrap();
        assert!(unpack(&file, &work).err().unwrap().contains("not a release file"));
        fs::remove_dir_all(&work).unwrap();
    }

    #[test]
    fn page_of_a_check() {
        assert_eq!(page("https://example.com/orders?x=1"), Some("/orders?x=1"));
        assert_eq!(page("https://example.com"), None);
        assert_eq!(page("/orders"), None);
    }
}
