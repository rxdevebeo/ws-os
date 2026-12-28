//! Связь с владельцем через ядро (`/run/wsos/out`, `kernel/src/out.rs`):
//! предупреждения в лог машины, состояние для команды `out` и решения об
//! адресах. Файл есть только у программы с `notify = true`; без него
//! предупреждения идут в её вывод.

use std::io::Write;
use std::sync::Mutex;

pub const FILE: &str = "/run/wsos/out";
/// Состояние для консоли, байт.
const MAX_STATUS: usize = 16 * 1024;

pub struct Owner {
    path: String,
    /// Последнее отданное состояние.
    status: Mutex<String>,
    #[cfg(test)]
    pub warnings: Mutex<Vec<String>>,
}

/// Решение владельца: `out approve КАНАЛ ЧТО`, `out deny КАНАЛ ЧТО`.
#[derive(Debug, PartialEq, Eq)]
pub struct Decision {
    pub id: u64,
    pub approve: bool,
    pub channel: String,
    /// Номер адреса или имя хоста.
    pub what: String,
}

impl Owner {
    pub fn new(path: String) -> Owner {
        Owner {
            path,
            status: Mutex::default(),
            #[cfg(test)]
            warnings: Mutex::default(),
        }
    }

    /// Одна запись — одно сообщение ядру.
    fn tell(&self, text: &str) -> bool {
        std::fs::OpenOptions::new()
            .write(true)
            .open(&self.path)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .is_ok()
    }

    /// Предупреждение ядра: дойдёт алертом и видно в `log warnings`.
    pub fn warn(&self, text: &str) {
        #[cfg(test)]
        self.warnings.lock().unwrap().push(text.into());
        if !self.tell(&format!("warning {text}")) {
            say!("WARNING: {text}");
        }
    }

    /// Сообщение о том, что приложение вызывает сколько угодно раз: у ядра
    /// ему свой предел, и предупреждений оно не вытесняет.
    pub fn notice(&self, text: &str) {
        #[cfg(test)]
        self.warnings.lock().unwrap().push(text.into());
        if !self.tell(&format!("notice {text}")) {
            say!("WARNING: {text}");
        }
    }

    pub fn status(&self, text: &str) {
        let mut last = self.status.lock().unwrap_or_else(|e| e.into_inner());
        if *last == text {
            return;
        }
        let mut end = text.len().min(MAX_STATUS);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        if self.tell(&format!("status\n{}", &text[..end])) {
            *last = text.into();
        }
    }

    /// Решения, на которые ещё нет ответа.
    pub fn decisions(&self) -> Vec<Decision> {
        let text = std::fs::read_to_string(&self.path).unwrap_or_default();
        text.lines().filter_map(parse).collect()
    }

    pub fn done(&self, id: u64, result: &Result<String, String>) {
        let (word, text) = match result {
            Ok(text) => ("ok", text),
            Err(text) => ("error", text),
        };
        self.tell(&format!("done {id} {word} {text}"));
    }
}

/// `НОМЕР approve|deny КАНАЛ ЧТО`.
fn parse(line: &str) -> Option<Decision> {
    let mut words = line.split(' ');
    let id = words.next()?.parse().ok()?;
    let approve = match words.next()? {
        "approve" => true,
        "deny" => false,
        _ => return None,
    };
    let (channel, what) = (words.next()?.to_string(), words.next()?.to_string());
    words.next().is_none().then_some(Decision {
        id,
        approve,
        channel,
        what,
    })
}

#[cfg(test)]
mod tests {
    use super::super::scratch;
    use super::*;

    #[test]
    fn talks_to_the_kernel_one_message_at_a_time() {
        let dir = scratch("owner");
        let path = dir.join("out");
        let read = || std::fs::read_to_string(&path).unwrap();
        let owner = Owner::new(path.display().to_string());
        // Файла нет: ничего не создаётся.
        owner.warn("nobody listens");
        assert!(!path.exists());
        assert!(owner.decisions().is_empty());

        std::fs::write(
            &path,
            "7 approve hooks t1\n8 deny hooks a.test\n9 other hooks x\n10 deny x\n",
        )
        .unwrap();
        let all = owner.decisions();
        assert_eq!(all.len(), 2);
        assert!(all[0].approve && !all[1].approve);
        assert_eq!((all[1].id, all[1].what.as_str()), (8, "a.test"));

        std::fs::write(&path, "").unwrap();
        owner.done(7, &Err("no such address".into()));
        assert_eq!(read(), "done 7 error no such address");
        std::fs::write(&path, "").unwrap();
        owner.status("mail: empty");
        assert_eq!(read(), "status\nmail: empty");
        std::fs::write(&path, "").unwrap();
        owner.status("mail: empty");
        assert_eq!(read(), "", "nothing new");
        owner.status(&"я".repeat(MAX_STATUS));
        assert!(read().len() <= MAX_STATUS + 7);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
