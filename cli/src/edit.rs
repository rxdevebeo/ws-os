//! Правка `wsos.toml` по одному ключу (`wsos ui`): меняется только значение,
//! остальной текст — комментарии, порядок, отступы — остаётся как написан.
//!
//! Где что записано, говорит разбор ядра ([`wsos_manifest::toml`]): своего
//! понимания TOML здесь нет. Текст, который он не разбирает, не правится.
//! Концы строк — `\n`.

use wsos_manifest::toml::{self, Section, Value};

/// Значение, как его пишут в манифесте.
fn written(value: &Value) -> String {
    match value {
        Value::Bool(v) => v.to_string(),
        Value::Int(v) => v.to_string(),
        Value::Str(s) => quoted(s),
        Value::List(items) => {
            let items: Vec<String> = items.iter().map(|i| quoted(i)).collect();
            format!("[{}]", items.join(", "))
        }
    }
}

fn quoted(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn parse(text: &str) -> Result<Vec<Section>, String> {
    toml::parse(text).map_err(|e| format!("line {}: {}", e.line, e.msg))
}

/// Имя секции в форме: `program.app`, у ключей до первой секции — пустое.
pub fn name(s: &Section) -> String {
    if s.kind.is_empty() { String::new() } else { format!("{}.{}", s.kind, s.name) }
}

fn at(sections: &[Section], section: &str) -> Result<usize, String> {
    sections.iter().position(|s| name(s) == section).ok_or_else(|| format!("no section [{section}]"))
}

/// Начало секции вместе с комментарием вплотную над заголовком: номер строки
/// с нуля.
fn top(lines: &[&str], section: &Section) -> usize {
    let mut first = section.line - 1;
    while first > 0 && lines[first - 1].trim_start().starts_with('#') {
        first -= 1;
    }
    first
}

fn join(lines: Vec<String>) -> String {
    lines.join("\n")
}

/// Записывает ключ: новое значение на место старого или новой строкой в конце
/// ключей секции.
pub fn set(text: &str, section: &str, key: &str, value: &Value) -> Result<String, String> {
    let sections = parse(text)?;
    let i = at(&sections, section)?;
    let s = &sections[i];
    let old: Vec<&str> = text.split('\n').collect();
    let mut lines: Vec<String> = old.iter().map(|l| l.to_string()).collect();
    let new = written(value);
    if let Some(e) = s.entries.iter().find(|e| e.key == key) {
        if e.value == *value {
            return Ok(text.to_string());
        }
        let line = old[e.line - 1];
        let range = toml::value_range(line).ok_or("cannot change this line")?;
        let mut tail = line[range.end..].to_string();
        // Комментарий остаётся в своём столбце, пока помещается.
        if let Some(gap) = tail.find('#') {
            let column = line[..range.end].chars().count() + gap;
            let end = line[..range.start].chars().count() + new.chars().count();
            tail = format!("{}{}", " ".repeat(column.saturating_sub(end).max(1)), &tail[gap..]);
        }
        lines[e.line - 1] = format!("{}{new}{tail}", &line[..range.start]);
        return Ok(join(lines));
    }
    let row = format!("{key} = {new}");
    match (s.entries.last(), i) {
        (Some(last), _) => lines.insert(last.line, row),
        (None, 1..) => lines.insert(s.line, row),
        // Первый ключ файла: перед первой секцией, после вступления.
        (None, 0) => match sections.get(1) {
            Some(next) => {
                let mut first = top(&old, next);
                // Комментарий с первой строки — о файле, а не о секции.
                if first == 0 {
                    first = next.line - 1;
                }
                lines.splice(first..first, [row, String::new()]);
            }
            None => {
                while lines.last().is_some_and(|l| l.trim().is_empty()) {
                    lines.pop();
                }
                lines.extend([row, String::new()]);
            }
        },
    }
    Ok(join(lines))
}

/// Убирает строку ключа.
pub fn unset(text: &str, section: &str, key: &str) -> Result<String, String> {
    let sections = parse(text)?;
    let s = &sections[at(&sections, section)?];
    let Some(e) = s.entries.iter().find(|e| e.key == key) else {
        return Ok(text.to_string());
    };
    let mut lines: Vec<String> = text.split('\n').map(String::from).collect();
    lines.remove(e.line - 1);
    Ok(join(lines))
}

/// Пустая секция в конце файла.
pub fn add(text: &str, kind: &str, name: &str) -> Result<String, String> {
    parse(text)?;
    if !toml::is_name(kind) || !toml::is_name(name) {
        return Err("name: lowercase letters, digits, '-', up to 32".into());
    }
    let body = text.trim_end();
    let gap = if body.is_empty() { "" } else { "\n\n" };
    let new = format!("{body}{gap}[{kind}.{name}]\n");
    parse(&new)?;
    Ok(new)
}

/// Убирает секцию с её ключами и комментарием над заголовком.
pub fn remove(text: &str, section: &str) -> Result<String, String> {
    let sections = parse(text)?;
    let i = at(&sections, section)?;
    if i == 0 {
        return Err("the top of the file is not a section".into());
    }
    let lines: Vec<&str> = text.split('\n').collect();
    let first = top(&lines, &sections[i]);
    let last = sections.get(i + 1).map_or(lines.len(), |next| top(&lines, next).max(sections[i].line));
    let left = lines[..first].iter().chain(&lines[last..]).map(|l| l.to_string()).collect();
    let left = join(left);
    // Последняя секция: пустые строки перед ней тоже лишние.
    Ok(if last == lines.len() { format!("{}\n", left.trim_end()) } else { left })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "\
# My site
volume = true        # keep the data

# The app itself.
[program.app]
  command = [\"/bin/bun\", \"/app/a#b.js\"] # start
port = 3000          # behind the gateway
# memory_mib = 512
health = \"/up\"

# Outside.
[program.out]
port=7001

[server.site]
proxy_pass = \"app\"
";

    #[test]
    fn a_value_changes_and_nothing_else() {
        let new = set(TEXT, "program.app", "port", &Value::Int(80)).unwrap();
        assert_eq!(new, TEXT.replace("3000          #", "80            #"));
        let command = Value::List(vec!["/app/\"x\"\\\n\t".into()]);
        let new = set(TEXT, "program.app", "command", &command).unwrap();
        assert!(new.contains("\n  command = [\"/app/\\\"x\\\"\\\\\\n\\t\"]"), "{new}");
        assert!(new.contains(" # start\n"));
        assert_eq!(parse(&new).unwrap()[1].entries[0].value, command);
        let new = set(TEXT, "program.out", "port", &Value::Int(9)).unwrap();
        assert_eq!(new, TEXT.replace("port=7001", "port=9"));
        // Длинное значение отодвигает комментарий.
        let new = set(TEXT, "", "volume", &Value::Str("я".repeat(40))).unwrap();
        assert!(new.contains("я\" # keep"));
        assert_eq!(set(TEXT, "program.app", "port", &Value::Int(3000)).unwrap(), TEXT);
    }

    #[test]
    fn a_new_key_joins_its_section() {
        let new = set(TEXT, "program.app", "seal", &Value::Bool(true)).unwrap();
        assert_eq!(new, TEXT.replace("\"/up\"\n", "\"/up\"\nseal = true\n"));
        let new = set("# Site\n\n# App\n[program.a]\n", "", "volume", &Value::Bool(true)).unwrap();
        assert_eq!(new, "# Site\n\nvolume = true\n\n# App\n[program.a]\n");
        let new = set("# Site\n[program.a]\n", "", "volume", &Value::Bool(true)).unwrap();
        assert_eq!(new, "# Site\nvolume = true\n\n[program.a]\n");
        let new = set("[program.a]\n", "program.a", "port", &Value::Int(1)).unwrap();
        assert_eq!(new, "[program.a]\nport = 1\n");
        assert_eq!(set("", "", "volume", &Value::Bool(true)).unwrap(), "volume = true\n");
        assert_eq!(set("# x\n", "", "volume", &Value::Bool(true)).unwrap(), "# x\nvolume = true\n");
        let new = set("[program.a]", "program.a", "port", &Value::Int(1)).unwrap();
        assert_eq!(new, "[program.a]\nport = 1");
    }

    #[test]
    fn keys_and_sections_go_away() {
        assert_eq!(unset(TEXT, "program.app", "health").unwrap(), TEXT.replace("health = \"/up\"\n", ""));
        assert_eq!(unset(TEXT, "program.app", "seal").unwrap(), TEXT);
        let new = remove(TEXT, "program.app").unwrap();
        assert!(new.starts_with("# My site\nvolume = true        # keep the data\n\n# Outside.\n[program.out]"), "{new}");
        let new = remove(TEXT, "server.site").unwrap();
        assert!(new.ends_with("port=7001\n"));
        assert_eq!(remove(&add(TEXT, "job", "x").unwrap(), "job.x").unwrap(), TEXT);
        // Комментарий сразу под заголовком — часть секции, а не следующей.
        assert_eq!(remove("[job.a]\n# note\n[job.b]\n", "job.a").unwrap(), "# note\n[job.b]\n");
        assert_eq!(add("", "job", "x").unwrap(), "[job.x]\n");
    }

    #[test]
    fn refuses_what_the_kernel_would_not_read() {
        assert!(add(TEXT, "program", "app").unwrap_err().contains("duplicate section"));
        assert!(add(TEXT, "program", "a]\nx").is_err());
        assert!(set("port = oops", "", "port", &Value::Int(1)).is_err());
        assert!(set(TEXT, "job.none", "port", &Value::Int(1)).is_err());
        assert!(remove(TEXT, "").is_err());
    }
}
