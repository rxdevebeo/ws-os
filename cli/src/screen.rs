//! Живые экраны `wsos top` и `wsos requests`: строки с цветом, поток ответов
//! сервера по одному сеансу SSH и перерисовка окна.
//!
//! Экран не переключается на запасной и клавиш не читает: Ctrl-C оставляет
//! последний кадр в терминале, и восстанавливать после него нечего. Вывод не
//! в терминал — те же кадры подряд, без знаков управления.

use crate::console::Console;
use crate::json::Value;
use std::io::{BufRead as _, BufReader, IsTerminal as _, Read as _, Write as _};
use std::process::{Child, ChildStdout};
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError, channel};
use std::time::Duration;

/// Доли предела, с которых строка выделяется.
const WARN_PCT: f64 = 80.0;
const BAD_PCT: f64 = 95.0;
/// Сколько ждать строку сверх периода: связь оборвалась молча.
const SILENCE: Duration = Duration::from_secs(15);
/// Пауза перед новым соединением: растёт вдвое, пока сервер не ответит.
const RETRY: Duration = Duration::from_secs(2);
const RETRY_MAX: Duration = Duration::from_secs(30);
/// Наибольшая строка ответа: сервер не займёт память этого компьютера.
const MAX_LINE: u64 = 8 << 20;

/// Ширина кадра не для терминала.
const PLAIN_WIDTH: usize = 100;
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Tone {
    Plain,
    /// Подпись шкалы или показателя.
    Label,
    /// Значение, на которое смотрят.
    Value,
    /// Второстепенное: нули, прочерки, пояснения.
    Dim,
    Good,
    Warn,
    Bad,
    /// Шапка таблицы и её столбец, по которому идёт порядок.
    Head,
    Sorted,
    /// Полоса клавиш внизу.
    Key,
    /// Полоса на всю ширину: числа устарели.
    Alarm,
}

impl Tone {
    fn code(self) -> &'static str {
        match self {
            Tone::Plain => "",
            Tone::Label => "\x1b[36m",
            Tone::Value => "\x1b[1m",
            Tone::Dim => "\x1b[90m",
            Tone::Good => "\x1b[32m",
            Tone::Warn => "\x1b[33m",
            Tone::Bad => "\x1b[1;31m",
            Tone::Head => "\x1b[30;42m",
            Tone::Sorted | Tone::Key => "\x1b[30;46m",
            Tone::Alarm => "\x1b[1;37;41m",
        }
    }

    /// Цвет доли предела.
    pub fn of(pct: f64) -> Tone {
        match pct {
            p if p >= BAD_PCT => Tone::Bad,
            p if p >= WARN_PCT => Tone::Warn,
            _ => Tone::Good,
        }
    }
}

/// Строка экрана из кусков разного цвета.
#[derive(Default)]
pub struct Line(pub Vec<(Tone, String)>);

impl Line {
    pub fn of(tone: Tone, text: impl Into<String>) -> Line {
        Line::default().add(tone, text)
    }

    pub fn add(mut self, tone: Tone, text: impl Into<String>) -> Line {
        self.0.push((tone, text.into()));
        self
    }

    /// Показатель: слово и число за ним.
    pub fn pair(self, word: &str, tone: Tone, value: impl Into<String>) -> Line {
        self.add(Tone::Plain, format!("{word} ")).add(tone, value).add(Tone::Plain, "  ")
    }

    pub fn width(&self) -> usize {
        self.0.iter().map(|(_, t)| t.chars().count()).sum()
    }

    pub fn plain(&self) -> String {
        self.0.iter().map(|(_, t)| t.as_str()).collect()
    }

    /// Не длиннее `width`: перенос длинной строки сдвинул бы весь кадр.
    pub fn cut(mut self, width: usize) -> Line {
        let mut room = width;
        for (_, text) in &mut self.0 {
            *text = text.chars().take(room).collect();
            room -= text.chars().count();
        }
        self
    }

    /// Ровно `width`; хвост — цветом `tone`.
    pub fn fill(self, width: usize, tone: Tone) -> Line {
        let line = self.cut(width);
        let rest = width - line.width();
        line.add(tone, " ".repeat(rest))
    }

    /// Шкала шириной `width` со скобками; значение — у правого края, поверх.
    pub fn bar(self, width: usize, pct: f64, value: &str) -> Line {
        let inner = width.saturating_sub(2);
        let part = (pct / 100.0).clamp(0.0, 1.0);
        let mut filled = (part * inner as f64).round() as usize;
        if part > 0.0 {
            // Малая, но не нулевая доля видна.
            filled = filled.max(1).min(inner);
        }
        let mut cells: Vec<char> = (0..inner).map(|i| if i < filled { '|' } else { ' ' }).collect();
        let value: Vec<char> = value.chars().take(inner).collect();
        cells[inner - value.len()..].copy_from_slice(&value);
        self.add(Tone::Value, "[")
            .add(Tone::of(pct), cells[..filled].iter().collect::<String>())
            .add(Tone::Dim, cells[filled..].iter().collect::<String>())
            .add(Tone::Value, "]")
    }
}

pub fn num(v: &Value) -> f64 {
    match v {
        Value::Num(n) => n.parse().unwrap_or(0.0),
        _ => 0.0,
    }
}

pub fn items(v: &Value) -> &[Value] {
    match v {
        Value::Arr(a) => a,
        _ => &[],
    }
}

/// Строка ответа для терминала: взломанный сервер не пошлёт в него команд.
pub fn text(v: &Value) -> String {
    v.str()
        .unwrap_or("")
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

pub fn or_dash(v: Option<f64>, f: impl Fn(f64) -> String) -> String {
    v.map_or_else(|| "-".into(), f)
}

/// Число до трёх значащих цифр: `0.4`, `12`, `1840`.
pub fn short(v: f64) -> String {
    if v > 0.0 && v < 9.95 {
        format!("{v:.1}")
    } else {
        format!("{v:.0}")
    }
}

pub fn ms(us: f64) -> String {
    format!("{} ms", short(us / 1000.0))
}

/// Память коротко, как в htop: `512M`, `1.95G`.
pub fn size(mib: f64) -> String {
    if mib < 1024.0 { format!("{mib:.0}M") } else { format!("{:.2}G", mib / 1024.0) }
}

pub fn duration(seconds: f64) -> String {
    let s = seconds as u64;
    let (d, h, m) = (s / 86_400, s / 3600 % 24, s / 60 % 60);
    match d {
        0 => format!("{h}:{m:02}:{:02}", s % 60),
        _ => format!("{d}d {h}:{m:02}"),
    }
}

/// Что показывает экран.
pub trait View {
    /// Команда потока: за ней — период и `--json`.
    const COMMAND: &'static [&'static str];
    /// Полоса внизу после Ctrl-C.
    const KEYS: &'static str;
    /// Строка потока; `first` — первая в этом сеансе SSH.
    fn add(&mut self, line: &str, first: bool) -> Result<(), String>;
    /// Хватает ли строк на кадр: для `--once`.
    fn ready(&self) -> bool;
    /// Кадр целиком. `note` — о связи; строк — не больше `height`.
    fn frame(&self, host: &str, note: Option<&str>, width: usize, height: usize) -> Vec<Line>;
}

/// Кадр для терминала: `frame` (ширина и высота), у нижнего края — полоса
/// клавиш. Последняя строка окна — курсору, последний столбец пуст.
pub fn screen(keys: &str, width: usize, height: usize, frame: impl Fn(usize, usize) -> Vec<Line>) -> Vec<Line> {
    let width = width.saturating_sub(1);
    let room = height.saturating_sub(2);
    let mut lines = frame(width, room);
    lines.truncate(room);
    lines.resize_with(room, Line::default);
    lines.push(
        Line::of(Tone::Plain, "Ctrl-C")
            .add(Tone::Key, format!("Quit  {keys}"))
            .fill(width, Tone::Key),
    );
    lines.into_iter().map(|l| l.cut(width)).collect()
}

/// Кадр — строкой: для терминала — с места прежнего и, если `colour`, с цветом.
pub fn paint(lines: &[Line], terminal: bool, colour: bool) -> String {
    let mut out = String::new();
    if !terminal {
        for line in lines {
            out.push_str(line.plain().trim_end());
            out.push('\n');
        }
        return out;
    }
    out.push_str("\x1b[H");
    for line in lines {
        for (tone, text) in line.0.iter().filter(|(_, t)| !t.is_empty()) {
            let code = if colour { tone.code() } else { "" };
            out.push_str(code);
            out.push_str(text);
            if !code.is_empty() {
                out.push_str("\x1b[0m");
            }
        }
        out.push_str("\x1b[K\r\n");
    }
    // Остаток прежнего, более длинного кадра.
    out.push_str("\x1b[J");
    out
}

/// Поток строк `watch` из `ssh`: процесс кончается вместе с ним.
pub struct Stream {
    child: Child,
    lines: Receiver<String>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_lines(stdout: ChildStdout) -> Receiver<String> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut stdout = BufReader::new(stdout);
        loop {
            let mut line = Vec::new();
            match (&mut stdout).take(MAX_LINE).read_until(b'\n', &mut line) {
                Ok(n) if n > 0 && line.ends_with(b"\n") => {}
                // Конец, обрыв посреди строки или строка без конца.
                _ => return,
            }
            let line = String::from_utf8_lossy(&line).trim().to_string();
            if !line.is_empty() && tx.send(line).is_err() {
                return;
            }
        }
    });
    rx
}

impl Stream {
    pub fn open(console: &Console, command: &[&str], seconds: u32) -> Result<Stream, String> {
        let seconds = seconds.to_string();
        Stream::start(console, &[command, &[&seconds, "--json"]].concat())
    }

    /// Любая команда, которая пишет строки, пока её не прервут.
    pub fn start(console: &Console, args: &[&str]) -> Result<Stream, String> {
        let mut child = console.stream(args)?;
        let lines = read_lines(child.stdout.take().expect("stdout piped"));
        Ok(Stream { child, lines })
    }

    /// Следующая строка; `Err` — поток кончился, со словами `ssh`.
    pub fn next(&mut self, seconds: u32) -> Result<String, String> {
        let wait = Duration::from_secs(seconds.into()) + SILENCE;
        match self.lines.recv_timeout(wait) {
            Ok(line) => Ok(line),
            Err(RecvTimeoutError::Timeout) => Err("the server is silent".into()),
            Err(RecvTimeoutError::Disconnected) => Err(self.said()),
        }
    }

    /// Строка, если она уже пришла.
    pub fn ready(&mut self) -> Result<Option<String>, String> {
        match self.lines.try_recv() {
            Ok(line) => Ok(Some(line)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(self.said()),
        }
    }

    /// Почему поток кончился.
    fn said(&mut self) -> String {
        // Вывод закрыт — кончился и `ssh`; живому не дать висеть.
        let _ = self.child.kill();
        let mut said = String::new();
        if let Some(e) = self.child.stderr.take() {
            let _ = e.take(4096).read_to_string(&mut said);
        }
        let said: String = said
            .trim()
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        if said.is_empty() { "the connection is closed".into() } else { said }
    }
}

/// Показывает поток, пока его не прервут; `once` — один кадр и выход.
pub fn run<V: View>(host: &str, view: &mut V, seconds: u32, once: bool) -> Result<(), String> {
    let console = Console::new(host);
    let mut stdout = std::io::stdout();
    let live = !once && stdout.is_terminal() && terminal::prepare();
    let colour = std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    if live {
        print_all(&mut stdout, "\x1b[2J")?;
    }
    let mut pause = RETRY;
    let mut any = false;
    loop {
        let mut stream = Stream::open(&console, V::COMMAND, seconds)?;
        let mut first = true;
        let lost = loop {
            let line = match stream.next(seconds) {
                Ok(line) => line,
                Err(why) => break why,
            };
            view.add(&line, first)?;
            first = false;
            any = true;
            pause = RETRY;
            if once && !view.ready() {
                continue;
            }
            show(&mut stdout, host, view, None, live, colour)?;
            if once {
                return Ok(());
            }
        };
        drop(stream);
        // Не соединились ни разу или вывод читает программа — ошибка. Ключ не
        // принят — тоже: за повторные входы сервер закрыл бы этот адрес.
        if !any || !live || lost.contains("Permission denied") {
            return Err(lost);
        }
        let note = format!("no connection: {lost}; trying again. The numbers are old.");
        show(&mut stdout, host, view, Some(&note), live, colour)?;
        std::thread::sleep(pause);
        pause = (pause * 2).min(RETRY_MAX);
    }
}

fn print_all(stdout: &mut std::io::Stdout, text: &str) -> Result<(), String> {
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("output: {e}"))
}

fn show<V: View>(
    stdout: &mut std::io::Stdout,
    host: &str,
    view: &V,
    note: Option<&str>,
    live: bool,
    colour: bool,
) -> Result<(), String> {
    if !live {
        let text = paint(&view.frame(host, note, PLAIN_WIDTH, usize::MAX), false, false);
        return print_all(stdout, &format!("{text}\n"));
    }
    // Размер — каждый раз: окно меняют на ходу.
    let (width, height) = terminal::size().unwrap_or((80, 24));
    let lines = screen(V::KEYS, width, height, |w, h| view.frame(host, note, w, h));
    print_all(stdout, &paint(&lines, true, colour))
}

#[cfg(unix)]
mod terminal {
    /// Терминалы Unix понимают знаки управления сами.
    pub fn prepare() -> bool {
        true
    }

    /// Столбцов и строк.
    pub fn size() -> Option<(usize, usize)> {
        let mut w = libc::winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: TIOCGWINSZ пишет `winsize` по указателю на живую переменную.
        let done = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &raw mut w) };
        (done == 0 && w.ws_col > 0 && w.ws_row > 0).then(|| (w.ws_col.into(), w.ws_row.into()))
    }
}

#[cfg(windows)]
use crate::windows::terminal;
