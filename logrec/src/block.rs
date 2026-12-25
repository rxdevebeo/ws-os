//! Сообщение из нескольких строк: стек ошибки программа пишет строками, а
//! искать и показывать его надо целиком. Что строка продолжает прежнюю, видно
//! по её виду; запись лога об этом не знает.

/// Перерыв, после которого строка — уже другое сообщение, мкс.
const GAP_US: u64 = 1_000_000;
/// Строк в одном сообщении не больше.
const MAX_LINES: u16 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Plain,
    /// После `Traceback`: стек Python кончается строкой без отступа.
    Python,
    /// После `goroutine N [...]:` кадры Go идут без отступа.
    Go,
}

/// Начатое сообщение одного потока вывода одной программы.
#[derive(Debug, Clone, Copy)]
pub struct Block {
    mode: Mode,
    last_us: u64,
    lines: u16,
}

impl Block {
    pub fn start(at_us: u64, line: &str) -> Self {
        Self { mode: Mode::Plain.after(line), last_us: at_us, lines: 1 }
    }

    /// Продолжает ли сообщение строка `line`; нет — она начинает своё.
    pub fn goes_on(&mut self, at_us: u64, line: &str) -> bool {
        let near = at_us.checked_sub(self.last_us).is_some_and(|gap| gap <= GAP_US);
        if !near || self.lines == MAX_LINES || !self.mode.continues(line) {
            return false;
        }
        self.mode = self.mode.after(line);
        self.last_us = at_us;
        self.lines += 1;
        true
    }
}

fn starts(line: &str, with: &[&str]) -> bool {
    with.iter().any(|w| line.starts_with(w))
}

fn goroutine(line: &str) -> bool {
    line.starts_with("goroutine ") && line.ends_with("]:")
}

impl Mode {
    fn after(self, line: &str) -> Mode {
        let inside = line.is_empty() || line.starts_with([' ', '\t']);
        if line.starts_with("Traceback (most recent call last)") {
            Mode::Python
        } else if goroutine(line) || self == Mode::Go {
            Mode::Go
        } else if self == Mode::Python && inside {
            Mode::Python
        } else {
            Mode::Plain
        }
    }

    fn continues(self, line: &str) -> bool {
        let call = line.ends_with(')') && line.contains('(');
        match self {
            // Последняя строка стека: `ValueError: ...`.
            Mode::Python => return true,
            Mode::Go if call || starts(line, &["created by ", "exit status "]) => return true,
            _ => {}
        }
        // Кадр PHP: `#0 /app/index.php(3): f()`.
        let frame = line
            .strip_prefix('#')
            .and_then(|l| l.split_once(' '))
            .is_some_and(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        // Кадр Rails: `app/models/user.rb:3:in 'User#name'`. Первая строка
        // ошибки Ruby похожа, но кончается классом в скобках.
        let ruby = line.contains(".rb:") && line.contains(":in ") && !line.ends_with(')');
        line.is_empty()
            || line.starts_with([' ', '\t', '}', ']', ')'])
            || frame
            || ruby
            || goroutine(line)
            || starts(
                line,
                &[
                    "Traceback (most recent call last)",
                    "During handling of the above exception",
                    "The above exception was the direct cause",
                    "Stack trace:",
                    "[stacktrace]",
                    "[previous exception]",
                    "Next ",
                    "Caused by:",
                    "[signal ",
                    "\"}",
                ],
            )
    }
}
