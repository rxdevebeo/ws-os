//! Темп вывода в UART без ожидания. Порт в машине облака может честно
//! изображать свою скорость (Compute Engine: 115200 бод, 16 байт за 1,4 мс), и
//! ожидание готовности в главном цикле ядра останавливало бы сеть.

/// Глубина FIFO передатчика 16550: столько байт можно записать, когда он пуст.
pub const TX_FIFO: usize = 16;
/// Меньше места — всё равно что нет: перевод строки занимает два байта.
const MIN_ROOM: usize = 2;
/// Занятый передатчик спрашивать не чаще, мкс: каждый вопрос — выход в
/// гипервизор.
const RETRY_US: u64 = 200;
/// Передатчик занят дольше — порт мёртв, мкс.
const DEAD_US: u64 = 1_000_000;

/// Сколько байт передатчик примет сейчас.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    free: usize,
    retry_at: u64,
    /// С какого времени передатчик занят.
    busy_since: Option<u64>,
}

impl Pace {
    #[expect(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            free: 0,
            retry_at: 0,
            busy_since: None,
        }
    }

    /// Байт, которые можно записать не дожидаясь (не меньше двух); 0 — позже. `empty` — пуст ли
    /// FIFO: спрашивается, только если место кончилось. Мёртвому порту байты
    /// отдаются вслепую, в том же темпе: иначе лог встал бы навсегда.
    pub fn room(&mut self, now: u64, empty: impl FnOnce() -> bool) -> usize {
        if self.free >= MIN_ROOM {
            return self.free;
        }
        if now < self.retry_at {
            return 0;
        }
        if empty() {
            self.busy_since = None;
            self.free = TX_FIFO;
            return self.free;
        }
        self.free = 0;
        self.retry_at = now + RETRY_US;
        if now.saturating_sub(*self.busy_since.get_or_insert(now)) >= DEAD_US {
            self.free = TX_FIFO;
        }
        self.free
    }

    /// Записано `n` байт.
    pub fn sent(&mut self, n: usize) {
        self.free = self.free.saturating_sub(n);
    }

    /// Место неизвестно: в порт писал кто-то ещё.
    pub fn forget(&mut self) {
        self.free = 0;
    }
}

/// Меньшая порция при ждущей работе не стоит захода, мкс.
const TURN_LEAST_US: u64 = 50;

/// Очередь вывода среди работы ядра. Срок на каждую итерацию главного цикла её
/// не ограничивает: у цепочки коротких вызовов итераций десятки, и строка
/// счётчиков стоила бы ей по сроку на каждой. Поэтому, пока работа ждёт, порт
/// получает долю времени, прошедшего с прошлого вывода.
#[derive(Clone, Copy, Debug)]
pub struct Turn {
    /// Конец прошлого вывода.
    end: u64,
    /// Сколько времени работе на одну часть вывода.
    rest: u64,
}

impl Turn {
    #[expect(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self { end: 0, rest: 9 }
    }

    /// Сколько выводить сейчас, мкс; 0 — в другой раз. `most_us` — предел за
    /// итерацию и срок свободного ядра, `waits` — ядро ждёт работа.
    pub fn budget(&self, now: u64, most_us: u64, waits: bool) -> u64 {
        if !waits {
            return most_us;
        }
        let owed = now.saturating_sub(self.end) / self.rest;
        if owed < TURN_LEAST_US { 0 } else { owed.min(most_us) }
    }

    /// Вывод кончился в `end`; ждут ещё `backlog` байт из `most`, после
    /// которых строки пропадают. Доля растёт с очередью — десятая часть
    /// времени, четверть, половина: строка счётчиков (она уже взята из
    /// очереди) не занимает ядро, а поток строк не отстаёт на секунды и не
    /// дорастает до потерь.
    pub fn took(&mut self, end: u64, backlog: u64, most: u64) {
        self.end = end;
        self.rest = match backlog {
            b if b <= most / 32 => 9,
            b if b <= most / 8 => 3,
            _ => 1,
        };
    }
}

/// Доля времени ядра, которую вывод в порт может занимать постоянно, %.
const SHARE_PERCENT: i64 = 2;
/// Запас на всплеск, мкс работы порта: начало программы и итоги проверок —
/// сотни строк подряд.
const SAVED_US: i64 = 2_000_000;

/// Сколько времени ядра забирает порт. Цена байта у машин разная: от долей
/// микросекунды до ста, — поэтому считается время, а не строки.
#[derive(Clone, Copy, Debug)]
pub struct Share {
    /// Запас, сотые доли микросекунды; меньше нуля — долг: последняя строка
    /// стоила больше остатка.
    left: i64,
    at_us: u64,
}

impl Share {
    #[expect(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            left: SAVED_US * 100,
            at_us: 0,
        }
    }

    /// Есть ли время на необязательный вывод.
    pub fn left(&mut self, now: u64) -> bool {
        let past = i64::try_from(now.saturating_sub(self.at_us)).unwrap_or(i64::MAX);
        self.at_us = now;
        self.left = self.left.saturating_add(past.saturating_mul(SHARE_PERCENT)).min(SAVED_US * 100);
        self.left > 0
    }

    /// Вывод занял `us` микросекунд.
    pub fn spent(&mut self, us: u64) {
        let us = i64::try_from(us).unwrap_or(i64::MAX);
        self.left = self.left.saturating_sub(us.saturating_mul(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Порт на 115200 бод: 16 байт уходят за 1389 мкс. Возврат — время вывода.
    fn send(total: usize, step: u64) -> (u64, usize) {
        let (mut pace, mut now, mut sent) = (Pace::new(), 0, 0);
        let (mut empty_at, mut asked) = (0, 0);
        while sent < total {
            let room = pace.room(now, || {
                asked += 1;
                now >= empty_at
            });
            assert!(room == 0 || now >= empty_at, "written into a full FIFO");
            if room > 0 {
                pace.sent(room);
                sent += room;
                empty_at = now + 1389;
            }
            now += step;
        }
        (now, asked)
    }

    #[test]
    fn keeps_the_speed_of_the_port() {
        // Строка счётчиков, проход цикла 80 мкс: 6560 байт за 0,57 с порта.
        let (time, asked) = send(6560, 80);
        assert!((569_000..700_000).contains(&time), "{time}");
        // Вопросов порту — не чаще раза в RETRY_US, а не на каждом проходе.
        assert!(asked as u64 <= time / RETRY_US + 1, "{asked}");
    }

    #[test]
    fn a_dead_port_does_not_hold_the_log() {
        let mut pace = Pace::new();
        let mut sent = 0;
        for now in (0..2_000_000).step_by(100) {
            let room = pace.room(now, || false);
            assert!(now >= DEAD_US || room == 0);
            pace.sent(room);
            sent += room;
        }
        assert!(sent > 64 * 1024, "{sent}");
        // Порт ожил: снова ждать его, а не писать вслепую.
        assert_eq!(pace.room(3_000_000, || true), TX_FIFO);
        pace.sent(TX_FIFO);
        assert_eq!(pace.room(3_000_100, || false), 0);
        assert_eq!(pace.room(3_000_400, || false), 0);
    }

    /// Строки по 100 байт, `per_s` в секунду, байт стоит `byte_us`: сколько строк
    /// вышло за `seconds` и сколько времени это заняло.
    fn lines(byte_us: u64, per_s: u64, seconds: u64) -> (u64, u64) {
        let (mut share, mut out, mut spent) = (Share::new(), 0, 0);
        for i in 0..per_s * seconds {
            if share.left(i * 1_000_000 / per_s) {
                share.spent(100 * byte_us);
                out += 1;
                spent += 100 * byte_us;
            }
        }
        (out, spent)
    }

    #[test]
    fn a_dear_port_takes_a_small_share_of_the_core() {
        // Hetzner: байт — выход в гипервизор, около 27 мкс.
        let (out, spent) = lines(27, 100, 60);
        // Запас, две сотых минуты и последняя строка.
        assert!(spent <= 2_000_000 + 1_200_000 + 2700, "{spent}");
        assert!(out > 500, "{out}");
    }

    #[test]
    fn a_cheap_port_and_a_quiet_program_lose_nothing() {
        assert_eq!(lines(1, 100, 60).0, 6000);
        assert_eq!(lines(27, 5, 600).0, 3000);
    }

    /// Ядро занято шагами по `step` мкс `total` мкс, байт порта стоит `byte_us`,
    /// в очереди `queue` байт и прибывает по `per_ms`. Возврат: доля вывода в
    /// худших 10 мс, %, и очередь в конце.
    fn chain(step: u64, total: u64, byte_us: u64, mut queue: u64, per_ms: u64) -> (u64, u64) {
        let (mut turn, mut now, mut came) = (Turn::new(), 0, 0);
        let mut windows = [0; 2_010];
        while now < total {
            now += step;
            queue += (now / 1000 - came) * per_ms;
            came = now / 1000;
            let start = now;
            let end = now + turn.budget(now, 500, true);
            while now < end && queue > 0 {
                now += byte_us;
                queue -= 1;
            }
            if now > start {
                turn.took(now, queue, 64 * 1024);
                windows[(start / 10_000) as usize] += now - start;
            }
        }
        (windows.into_iter().max().unwrap() / 100, queue)
    }

    #[test]
    fn a_line_of_counters_leaves_the_core_to_its_work() {
        for byte_us in [1, 22, 100] {
            // Срок на каждой итерации занимал бы 500 мкс из 520.
            let (share, left) = chain(20, 3_000_000, byte_us, 2_000, 0);
            assert!(share <= 22, "{byte_us}: {share} %");
            assert_eq!(left, 0, "{byte_us}");
        }
    }

    #[test]
    fn a_steady_flow_gets_the_share_it_needs_before_lines_are_lost() {
        // Байт по 22 мкс: потоку нужно 11, 22 и 40 % ядра.
        for per_ms in [5, 10, 18] {
            let (_, left) = chain(20, 19_000_000, 22, 0, per_ms);
            assert!(left < 16 * 1024, "{per_ms}: {left}");
        }
        // Итерации по 2 мс (эмуляция): доля — от времени, а не от их числа.
        let (_, left) = chain(2_000, 19_000_000, 22, 0, 5);
        assert!(left < 4 * 1024, "{left}");
    }

    #[test]
    fn an_idle_core_gives_the_port_its_whole_budget() {
        let mut turn = Turn::new();
        turn.took(1000, 0, 64 * 1024);
        assert_eq!(turn.budget(1001, 500, false), 500);
        assert_eq!(turn.budget(1001, 500, true), 0);
        assert_eq!(turn.budget(1900, 500, true), 100);
        assert_eq!(turn.budget(1_000_000, 500, true), 500);
    }

    #[test]
    fn asks_only_without_room() {
        let mut pace = Pace::new();
        assert_eq!(pace.room(0, || true), TX_FIFO);
        pace.sent(6);
        assert_eq!(pace.room(1, || unreachable!()), TX_FIFO - 6);
        // Одного байта мало для перевода строки: порт спрашивается снова.
        pace.sent(TX_FIFO - 7);
        assert_eq!(pace.room(1, || true), TX_FIFO);
        pace.forget();
        assert_eq!(pace.room(2, || false), 0);
        assert_eq!(pace.room(3, || unreachable!()), 0);
    }
}
