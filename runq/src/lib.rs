//! Очереди потоков программ по ядрам (шаг 1).
//!
//! Поток, отданный другим ядрам, занимает место ([`RunQueue::post`]) и живёт
//! там, пока не вернётся в свою задачу на CPU 0 ([`RunQueue::take`]). Ждущий
//! поток ядро не занимает: место остаётся, а ядро берёт следующий поток.
//!
//! ```text
//!              post                next(ядро)
//!   Free ───────────▶ Queued ◀──────────────────▶ Running
//!    ▲                 │ ▲        requeue          │   │
//!    │ take    reclaim │ │ wake                    │   │ park (если не
//!    │                 ▼ └──────── Waiting ◀───────┼───┘ разбудили раньше)
//!    └─────────────── Done ◀───────────────────────┘ finish
//! ```
//!
//! Все переходы идут под одной блокировкой ядра ОС, поэтому каждый из них
//! неделим, а `&mut self` выражает это в типах. Чередоваться могут только сами
//! вызовы; их порядок перебирает `tests/model.rs`. Здесь нет памяти программ,
//! прерываний и `hlt`: ядро ОС получает номер ядра, которое надо разбудить, и
//! само решает, нужно ли ему прерывание.
//!
//! **Потерянное пробуждение.** Пробуждение потока, который ещё выполняется
//! (он как раз регистрирует ожидание), не пропадает: [`RunQueue::wake`]
//! запоминает его, и [`RunQueue::park`] отказывает — поток проверяет условие
//! снова. Лишнее пробуждение стоит одной проверки и ничего не ломает, поэтому
//! у мест нет поколений: запись, пережившая свой поток, разбудит нового
//! хозяина места зря.
//!
//! **Доли программ.** Очередь ядра идёт кругами: в круге у программы один
//! поток ([`RunQueue::push`]), и программа с сотней готовых потоков не держит
//! соседа с одним. Мест у программы — не больше, чем осталось свободных
//! ([`RunQueue::post`]): одна берёт половину, следующая — половину остатка.
//! Взамен программа отдаёт место своего ждущего потока ([`RunQueue::evict`]).
//!
//! **Кто долго считает, уступает.** Поток, который отработал квант и не ждал
//! ([`RunQueue::spend`]), стоит в очереди после тех, кто проснулся: ответ
//! соседа занимает доли миллисекунды и не должен ждать кванта каждой занятой
//! программы. Внутри обеих частей очереди круги — как выше. Чтобы проснувшиеся
//! не заняли ядро целиком, оно время от времени берёт поток второй части
//! первым (`hungry` в [`RunQueue::next_fair`]).
//!
//! **Смена программы.** Между программами ядро ОС сбрасывает предсказатель
//! переходов процессора, и новая программа разгоняет его заново: 10–20 мкс.
//! Поэтому из одинаково занятых ядер поток получает то, где последней шла его
//! программа, пусть оно и спит: разбудить дешевле. А ядро, выбирая поток,
//! сначала ищет поток той программы, что шла на нём последней ([`Streak`]), и
//! только недолго: дальше — порядок очереди.
//!
//! **Память процесса.** Пока CPU 0 снимает или ограничивает отображения
//! ([`RunQueue::hold`]), потоки этого процесса ядрам не выдаются; тех, кто уже
//! выполняется, CPU 0 выводит сам и ждёт.

#![no_std]
#![forbid(unsafe_code)]

/// Сколько свободному ядру ждать задания активно, прежде чем уснуть.
///
/// Активное ожидание выгодно, только если задание приходит за это время: иначе
/// ядро крутилось весь срок и всё равно уснуло. Поэтому после перерыва длиннее
/// наибольшего срока ожидание короткое, а пока перерывы короче — растёт.
#[derive(Clone, Copy, Debug)]
pub struct Spin {
    now_us: u64,
    max_us: u64,
}

impl Spin {
    /// Ожидание после длинного перерыва, мкс.
    pub const MIN_US: u64 = 50;
    const GROWTH: u64 = 4;

    pub const fn new(max_us: u64) -> Self {
        Self { now_us: max_us, max_us }
    }

    pub fn us(&self) -> u64 {
        self.now_us
    }

    /// Задание пришло через `gap_us` после предыдущего.
    pub fn arrived(&mut self, gap_us: u64) {
        self.now_us = if gap_us <= self.max_us {
            (self.now_us * Self::GROWTH).max(Self::MIN_US).min(self.max_us)
        } else {
            Self::MIN_US.min(self.max_us)
        };
    }
}

/// Сколько ядру брать подряд потоки одной программы, пока ждут другие.
///
/// Срок ограничивает и цену смен (сброс — 10–20 мкс, то есть единицы процентов
/// времени), и то, насколько сосед ждёт дольше прежнего.
#[derive(Clone, Copy, Debug)]
pub struct Streak {
    max_us: u64,
    program: Option<u8>,
    since_us: u64,
}

impl Streak {
    pub const fn new(max_us: u64) -> Self {
        Self { max_us, program: None, since_us: 0 }
    }

    /// Чей поток взять, если он есть.
    pub fn prefer(&self, now_us: u64) -> Option<u8> {
        self.program.filter(|_| now_us.saturating_sub(self.since_us) < self.max_us)
    }

    /// Ядро взяло поток программы `program`.
    pub fn took(&mut self, program: u8, now_us: u64) {
        if self.program != Some(program) {
            self.program = Some(program);
            self.since_us = now_us;
        }
    }

    /// Очередь была пуста: никто не ждал, срок — заново.
    pub fn idle(&mut self, now_us: u64) {
        self.since_us = now_us;
    }
}

extern crate alloc;

pub mod pressure;
pub mod wheel;

/// Нет места или ядра.
const NONE: u16 = u16::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum State {
    Free,
    /// Готов, стоит в очереди ядра `cpu`.
    Queued,
    /// Выполняется на ядре `cpu`.
    Running,
    /// Ждёт пробуждения; ядро им не занято.
    Waiting,
    /// Вернулся, задача на CPU 0 ещё не забрала.
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Slot {
    state: State,
    /// Ядро, в чьей очереди поток стоит, где идёт или шёл в последний раз.
    cpu: u16,
    /// Пробуждение пришло, пока поток выполнялся.
    woken: bool,
    /// Поток нужен CPU 0 насовсем: с ядра он уходит в `Done`, а не в очередь.
    recall: bool,
    /// Процесс (таблица страниц).
    space: u64,
    /// Номер программы; одинаковые у разных программ делят одну долю.
    program: u8,
    /// Отработал квант и с тех пор не ждал.
    spent: bool,
    /// Следующий в очереди ядра или в списке свободных.
    next: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Core {
    /// Принимает потоки (запущено и не занято профилем).
    usable: bool,
    running: u16,
    /// Чей поток ядро взяло последним.
    last: Option<u8>,
    head: u16,
    tail: u16,
    /// Последний из проснувшихся: за ним — только отработавшие квант.
    awake: u16,
    /// Сколько в очереди проснувшихся.
    fresh: u16,
    len: u16,
    /// Чьи потоки прошли через очередь, пока она не пуста ([`bit`]).
    programs: u64,
}

/// Программа в маске.
fn bit(program: u8) -> u64 {
    1 << (program % 64)
}

/// Чем кончился отзыв потока ([`RunQueue::withdraw`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withdrawn {
    /// Поток нигде не выполняется и теперь `Done`: место — у CPU 0.
    Returned,
    /// Поток идёт на этом ядре: вывести его и дождаться `Done`.
    Running(usize),
}

/// Куда попал поток, который ядро вывело из программы.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Yielded {
    /// Встал в очередь.
    Queued,
    /// Отозван CPU 0: теперь `Done`.
    Done,
}

/// Маски ядер ([`RunQueue::load`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Load {
    pub queued: u64,
    pub busy: u64,
    /// В очереди есть проснувшиеся ([`RunQueue::spend`]).
    pub fresh: u64,
}

impl Load {
    /// Поток у свободного ядра возьмёт оно само: его разбудили. Без этого
    /// все свободные ядра бросались за каждым потоком и стояли на блокировке.
    pub fn worth(self, cpu: usize) -> bool {
        self.queued & (self.busy | 1 << cpu) != 0
    }
}

/// Очереди `C` ядер (без CPU 0) и места на `J` потоков.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RunQueue<const C: usize, const J: usize> {
    slots: [Slot; J],
    cores: [Core; C],
    free: u16,
    /// Свободных мест.
    vacant: u16,
    /// Потоков во всех очередях.
    queued: u16,
    /// Процесс, чьи отображения меняет CPU 0 (0 — никакой).
    held: u64,
    /// Ядра, которые спят ([`Self::set_asleep`]).
    asleep: u64,
    /// Ядра, которые сейчас хуже других ([`Self::set_avoid`]).
    avoid: u64,
}

impl<const C: usize, const J: usize> Default for RunQueue<C, J> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const C: usize, const J: usize> RunQueue<C, J> {
    pub const fn new() -> Self {
        assert!(C <= 64 && J > 0 && J < NONE as usize);
        let mut slots = [Slot {
            state: State::Free,
            cpu: 0,
            woken: false,
            recall: false,
            space: 0,
            program: 0,
            spent: false,
            next: NONE,
        }; J];
        let mut i = 0;
        while i + 1 < J {
            slots[i].next = i as u16 + 1;
            i += 1;
        }
        Self {
            slots,
            cores: [Core {
                usable: false,
                running: NONE,
                last: None,
                head: NONE,
                tail: NONE,
                awake: NONE,
                fresh: 0,
                len: 0,
                programs: 0,
            }; C],
            free: 0,
            vacant: J as u16,
            queued: 0,
            held: 0,
            asleep: 0,
            avoid: 0,
        }
    }

    /// Какие ядра сейчас спят: поток лучше отдать бодрствующему — тот возьмёт
    /// его сразу, а спящее надо будить прерыванием. Только подсказка: маска
    /// может устареть, будит вызывающий всё равно по состоянию самого ядра.
    pub fn set_asleep(&mut self, mask: u64) {
        self.asleep = mask;
    }

    /// Какие ядра сейчас хуже других: делят физическое ядро с занятым, а
    /// другое физическое простаивает. Тоже только подсказка: ждать в очереди
    /// поток из-за неё не будет.
    pub fn set_avoid(&mut self, mask: u64) {
        self.avoid = mask;
    }

    /// Ядро принимает потоки или нет. Очередь выключенного ядра переходит к
    /// другим; если их нет, её разбирает CPU 0 ([`Self::reclaim`]).
    pub fn set_usable(&mut self, cpu: usize, usable: bool) {
        self.cores[cpu].usable = usable;
        if usable {
            return;
        }
        let mut i = self.cores[cpu].head;
        while i != NONE
            && let Some(to) = self.place(self.slots[usize::from(i)], None)
        {
            let next = self.slots[usize::from(i)].next;
            self.unlink(cpu, NONE, i);
            self.slots[usize::from(i)].cpu = to as u16;
            self.push(i, to);
            i = next;
        }
    }

    pub fn state(&self, slot: usize) -> State {
        self.slots[slot].state
    }

    /// Потоков, которые ждут ядра.
    pub fn queued(&self) -> usize {
        usize::from(self.queued)
    }

    /// Что видно ядрам без блокировки: у каких ядер есть очередь и какие
    /// заняты или выключены. Ядру `cpu` стоит брать блокировку, если
    /// очередь есть у него или у занятого ([`Load::worth`]).
    pub fn load(&self) -> Load {
        let (mut queued, mut busy, mut fresh) = (0, 0, 0);
        for (c, core) in self.cores.iter().enumerate() {
            queued |= u64::from(core.len != 0) << c;
            busy |= u64::from(!core.usable || core.running != NONE) << c;
            fresh |= u64::from(core.fresh != 0) << c;
        }
        Load { queued, busy, fresh }
    }

    /// Есть ли ядру `cpu` что взять.
    pub fn has_work(&self, cpu: usize) -> bool {
        self.cores[cpu].usable && self.find(cpu, None, false).is_some()
    }

    /// Отдаёт поток процесса `space` программы `program` ядрам; `hint` — где
    /// он шёл в прошлый раз. Возврат — место и ядро, которое надо разбудить.
    /// `None` — нет места, доли или ядер.
    pub fn post(
        &mut self,
        space: u64,
        program: u8,
        hint: Option<usize>,
    ) -> Option<(usize, usize)> {
        self.post_as(space, program, hint, false)
    }

    /// [`Self::post`]; `spent` — поток уже отработал квант у CPU 0.
    pub fn post_as(
        &mut self,
        space: u64,
        program: u8,
        hint: Option<usize>,
        spent: bool,
    ) -> Option<(usize, usize)> {
        debug_assert!(space != 0);
        let i = self.free;
        if i == NONE || !self.has_share(program) {
            return None;
        }
        let mut new = Slot {
            state: State::Queued,
            cpu: 0,
            woken: false,
            recall: false,
            space,
            program,
            spent,
            next: NONE,
        };
        let cpu = self.place(new, hint)?;
        new.cpu = cpu as u16;
        let s = &mut self.slots[usize::from(i)];
        self.free = s.next;
        self.vacant -= 1;
        *s = new;
        self.push(i, cpu);
        Some((usize::from(i), cpu))
    }

    /// Занято программой меньше, чем свободно. Пока занято меньше половины
    /// мест, считать нечего.
    fn has_share(&self, program: u8) -> bool {
        let vacant = usize::from(self.vacant);
        J - vacant < vacant
            || self
                .slots
                .iter()
                .filter(|s| s.state != State::Free && s.program == program)
                .count()
                < vacant
    }

    /// Программе не хватило мест: её поток, который ждёт дольше всех, — CPU 0
    /// (`Done`), там он и дождётся. `since` — когда поток места стал ждать.
    pub fn evict(&mut self, program: u8, since: impl Fn(usize) -> u64) -> Option<usize> {
        let slot = (0..J)
            .filter(|&i| self.slots[i].state == State::Waiting && self.slots[i].program == program)
            .min_by_key(|&i| since(i))?;
        self.slots[slot].state = State::Done;
        Some(slot)
    }

    /// Есть ли ядро, которому можно отдать поток.
    pub fn has_core(&self) -> bool {
        self.cores.iter().any(|c| c.usable)
    }

    /// Номер программы потока.
    pub fn program(&self, slot: usize) -> u8 {
        self.slots[slot].program
    }

    /// Следующий поток для ядра `cpu`: из своей очереди, а если она пуста —
    /// из самой длинной у занятых ядер. Поток программы `prefer`
    /// ([`Streak::prefer`]) — вне очереди.
    pub fn next(&mut self, cpu: usize, prefer: Option<u8>) -> Option<usize> {
        self.next_fair(cpu, prefer, false)
    }

    /// [`Self::next`]; `hungry` — отработавшие квант ждут этого ядра слишком
    /// долго: сейчас их очередь.
    pub fn next_fair(&mut self, cpu: usize, prefer: Option<u8>, hungry: bool) -> Option<usize> {
        debug_assert_eq!(self.cores[cpu].running, NONE);
        if !self.cores[cpu].usable {
            return None;
        }
        let (from, prev, i) = self.find(cpu, prefer, hungry)?;
        self.unlink(from, prev, i);
        let s = &mut self.slots[usize::from(i)];
        s.state = State::Running;
        s.cpu = cpu as u16;
        self.cores[cpu].last = Some(s.program);
        self.cores[cpu].running = i;
        Some(usize::from(i))
    }

    /// Поток уходит ждать; пробуждение он уже зарегистрировал. `false` —
    /// разбудили раньше: ждать нельзя, проверить условие снова.
    pub fn park(&mut self, slot: usize) -> bool {
        let s = &mut self.slots[slot];
        debug_assert_eq!(s.state, State::Running);
        if core::mem::take(&mut s.woken) || s.recall {
            return false;
        }
        s.state = State::Waiting;
        s.spent = false;
        self.cores[usize::from(s.cpu)].running = NONE;
        true
    }

    /// Поток на ядре отработал квант: дальше он уступает проснувшимся, пока
    /// сам не станет ждать.
    pub fn spend(&mut self, slot: usize) {
        self.slots[slot].spent = true;
    }

    pub fn is_spent(&self, slot: usize) -> bool {
        self.slots[slot].spent
    }

    /// Ждут ли ядра `cpu` отработавшие квант.
    pub fn spent_waits(&self, cpu: usize) -> bool {
        self.cores[cpu].len != self.cores[cpu].fresh
    }

    /// Будит поток; возврат — ядро, которому досталась работа.
    pub fn wake(&mut self, slot: usize) -> Option<usize> {
        let s = &mut self.slots[slot];
        match s.state {
            State::Waiting => {
                let (home, s) = (usize::from(s.cpu), *s);
                // Все ядра выключены: в очередь прежнего, её разберёт CPU 0.
                let cpu = self.place(s, Some(home)).unwrap_or(home);
                let s = &mut self.slots[slot];
                s.state = State::Queued;
                s.cpu = cpu as u16;
                self.push(slot as u16, cpu);
                Some(cpu)
            }
            State::Running => {
                s.woken = true;
                None
            }
            // В очереди запоминать нечего: поток и так проверит условие,
            // когда до него дойдёт.
            State::Queued | State::Free | State::Done => None,
        }
    }

    /// Поток вышел из программы, не закончив: квант или просьба CPU 0.
    pub fn requeue(&mut self, slot: usize) -> Yielded {
        if self.slots[slot].recall {
            self.finish(slot);
            return Yielded::Done;
        }
        let s = &mut self.slots[slot];
        debug_assert_eq!(s.state, State::Running);
        s.state = State::Queued;
        let cpu = usize::from(s.cpu);
        self.cores[cpu].running = NONE;
        self.push(slot as u16, cpu);
        Yielded::Queued
    }

    /// Потоку нужен CPU 0: вызов, исключение, бюджет, сигнал.
    pub fn finish(&mut self, slot: usize) {
        let s = &mut self.slots[slot];
        debug_assert_eq!(s.state, State::Running);
        s.state = State::Done;
        self.cores[usize::from(s.cpu)].running = NONE;
    }

    /// Задача на CPU 0 забрала вернувшийся поток: место свободно.
    pub fn take(&mut self, slot: usize) {
        let s = &mut self.slots[slot];
        debug_assert_eq!(s.state, State::Done);
        s.state = State::Free;
        s.next = self.free;
        self.free = slot as u16;
        self.vacant += 1;
    }

    /// CPU 0 отзывает поток, где бы тот ни был (задача снята).
    pub fn withdraw(&mut self, slot: usize) -> Withdrawn {
        match self.slots[slot].state {
            State::Running => {
                self.slots[slot].recall = true;
                return Withdrawn::Running(usize::from(self.slots[slot].cpu));
            }
            State::Queued => self.remove_queued(slot as u16),
            State::Waiting | State::Done => {}
            State::Free => unreachable!("withdrawn thread has no slot"),
        }
        self.slots[slot].state = State::Done;
        Withdrawn::Returned
    }

    /// Потоки ждут, а свободного ядра нет: CPU 0 может помочь.
    pub fn overloaded(&self) -> bool {
        self.queued != 0 && !self.cores.iter().any(|c| c.usable && c.running == NONE)
    }

    /// CPU 0 нечего делать: поток из самой длинной очереди — ему (`Done`).
    /// Пока есть свободное ядро, поток достанется ему: `None`. `prefer` — как
    /// у [`Self::next`].
    pub fn reclaim(&mut self, prefer: Option<u8>) -> Option<usize> {
        if !self.overloaded() {
            return None;
        }
        let (from, prev, i) = (0..C)
            .filter_map(|c| self.first(c, prefer, false))
            .max_by_key(|&(c, _, i)| self.rank(c, i, prefer))?;
        self.unlink(from, prev, i);
        self.slots[usize::from(i)].state = State::Done;
        Some(usize::from(i))
    }

    /// CPU 0 начинает менять отображения процесса `space`: его потоки ядрам
    /// не выдаются до [`Self::release`]. Возврат — маска ядер, где они идут
    /// сейчас: их надо вывести и дождаться ([`Self::running_in`]).
    pub fn hold(&mut self, space: u64) -> u64 {
        assert_eq!(self.held, 0, "two holds of the run queues");
        self.held = space;
        self.running_in(Some(space))
    }

    /// Отображения готовы. `true` — в очередях есть потоки: спящие ядра
    /// могли их пропустить, их надо разбудить.
    pub fn release(&mut self) -> bool {
        self.held = 0;
        self.queued != 0
    }

    /// Маска ядер, где идут потоки процесса (`None` — любые).
    pub fn running_in(&self, space: Option<u64>) -> u64 {
        self.cores.iter().enumerate().fold(0, |m, (c, core)| {
            let hit = core.running != NONE
                && space.is_none_or(|p| self.slots[usize::from(core.running)].space == p);
            m | (u64::from(hit) << c)
        })
    }

    /// Ядро для готового потока: свободное, а если таких нет — с самой короткой
    /// очередью. Из равных — не то, которого просили избегать
    /// ([`Self::set_avoid`]), затем где последней шла эта же программа, затем
    /// бодрствующее, затем прежнее.
    ///
    /// Проснувшемуся отработавшие квант не помеха: он встанет перед ними, а
    /// идущий уступит. Считаются только те, кто пойдёт раньше.
    fn place(&self, thread: Slot, hint: Option<usize>) -> Option<usize> {
        let load = |c: usize| {
            let core = &self.cores[c];
            let all = usize::from(core.len) + usize::from(core.running != NONE);
            let running = core.running != NONE && !self.slots[usize::from(core.running)].spent;
            let ahead = match thread.spent {
                _ if all == 0 => 0,
                true => all,
                false => 1 + usize::from(core.fresh) + usize::from(running),
            };
            (ahead, all)
        };
        (0..C)
            .filter(|&c| self.cores[c].usable)
            .min_by_key(|&c| {
                let other = self.cores[c].last != Some(thread.program);
                (
                    load(c),
                    self.avoid >> c & 1,
                    other,
                    self.asleep >> c & 1,
                    hint != Some(c),
                )
            })
    }

    /// Ставит поток в очередь — в конец первого круга, где его программы ещё
    /// нет. Круг кончается там, где программа встречается второй раз; тот, что
    /// идёт сейчас, начинается с потока на ядре. Очередь одной программы —
    /// обычная, без обхода.
    ///
    /// Проснувшиеся стоят в начале очереди, отработавшие квант — за ними:
    /// место ищется в своей части.
    fn push(&mut self, i: u16, cpu: usize) {
        let Slot { program, spent, .. } = self.slots[usize::from(i)];
        let mine = bit(program);
        let core = self.cores[cpu];
        let rest = self.after(cpu, core.awake);
        // Своя часть: что перед ней, её начало, конец (не входит) и последний.
        let (front, start, end, last) = match spent {
            true => (core.awake, rest, NONE, core.tail),
            false => (NONE, core.head, rest, core.awake),
        };
        let mut prev = last;
        if start != end && core.programs & !mine != 0 {
            let mut round = match core.running {
                NONE => 0,
                r => bit(self.slots[usize::from(r)].program),
            };
            let (mut before, mut at) = (front, start);
            while at != end {
                let theirs = bit(self.slots[usize::from(at)].program);
                if theirs == mine {
                    round = 0;
                } else if round & theirs != 0 {
                    prev = before;
                    break;
                }
                round |= theirs;
                before = at;
                at = self.slots[usize::from(at)].next;
            }
        }
        let next = self.after(cpu, prev);
        self.slots[usize::from(i)].next = next;
        let core = &mut self.cores[cpu];
        if prev == NONE {
            core.head = i;
        } else {
            self.slots[usize::from(prev)].next = i;
        }
        if next == NONE {
            core.tail = i;
        }
        if !spent {
            core.fresh += 1;
            if prev == core.awake {
                core.awake = i;
            }
        }
        core.programs |= mine;
        core.len += 1;
        self.queued += 1;
    }

    /// Следующий в очереди ядра `cpu` за `i`; за [`NONE`] — первый.
    fn after(&self, cpu: usize, i: u16) -> u16 {
        match i {
            NONE => self.cores[cpu].head,
            i => self.slots[usize::from(i)].next,
        }
    }

    fn is_of(&self, i: u16, program: Option<u8>) -> bool {
        program == Some(self.slots[usize::from(i)].program)
    }

    /// Доступный поток очереди ядра `cpu`: (ядро, предыдущий, поток) — первый
    /// из проснувшихся, а если их нет или `hungry` — из отработавших квант;
    /// в каждой части потоки программы `prefer` — вперёд.
    fn first(&self, cpu: usize, prefer: Option<u8>, hungry: bool) -> Option<(usize, u16, u16)> {
        let core = &self.cores[cpu];
        let rest = self.after(cpu, core.awake);
        let fresh = || self.pick(cpu, prefer, NONE, core.head, rest);
        let spent = || self.pick(cpu, prefer, core.awake, rest, NONE);
        match hungry {
            true => spent().or_else(fresh),
            false => fresh().or_else(spent),
        }
    }

    /// Доступный поток между `i` и `end` (не входит); `prev` — перед `i`.
    fn pick(
        &self,
        cpu: usize,
        prefer: Option<u8>,
        mut prev: u16,
        mut i: u16,
        end: u16,
    ) -> Option<(usize, u16, u16)> {
        // Программы `prefer` в очереди не было — искать её незачем.
        let prefer = prefer.filter(|&p| self.cores[cpu].programs & bit(p) != 0);
        let mut head = None;
        while i != end {
            let s = &self.slots[usize::from(i)];
            if self.held == 0 || s.space != self.held {
                if prefer.is_none() || self.is_of(i, prefer) {
                    return Some((cpu, prev, i));
                }
                head = head.or(Some((cpu, prev, i)));
            }
            prev = i;
            i = s.next;
        }
        head
    }

    /// Чей поток взять из чужих очередей: проснувшийся, затем программы
    /// `prefer`, затем из самой длинной.
    fn rank(&self, cpu: usize, i: u16, prefer: Option<u8>) -> (bool, bool, u16) {
        let fresh = !self.slots[usize::from(i)].spent;
        (fresh, self.is_of(i, prefer), self.cores[cpu].len)
    }

    fn find(&self, cpu: usize, prefer: Option<u8>, hungry: bool) -> Option<(usize, u16, u16)> {
        if self.queued == 0 {
            return None;
        }
        let own = self.first(cpu, prefer, hungry);
        let spent = |&(_, _, i): &(usize, u16, u16)| self.slots[usize::from(i)].spent;
        if own.is_some_and(|o| hungry || !spent(&o)) {
            return own;
        }
        // У себя только отработавшие квант: проснувшийся у занятого соседа
        // важнее.
        let other = (0..C)
            .filter(|&c| c != cpu)
            .filter(|&c| !self.cores[c].usable || self.cores[c].running != NONE)
            .filter(|&c| own.is_none() || self.cores[c].fresh != 0)
            .filter_map(|c| self.first(c, prefer, false))
            .max_by_key(|&(c, _, i)| self.rank(c, i, prefer));
        match own {
            None => other,
            own => other.filter(|o| !spent(o)).or(own),
        }
    }

    fn unlink(&mut self, cpu: usize, prev: u16, i: u16) {
        let next = core::mem::replace(&mut self.slots[usize::from(i)].next, NONE);
        let fresh = !self.slots[usize::from(i)].spent;
        let core = &mut self.cores[cpu];
        if prev == NONE {
            core.head = next;
        } else {
            self.slots[usize::from(prev)].next = next;
        }
        if core.tail == i {
            core.tail = prev;
        }
        if fresh {
            core.fresh -= 1;
            if core.awake == i {
                core.awake = prev;
            }
        }
        core.len -= 1;
        if core.len == 0 {
            core.programs = 0;
        }
        self.queued -= 1;
    }

    fn remove_queued(&mut self, i: u16) {
        let cpu = usize::from(self.slots[usize::from(i)].cpu);
        let (mut prev, mut at) = (NONE, self.cores[cpu].head);
        while at != i {
            prev = at;
            at = self.slots[usize::from(at)].next;
        }
        self.unlink(cpu, prev, i);
    }

    /// Проверка целостности для тестов: каждый поток — ровно в одном месте.
    pub fn check(&self) -> Result<(), &'static str> {
        let mut total = 0;
        for (c, core) in self.cores.iter().enumerate() {
            let (mut i, mut last, mut n) = (core.head, NONE, 0);
            let (mut awake, mut fresh) = (NONE, 0);
            while i != NONE {
                let s = &self.slots[usize::from(i)];
                if s.state != State::Queued || usize::from(s.cpu) != c {
                    return Err("queue holds a thread that is not queued here");
                }
                n += 1;
                if n > J {
                    return Err("queue is a cycle");
                }
                if !s.spent {
                    if awake != last {
                        return Err("a thread that woke up is behind one that did not wait");
                    }
                    (awake, fresh) = (i, fresh + 1);
                }
                last = i;
                i = s.next;
            }
            if (awake, fresh) != (core.awake, core.fresh) {
                return Err("the count of threads that woke up is wrong");
            }
            if last != core.tail || n != usize::from(core.len) {
                return Err("queue tail or length is wrong");
            }
            total += n;
            if core.running != NONE {
                let s = &self.slots[usize::from(core.running)];
                if s.state != State::Running || usize::from(s.cpu) != c {
                    return Err("core runs a thread that is not running here");
                }
            }
        }
        let count = |st| self.slots.iter().filter(|s| s.state == st).count();
        if total != usize::from(self.queued) || total != count(State::Queued) {
            return Err("queued threads are lost");
        }
        if self.cores.iter().filter(|c| c.running != NONE).count() != count(State::Running) {
            return Err("a thread runs on no core or on two");
        }
        let (mut free, mut i) = (0, self.free);
        while i != NONE && free <= J {
            if self.slots[usize::from(i)].state != State::Free {
                return Err("free list holds a used slot");
            }
            free += 1;
            i = self.slots[usize::from(i)].next;
        }
        if free != count(State::Free) || free != usize::from(self.vacant) {
            return Err("free slots are lost");
        }
        Ok(())
    }
}
