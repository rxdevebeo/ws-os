//! Место запроса storvsc: кому оно принадлежит. Отменить запрос нельзя, и место
//! свободно, только когда ответил хост и ушёл владелец, — в любом порядке.
//! Свободное раньше досталось бы другому запросу, а прежний владелец ждал бы
//! чужого ответа.

/// `R` — итог для владельца.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State<R> {
    Free,
    /// Место занято, запрос ещё не отправлен.
    Reserved,
    InFlight,
    /// Диск отложил команду: снова отправить в этот момент, мкс.
    Later(u64),
    /// Ответ для владельца.
    Done(R),
    /// Владелец ушёл, не дождавшись; хост ещё не ответил.
    Abandoned,
    /// Срок вышел: владельцу — ошибка, хост ещё не ответил.
    Lost,
    /// То же, а владелец ушёл.
    Orphan,
    /// Срок вышел, хост ответил, владелец ошибки ещё не видел.
    Late,
}

/// Что делать с ответом хоста.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// Владелец ждёт: разобрать и записать [`State::Done`].
    Wanted,
    /// Опоздал: содержимое никому не нужно.
    Late,
    /// Такого запроса у хоста нет.
    Unknown,
}

impl<R> State<R> {
    /// Запрос у хоста.
    pub fn is_sent(&self) -> bool {
        self.is_lost() || matches!(self, Self::InFlight | Self::Abandoned)
    }

    /// Хост просрочил ответ и ещё должен его.
    pub fn is_lost(&self) -> bool {
        matches!(self, Self::Lost | Self::Orphan)
    }

    /// Владельцу положена ошибка: ответа он не дождался.
    pub fn is_overdue(&self) -> bool {
        matches!(self, Self::Lost | Self::Late)
    }

    /// Вышел срок ответа.
    pub fn expire(&mut self) {
        match self {
            Self::InFlight => *self = Self::Lost,
            Self::Abandoned => *self = Self::Orphan,
            _ => {}
        }
    }

    /// Хост ответил.
    pub fn answer(&mut self) -> Answer {
        match self {
            Self::InFlight => return Answer::Wanted,
            Self::Abandoned | Self::Orphan => *self = Self::Free,
            Self::Lost => *self = Self::Late,
            _ => return Answer::Unknown,
        }
        Answer::Late
    }

    /// Владелец ушёл.
    pub fn leave(&mut self) {
        match self {
            Self::InFlight => *self = Self::Abandoned,
            Self::Lost => *self = Self::Orphan,
            Self::Abandoned | Self::Orphan => {}
            _ => *self = Self::Free,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Test = State<u32>;

    #[test]
    fn a_late_answer_does_not_free_the_slot_of_its_owner() {
        let mut s = Test::InFlight;
        s.expire();
        assert!(s.is_lost() && s.is_overdue());
        assert_eq!(s.answer(), Answer::Late);
        // Диск снова отвечает, но владелец ошибки ещё не видел.
        assert!(!s.is_lost() && s.is_overdue());
        assert_ne!(s, Test::Free);
        assert_eq!(s.answer(), Answer::Unknown);
        s.leave();
        assert_eq!(s, Test::Free);
    }

    /// Любой порядок событий: место свободно после ответа и ухода, не раньше.
    #[test]
    fn a_slot_is_free_only_after_the_answer_and_the_owner() {
        let orders = [
            ["answer", "leave", "expire"],
            ["answer", "expire", "leave"],
            ["leave", "answer", "expire"],
            ["leave", "expire", "answer"],
            ["expire", "answer", "leave"],
            ["expire", "leave", "answer"],
        ];
        for order in orders {
            let mut s = Test::InFlight;
            let (mut answered, mut left) = (false, false);
            for event in order {
                match event {
                    "answer" => {
                        assert!(s.is_sent());
                        if s.answer() == Answer::Wanted {
                            s = Test::Done(1);
                        }
                        answered = true;
                    }
                    "leave" => {
                        s.leave();
                        left = true;
                    }
                    _ => s.expire(),
                }
                assert_eq!(s == Test::Free, answered && left, "{order:?}: {event}");
                assert_eq!(s.is_sent(), !answered, "{order:?}: {event}");
            }
        }
    }

    #[test]
    fn a_request_not_sent_yet_is_free_at_once() {
        for mut s in [Test::Reserved, Test::Later(5), Test::Done(1)] {
            assert_eq!(s.answer(), Answer::Unknown);
            s.expire();
            s.leave();
            assert_eq!(s, Test::Free);
        }
    }
}
