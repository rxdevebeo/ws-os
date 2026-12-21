//! Доказательства Kani (`cargo kani -p wsos-clock`): ответ сервера NTP
//! (любые 48 байт) не переполняет арифметику времени.

use crate::{PACKET, Reply, Sample, reply, select};

/// Uptime в микросекундах: до 2^50 (≈ 35 лет работы без перезагрузки).
fn any_uptime() -> i64 {
    kani::any_where(|&t: &i64| (0..1 << 50).contains(&t))
}

fn any_reply() -> Option<Sample> {
    let p: [u8; PACKET] = kani::any();
    let (sent, got) = (any_uptime(), any_uptime());
    match reply(&p, kani::any(), sent, got) {
        Reply::Time(s) => {
            assert!(s.at == got && s.error >= 1);
            Some(s)
        }
        _ => None,
    }
}

#[kani::proof]
fn reply_never_overflows() {
    let _ = any_reply();
}

/// Выбор по трём ответам: согласие считается без переполнения, а выбранный
/// — один из ответов.
#[kani::proof]
#[kani::unwind(9)]
fn select_never_overflows() {
    let (Some(a), Some(b), Some(c)) = (any_reply(), any_reply(), any_reply()) else {
        return;
    };
    let samples = [a, b, c];
    if let Some(s) = select(&samples) {
        assert!(samples.contains(&s));
    }
}
