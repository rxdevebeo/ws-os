//! Модельная проверка автомата на случайных сценариях (то же, что цель
//! фаззера `tools/fuzz.sh gateway`).
//! `GATEWAY_CASES=1000000 cargo test -p wsos-gateway --release` — долгий прогон.

use std::panic;

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn random_scenarios() {
    let cases: u64 = std::env::var("GATEWAY_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000);
    let seed0: u64 = std::env::var("GATEWAY_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let mut live = 0u64;
    for case in 0..cases {
        let mut s = seed0.wrapping_mul(1_000_003).wrapping_add(case);
        let len = (splitmix(&mut s) % 600) as usize;
        // Половина сценариев — без сбоев: нули в начале байтов выбора.
        let quiet = splitmix(&mut s) % 2 == 0;
        let data: Vec<u8> = (0..len)
            .map(|i| {
                let b = splitmix(&mut s) as u8;
                // Без сбоев: из режима — только PROXY и трассировка.
                if quiet && i == 0 {
                    b & 0x21
                } else if quiet && b % 3 != 0 {
                    0
                } else {
                    b
                }
            })
            .collect();
        match panic::catch_unwind(|| wsos_gateway::check::run(&data)) {
            Ok(checked) => live += u64::from(checked),
            Err(_) => panic!("case {case} (GATEWAY_SEED={seed0}) failed, input: {data:?}"),
        }
    }
    // Живость проверяется не на единицах сценариев.
    assert!(
        live * 5 >= cases,
        "liveness checked in {live} of {cases} cases"
    );
    println!("liveness checked in {live} of {cases} cases");
}

/// Сценарий без сбоев: все байты выбора — нули.
#[test]
fn quiet_scenario() {
    assert!(wsos_gateway::check::run(&[]));
    assert!(wsos_gateway::check::run(&[0; 64]));
}

/// Разбор одного входа: `GATEWAY_INPUT="[1, 2, 3]" cargo test -p wsos-gateway explain -- --ignored --nocapture`.
#[test]
#[ignore = "a tool: it needs GATEWAY_INPUT"]
fn explain() {
    let text = std::env::var("GATEWAY_INPUT").expect("GATEWAY_INPUT is not set");
    let data: Vec<u8> = text
        .trim_matches(|c| c == '[' || c == ']')
        .split(',')
        .filter_map(|b| b.trim().parse().ok())
        .collect();
    println!("{}", wsos_gateway::check::explain(&data));
    wsos_gateway::check::run(&data);
}
