//! Враждебный диск без фаззера: случайные правки метаданных
//! (`tools/fuzz.sh store` ищет глубже).

#[path = "hostile/mod.rs"]
mod hostile;

#[test]
fn any_metadata_is_refused_or_works() {
    let mut x = 1u64;
    for round in 0..60_000 {
        let mut data = Vec::new();
        for i in 0..4 * (1 + round % 3) {
            x = wsos_store::hash(x, b"next");
            // Близкие к настоящим числа: малые, крайние и любые.
            let small = i % 4 == 3 && x >> 60 < 12;
            data.push(match (small, x >> 56 & 3) {
                (true, 0) => 0,
                (true, 1) => 0xff,
                (true, _) => x as u8 % 8,
                _ => x as u8,
            });
        }
        hostile::run(&data);
    }
}
