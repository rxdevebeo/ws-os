pub fn count() -> usize {
    1
}

pub const fn parse_u64(s: &str) -> u64 {
    match u64::from_str_radix(s, 10) {
        Ok(n) => n,
        Err(_) => panic!("not a number"),
    }
}
