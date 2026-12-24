use wsos_runq::Spin;

#[test]
fn dense_work_keeps_the_longest_wait() {
    let mut spin = Spin::new(1000);
    for _ in 0..10 {
        spin.arrived(900);
        assert_eq!(spin.us(), 1000);
    }
}

#[test]
fn a_long_gap_shortens_the_wait_and_short_gaps_restore_it() {
    let mut spin = Spin::new(1000);
    spin.arrived(1001);
    assert_eq!(spin.us(), Spin::MIN_US);
    let mut steps = 0;
    while spin.us() < 1000 {
        spin.arrived(100);
        steps += 1;
    }
    assert_eq!(steps, 3);
}

#[test]
fn the_wait_never_exceeds_the_limit() {
    for max in [0, 10, 50, 1000] {
        let mut spin = Spin::new(max);
        for gap in [0, 1, 5000, 1, 1, u64::MAX, 0] {
            spin.arrived(gap);
            assert!(spin.us() <= max);
        }
    }
}
