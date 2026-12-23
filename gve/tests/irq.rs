use wsos_gve::irq::Pending;

#[test]
fn a_card_takes_down_only_its_own_flag() {
    let pending = Pending::new();
    pending.arm(0);
    pending.arm(1);
    pending.interrupt();
    assert!(pending.take(0));
    assert!(pending.raised(1) && pending.any());
    assert!(pending.take(1));
    assert!(!pending.any() && !pending.take(1));
}

#[test]
fn a_card_without_interrupts_never_holds_the_flag() {
    let pending = Pending::new();
    pending.interrupt();
    assert!(!pending.any());
    pending.arm(0);
    pending.arm(1);
    pending.interrupt();
    // A reset of card 1 does not lose the interrupt of card 0.
    pending.disarm(1);
    assert!(pending.raised(0) && !pending.raised(1));
    pending.take(0);
    pending.interrupt();
    assert!(pending.raised(0) && !pending.raised(1));
}

#[test]
fn a_flag_put_back_belongs_to_the_same_card() {
    let pending = Pending::new();
    pending.arm(31);
    pending.interrupt();
    assert!(pending.take(31));
    pending.put(31);
    assert!(pending.raised(31) && !pending.raised(0));
}
