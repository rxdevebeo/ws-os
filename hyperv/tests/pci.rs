//! Bus of the devices passed through, byte by byte, and lists a host could
//! send to break the guest.

use wsos_hyperv::pci::*;

fn bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// A MANA card in slot 0 and the words after its serial number.
fn mana(serial: u32, tail: &[u32]) -> Vec<u32> {
    let mut words = vec![0x00ba_1414, 0x0200_0000, 0, 0, serial];
    words.extend(tail);
    words
}

fn list(kind: u32, count: u32, devices: &[Vec<u32>]) -> Vec<u8> {
    let mut words = vec![kind, count];
    words.extend(devices.concat());
    bytes(&words)
}

fn slot() -> Slot {
    match Event::parse(&bytes(&[0x4249_000b, 3])) {
        Some(Event::Eject(slot)) => slot,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_guest_speaks() {
    assert_eq!(version(0x10004)[..], bytes(&[0x4249_0013, 0x10004]));
    let window = enter(0xf_e000_2000);
    assert_eq!(window[..], bytes(&[0x4249_0007, 0, 0xe000_2000, 0xf]));
    assert_eq!(exit()[..], bytes(&[0x4249_0008]));
    assert_eq!(requirements(slot())[..], bytes(&[0x4249_0005, 3]));
    assert_eq!(power(slot(), true)[..], bytes(&[0x4249_0004, 3, 1]));
    assert_eq!(power(slot(), false)[..], bytes(&[0x4249_0004, 3, 4]));
    assert_eq!(release(slot())[..], bytes(&[0x4249_0011, 3]));
    assert_eq!(ejected(slot())[..], bytes(&[0x4249_000f, 3, 0]));
    let mut started = bytes(&[0x4249_0010, 3]);
    started.resize(8 + 6 * 20 + 8 + 80, 0);
    assert_eq!(start(slot())[..], started);
}

#[test]
fn an_interrupt_is_asked_for_and_given_back() {
    let asked = interrupt(slot(), 0x41, &[1, 5]).unwrap();
    let mut expected = bytes(&[0x4249_0017, 3, 0x0001_0041]);
    expected.extend([2, 0, 1, 0, 5, 0]);
    expected.resize(80, 0);
    assert_eq!(asked[..], expected);
    assert_eq!(interrupt(slot(), 0x41, &[]), None);
    assert_eq!(interrupt(slot(), 0x41, &[0; 33]), None);
    let last = interrupt(slot(), 0x41, &[7; 32]).unwrap();
    assert_eq!(last[76..], [7, 0, 0, 0]);

    let answer = bytes(&[0, 0, 1 << 16, 0x41, 0xfee0_1000, 1]);
    let message = Message::parse(&answer).unwrap();
    assert_eq!((message.address, message.data), (0x1_fee0_1000, 0x41));
    let back = bytes(&[0x4249_0015, 3, 0, 0x41, 0xfee0_1000, 1]);
    assert_eq!(message.delete(slot())[..], back);
    assert_eq!(Message::parse(&answer[..20]), None);
    assert_eq!(Message::parse(&bytes(&[0xc000_0001, 0, 0, 0, 0, 0])), None);
}

#[test]
fn devices_of_both_lists() {
    for (kind, tail) in [(0x4249_0000, &[][..]), (0x4249_0019, &[1, 0])] {
        let devices = [mana(7, tail), mana(8, tail)];
        let Some(Event::Devices(found)) = Event::parse(&list(kind, 2, &devices)) else {
            panic!("no list")
        };
        let first = found[0].unwrap();
        assert_eq!((first.vendor, first.device), (0x1414, 0x00ba));
        assert_eq!((first.class, first.serial), ([2, 0, 0], 7));
        assert_eq!((found[1].unwrap().serial, found[2]), (8, None));
    }
    let empty = Event::parse(&list(0x4249_0019, 0, &[]));
    assert_eq!(empty, Some(Event::Devices([None; MAX_DEVICES])));
}

#[test]
fn broken_messages_are_refused() {
    let one = [mana(7, &[0, 0])];
    let whole = list(0x4249_0019, 1, &one);
    for len in 0..whole.len() {
        assert_eq!(Event::parse(&whole[..len]), None, "{len}");
    }
    assert_eq!(Event::parse(&list(0x4249_0019, 2, &one)), None);
    assert_eq!(Event::parse(&list(0x4249_0019, u32::MAX, &one)), None);
    assert_eq!(Event::parse(&bytes(&[0x4249_000b, 256])), None);
    assert_eq!(Event::parse(&bytes(&[0x4249_000b])), None);
    assert_eq!(Event::parse(&bytes(&[0x4249_0002, 0])), None);
}

#[test]
fn sizes_of_registers() {
    // 64-bit memory of 32 MiB, 32-bit memory of 4 KiB, ports, nothing.
    let answer = bytes(&[0, 0xfe00_000c, u32::MAX, 0xffff_f000, 0xffff_ffe1, 0, 0]);
    let bars = bars(&answer).unwrap();
    assert_eq!(bar_size(&bars, 0), Some((32 << 20, true)));
    assert_eq!(bar_size(&bars, 2), Some((4096, false)));
    for none in [3, 4, 5, 6, 100] {
        assert_eq!(bar_size(&bars, none), None, "{none}");
    }
    // More than 4 GiB; a hole in the mask; a wide register without its half.
    assert_eq!(
        bar_size(&[0xc, 0xffff_fffe, 0, 0, 0, 0], 0),
        Some((1 << 33, true))
    );
    assert_eq!(bar_size(&[0xf0f0_0000, 0, 0, 0, 0, 0], 0), None);
    assert_eq!(bar_size(&[0, 0, 0, 0, 0, 0xffff_000c], 5), None);
    assert_eq!(wsos_hyperv::pci::bars(&answer[..24]), None);
    assert_eq!(wsos_hyperv::pci::bars(&bytes(&[1, 0, 0, 0, 0, 0, 0])), None);
}
