//! storvsc byte by byte, and answers a host could send to break the guest.

use wsos_hyperv::scsi::*;

const DISK: Address = Address { target: 1, lun: 9 };

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// Payload of a completion after its header.
fn answer(srb: u8, scsi: u8, moved: u32, sense: &[u8]) -> Vec<u8> {
    let mut payload = vec![0; 52];
    payload[2] = srb;
    payload[3] = scsi;
    payload[12..16].copy_from_slice(&moved.to_le_bytes());
    payload[16..16 + sense.len()].copy_from_slice(sense);
    payload
}

#[test]
fn control_packets() {
    let packet = Control::Version(0x0602).packet();
    assert_eq!([0, 4, 8, 12].map(|at| word(&packet, at)), [9, 1, 0, 0x0602]);
    let operations =
        [Control::Begin, Control::Properties, Control::End].map(|c| word(&c.packet(), 0));
    assert_eq!(operations, [7, 10, 8]);
}

#[test]
fn a_write_names_the_disk_and_the_sectors() {
    let packet = Command::write(0x0102_0304_0506, 16, 8192).packet(DISK, 60);
    assert_eq!([0, 4, 8].map(|at| word(&packet, at)), [3, 1, 0]);
    let request = &packet[12..];
    assert_eq!(request[..12], [52, 0, 0, 0, 0, 0, 1, 9, 16, 20, 0, 0]);
    assert_eq!(word(request, 12), 8192);
    assert_eq!(
        request[16..36],
        [
            0x8a, 0, 0, 0, 1, 2, 3, 4, 5, 6, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0
        ]
    );
    assert_eq!(
        [36, 40, 44, 48].map(|at| word(request, at)),
        [0x20ff_0000, 0x18a, 60, 0]
    );
}

#[test]
fn directions() {
    let of = |command: Command| {
        let packet = command.packet(DISK, 1);
        (packet[22], word(&packet, 52), word(&packet, 24))
    };
    assert_eq!(of(Command::read(0, 8, 4096)), (1, 0x14a, 4096));
    assert_eq!(of(Command::flush()), (2, 0x10a, 0));
    assert_eq!(of(Command::inquiry()), (1, 0x14a, 36));
}

#[test]
fn completions() {
    let mut packet = vec![0; 28];
    assert_eq!(completion(&packet), None);
    packet[0] = 1;
    packet[8] = 7;
    packet[24..28].copy_from_slice(&0x40000u32.to_le_bytes());
    let (status, payload) = completion(&packet).unwrap();
    assert_eq!((status, max_transfer(payload)), (7, Some(0x40000)));
    assert_eq!(completion(&packet[..11]), None);
    assert_eq!(max_transfer(&payload[..15]), None);
}

#[test]
fn outcomes() {
    let read = Command::read(0, 8, 4096);
    let of = |srb, scsi, moved, sense: &[u8]| outcome(&read, &answer(srb, scsi, moved, sense));
    assert_eq!(of(1, 0, 4096, &[]), Some(Outcome::Done(4096)));
    assert_eq!(of(0x12, 0, 512, &[]), Some(Outcome::Done(512)));
    assert_eq!(of(1, 0, 4097, &[]), None);
    assert_eq!(of(1, 8, 0, &[]), Some(Outcome::Busy));
    assert_eq!(of(4, 0x28, 0, &[]), Some(Outcome::Busy));

    let fixed = |key, code| [0x70, 0, key, 0, 0, 0, 0, 10, 0, 0, 0, 0, code, 0];
    assert_eq!(of(0x84, 2, 0, &fixed(6, 0x2a)), Some(Outcome::Attention));
    assert_eq!(
        of(0x84, 2, 0, &[0x72, 6, 0x2a, 9]),
        Some(Outcome::Attention)
    );
    assert_eq!(of(0x84, 2, 0, &fixed(5, 0x20)), Some(Outcome::Unsupported));
    let medium = Outcome::Failed {
        srb: 0x84,
        scsi: 2,
        sense: [3, 0x11, 0],
    };
    assert_eq!(of(0x84, 2, 0, &fixed(3, 0x11)), Some(medium));
    // Sense bytes without the flag are the old command.
    let blind = Outcome::Failed {
        srb: 4,
        scsi: 2,
        sense: [0; 3],
    };
    assert_eq!(of(4, 2, 0, &fixed(6, 0x2a)), Some(blind));
    // Good SCSI status of a request that did not reach the disk.
    let lost = Outcome::Failed {
        srb: 8,
        scsi: 0,
        sense: [0; 3],
    };
    assert_eq!(of(8, 0, 4096, &[]), Some(lost));
    assert_eq!(outcome(&read, &[0; 35]), None);
}

#[test]
fn names() {
    let mut inquiry = [0; INQUIRY];
    inquiry[8..32].copy_from_slice(b"Msft    Virtual Disk    ");
    assert_eq!(disk_name(&inquiry), Some("Msft    Virtual Disk"));
    inquiry[9] = 0x1b;
    assert_eq!(disk_name(&inquiry), Some("?"));
    for kind in [0x7f, 5] {
        inquiry[0] = kind;
        assert_eq!(disk_name(&inquiry), None);
    }
}

#[test]
fn lun_lists() {
    let mut list = vec![0; 8 + 4 * 8];
    list[8 + 1] = 3;
    list[16..18].copy_from_slice(&[0x40, 7]);
    list[24..26].copy_from_slice(&[0xc1, 1]);
    for (bytes, expected) in [
        (0u32, vec![]),
        (8, vec![3]),
        (15, vec![3]),
        (24, vec![3, 7]),
        (u32::MAX, vec![3, 7, 0]),
    ] {
        list[..4].copy_from_slice(&bytes.to_be_bytes());
        assert_eq!(luns(&list).collect::<Vec<_>>(), expected);
    }
    assert_eq!(luns(&[0xff; 5]).count(), 0);
}

#[test]
fn capacities() {
    let of = |last: u64, sector: u32| {
        let mut answer = [0; CAPACITY];
        answer[..8].copy_from_slice(&last.to_be_bytes());
        answer[8..12].copy_from_slice(&sector.to_be_bytes());
        Capacity::parse(&answer).map(|c| (c.sector, c.blocks))
    };
    assert_eq!(of(16, 512), Some((512, 2)));
    assert_eq!(of(9, 4096), Some((4096, 10)));
    assert_eq!(of(9, 0), None);
    assert_eq!(of(9, 1536), None);
    assert_eq!(of(9, 8192), None);
    assert_eq!(of(u64::MAX, 512), None);
    assert_eq!(of(u64::MAX - 1, 512), None);
}
