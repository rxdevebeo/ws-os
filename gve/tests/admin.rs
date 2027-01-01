use wsos_gve::*;

#[test]
fn commands_encode_the_wire_format() {
    let address = 0x1234_5678_90ab_cdef;
    let describe = describe_device(address);
    assert_eq!(
        &describe[..24],
        &[
            0, 0, 0, 1, 0, 0, 0, 0, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 0, 0, 0, 1, 0,
            0, 0x10, 0,
        ]
    );
    assert_eq!(&describe[24..], &[0; 40]);
    let verify = verify_driver(address);
    assert_eq!(&verify[..4], &[0, 0, 0, 15]);
    assert_eq!(&verify[8..16], &[0, 0, 0, 0, 0, 0, 1, 48]);
    assert_eq!(&verify[16..24], &address.to_be_bytes());
    assert_eq!(&probe_driver_info()[16..48], &[0; 32]);
}

fn fixture() -> [u8; 64] {
    let mut bytes = [0; 64];
    bytes[..8].copy_from_slice(&8192u64.to_be_bytes());
    bytes[10..12].copy_from_slice(&256u16.to_be_bytes());
    bytes[12..14].copy_from_slice(&512u16.to_be_bytes());
    bytes[14..16].copy_from_slice(&2u16.to_be_bytes());
    bytes[16..18].copy_from_slice(&1460u16.to_be_bytes());
    bytes[24..30].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    bytes[30..34].copy_from_slice(&[0, 2, 0, 64]);
    bytes[40..48].copy_from_slice(&[0, 4, 0, 8, 0, 0, 0, 0]);
    bytes[56..64].copy_from_slice(&[0, 255, 0, 0, 0, 0, 0, 7]);
    bytes
}

#[test]
fn decodes_known_formats_and_preserves_unknown_options() {
    let bytes = fixture();
    let descriptor = Descriptor::parse(&bytes).unwrap();
    assert_eq!(descriptor.mac, [2, 1, 2, 3, 4, 5]);
    assert_eq!(descriptor.mtu, 1460);
    assert_eq!(descriptor.default_queues, 2);
    assert_eq!(descriptor.tx_entries, 256);
    assert_eq!(descriptor.rx_entries, 512);
    assert_eq!(descriptor.max_registered_pages, 8192);
    let options: Vec<_> = descriptor.options().collect();
    assert_eq!(options[0].queue_format(), Some(QueueFormat::DqoRda));
    assert_eq!(options[1].queue_format(), None);
    assert_eq!(options[1].required_features, 7);
}

#[test]
fn the_longest_receive_ring_needs_the_feature_and_sane_lengths() {
    let most = |feature: u32, rx: u16| {
        let mut bytes = fixture()[..40].to_vec();
        bytes[30..34].copy_from_slice(&[0, 1, 0, 56]);
        bytes.extend([0, 6, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
        bytes.extend(rx.to_be_bytes());
        bytes.extend([16, 0]);
        Descriptor::parse(&bytes).unwrap().rx_entries_max(feature)
    };
    assert_eq!(most(0xbd, 4096), 4096);
    assert_eq!(most(0xbc, 4096), 512);
    for odd in [0, 256, 1000, 8192] {
        assert_eq!(most(1, odd), 512, "{odd}");
    }
}

#[test]
fn rejects_truncated_descriptors_and_option_overruns() {
    let bytes = fixture();
    for length in 0..bytes.len() {
        assert!(Descriptor::parse(&bytes[..length]).is_err());
    }
    let mut bytes = fixture();
    bytes[31] = 3;
    assert_eq!(
        Descriptor::parse(&bytes).err(),
        Some(DescriptorError::OptionLength)
    );
    bytes[31] = 2;
    bytes[43] = 40;
    assert_eq!(
        Descriptor::parse(&bytes).err(),
        Some(DescriptorError::OptionLength)
    );
}

#[test]
fn dqo_uses_big_endian_admin_and_little_endian_io_fields() {
    use wsos_gve::dqo::*;

    let command = create_rx(0x1000, 0x2000, 0x3000, 1024, 1, 5);
    assert_eq!(&command[8..12], &[0, 0, 0, 1]);
    assert_eq!(&command[20..24], &[0, 0, 0, 5]);
    assert_eq!(
        &command[24..48],
        &[
            0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0x30, 0, 0, 0, 0, 0, 0, 0, 0x20, 0,
        ]
    );
    assert_eq!(&command[48..58], &[255, 255, 255, 255, 4, 0, 8, 0, 4, 0]);
    let packet = tx(0x1234, 0x345, 0x67, false, true);
    assert_eq!(
        packet,
        [
            0x34, 0x12, 0, 0, 0, 0, 0, 0, 0x2c, 0, 0, 0, 0x67, 0, 0x45, 3
        ]
    );
    assert_eq!(tx_completion([0, 0x90, 0x67, 0, 0, 0, 0, 0]), (0, 2, 0x67));
    let mut completion = [0; RX_COMPLETION];
    completion[0] = 1;
    completion[4..6].copy_from_slice(&0x4345u16.to_le_bytes());
    completion[8] = 2;
    completion[12] = 0xab;
    let frame = rx_completion(completion);
    assert!(frame.valid);
    assert_eq!((frame.index, frame.length), (0xab, 0x345));
    // First completion observed for a DHCP reply on Compute Engine C3.
    let c3_dhcp = [
        0x02, 0x10, 0x68, 0, 0x2e, 0x42, 0, 0, 0x0b, 0, 0, 0, 0, 0, 0x69, 0x17, 0x2b, 0xa8, 0x3e,
        0x86, 0, 0, 0xf4, 0x1e, 0xf4, 0x1e, 0xf4, 0x1e, 0, 0, 0, 0,
    ];
    let frame = rx_completion(c3_dhcp);
    assert!(frame.valid && frame.checksums_ok);
    assert_eq!((frame.index, frame.length), (0, 558));
    for error in [4, 5, 6, 7] {
        let mut bad = c3_dhcp;
        bad[8] |= 1 << error;
        assert!(rx_completion(bad).valid && !rx_completion(bad).checksums_ok);
    }
    let mut unparsed = c3_dhcp;
    unparsed[8] &= !8;
    assert!(!rx_completion(unparsed).checksums_ok);
    let mut extended = c3_dhcp;
    extended[1] |= 2;
    assert!(!rx_completion(extended).checksums_ok);
    completion[8] = 1;
    assert!(!rx_completion(completion).valid);
}

#[test]
fn checksum_and_segmentation_descriptors() {
    use wsos_gve::dqo::*;
    let part = tx(0x1234, TX_MAX_BUFFER as u16, 5, true, false);
    assert_eq!(part[8], 0x4c);
    assert_eq!(&part[12..], &[5, 0, 0xff, 0x3f]);
    assert_eq!(tx(0, 1, 5, true, true)[8], 0x6c);

    let cut = Segmentation::new(0x1_0000, 66, 1398).unwrap();
    assert_eq!(
        tx_segmentation(cut),
        [0xbe, 0xff, 0, 0, 0x76, 5, 66, 0, 0x25, 0, 0, 0, 0, 0, 0, 0]
    );
    for (frame, header, mss) in [
        (3000, 66, 1 << 14),
        (3000, TSO_MAX_HEADER + 1, 1400),
        (TX_MAX_FRAME + 1, 66, 1400),
        (60, 66, 1400),
    ] {
        assert_eq!(Segmentation::new(frame, header, mss), None);
    }
    assert_eq!(
        Segmentation::new(3000, 66, 36),
        Segmentation::new(3000, 66, TSO_MIN_MSS)
    );
    assert_eq!(TX_MAX_DESCRIPTORS, 6);
}

#[test]
fn length_leaves_the_pseudo_header_sum() {
    use wsos_gve::dqo::without_length;
    let add = |sum: u16, n: u32| {
        let mut all = u32::from(sum) + (n >> 16) + (n & 0xffff);
        while all > 0xffff {
            all = (all >> 16) + (all & 0xffff);
        }
        all as u16
    };
    for sum in [0u16, 1, 0x1234, 0x7fff, 0xfffe, 0xffff] {
        for length in [1u32, 20, 1500, 49_102, 65_535, 65_536, 131_071] {
            let back = without_length(add(sum, length), length);
            // 0 and 0xffff are the same number in one's complement.
            assert_eq!(back % 0xffff, sum % 0xffff, "{sum:#x} {length}");
        }
    }
}

#[test]
fn multi_queue_commands_and_stable_tx_flow_assignment() {
    use wsos_gve::dqo::*;
    let tx = create_tx(0x1000, 0x2000, 0x3000, 1024, 1, 1);
    assert_eq!(&tx[8..12], &[0, 0, 0, 1]);
    assert_eq!(&tx[36..40], &[0, 0, 0, 1]);
    let rss = configure_rss(0x4000, 0x4040, 128);
    assert_eq!(&rss[3..16], &[10, 0, 0, 0, 0, 0, 0xd2, 1, 0, 0, 40, 0, 128]);
    assert_eq!(&rss[22..24], &[0x40, 0]);
    assert_eq!(&rss[30..32], &[0x40, 0x40]);

    let mut frame = [0; 54];
    frame[12..14].copy_from_slice(&[8, 0]);
    frame[14] = 0x45;
    frame[23] = 6;
    frame[26..38].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2, 0x1f, 0x90, 0xfe, 0xed]);
    let hash = tx_flow_hash(&frame);
    frame[38..42].copy_from_slice(&103u32.to_be_bytes());
    assert_eq!(hash, tx_flow_hash(&frame));
    frame[37] ^= 1;
    assert_ne!(hash, tx_flow_hash(&frame));
    frame[20] = 0x20;
    assert_eq!(tx_flow_hash(&frame), 0);
    assert_eq!(tx_flow_hash(&frame[..14]), 0);
}

#[test]
fn ipv6_flows_spread_over_tx_queues() {
    use wsos_gve::dqo::tx_flow_hash;
    let mut frame = [0u8; 14 + 40 + 20];
    frame[12..14].copy_from_slice(&[0x86, 0xdd]);
    frame[14] = 0x60;
    frame[20] = 6; // Next header: TCP
    frame[22..54].copy_from_slice(&core::array::from_fn::<u8, 32, _>(|i| i as u8));
    let mut rings = [0; 2];
    for port in 40_000u16..40_064 {
        frame[56..58].copy_from_slice(&port.to_be_bytes());
        let hash = tx_flow_hash(&frame);
        frame[70] ^= 0xff; // Payload and TCP fields after the ports do not matter.
        frame[17] ^= 1;
        assert_eq!(hash, tx_flow_hash(&frame));
        rings[hash as usize & 1] += 1;
    }
    assert!(rings.iter().all(|&n| n > 16), "{rings:?}");
    frame[20] = 44; // Fragment header
    assert_eq!(tx_flow_hash(&frame), 0);
    assert_eq!(tx_flow_hash(&frame[..53]), 0);
}
