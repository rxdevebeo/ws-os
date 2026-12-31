//! Заголовок диска выпусков и выбор слота при загрузке
//! (`wsos_manifest::release`, `kernel/src/release.rs`).

use wsos_manifest::release::{
    Choice, Header, MAX_SIGNATURE, MAX_TRIAL_BOOTS, SIGNATURE_END, split_signature,
};

#[test]
fn signature_that_fits_the_slot_block_is_split_from_the_image() {
    let mut buf = b"-----BEGIN SSH SIGNATURE-----\nM\n".to_vec();
    buf.extend_from_slice(SIGNATURE_END);
    buf.extend_from_slice(b"\nWSOSBNDL");
    let split = split_signature(&buf).unwrap().unwrap();
    assert_eq!(split.stored, split.payload_at);
    assert!(split.stored <= MAX_SIGNATURE);
    assert_eq!(&buf[split.payload_at..], b"WSOSBNDL");
}

#[test]
fn signature_past_the_slot_block_is_rejected() {
    let mut buf = vec![b'A'; MAX_SIGNATURE];
    buf.extend_from_slice(SIGNATURE_END);
    buf.extend_from_slice(b"\nWSOSBNDL");
    assert!(
        split_signature(&buf).is_err(),
        "маркер за блоком 4096 — отказ, не паника"
    );
    assert!(split_signature(&vec![b'B'; MAX_SIGNATURE + 1]).is_err());
    assert_eq!(
        split_signature(&vec![b'C'; MAX_SIGNATURE]).unwrap(),
        None,
        "ровно блок без маркера — читать дальше"
    );
}

#[test]
fn newlines_after_the_marker_are_not_part_of_the_image() {
    let mut buf = b"sig\n".to_vec();
    buf.extend_from_slice(SIGNATURE_END);
    buf.extend_from_slice(&vec![b'\n'; MAX_SIGNATURE]);
    buf.extend_from_slice(b"WSOSBNDL");
    let split = split_signature(&buf).unwrap().unwrap();
    assert_eq!(split.stored, MAX_SIGNATURE);
    assert!(split.payload_at > MAX_SIGNATURE);
    assert_eq!(&buf[split.payload_at..], b"WSOSBNDL");
}

#[test]
fn header_round_trip_and_damage() {
    let mut h = Header::default();
    h.stored(0, 1234, "ab".repeat(32).as_str(), [1; 32]);
    let b = h.encode();
    assert_eq!(Header::decode(&b), Some(h.clone()));
    h.trial_hold = true;
    assert_eq!(Header::decode(&h.encode()), Some(h.clone()));
    // Номер с диска попадает в консоль и журнал: управляющих знаков в нём нет.
    let mut odd = h.clone();
    odd.slots[0].id = "ab\u{1b}[2J\n".into();
    let read = Header::decode(&odd.encode()).unwrap();
    assert_eq!(read.slots[0].id, "ab?[2J?");
    let mut bad = b;
    bad[30] ^= 1;
    assert_eq!(
        Header::decode(&bad),
        None,
        "повреждённый заголовок не принимается"
    );
    assert_eq!(
        Header::decode(&[0u8; 512]),
        None,
        "пустой диск — не диск выпусков"
    );
}

/// `--hold` — у одной пробы: следующая снова отменяется сама.
#[test]
fn hold_ends_with_its_trial() {
    type End = fn(&mut Header);
    let ends: [End; 5] = [
        |h| assert!(h.cancel()),
        |h| assert!(h.confirm(0)),
        |h| h.fail(0),
        |h| drop(h.rollback().unwrap()),
        |h| h.stored(0, 5, "next", [2; 32]),
    ];
    for end in ends {
        let mut h = Header::default();
        h.stored(0, 100, "new", [1; 32]);
        h.trial_hold = true;
        h.choose();
        assert!(h.trial_hold, "проба ещё идёт");
        end(&mut h);
        assert!(!h.trial_hold);
    }
}

#[test]
fn trial_falls_back_after_unconfirmed_boots() {
    let mut h = Header::default();
    assert_eq!(h.choose().0, Choice::Image);
    let t = h.target();
    h.stored(t, 100, "new", [1; 32]);
    for _ in 0..MAX_TRIAL_BOOTS {
        assert_eq!(
            h.choose(),
            (
                Choice::Slot {
                    slot: t,
                    trial: true
                },
                None
            )
        );
    }
    let (c, note) = h.choose();
    assert_eq!(c, Choice::Image, "без действующего — контейнер образа");
    assert!(
        note.unwrap()
            .contains("was not confirmed in 2 boots: back to the image")
    );
    assert_eq!(h.trial, None);
    assert_eq!(h.choose().0, Choice::Image);
}

#[test]
fn confirmed_release_becomes_active_and_next_goes_to_the_other_slot() {
    let mut h = Header::default();
    h.stored(h.target(), 100, "first", [1; 32]);
    assert_eq!(
        h.choose().0,
        Choice::Slot {
            slot: 0,
            trial: true
        }
    );
    assert!(h.confirm(0));
    assert_eq!(
        h.choose().0,
        Choice::Slot {
            slot: 0,
            trial: false
        }
    );
    // Следующий выпуск — в другой слот; не подтвердился — снова действующий.
    assert_eq!(h.target(), 1);
    h.stored(1, 200, "second", [1; 32]);
    assert_eq!(
        h.choose().0,
        Choice::Slot {
            slot: 1,
            trial: true
        }
    );
    assert_eq!(
        h.choose().0,
        Choice::Slot {
            slot: 1,
            trial: true
        }
    );
    let (c, note) = h.choose();
    assert_eq!(
        c,
        Choice::Slot {
            slot: 0,
            trial: false
        }
    );
    assert!(note.unwrap().contains("back to slot A"));
    // Отмена и порча слота.
    h.stored(1, 200, "third", [1; 32]);
    assert!(h.cancel());
    assert_eq!(
        h.choose().0,
        Choice::Slot {
            slot: 0,
            trial: false
        }
    );
    h.fail(0);
    assert_eq!(h.choose().0, Choice::Image);
    assert!(!h.confirm(1), "подтвердить можно только пробный");
}

#[test]
fn rollback_tries_the_previous_release_or_drops_the_trial() {
    let mut h = Header::default();
    assert!(h.rollback().is_err(), "образ — откатываться некуда");
    h.stored(0, 100, "first", [1; 32]);
    // Проба ещё не подтверждена: откат её отменяет.
    assert!(h.rollback().unwrap().contains("next boot runs the image"));
    assert_eq!(h.choose().0, Choice::Image);
    h.stored(0, 100, "first", [1; 32]);
    h.choose();
    assert!(h.confirm(0));
    assert!(h.rollback().is_err(), "другой слот пуст");
    h.stored(1, 200, "second", [1; 32]);
    h.choose();
    assert!(h.confirm(1));
    // Действует B, откат — проба A; не подтвердилась — снова B.
    let msg = h.rollback().unwrap();
    assert!(
        msg.contains("slot A") && msg.contains("back to slot B"),
        "{msg}"
    );
    assert_eq!(
        h.choose().0,
        Choice::Slot {
            slot: 0,
            trial: true
        }
    );
    assert!(h.confirm(0));
    assert_eq!(
        h.choose().0,
        Choice::Slot {
            slot: 0,
            trial: false
        }
    );
}

/// Отменённая и неподтвердившаяся проба — не прежний выпуск: откат к ней не
/// ведёт. Подтверждённый выпуск остаётся им и после неудачного возврата.
#[test]
fn rollback_never_returns_to_an_unconfirmed_release() {
    let mut h = Header::default();
    h.stored(0, 100, "first", [1; 32]);
    h.choose();
    assert!(h.confirm(0));
    let ends: [fn(&mut Header); 2] = [
        |h| assert!(h.cancel()),
        |h| {
            for _ in 0..=MAX_TRIAL_BOOTS {
                h.choose();
            }
        },
    ];
    for end in ends {
        let mut h = h.clone();
        h.stored(1, 200, "second", [2; 32]);
        end(&mut h);
        // Признак переживает запись на диск.
        let mut h = Header::decode(&h.encode()).unwrap();
        assert!(h.rollback().unwrap_err().contains("never confirmed"));
        assert_eq!(h.trial, None);
        // Повтор — новой записью; после подтверждения назад — к первому.
        h.stored(1, 200, "second", [2; 32]);
        h.choose();
        assert!(h.confirm(1));
        assert!(h.rollback().unwrap().contains("slot A"));
        end(&mut h);
        assert!(h.rollback().is_ok(), "первый был подтверждён");
    }
    // Заголовок прежнего ядра о подтверждении не говорит: откат разрешён.
    h.stored(1, 200, "second", [2; 32]);
    h.cancel();
    h.slots[1].confirmed = None;
    assert!(Header::decode(&h.encode()).unwrap().rollback().is_ok());
}

#[test]
fn base_sits_at_the_end_of_the_slot_and_the_header_remembers_it() {
    use wsos_manifest::bundle::BaseRef;
    use wsos_manifest::release::{base_at, fits};
    // 100 блоков данных, база 10 блоков без последнего байта — с блока 90.
    assert_eq!(base_at(100, 10 * 4096 - 1), Some(90));
    assert_eq!(base_at(100, 101 * 4096), None);
    assert!(fits(100, 90 * 4096, 10 * 4096));
    assert!(
        !fits(100, 90 * 4096 + 1, 10 * 4096),
        "контейнер задел бы базу"
    );
    assert!(!fits(5, 0, 6 * 4096));
    let mut h = Header::default();
    h.bases[1] = Some(BaseRef {
        sha256: [7; 32],
        len: 123_456,
    });
    h.stored(0, 10, "x", [1; 32]);
    let d = Header::decode(&h.encode()).unwrap();
    assert_eq!(d, h);
    assert_eq!(d.bases[0], None);
    // Заголовок до слоя базы (нули на месте базов) читается как без баз.
    let mut old = Header::default();
    old.stored(1, 5, "y", [1; 32]);
    assert_eq!(Header::decode(&old.encode()).unwrap().bases, [None, None]);
}

/// Номер записи у края: следующая запись обнулила бы его, и новее стала бы
/// прежняя копия заголовка.
#[test]
fn header_number_near_the_end_is_damage() {
    use wsos_manifest::release::SEQ_MAX;
    let mut h = Header::default();
    h.stored(0, 10, "x", [3; 32]);
    h.seq = SEQ_MAX;
    assert_eq!(Header::decode(&h.encode()), Some(h.clone()));
    for seq in [SEQ_MAX + 1, u32::MAX] {
        h.seq = seq;
        assert_eq!(Header::decode(&h.encode()), None, "{seq}");
    }
}

/// Выпуск в слоте определяет SHA-256 контейнера, а не `id` издателя
/// (аудит 9 декабря 2026, А6): одинаковый `id` у разных выпусков — разные
/// слоты в заголовке. Заголовок диска до хеша (нули) читается без хеша.
#[test]
fn slot_is_identified_by_container_sha256() {
    use wsos_manifest::release::sha_short;
    let mut h = Header::default();
    h.stored(0, 10, "same", [3; 32]);
    h.stored(1, 10, "same", [4; 32]);
    let d = Header::decode(&h.encode()).unwrap();
    assert_eq!(d.slots[0].sha256, Some([3; 32]));
    assert_eq!(d.slots[1].sha256, Some([4; 32]));
    assert_ne!(d.slots[0], d.slots[1], "одинаковый id, разные выпуски");
    assert_eq!(sha_short(&[0xab; 32]), "abababababababab");
    let mut old = d.encode();
    old[280..344].fill(0);
    // Контрольная сумма заголовка — заново, как у диска прежней версии.
    let mut sum = 0xcbf2_9ce4_8422_2325u64;
    for &b in &old[..504] {
        sum = (sum ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
    }
    old[504..512].copy_from_slice(&sum.to_le_bytes());
    let o = Header::decode(&old).unwrap();
    assert_eq!((o.slots[0].sha256, o.slots[1].sha256), (None, None));
    assert_eq!(o.slots[0].id, "same");
}

#[test]
fn slot_floors_round_trip_and_old_headers_read_as_unknown() {
    use wsos_manifest::release::Floors;
    let mut h = Header::default();
    h.stored(0, 100, "first", [1; 32]);
    h.slots[0].floors = Some(Floors {
        data_format: 0,
        release_epoch: 3,
        os_epoch: Some(0),
    });
    let back = Header::decode(&h.encode()).unwrap();
    assert_eq!(
        back.slots[0].floors,
        Some(Floors {
            data_format: 0,
            release_epoch: 3,
            os_epoch: Some(0),
        })
    );
    assert_eq!(back.slots[1].floors, None);
    // Заголовок прежней версии: на месте границ нули — неизвестно, а не 0.
    let mut old = Header::default();
    old.stored(1, 100, "old", [2; 32]);
    assert_eq!(Header::decode(&old.encode()).unwrap().slots[1].floors, None);
    // Новый выпуск в слоте — границы прежнего забыты.
    h.stored(0, 100, "second", [3; 32]);
    assert_eq!(h.slots[0].floors, None);
}

#[test]
fn rollback_target_is_the_other_slot_only_without_a_trial() {
    let mut h = Header::default();
    assert_eq!(h.rollback_target(), None, "образ: откатываться некуда");
    h.stored(0, 100, "first", [1; 32]);
    h.choose();
    assert!(h.confirm(0));
    h.stored(1, 100, "second", [2; 32]);
    assert_eq!(h.rollback_target(), None, "ждёт проба: откат её отменяет");
    h.choose();
    assert!(h.confirm(1));
    assert_eq!(h.rollback_target(), Some(0));
}

#[test]
fn revoked_keys_round_trip_and_old_headers_have_none() {
    let mut h = Header::default();
    assert!(!h.is_revoked(&[7; 32]));
    let seq = h.seq;
    h.revoke([7; 32]).unwrap();
    assert_eq!(h.seq, seq + 1);
    // Повторный отзыв того же ключа ничего не меняет.
    h.revoke([7; 32]).unwrap();
    assert_eq!(h.seq, seq + 1);
    let back = Header::decode(&h.encode()).unwrap();
    assert!(back.is_revoked(&[7; 32]));
    assert!(!back.is_revoked(&[8; 32]));
    assert_eq!(back, h);
    for k in 1..wsos_manifest::release::REVOKED_MAX as u8 {
        h.revoke([k; 32]).unwrap();
    }
    assert!(h.revoke([99; 32]).is_err());
    // Заголовок прежней версии: на месте списка нули — отозванных нет.
    assert_eq!(
        Header::decode(&Header::default().encode()).unwrap().revoked,
        [None; 4]
    );
}
