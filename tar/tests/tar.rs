#[cfg(unix)]
use std::process::{Command, Stdio};
use wsos_tar::{END, Entry, Error, Event, Kind, Reader, header, padding};

type Files = Vec<(Entry, Vec<u8>)>;

fn write(files: &Files) -> Vec<u8> {
    let mut out = Vec::new();
    for (entry, data) in files {
        header(&mut out, entry);
        out.extend_from_slice(data);
        out.resize(out.len() + padding(data.len() as u64), 0);
    }
    out.extend_from_slice(&END);
    out
}

/// Reads in pieces of `step` bytes; `None`: the archive is truncated.
fn read(data: &[u8], step: usize) -> Result<Option<Files>, Error> {
    let mut reader = Reader::new();
    let mut files: Files = Vec::new();
    for mut piece in data.chunks(step) {
        loop {
            match reader.next(&mut piece)? {
                Event::Entry(entry) => files.push((entry, Vec::new())),
                Event::Data(data) => files.last_mut().unwrap().1.extend_from_slice(data),
                Event::More | Event::End => break,
            }
        }
    }
    Ok(reader.finished().then_some(files))
}

fn entry(path: &str, kind: Kind) -> Entry {
    Entry {
        path: path.into(),
        mode: if kind == Kind::Dir { 0o755 } else { 0o640 },
        mtime: 1_765_584_000,
        kind,
    }
}

fn sample() -> Files {
    let long = format!("{}/{}", "d".repeat(120), "имя файла".repeat(9));
    let data: Vec<u8> = (0..3000u32).map(|i| (i * 7) as u8).collect();
    vec![
        (entry("db", Kind::Dir), vec![]),
        (entry("db/app.sqlite", Kind::File(3000)), data),
        (entry("empty", Kind::File(0)), vec![]),
        (entry("d".repeat(120).as_str(), Kind::Dir), vec![]),
        (entry(&long, Kind::File(512)), vec![7; 512]),
        (entry("link", Kind::Symlink("db/app.sqlite".into())), vec![]),
        (
            entry("long-link", Kind::Symlink("x/".repeat(99) + "y")),
            vec![],
        ),
        (entry("same", Kind::Link("db/app.sqlite".into())), vec![]),
    ]
}

#[test]
fn round_trip_in_any_pieces() {
    let files = sample();
    let data = write(&files);
    for step in [1, 7, 511, 512, 513, 4096, data.len()] {
        assert_eq!(read(&data, step).unwrap().as_ref(), Some(&files), "{step}");
    }
}

#[test]
fn truncated_archive_is_not_finished() {
    let data = write(&sample());
    let end = data.len() - END.len();
    // One zero block, whole or not, is not an end: both are required.
    let ends = [0, 1, END.len() / 2, END.len() / 2 + 1, END.len() - 1].map(|n| end + n);
    for cut in (0..end).step_by(97).chain(ends) {
        assert_eq!(read(&data[..cut], 600).unwrap(), None, "{cut}");
    }
    // GNU tar pads the archive with zeros to records of 10 KiB.
    assert!(read(&[&data[..], &[0; 9000]].concat(), 600).unwrap().is_some());
}

#[test]
fn entries_behind_an_early_end_are_an_error() {
    let all = sample();
    let (first, rest) = (write(&all[..2].to_vec()), write(&all[2..].to_vec()));
    let data = [first, rest].concat();
    for step in [1, 511, 512, 4096, data.len()] {
        assert!(read(&data, step).is_err(), "{step}");
    }
}

#[test]
fn a_lone_zero_block_is_an_error() {
    let data = write(&sample());
    let (head, end) = data.split_at(data.len() - END.len());
    let archive = [head, &end[..END.len() / 2], &data[..]].concat();
    assert!(read(&archive, 512).is_err());
}

#[test]
fn damaged_header_is_an_error() {
    let data = write(&sample());
    for at in [3, 101, 130, 150, 156, 260] {
        let mut data = data.clone();
        data[at] ^= 1;
        assert!(read(&data, 512).is_err(), "{at}");
    }
}

#[test]
fn large_size_goes_to_pax() {
    let mut out = Vec::new();
    header(&mut out, &entry("big", Kind::File(9 << 30)));
    let mut reader = Reader::new();
    let mut input = &out[..];
    assert_eq!(
        reader.next(&mut input),
        Ok(Event::Entry(entry("big", Kind::File(9 << 30))))
    );
    assert!(out.len() > 512);
}

#[test]
fn a_late_time_goes_to_pax() {
    for mtime in [0, (1 << 33) - 1, 1 << 33, i64::MAX as u64, u64::MAX] {
        let mut late = entry("late", Kind::File(0));
        late.mtime = mtime;
        let mut out = Vec::new();
        header(&mut out, &late);
        assert_eq!(out.len() > 512, mtime >> 33 != 0, "{mtime}");
        // Strict readers want a number in the field of both headers.
        let main = out.len() - 512;
        for at in [0, main] {
            let field = &out[at + 136..at + 148];
            assert!(field[..11].iter().all(|b| matches!(b, b'0'..=b'7')), "{mtime}");
        }
        // The time belongs to one entry only.
        header(&mut out, &entry("next", Kind::Dir));
        let mut reader = Reader::new();
        let mut input = &out[..];
        assert_eq!(reader.next(&mut input), Ok(Event::Entry(late)));
        assert_eq!(
            reader.next(&mut input),
            Ok(Event::Entry(entry("next", Kind::Dir)))
        );
    }
}

/// The time of an entry whose pax record says `mtime={value}`.
fn pax_time(value: &str) -> Result<u64, Error> {
    let mut late = entry("late", Kind::File(0));
    late.mtime = 10_000_000_000;
    let mut out = Vec::new();
    header(&mut out, &late);
    let mut record = format!("mtime={value}\n");
    record = format!("{} {record}", record.len() + 3);
    assert_eq!(record.len(), record[..2].parse().unwrap(), "two digits");
    // The new record in place of the old one, and the header with its length.
    out[512..1024].fill(0);
    out[512..512 + record.len()].copy_from_slice(record.as_bytes());
    out[124..136].copy_from_slice(format!("{:011o}\0", record.len()).as_bytes());
    checksum(&mut out[..512]);
    match Reader::new().next(&mut &out[..])? {
        Event::Entry(entry) => Ok(entry.mtime),
        other => panic!("{other:?}"),
    }
}

fn checksum(header: &mut [u8]) {
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|&x| u32::from(x)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

#[test]
fn pax_times() {
    assert_eq!(pax_time("1700000000"), Ok(1_700_000_000));
    assert_eq!(pax_time("1700000000.25"), Ok(1_700_000_000));
    assert_eq!(pax_time("-1700000000.25"), Ok(0));
    for bad in ["1700000000.abc", "1700000000.1.2", "1700000000.-5", "17e8xx", "--5xx", ".25xx"] {
        assert_eq!(pax_time(bad), Err(Error("pax record")), "{bad}");
    }
}

#[test]
fn a_time_before_1970_is_zero() {
    let mut out = Vec::new();
    header(&mut out, &entry("old", Kind::File(0)));
    // -1 as GNU tar writes it.
    out[136..148].fill(0xff);
    checksum(&mut out);
    let mut old = entry("old", Kind::File(0));
    old.mtime = 0;
    assert_eq!(Reader::new().next(&mut &out[..]), Ok(Event::Entry(old)));
}

#[test]
#[cfg(unix)]
fn system_tar_agrees() {
    let files = sample();
    let dir = std::env::temp_dir().join(format!("wsos-tar-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let archive = dir.join("ours.tar");
    std::fs::write(&archive, write(&files)).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("tar")
            .current_dir(&dir)
            .args(args)
            .stderr(Stdio::inherit())
            .output();
        match out {
            Ok(out) => {
                assert!(out.status.success(), "tar {args:?}");
                true
            }
            Err(_) => false,
        }
    };
    std::fs::create_dir_all(dir.join("x")).unwrap();
    if run(&["-xf", "ours.tar", "-C", "x"]) {
        assert_eq!(
            std::fs::read(dir.join("x/db/app.sqlite")).unwrap(),
            files[1].1
        );
        assert_eq!(std::fs::read(dir.join("x/same")).unwrap(), files[1].1);
        for format in ["gnu", "pax", "ustar"] {
            // ustar cannot hold the long names.
            if format == "ustar" {
                std::fs::remove_dir_all(dir.join("x").join(&files[3].0.path)).unwrap();
                std::fs::remove_file(dir.join("x/long-link")).unwrap();
            }
            let format_arg = format!("--format={format}");
            run(&[
                &format_arg,
                "--sort=name",
                "-cf",
                "theirs.tar",
                "-C",
                "x",
                ".",
            ]);
            let theirs = read(&std::fs::read(dir.join("theirs.tar")).unwrap(), 777)
                .unwrap()
                .unwrap();
            assert_eq!(theirs[0].0.path, "", "{format}");
            for (want, data) in &files {
                if matches!(want.kind, Kind::Link(_) | Kind::File(_)) {
                    continue;
                }
                if format == "ustar" && (want.path == files[3].0.path || want.path == "long-link") {
                    continue;
                }
                let got = theirs.iter().find(|(e, _)| e.path == want.path).unwrap();
                assert_eq!(&got.0.kind, &want.kind, "{format} {}", want.path);
                assert_eq!(&got.1, data);
            }
            let sizes: u64 = theirs
                .iter()
                .map(|(e, d)| match e.kind {
                    Kind::File(len) => {
                        assert_eq!(len, d.len() as u64);
                        len
                    }
                    _ => 0,
                })
                .sum();
            assert_eq!(sizes, if format == "ustar" { 3000 } else { 3512 });
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
