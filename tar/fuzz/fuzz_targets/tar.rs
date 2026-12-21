//! Произвольные байты вместо архива: разбор не паникует, не собирает больше
//! отведённого и не зависит от того, какими кусками пришёл вход.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wsos_tar::{Entry, Error, Event, Reader};

fn read(data: &[u8], step: usize) -> (Vec<Entry>, u64, Result<bool, Error>) {
    let mut reader = Reader::new();
    let (mut entries, mut bytes) = (Vec::new(), 0);
    for mut piece in data.chunks(step) {
        loop {
            match reader.next(&mut piece) {
                Ok(Event::Entry(entry)) => entries.push(entry),
                Ok(Event::Data(data)) => bytes += data.len() as u64,
                Ok(Event::More | Event::End) => break,
                Err(error) => return (entries, bytes, Err(error)),
            }
        }
    }
    (entries, bytes, Ok(reader.finished()))
}

fuzz_target!(|data: &[u8]| {
    // Контрольная сумма заголовков — верная: иначе дальше первого не дойти.
    let mut data = data.to_vec();
    for block in data.chunks_exact_mut(512) {
        if &block[257..262] == b"ustar" {
            let sum: u32 = block
                .iter()
                .enumerate()
                .map(|(i, &x)| u32::from(if (148..156).contains(&i) { b' ' } else { x }))
                .sum();
            block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        }
    }
    let whole = read(&data, data.len().max(1));
    assert_eq!(read(&data, 100), whole);
    assert!(whole.1 <= data.len() as u64);
});
