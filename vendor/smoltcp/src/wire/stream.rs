//! WSOS: copying the payload of a large segment into the frame.
//!
//! The device, or the host thread behind a virtual one, has just read the same
//! buffer from another core. On some processors (AMD Zen in a guest) ordinary
//! writes to such lines run at about 2 GB/s, because every line has to be taken
//! back from that core. Non-temporal writes do not read the line first and keep
//! the speed of the memory.
#![allow(unsafe_code)]

/// Shorter payloads are copied through the cache: there the fence and the
/// partial lines cost more than they save.
pub(crate) const STREAM_FROM: usize = 4096;

/// Copies `src` over `dst` past the cache. The lengths must be equal.
pub(crate) fn copy(dst: &mut [u8], src: &[u8]) {
    assert_eq!(dst.len(), src.len());
    // SAFETY: both slices are `len` bytes long and cannot overlap: one of them
    // is borrowed mutably.
    unsafe { copy_uncached(dst.as_mut_ptr(), src.as_ptr(), src.len()) }
}

/// Copies `len` bytes past the cache of this core.
///
/// # Safety
/// As for [`core::ptr::copy_nonoverlapping`]. Another core may change the
/// source meanwhile: then the copy holds some mix of old and new bytes.
pub unsafe fn copy_uncached(dst: *mut u8, src: *const u8, len: usize) {
    const LINE: usize = 64;
    let head = dst.align_offset(LINE).min(len);
    let body = if cfg!(target_arch = "x86_64") {
        (len - head) / LINE * LINE
    } else {
        0
    };
    // SAFETY: `head + body <= len`, the rest is up to the caller.
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, head);
        #[cfg(target_arch = "x86_64")]
        if body != 0 {
            // `movnti` is a part of every x86-64 and uses no vector registers.
            // `sfence` orders the writes before anything that follows, as Rust
            // expects of ordinary ones. `body` is a multiple of 64.
            core::arch::asm!(
                "2:",
                "mov {a}, [{s}]",
                "mov {b}, [{s} + 8]",
                "mov {c}, [{s} + 16]",
                "mov {e}, [{s} + 24]",
                "movnti [{d}], {a}",
                "movnti [{d} + 8], {b}",
                "movnti [{d} + 16], {c}",
                "movnti [{d} + 24], {e}",
                "mov {a}, [{s} + 32]",
                "mov {b}, [{s} + 40]",
                "mov {c}, [{s} + 48]",
                "mov {e}, [{s} + 56]",
                "movnti [{d} + 32], {a}",
                "movnti [{d} + 40], {b}",
                "movnti [{d} + 48], {c}",
                "movnti [{d} + 56], {e}",
                "add {s}, 64",
                "add {d}, 64",
                "sub {n}, 64",
                "jnz 2b",
                "sfence",
                s = inout(reg) src.add(head) => _,
                d = inout(reg) dst.add(head) => _,
                n = inout(reg) body => _,
                a = out(reg) _,
                b = out(reg) _,
                c = out(reg) _,
                e = out(reg) _,
                options(nostack),
            );
        }
        let done = head + body;
        core::ptr::copy_nonoverlapping(src.add(done), dst.add(done), len - done);
    }
}

#[cfg(test)]
mod test {
    #[test]
    fn copies_every_length_and_offset() {
        let src: Vec<u8> = (0..9000u32).map(|i| (i * 7 + i / 251) as u8).collect();
        for at in [0usize, 1, 14, 63, 64, 66, 78] {
            for from in [0usize, 1, 40, 66] {
                for len in [0usize, 1, 63, 64, 65, 127, 128, 191, 4096, 4097, 8800] {
                    let mut dst = vec![0xa5u8; 9000];
                    super::copy(&mut dst[at..at + len], &src[from..from + len]);
                    assert_eq!(&dst[at..at + len], &src[from..from + len]);
                    assert!(dst[..at].iter().all(|b| *b == 0xa5));
                    assert!(dst[at + len..].iter().all(|b| *b == 0xa5));
                }
            }
        }
    }
}
