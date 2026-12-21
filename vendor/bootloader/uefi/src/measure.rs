//! WSOS: measured boot. The firmware measures this loader into PCR 4; the
//! loader measures the files it has read into PCR 9, before it parses any.
//!
//! One event covers all files: the data hashed is `TAG` and the SHA-256 sums
//! of the kernel, the ramdisk and `boot.json` (zeros: absent). An absent file
//! therefore cannot be confused with another one, and the value can be
//! computed without the machine (`tools/pcr.py`).

use crate::verify::FILES;
use uefi::boot::{self, ScopedProtocol};
use uefi::proto::tcg::v2::{HashLogExtendEventFlags, PcrEventInputs, Tcg};
use uefi::proto::tcg::{EventType, PcrIndex};

const TAG: [u8; 16] = *b"WSOS-BOOT-FILES1";
const PCR: PcrIndex = PcrIndex(9);

/// The TPM 2.0 of the machine, if the firmware has one.
pub fn tpm() -> Option<ScopedProtocol<Tcg>> {
    let handle = boot::get_handle_for_protocol::<Tcg>().ok()?;
    let mut tpm = boot::open_protocol_exclusive::<Tcg>(handle).ok()?;
    tpm.get_capability().ok()?.tpm_present().then_some(tpm)
}

/// A failure is not fatal: the PCR keeps another value, and what is sealed to
/// the right one stays closed.
pub fn files(mut tpm: ScopedProtocol<Tcg>, sums: &[[u8; 32]; FILES]) {
    let mut data = [0u8; 16 + 32 * FILES];
    data[..16].copy_from_slice(&TAG);
    data[16..].copy_from_slice(sums.as_flattened());
    let mut buffer = [0u8; 128];
    let Ok(event) = PcrEventInputs::new_in_buffer(&mut buffer, PCR, EventType::IPL, &TAG) else {
        return;
    };
    let _ = tpm.hash_log_extend_event(HashLogExtendEventFlags::empty(), &data, event);
}
