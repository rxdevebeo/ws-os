//! WSOS: Secure Boot covers only this loader. The kernel, the ramdisk and
//! `boot.json` are checked here against SHA-256 sums that the image builder
//! writes into the loader before it is signed (`DiskImageBuilder`), so the one
//! signature covers the whole boot partition.
//!
//! Without Secure Boot nothing is checked: whoever can replace the kernel can
//! replace the loader as well.

use core::fmt::Write;
use sha2::{Digest, Sha256};
use uefi::boot::{self, AllocateType, MemoryType};
use uefi::runtime::{self, VariableVendor};
use uefi::{cstr16, system};

/// Found by the image builder in the finished executable; three sums follow.
const MAGIC: [u8; 16] = *b"WSOS-BOOT-SUMS-1";
pub const FILES: usize = 3;
/// Names of the files in the order of the sums.
const NAMES: [&str; FILES] = ["kernel-x86_64", "ramdisk", "boot.json"];

#[repr(C)]
struct Sums {
    magic: [u8; 16],
    /// Kernel, ramdisk, `boot.json`; all zeros: the image has no such file.
    sums: [[u8; 32]; FILES],
}

#[used]
static SUMS: Sums = Sums {
    magic: MAGIC,
    sums: [[0xff; 32]; FILES],
};

/// Memory type (from the range for OS loaders) of the page that tells the
/// kernel: Secure Boot is on and the files are the signed ones. The kernel
/// finds it in the memory map (`UnknownUefi`).
const VERIFIED: u32 = 0x8057_5301;

/// Is Secure Boot enforced by the firmware.
pub fn secure_boot() -> bool {
    let mut value = [0u8; 1];
    matches!(
        runtime::get_variable(cstr16!("SecureBoot"), &VariableVendor::GLOBAL_VARIABLE, &mut value),
        Ok((v, _)) if *v == [1]
    )
}

/// SHA-256 of a file, zeros if it is absent.
pub fn sum(data: Option<&[u8]>) -> [u8; 32] {
    data.map_or([0; 32], |d| Sha256::digest(d).into())
}

/// Are these the files that were signed with this loader; `Err` names the
/// first one that is not.
pub fn check(actual: &[[u8; 32]; FILES]) -> Result<(), &'static str> {
    // SAFETY: a valid static; volatile, because its value is written into the
    // executable after the compiler has seen it.
    let expected = unsafe { core::ptr::read_volatile(&raw const SUMS.sums) };
    match (0..FILES).find(|&i| actual[i] != expected[i]) {
        Some(i) => Err(NAMES[i]),
        None => Ok(()),
    }
}

/// Tells the kernel that everything was checked.
pub fn mark() {
    let _ = boot::allocate_pages(AllocateType::AnyPages, MemoryType::custom(VERIFIED), 1);
}

/// Shows why the boot stops.
pub fn refuse(name: &str) {
    system::with_stdout(|out| {
        let _ = write!(
            out,
            "WSOS: Secure Boot: {name} is not the file this loader was signed with, not started\r\n"
        );
    });
}
