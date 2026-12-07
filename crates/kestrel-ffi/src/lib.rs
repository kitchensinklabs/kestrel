// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Minimal C11 ABI boundary for C/C++ firmware integration (ESP-IDF / Zephyr).
//! All unsafe pointer validation is confined strictly to this crate; `kestrel-core`
//! remains `#![forbid(unsafe_code)]`.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(not(feature = "std"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

use core::slice;
use kestrel_core::wire::{FrameHeader, LORA_MAX_FRAME_LEN};

/// Return `0` if `frame[0..len]` is a structurally valid Kestrel v1 LoRa header,
/// or a negative error code otherwise.
///
/// # Safety
/// If `frame` is non-null, it must point to a valid, readable byte buffer of at
/// least `len` bytes for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn kestrel_validate_header(frame: *const u8, len: usize) -> i32 {
    if frame.is_null() || len == 0 || len > LORA_MAX_FRAME_LEN {
        return -1;
    }
    // SAFETY: Caller guarantees `frame` is valid for `len` bytes; null/length checked above.
    let bytes = unsafe { slice::from_raw_parts(frame, len) };
    match FrameHeader::decode(bytes, LORA_MAX_FRAME_LEN) {
        Ok(_) => 0,
        Err(_) => -2,
    }
}
