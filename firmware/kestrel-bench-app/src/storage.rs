// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Crash-safe A/B ping-pong NOR flash store wrapping every record in an
//! RFC-0005 §4 `KENC` v1 (`ChaCha20-Poly1305`) authenticated envelope.
//!
//! Layout across five 4096-byte flash sectors (inside the standard `nvs`
//! partition at `0x9000..0xF000` on ESP32-S3 and ESP32-P4):
//! - `slot_a_offset` (e.g. `0x9000`): 8192 B (two 4 KiB sectors) atomic snapshot slot A
//! - `slot_b_offset` (e.g. `0xB000`): 8192 B (two 4 KiB sectors) atomic snapshot slot B
//! - `dek_offset`    (e.g. `0xD000`): 4096 B sector storing hardware-TRNG DEK
//!   in plaintext flash today; nothing in this repository enables ESP32 hardware
//!   XTS-AES Flash Encryption or burns eFuses (`R02` — physical flash readout
//!   recovers the DEK unless external flash encryption is provisioned separately).

use kestrel_core::crypto::{blake2s_256_parts, hkdf_expand_32};
use kestrel_core::storage::{kenc_open, kenc_seal, KENC_MAX_FILENAME_LEN, KENC_OVERHEAD};
pub use kestrel_hal::WriteDurabilityState;
use kestrel_hal::{CryptoRng, SecureStorage, StorageError};
use zeroize::Zeroize;

/// Standard NOR flash erase sector size (4 KiB).
pub const SECTOR_SIZE: usize = 4096;
/// Maximum sectors per A/B ping-pong snapshot slot (`2 * 4 KiB = 8 KiB`, `KA-27`).
pub const MAX_SLOT_SECTORS: usize = 2;
/// Maximum A/B snapshot slot byte size (`8192 B`).
pub const MAX_SLOT_SIZE: usize = SECTOR_SIZE * MAX_SLOT_SECTORS;

const SLOT_MAGIC: [u8; 4] = *b"KSTF";
const SLOT_VERSION: u16 = 2;
const SLOT_HEADER_LEN: usize = 16;
const SLOT_TRAILER_LEN: usize = 32;

/// Parse the 64-bit monotonic commit generation from a raw 16-byte KENC slot header (`KC-113`).
/// Returns `None` if the slice is too short or does not begin with `SLOT_MAGIC` (`b"KSTF"`).
#[must_use]
pub fn slot_header_generation(hdr: &[u8]) -> Option<u64> {
    if hdr.len() < SLOT_HEADER_LEN || hdr.get(0..4) != Some(&SLOT_MAGIC[..]) {
        return None;
    }
    let bytes: [u8; 8] = hdr.get(8..16)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Dirty-mask bit for A/B flash mirror Slot A (`KC-113`).
pub const FLUSH_DIRTY_A: u8 = 1 << 0;
/// Dirty-mask bit for A/B flash mirror Slot B (`KC-113`).
pub const FLUSH_DIRTY_B: u8 = 1 << 1;

/// Choose at most one A/B mirror slot to flush next based on the generations last verified
/// **on physical flash** (`KC-113`).
///
/// Returns `Some(0)` for Slot A or `Some(1)` for Slot B when at least one dirty slot is pending.
/// When both slots are dirty, picks the slot holding the **lower** generation on physical flash
/// (`None < Some(_)`) so the physical slot holding the highest durable generation on flash
/// remains untouched throughout this erase/program pass. Callers MUST flush only that single
/// slot, update `flash_gens[slot]` after verification, and re-evaluate on the next pass.
#[must_use]
pub fn next_slot_to_flush(dirty_mask: u8, flash_gens: [Option<u64>; 2]) -> Option<usize> {
    match (
        (dirty_mask & FLUSH_DIRTY_A) != 0,
        (dirty_mask & FLUSH_DIRTY_B) != 0,
    ) {
        (false, false) => None,
        (true, false) => Some(0),
        (false, true) => Some(1),
        (true, true) => {
            let b_older_on_flash = match (flash_gens[0], flash_gens[1]) {
                (Some(fa), Some(fb)) => fb < fa,
                (Some(_), None) => true,
                _ => false,
            };
            if b_older_on_flash {
                Some(1)
            } else {
                Some(0)
            }
        }
    }
}

const DEK_MAGIC: [u8; 4] = *b"KDEK";
const DEK_VERSION: u16 = 1;
const DEK_RECORD_LEN: usize = 72; // magic(4) + ver(2) + rsv(2) + dek(32) + mac(32)
/// Redundant backup DEK copy inside the same 4 KiB DEK sector (`KA-19`).
const DEK_BACKUP_OFFSET: u32 = 128;

/// Maximum single record plaintext size supported by the flash KV store (`KA-27`, `KC-15`,
/// accommodates two full 16-member Mode A groups `groups.bin`, 16-peer `peers.bin`, and `replay_tbl.bin`).
pub const MAX_RECORD_PLAINTEXT_LEN: usize = 3072;
const MAX_ENVELOPE_LEN: usize = MAX_RECORD_PLAINTEXT_LEN + KENC_OVERHEAD;

const fn infer_slot_sectors(slot_a: u32, slot_b: u32, dek: u32) -> usize {
    let two = (SECTOR_SIZE * 2) as u32;
    if slot_b.saturating_sub(slot_a) >= two && dek.saturating_sub(slot_b) >= two {
        2
    } else {
        1
    }
}

fn erase_slot_sectors<F: RawFlash>(
    flash: &mut F,
    slot_offset: u32,
    slot_sectors: usize,
) -> Result<(), StorageError> {
    let mut first_err: Option<StorageError> = None;
    for s in 0..slot_sectors {
        if let Err(e) = flash.erase_sector(slot_offset.saturating_add((s * SECTOR_SIZE) as u32)) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Durability state of a `factory_reset()` physical flash erase (`W-6`).
///
/// Synchronous NOR flash backends (ESP32-S3, ESP32-P4) erase flash before `factory_reset()`
/// returns and report [`Self::Complete`] immediately. Asynchronous/mirrored backends (nRF52840
/// MPSL timeslot flash) return [`Self::Pending`] until the background flush task has erased AND
/// verified (`0xFF` read-back) every KENC sector on physical flash, [`Self::Complete`] once
/// verified durable, or [`Self::Failed`] on a flush fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WipeFlushState {
    /// Erase is durably committed and verified on physical flash.
    Complete,
    /// Erase is still flushing asynchronously to physical flash; do NOT emit `WIPE_OK` or reboot.
    Pending,
    /// Async physical flash erase faulted; fail closed without rebooting cleanly.
    Failed,
}

/// Pure durability classification for an MPSL-mirrored KENC flash backend (`P0 #1`).
///
/// Called by `MpslMirroredFlash::write_durability_state` so the exact truth table
/// (`flush_fault` -> [`WriteDurabilityState::Faulted`], `!mpsl_mode` -> [`WriteDurabilityState::Clean`],
/// `dirty_mask != 0 || flush_busy` -> [`WriteDurabilityState::Pending`], else
/// [`WriteDurabilityState::Clean`]) is unit-testable on host without nRF52840 hardware.
#[must_use]
pub const fn mpsl_write_durability_state(
    mpsl_mode: bool,
    dirty_mask: u8,
    flush_busy: bool,
    flush_fault: bool,
) -> WriteDurabilityState {
    if flush_fault {
        WriteDurabilityState::Faulted
    } else if !mpsl_mode {
        WriteDurabilityState::Clean
    } else if dirty_mask != 0 || flush_busy {
        WriteDurabilityState::Pending
    } else {
        WriteDurabilityState::Clean
    }
}

/// Minimal 4 KiB NOR flash abstraction implemented by board firmware (`esp-storage`).
pub trait RawFlash {
    /// Read `buf.len()` bytes starting at absolute flash byte offset `offset`.
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError>;
    /// Erase the single 4096-byte sector beginning at `offset` (4 KiB aligned).
    fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError>;
    /// Program `data` bytes starting at `offset` (caller guarantees prior erase).
    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError>;
    /// Query whether a prior `factory_reset()` erase sequence is durably committed on physical
    /// flash (`W-6`). Synchronous backends default to [`WipeFlushState::Complete`].
    fn wipe_flush_state(&self) -> WipeFlushState {
        WipeFlushState::Complete
    }
    /// Query physical flash durability state of ordinary writes (non-wipe commits).
    /// Synchronous backends default to [`WriteDurabilityState::Clean`].
    fn write_durability_state(&self) -> WriteDurabilityState {
        WriteDurabilityState::Clean
    }
}

/// Extension trait over `SecureStorage` adding factory reset and generation metadata.
pub trait PersistentStorage: SecureStorage {
    /// Whether this backend actually persists across reboots.
    fn is_persistent(&self) -> bool;
    /// Current atomic commit generation (`0` on virgin flash).
    fn generation(&self) -> u64;
    /// Erase all persisted sectors (identity, epochs, role, DEK).
    fn factory_reset(&mut self) -> Result<(), StorageError>;
    /// Check whether a prior `factory_reset()` erase is durably committed on physical flash (`W-6`).
    fn factory_reset_flush_state(&self) -> WipeFlushState {
        WipeFlushState::Complete
    }
    /// Mirror the active committed snapshot to both redundant flash slots (`KA-15`) so a
    /// single-slot bit flip after a monotonic epoch advance can never roll back `(epoch, seq)`.
    fn commit_dual_slot(&mut self) -> Result<(), StorageError> {
        Ok(())
    }
}

impl<T: PersistentStorage + ?Sized> PersistentStorage for &mut T {
    fn is_persistent(&self) -> bool {
        (**self).is_persistent()
    }

    fn generation(&self) -> u64 {
        (**self).generation()
    }

    fn factory_reset(&mut self) -> Result<(), StorageError> {
        (**self).factory_reset()
    }

    fn factory_reset_flush_state(&self) -> WipeFlushState {
        (**self).factory_reset_flush_state()
    }

    fn commit_dual_slot(&mut self) -> Result<(), StorageError> {
        (**self).commit_dual_slot()
    }
}

/// No-op ephemeral storage backend (used when flash persistence is disabled).
pub struct EphemeralStorage;

impl SecureStorage for EphemeralStorage {
    fn read(&self, _key: &str, _out: &mut [u8]) -> Result<usize, StorageError> {
        Err(StorageError::NotFound)
    }

    fn write(&mut self, _key: &str, _value: &[u8]) -> Result<(), StorageError> {
        Ok(())
    }
}

impl PersistentStorage for EphemeralStorage {
    fn is_persistent(&self) -> bool {
        false
    }

    fn generation(&self) -> u64 {
        0
    }

    fn factory_reset(&mut self) -> Result<(), StorageError> {
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveSlot {
    None,
    SlotA,
    SlotB,
}

/// A/B atomic crash-safe flash KV store with `KENC` v1 per-key AEAD envelopes.
pub struct KencFlashStorage<F: RawFlash, G: CryptoRng> {
    flash: Option<F>,
    rng: G,
    slot_a_offset: u32,
    slot_b_offset: u32,
    dek_offset: u32,
    slot_sectors: usize,
    dek: [u8; 32],
    active: ActiveSlot,
    generation: u64,
    poisoned: bool,
    cache: [u8; MAX_SLOT_SIZE],
}

fn compute_slot_mac(dek: &[u8; 32], body: &[u8]) -> [u8; 32] {
    let mut mac_key = hkdf_expand_32(dek, &[b"kestrel-v1-flash-slot-mac"]);
    let tag = blake2s_256_parts(&[&mac_key, body]);
    mac_key.zeroize();
    tag
}

fn ct_eq_32(a: &[u8], b: &[u8; 32]) -> bool {
    if a.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        if let (Some(&x), Some(&y)) = (a.get(i), b.get(i)) {
            diff |= x ^ y;
        }
    }
    diff == 0
}

fn validate_slot_image(dek: &[u8; 32], img: &[u8]) -> Option<u64> {
    if img.len() < SLOT_HEADER_LEN + SLOT_TRAILER_LEN {
        return None;
    }
    if img.get(0..4) != Some(SLOT_MAGIC.as_slice()) {
        return None;
    }
    let ver = u16::from_le_bytes([*img.get(4)?, *img.get(5)?]);
    if ver != SLOT_VERSION {
        return None;
    }
    let trailer_off = img.len() - SLOT_TRAILER_LEN;
    let body = img.get(0..trailer_off)?;
    let stored_digest = img.get(trailer_off..img.len())?;
    let computed = compute_slot_mac(dek, body);
    if !ct_eq_32(stored_digest, &computed) {
        return None;
    }
    let mut gen_bytes = [0u8; 8];
    gen_bytes.copy_from_slice(img.get(8..16)?);
    let generation = u64::from_le_bytes(gen_bytes);
    if generation == 0 {
        return None;
    }
    Some(generation)
}

fn compute_dek_mac(dek: &[u8; 32]) -> [u8; 32] {
    hkdf_expand_32(dek, &[b"kestrel-v1-flash-dek-check"])
}

/// Chunk size used by stack-bounded flash page read-back verification (`256 B`).
/// Divides [`SECTOR_SIZE`] (`4096 B`) evenly so every 4 KiB page is verified in 16 synchronous
/// stack chunks without holding a static 4 KiB buffer in `.bss` or crossing an `.await` boundary.
pub const VERIFY_CHUNK_SIZE: usize = 256;

const _: () = assert!(SECTOR_SIZE.is_multiple_of(VERIFY_CHUNK_SIZE));

/// Verify that `expected.len()` bytes starting at flash byte address `addr` match `expected`,
/// reading synchronously in [`VERIFY_CHUNK_SIZE`]-byte stack chunks.
///
/// Returns `true` only if every chunk read succeeds and matches `expected` byte-for-byte;
/// returns `false` on any flash read error, address overflow, or byte mismatch in any chunk.
pub fn verify_page_chunked<E>(
    addr: u32,
    expected: &[u8],
    mut read_chunk: impl FnMut(u32, &mut [u8]) -> Result<(), E>,
) -> bool {
    let mut chunk = [0u8; VERIFY_CHUNK_SIZE];
    let mut pos = 0usize;
    while pos < expected.len() {
        let take = (expected.len() - pos).min(chunk.len());
        let Ok(pos_u32) = u32::try_from(pos) else {
            return false;
        };
        let Some(read_addr) = addr.checked_add(pos_u32) else {
            return false;
        };
        let (Some(dst), Some(exp)) = (chunk.get_mut(..take), expected.get(pos..pos + take)) else {
            return false;
        };
        if read_chunk(read_addr, dst).is_err() || dst != exp {
            return false;
        }
        pos += take;
    }
    true
}

/// Verify that `len` bytes starting at flash byte address `addr` are all erased (`0xFF`),
/// reading synchronously in [`VERIFY_CHUNK_SIZE`]-byte stack chunks.
///
/// Returns `true` only if every chunk read succeeds and every byte equals `0xFF`; returns `false`
/// on any flash read error, address overflow, or non-`0xFF` byte in any chunk.
pub fn verify_erased_chunked<E>(
    addr: u32,
    len: usize,
    mut read_chunk: impl FnMut(u32, &mut [u8]) -> Result<(), E>,
) -> bool {
    let mut chunk = [0u8; VERIFY_CHUNK_SIZE];
    let mut pos = 0usize;
    while pos < len {
        let take = (len - pos).min(chunk.len());
        let Ok(pos_u32) = u32::try_from(pos) else {
            return false;
        };
        let Some(read_addr) = addr.checked_add(pos_u32) else {
            return false;
        };
        let Some(dst) = chunk.get_mut(..take) else {
            return false;
        };
        if read_chunk(read_addr, dst).is_err() || !dst.iter().all(|&b| b == 0xFF) {
            return false;
        }
        pos += take;
    }
    true
}

fn verify_flash_readback<F: RawFlash>(
    flash: &mut F,
    offset: u32,
    expected: &[u8],
) -> Result<(), StorageError> {
    let mut chunk = [0u8; 256];
    let mut pos = 0usize;
    while pos < expected.len() {
        let take = (expected.len() - pos).min(chunk.len());
        let dst = chunk.get_mut(..take).ok_or(StorageError::Io)?;
        flash.read(offset.saturating_add(pos as u32), dst)?;
        let exp = expected.get(pos..pos + take).ok_or(StorageError::Io)?;
        if dst != exp {
            return Err(StorageError::Io);
        }
        pos += take;
    }
    Ok(())
}

impl<F: RawFlash, G: CryptoRng> KencFlashStorage<F, G> {
    #[inline]
    const fn slot_bytes(&self) -> usize {
        self.slot_sectors * SECTOR_SIZE
    }

    #[inline]
    const fn trailer_offset(&self) -> usize {
        self.slot_bytes() - SLOT_TRAILER_LEN
    }

    /// Open or initialize the A/B `KENC` v1 flash store (automatically selecting 8 KiB A/B
    /// slots when `slot_b - slot_a >= 8192 && dek - slot_b >= 8192`, or 4 KiB legacy slots).
    pub fn open(
        flash: F,
        rng: G,
        slot_a_offset: u32,
        slot_b_offset: u32,
        dek_offset: u32,
    ) -> Result<Self, StorageError> {
        Self::open_retain_flash(flash, rng, slot_a_offset, slot_b_offset, dek_offset)
            .map_err(|(_, e)| e)
    }

    /// Construct an unopened `KencFlashStorage` directly in the caller's slot (`#[inline(always)]`)
    /// so `init_in_place` uses `self.cache` directly without allocating an `8 KiB` stack buffer or
    /// returning an `8 KiB` struct by value (eliminates `~16–24 KiB` of boot stack frames, `M1`).
    #[allow(clippy::inline_always)]
    #[inline(always)]
    #[must_use]
    pub fn new_unopened(
        flash: F,
        rng: G,
        slot_a_offset: u32,
        slot_b_offset: u32,
        dek_offset: u32,
    ) -> Self {
        let slot_sectors = infer_slot_sectors(slot_a_offset, slot_b_offset, dek_offset);
        Self {
            flash: Some(flash),
            rng,
            slot_a_offset,
            slot_b_offset,
            dek_offset,
            slot_sectors,
            dek: [0u8; 32],
            active: ActiveSlot::None,
            generation: 0,
            poisoned: true,
            cache: [0xFFu8; MAX_SLOT_SIZE],
        }
    }

    /// Initialize an unopened `KencFlashStorage` in place using `self.cache` (zero `8 KiB` stack
    /// staging allocation). On any error, `self.dek` and `self.cache` are unconditionally zeroized
    /// and `self.poisoned` remains `true`.
    #[inline(never)]
    pub fn init_in_place(&mut self) -> Result<(), StorageError> {
        let slot_sectors = self.slot_sectors;
        let slot_bytes = slot_sectors * SECTOR_SIZE;
        let slot_a_offset = self.slot_a_offset;
        let slot_b_offset = self.slot_b_offset;
        let dek_offset = self.dek_offset;
        self.dek.zeroize();
        self.cache.fill(0xFF);
        self.poisoned = true;
        self.active = ActiveSlot::None;
        self.generation = 0;

        let Some(flash) = self.flash.as_mut() else {
            self.cache.zeroize();
            return Err(StorageError::Io);
        };

        let (dek, existing_dek) = match Self::load_or_init_dek(
            flash,
            &mut self.rng,
            slot_a_offset,
            slot_b_offset,
            dek_offset,
            slot_sectors,
            &mut self.cache,
        ) {
            Ok(v) => v,
            Err(e) => {
                self.dek.zeroize();
                self.cache.zeroize();
                return Err(e);
            }
        };
        self.dek = dek;
        self.cache.fill(0xFF);

        // Probe Slot A, then Slot B sequentially using `self.cache` directly (zero stack copy).
        if let Some(dst) = self.cache.get_mut(..slot_bytes) {
            if let Err(e) = flash.read(slot_a_offset, dst) {
                self.dek.zeroize();
                self.cache.zeroize();
                return Err(e);
            }
        }
        let slot_a_erased = self
            .cache
            .get(..slot_bytes)
            .is_some_and(|s| s.iter().all(|&b| b == 0xFF));
        let gen_a = self
            .cache
            .get(..slot_bytes)
            .and_then(|s| validate_slot_image(&self.dek, s));

        if let Some(dst) = self.cache.get_mut(..slot_bytes) {
            if let Err(e) = flash.read(slot_b_offset, dst) {
                self.dek.zeroize();
                self.cache.zeroize();
                return Err(e);
            }
        }
        let slot_b_erased = self
            .cache
            .get(..slot_bytes)
            .is_some_and(|s| s.iter().all(|&b| b == 0xFF));
        let gen_b = self
            .cache
            .get(..slot_bytes)
            .and_then(|s| validate_slot_image(&self.dek, s));

        let (active, generation) = match (gen_a, gen_b) {
            (Some(a), Some(b)) if b > a => (ActiveSlot::SlotB, b),
            (Some(a), _) => {
                if let Some(dst) = self.cache.get_mut(..slot_bytes) {
                    if let Err(e) = flash.read(slot_a_offset, dst) {
                        self.dek.zeroize();
                        self.cache.zeroize();
                        return Err(e);
                    }
                }
                (ActiveSlot::SlotA, a)
            }
            (None, Some(b)) => (ActiveSlot::SlotB, b),
            (None, None) => {
                if existing_dek
                    && slot_sectors == 2
                    && slot_b_offset == slot_a_offset.saturating_add((SECTOR_SIZE * 2) as u32)
                {
                    let migrated = Self::finish_legacy_4k_migration(
                        flash,
                        &self.dek,
                        slot_a_offset,
                        slot_b_offset,
                        false,
                        &mut self.cache,
                    )
                    .or_else(|_| {
                        Self::finish_legacy_4k_migration(
                            flash,
                            &self.dek,
                            slot_a_offset,
                            slot_b_offset,
                            true,
                            &mut self.cache,
                        )
                    });
                    if let Ok(migrated_gen) = migrated {
                        self.active = ActiveSlot::SlotA;
                        self.generation = migrated_gen;
                        self.poisoned = false;
                        return Ok(());
                    }
                }
                if existing_dek && (!slot_a_erased || !slot_b_erased) {
                    self.dek.zeroize();
                    self.cache.zeroize();
                    return Err(StorageError::Corrupt);
                }
                (ActiveSlot::None, 0)
            }
        };

        self.active = active;
        self.generation = generation;
        self.poisoned = false;
        if self.active == ActiveSlot::None {
            self.init_empty_cache();
        }
        Ok(())
    }

    /// Extract the underlying `flash` handle (zeroizing `self.dek` and `self.cache`) so callers
    /// can transition to a fail-closed fault wrapper while retaining `factory_reset()`.
    pub fn take_flash_and_zeroize(&mut self) -> Option<F> {
        self.dek.zeroize();
        self.cache.zeroize();
        self.poisoned = true;
        self.flash.take()
    }

    /// Read-only view of the internal slot cache (test-only, used to verify zeroization).
    #[cfg(test)]
    #[must_use]
    pub fn debug_cache_is_zeroized(&self) -> bool {
        self.cache.iter().all(|&b| b == 0) && self.dek.iter().all(|&b| b == 0)
    }

    /// Like [`Self::open`], returning the raw `flash` handle back on error so [`ResilientFlashStorage`]
    /// always retains explicit operator `factory_reset()` capability (`KC-10`).
    #[inline(never)]
    pub fn open_retain_flash(
        flash: F,
        rng: G,
        slot_a_offset: u32,
        slot_b_offset: u32,
        dek_offset: u32,
    ) -> Result<Self, (F, StorageError)> {
        let mut store = Self::new_unopened(flash, rng, slot_a_offset, slot_b_offset, dek_offset);
        match store.init_in_place() {
            Ok(()) => Ok(store),
            Err(e) => {
                let Some(f) = store.take_flash_and_zeroize() else {
                    unreachable!("flash was just inserted in new_unopened");
                };
                Err((f, e))
            }
        }
    }

    fn init_empty_cache(&mut self) {
        self.cache.fill(0xFF);
        if let Some(s) = self.cache.get_mut(0..4) {
            s.copy_from_slice(&SLOT_MAGIC);
        }
        if let Some(s) = self.cache.get_mut(4..6) {
            s.copy_from_slice(&SLOT_VERSION.to_le_bytes());
        }
        if let Some(s) = self.cache.get_mut(6..8) {
            s.copy_from_slice(&0u16.to_le_bytes());
        }
        if let Some(s) = self.cache.get_mut(8..16) {
            s.copy_from_slice(&0u64.to_le_bytes());
        }
    }

    fn parse_dek_record(buf: &[u8; DEK_RECORD_LEN]) -> Option<[u8; 32]> {
        if buf.get(0..4) != Some(DEK_MAGIC.as_slice()) {
            return None;
        }
        let ver = u16::from_le_bytes([*buf.get(4)?, *buf.get(5)?]);
        if ver != DEK_VERSION {
            return None;
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(buf.get(8..40)?);
        let expected_mac = compute_dek_mac(&dek);
        let ok = buf.get(40..72).is_some_and(|s| ct_eq_32(s, &expected_mac));
        if ok {
            Some(dek)
        } else {
            dek.zeroize();
            None
        }
    }

    fn encode_dek_record(dek: &[u8; 32]) -> [u8; DEK_RECORD_LEN] {
        let mac = compute_dek_mac(dek);
        let mut buf = [0u8; DEK_RECORD_LEN];
        if let Some(s) = buf.get_mut(0..4) {
            s.copy_from_slice(&DEK_MAGIC);
        }
        if let Some(s) = buf.get_mut(4..6) {
            s.copy_from_slice(&DEK_VERSION.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(8..40) {
            s.copy_from_slice(dek);
        }
        if let Some(s) = buf.get_mut(40..72) {
            s.copy_from_slice(&mac);
        }
        buf
    }

    /// Read & validate legacy 4 KiB A/B slots (`leg_base` and `leg_base + 4096`) under `dek`,
    /// convert the newest valid image in-place into an 8 KiB slot image in `cache`, and write it
    /// crash-safely first to the disjoint 8 KiB slot (`first_target`), then mirror it into the
    /// overlapping 8 KiB slot (`second_target`).
    ///
    /// - `legacy_in_slot_b == false` (left-aligned: ESP32-S3, ESP32-P4, Adafruit nRF52840):
    ///   legacy slots at `slot_a_offset` / `+4096`; writes `slot_b_offset` first, then `slot_a_offset`.
    /// - `legacy_in_slot_b == true` (right-aligned: `dongle-nordic` `0xDD000..0xE0000` ->
    ///   `0xDB000..0xE0000` with DEK unchanged at `0xDF000`):
    ///   legacy slots at `slot_b_offset` / `+4096`; writes `slot_a_offset` first, then `slot_b_offset`.
    #[inline(never)]
    fn finish_legacy_4k_migration(
        flash: &mut F,
        dek: &[u8; 32],
        slot_a_offset: u32,
        slot_b_offset: u32,
        legacy_in_slot_b: bool,
        cache: &mut [u8; MAX_SLOT_SIZE],
    ) -> Result<u64, StorageError> {
        let (leg_base, first_target, second_target) = if legacy_in_slot_b {
            (slot_b_offset, slot_a_offset, slot_b_offset)
        } else {
            (slot_a_offset, slot_b_offset, slot_a_offset)
        };
        // Reuse the two 4 KiB halves of `cache` in-place (zero extra stack buffers).
        let (leg_a, leg_b) = cache.split_at_mut(SECTOR_SIZE);
        flash.read(leg_base, leg_a)?;
        flash.read(leg_base.saturating_add(SECTOR_SIZE as u32), leg_b)?;
        let gen_a = validate_slot_image(dek, leg_a);
        let gen_b = validate_slot_image(dek, leg_b);
        let (use_b, best_gen) = match (gen_a, gen_b) {
            (Some(a), Some(b)) if b > a => (true, b),
            (Some(a), _) => (false, a),
            (None, Some(b)) => (true, b),
            (None, None) => {
                cache.zeroize();
                return Err(StorageError::Corrupt);
            }
        };

        // Re-wrap legacy 4 KiB records verbatim in-place into an 8 KiB slot image with fresh MAC.
        let leg_body_len = SECTOR_SIZE - SLOT_TRAILER_LEN;
        if use_b {
            cache.copy_within(SECTOR_SIZE..SECTOR_SIZE + leg_body_len, 0);
        }
        if let Some(tail) = cache.get_mut(leg_body_len..) {
            tail.fill(0xFF);
        }
        let new_trailer_off = MAX_SLOT_SIZE - SLOT_TRAILER_LEN;
        let body = cache.get(..new_trailer_off).ok_or(StorageError::Io)?;
        let digest = compute_slot_mac(dek, body);
        if let Some(dst) = cache.get_mut(new_trailer_off..MAX_SLOT_SIZE) {
            dst.copy_from_slice(&digest);
        }

        // Step 2: Program migrated 8 KiB image into the disjoint target slot FIRST.
        // DEK is already durable at `dek_offset`; if power fails before this completes, next
        // boot sees DEK + intact legacy 4 KiB slots at `leg_base` and retries cleanly.
        erase_slot_sectors(flash, first_target, 2)?;
        flash.write(first_target, cache)?;
        verify_flash_readback(flash, first_target, cache)?;

        // Step 3: Mirror migrated 8 KiB image into the overlapping slot (`second_target`).
        // If power fails here, `first_target` already holds the complete valid 8 KiB image!
        erase_slot_sectors(flash, second_target, 2)?;
        flash.write(second_target, cache)?;
        verify_flash_readback(flash, second_target, cache)?;

        Ok(best_gen)
    }

    fn load_or_init_dek(
        flash: &mut F,
        rng: &mut G,
        slot_a_offset: u32,
        slot_b_offset: u32,
        dek_offset: u32,
        slot_sectors: usize,
        probe_buf: &mut [u8; MAX_SLOT_SIZE],
    ) -> Result<([u8; 32], bool), StorageError> {
        let mut primary = [0u8; DEK_RECORD_LEN];
        flash.read(dek_offset, &mut primary)?;
        if let Some(dek) = Self::parse_dek_record(&primary) {
            // KC-36: Backfill redundant backup DEK at offset 128 on pre-KA-19 stores where
            // primary parses cleanly and the backup region is still erased (`0xFF`).
            let backup_addr = dek_offset.saturating_add(DEK_BACKUP_OFFSET);
            let mut backup = [0u8; DEK_RECORD_LEN];
            if flash.read(backup_addr, &mut backup).is_ok() && backup.iter().all(|&b| b == 0xFF) {
                let _ = flash
                    .write(backup_addr, &primary)
                    .and_then(|()| verify_flash_readback(flash, backup_addr, &primary));
            }
            primary.zeroize();
            backup.zeroize();
            return Ok((dek, true));
        }

        let mut backup = [0u8; DEK_RECORD_LEN];
        flash.read(dek_offset.saturating_add(DEK_BACKUP_OFFSET), &mut backup)?;
        if let Some(dek) = Self::parse_dek_record(&backup) {
            primary.zeroize();
            backup.zeroize();
            return Ok((dek, true));
        }

        // KC-56: Automatic power-loss-safe migration from legacy 4 KiB A/B layout
        // (`slot_a = base`, `slot_b = base + 0x1000`, `dek = base + 0x2000`) to the 8 KiB
        // A/B layout (`slot_a = base`, `slot_b = base + 0x2000`, `dek = base + 0x4000`).
        // Before failing closed on missing DEK at `dek_offset`, probe legacy DEK at
        // `slot_a + 0x2000` (which equals `slot_b_offset`) and verify at least one intact
        // legacy 4 KiB slot exists under that DEK.
        let primary_erased = primary.iter().all(|&b| b == 0xFF);
        let backup_erased = backup.iter().all(|&b| b == 0xFF);
        primary.zeroize();
        backup.zeroize();

        if slot_sectors == 2
            && slot_b_offset == slot_a_offset.saturating_add((SECTOR_SIZE * 2) as u32)
            && dek_offset == slot_a_offset.saturating_add((SECTOR_SIZE * 4) as u32)
        {
            let legacy_dek_offset = slot_b_offset;
            let mut leg_pri = [0u8; DEK_RECORD_LEN];
            let mut leg_bak = [0u8; DEK_RECORD_LEN];
            let leg_dek = if flash.read(legacy_dek_offset, &mut leg_pri).is_ok() {
                Self::parse_dek_record(&leg_pri).or_else(|| {
                    if flash
                        .read(
                            legacy_dek_offset.saturating_add(DEK_BACKUP_OFFSET),
                            &mut leg_bak,
                        )
                        .is_ok()
                    {
                        Self::parse_dek_record(&leg_bak)
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            leg_pri.zeroize();
            leg_bak.zeroize();

            if let Some(mut legacy_dek) = leg_dek {
                // Verify at least one legacy 4 KiB slot validates under `legacy_dek` before
                // writing anything to `dek_offset` (prevents migrating garbage/corrupt flash).
                let (leg_a, leg_b) = probe_buf.split_at_mut(SECTOR_SIZE);
                let has_valid_legacy_slot = flash.read(slot_a_offset, leg_a).is_ok()
                    && flash
                        .read(slot_a_offset.saturating_add(SECTOR_SIZE as u32), leg_b)
                        .is_ok()
                    && (validate_slot_image(&legacy_dek, leg_a).is_some()
                        || validate_slot_image(&legacy_dek, leg_b).is_some());
                probe_buf.zeroize();

                if has_valid_legacy_slot {
                    // Step 1: Write primary + backup DEK to the new `dek_offset` FIRST (leaving
                    // legacy 4 KiB slots untouched until DEK is durably mirrored at `dek_offset`).
                    let mut buf = Self::encode_dek_record(&legacy_dek);
                    let backup_addr = dek_offset.saturating_add(DEK_BACKUP_OFFSET);
                    let res = flash
                        .erase_sector(dek_offset)
                        .and_then(|()| flash.write(dek_offset, &buf))
                        .and_then(|()| verify_flash_readback(flash, dek_offset, &buf))
                        .and_then(|()| flash.write(backup_addr, &buf))
                        .and_then(|()| verify_flash_readback(flash, backup_addr, &buf));
                    buf.zeroize();
                    if let Err(e) = res {
                        legacy_dek.zeroize();
                        return Err(e);
                    }
                    // Step 2 & Step 3 execute right away in `open_retain_flash` via
                    // `finish_legacy_4k_migration` (same code path as power-loss resume!).
                    return Ok((legacy_dek, true));
                }
                legacy_dek.zeroize();
                return Err(StorageError::Corrupt);
            }
        }

        // Security (KA-16, KA-19): NEVER overwrite intact Kestrel slots when DEK records are
        // missing, erased, or corrupted! Only provision a fresh DEK when BOTH slots lack Kestrel
        // headers AND the DEK records are genuinely erased (or pre-Kestrel foreign flash).
        let mut slot_head = [0u8; 4];
        flash.read(slot_a_offset, &mut slot_head)?;
        let slot_a_has_kestrel = slot_head == SLOT_MAGIC;
        flash.read(slot_b_offset, &mut slot_head)?;
        let slot_b_has_kestrel = slot_head == SLOT_MAGIC;

        if slot_a_has_kestrel || slot_b_has_kestrel {
            // KA-16: Intact Kestrel snapshot exists in Slot A or Slot B, but DEK is unreadable or
            // erased -> fail closed (`Corrupt`), never erase the device's identity!
            return Err(StorageError::Corrupt);
        }
        if !primary_erased && primary_erased == backup_erased {
            // Non-erased DEK header (corrupted DEK magic or MAC) -> fail closed!
            return Err(StorageError::Corrupt);
        }

        // First Kestrel boot on virgin flash: erase A/B slots and provision primary + backup DEK.
        let mut dek = [0u8; 32];
        rng.fill_bytes(&mut dek).map_err(|_| StorageError::Io)?;
        // KA-14: Reject ANY constant-byte DEK (0x00, 0xFF, stuck 0xA5, etc.).
        if dek.iter().all(|&b| b == dek[0]) {
            dek.zeroize();
            return Err(StorageError::Io);
        }
        let mut buf = Self::encode_dek_record(&dek);
        let backup_addr = dek_offset.saturating_add(DEK_BACKUP_OFFSET);
        let res = erase_slot_sectors(flash, slot_a_offset, slot_sectors)
            .and_then(|()| erase_slot_sectors(flash, slot_b_offset, slot_sectors))
            .and_then(|()| flash.erase_sector(dek_offset))
            .and_then(|()| flash.write(dek_offset, &buf))
            .and_then(|()| verify_flash_readback(flash, dek_offset, &buf))
            .and_then(|()| flash.write(backup_addr, &buf))
            .and_then(|()| verify_flash_readback(flash, backup_addr, &buf));
        buf.zeroize();
        if let Err(e) = res {
            dek.zeroize();
            return Err(e);
        }
        Ok((dek, false))
    }

    fn find_envelope<'a>(&'a self, key: &str) -> Result<Option<&'a [u8]>, StorageError> {
        if self.active == ActiveSlot::None {
            return Ok(None);
        }
        let key_bytes = key.as_bytes();
        let entry_count = u16::from_le_bytes([
            *self.cache.get(6).ok_or(StorageError::Corrupt)?,
            *self.cache.get(7).ok_or(StorageError::Corrupt)?,
        ]) as usize;

        let trailer_off = self.trailer_offset();
        let mut cursor = SLOT_HEADER_LEN;
        for _ in 0..entry_count {
            if cursor + 3 > trailer_off {
                return Err(StorageError::Corrupt);
            }
            let klen = *self.cache.get(cursor).ok_or(StorageError::Corrupt)? as usize;
            let elen = u16::from_le_bytes([
                *self.cache.get(cursor + 1).ok_or(StorageError::Corrupt)?,
                *self.cache.get(cursor + 2).ok_or(StorageError::Corrupt)?,
            ]) as usize;
            cursor += 3;
            let end = cursor
                .checked_add(klen)
                .and_then(|v| v.checked_add(elen))
                .ok_or(StorageError::Corrupt)?;
            if end > trailer_off {
                return Err(StorageError::Corrupt);
            }
            let rec_key = self
                .cache
                .get(cursor..cursor + klen)
                .ok_or(StorageError::Corrupt)?;
            let rec_env = self
                .cache
                .get(cursor + klen..end)
                .ok_or(StorageError::Corrupt)?;
            if rec_key == key_bytes {
                return Ok(Some(rec_env));
            }
            cursor = end;
        }
        Ok(None)
    }
}

impl<F: RawFlash, G: CryptoRng> SecureStorage for KencFlashStorage<F, G> {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        let Some(envelope) = self.find_envelope(key)? else {
            return Err(StorageError::NotFound);
        };
        kenc_open(&self.dek, key, envelope, out).map_err(|_| StorageError::Corrupt)
    }

    #[inline(never)]
    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        // Security: never seal or program flash after a factory_reset (even a partial/failed one)
        // or while the DEK has been zeroized.
        if self.poisoned || self.dek.iter().all(|&b| b == 0) {
            return Err(StorageError::Io);
        }
        let key_bytes = key.as_bytes();
        if key_bytes.is_empty()
            || key_bytes.len() > KENC_MAX_FILENAME_LEN
            || value.len() > MAX_RECORD_PLAINTEXT_LEN
        {
            return Err(StorageError::Io);
        }

        // Seal new value with fresh 12-byte hardware TRNG nonce.
        let mut nonce = [0u8; 12];
        self.rng
            .fill_bytes(&mut nonce)
            .map_err(|_| StorageError::Io)?;
        let mut new_env = [0u8; MAX_ENVELOPE_LEN];
        let new_env_len =
            kenc_seal(&self.dek, key, &nonce, value, &mut new_env).map_err(|_| StorageError::Io)?;

        // Assemble updated atomic snapshot in a transient non-inlined stack buffer so
        // `KencFlashStorage` keeps a single 8 KiB cache in RAM.
        let slot_bytes = self.slot_bytes();
        let trailer_off = self.trailer_offset();
        let mut next_slot = [0xFFu8; MAX_SLOT_SIZE];
        let mut out_cursor = SLOT_HEADER_LEN;
        let mut out_count: u16 = 0;

        if self.active != ActiveSlot::None {
            let old_count = u16::from_le_bytes([
                *self.cache.get(6).ok_or(StorageError::Corrupt)?,
                *self.cache.get(7).ok_or(StorageError::Corrupt)?,
            ]) as usize;
            let mut in_cursor = SLOT_HEADER_LEN;
            for _ in 0..old_count {
                if in_cursor + 3 > trailer_off {
                    next_slot.zeroize();
                    return Err(StorageError::Corrupt);
                }
                let klen = *self.cache.get(in_cursor).ok_or(StorageError::Corrupt)? as usize;
                let elen = u16::from_le_bytes([
                    *self.cache.get(in_cursor + 1).ok_or(StorageError::Corrupt)?,
                    *self.cache.get(in_cursor + 2).ok_or(StorageError::Corrupt)?,
                ]) as usize;
                let rec_len = 3usize
                    .checked_add(klen)
                    .and_then(|v| v.checked_add(elen))
                    .ok_or(StorageError::Corrupt)?;
                let rec_end = in_cursor
                    .checked_add(rec_len)
                    .ok_or(StorageError::Corrupt)?;
                if rec_end > trailer_off {
                    next_slot.zeroize();
                    return Err(StorageError::Corrupt);
                }
                let rec_key = self
                    .cache
                    .get(in_cursor + 3..in_cursor + 3 + klen)
                    .ok_or(StorageError::Corrupt)?;
                if rec_key != key_bytes {
                    if out_cursor + rec_len > trailer_off {
                        next_slot.zeroize();
                        return Err(StorageError::Io);
                    }
                    let src = self
                        .cache
                        .get(in_cursor..rec_end)
                        .ok_or(StorageError::Corrupt)?;
                    let dst = next_slot
                        .get_mut(out_cursor..out_cursor + rec_len)
                        .ok_or(StorageError::Io)?;
                    dst.copy_from_slice(src);
                    out_cursor += rec_len;
                    out_count = out_count.saturating_add(1);
                }
                in_cursor = rec_end;
            }
        }

        // Append newly sealed entry.
        let new_rec_len = 3 + key_bytes.len() + new_env_len;
        if out_cursor + new_rec_len > trailer_off {
            next_slot.zeroize();
            return Err(StorageError::Io);
        }
        if let Some(b) = next_slot.get_mut(out_cursor) {
            *b = key_bytes.len() as u8;
        }
        if let Some(s) = next_slot.get_mut(out_cursor + 1..out_cursor + 3) {
            s.copy_from_slice(&(new_env_len as u16).to_le_bytes());
        }
        if let Some(s) = next_slot.get_mut(out_cursor + 3..out_cursor + 3 + key_bytes.len()) {
            s.copy_from_slice(key_bytes);
        }
        if let Some(s) =
            next_slot.get_mut(out_cursor + 3 + key_bytes.len()..out_cursor + new_rec_len)
        {
            let env_slice = new_env.get(..new_env_len).ok_or(StorageError::Io)?;
            s.copy_from_slice(env_slice);
        }
        new_env.zeroize();
        out_count = out_count.saturating_add(1);

        // Finalize header + BLAKE2s-256 integrity trailer.
        let next_gen = self.generation.checked_add(1).ok_or(StorageError::Io)?;
        if let Some(s) = next_slot.get_mut(0..4) {
            s.copy_from_slice(&SLOT_MAGIC);
        }
        if let Some(s) = next_slot.get_mut(4..6) {
            s.copy_from_slice(&SLOT_VERSION.to_le_bytes());
        }
        if let Some(s) = next_slot.get_mut(6..8) {
            s.copy_from_slice(&out_count.to_le_bytes());
        }
        if let Some(s) = next_slot.get_mut(8..16) {
            s.copy_from_slice(&next_gen.to_le_bytes());
        }
        let body = next_slot.get(0..trailer_off).ok_or(StorageError::Io)?;
        let digest = compute_slot_mac(&self.dek, body);
        if let Some(s) = next_slot.get_mut(trailer_off..slot_bytes) {
            s.copy_from_slice(&digest);
        }

        // Write to the INACTIVE slot so active slot stays intact if power fails mid-erase/write.
        let (target_slot, target_offset) = match self.active {
            ActiveSlot::SlotA => (ActiveSlot::SlotB, self.slot_b_offset),
            ActiveSlot::None | ActiveSlot::SlotB => (ActiveSlot::SlotA, self.slot_a_offset),
        };

        let Some(flash) = self.flash.as_mut() else {
            next_slot.zeroize();
            return Err(StorageError::Io);
        };
        let res = erase_slot_sectors(flash, target_offset, self.slot_sectors).and_then(|()| {
            let slot_slice = next_slot.get(..slot_bytes).ok_or(StorageError::Io)?;
            flash.write(target_offset, slot_slice)?;
            verify_flash_readback(flash, target_offset, slot_slice)
        });
        if let Err(e) = res {
            next_slot.zeroize();
            return Err(e);
        }

        // Commit in RAM only after verified flash write.
        if let (Some(src), Some(dst)) = (
            next_slot.get(..slot_bytes),
            self.cache.get_mut(..slot_bytes),
        ) {
            dst.copy_from_slice(src);
        }
        next_slot.zeroize();
        self.active = target_slot;
        self.generation = next_gen;
        Ok(())
    }

    fn write_durability_state(&self) -> WriteDurabilityState {
        if self.poisoned {
            return WriteDurabilityState::Faulted;
        }
        self.flash.as_ref().map_or(
            WriteDurabilityState::Faulted,
            RawFlash::write_durability_state,
        )
    }
}

impl<F: RawFlash, G: CryptoRng> PersistentStorage for KencFlashStorage<F, G> {
    fn is_persistent(&self) -> bool {
        true
    }

    fn generation(&self) -> u64 {
        self.generation
    }

    fn factory_reset(&mut self) -> Result<(), StorageError> {
        let mut first_err: Option<StorageError> = None;
        if let Some(flash) = self.flash.as_mut() {
            if let Err(e) = erase_slot_sectors(flash, self.slot_a_offset, self.slot_sectors) {
                first_err = Some(e);
            }
            if let Err(e) = erase_slot_sectors(flash, self.slot_b_offset, self.slot_sectors) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            if let Err(e) = flash.erase_sector(self.dek_offset) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        } else {
            first_err = Some(StorageError::Io);
        }
        self.dek.zeroize();
        self.poisoned = true;
        self.init_empty_cache();
        self.active = ActiveSlot::None;
        self.generation = 0;
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn factory_reset_flush_state(&self) -> WipeFlushState {
        self.flash
            .as_ref()
            .map_or(WipeFlushState::Failed, RawFlash::wipe_flush_state)
    }

    #[inline(never)]
    fn commit_dual_slot(&mut self) -> Result<(), StorageError> {
        if self.poisoned || self.dek.iter().all(|&b| b == 0) {
            return Err(StorageError::Io);
        }
        if self.active == ActiveSlot::None {
            return Ok(());
        }
        let slot_bytes = self.slot_bytes();
        let trailer_off = self.trailer_offset();
        let next_gen = self.generation.checked_add(1).ok_or(StorageError::Io)?;
        let prev_gen_bytes = self.generation.to_le_bytes();
        let mut prev_mac = [0u8; SLOT_TRAILER_LEN];
        if let Some(s) = self.cache.get(trailer_off..slot_bytes) {
            prev_mac.copy_from_slice(s);
        }
        if let Some(s) = self.cache.get_mut(8..16) {
            s.copy_from_slice(&next_gen.to_le_bytes());
        }
        let body = self.cache.get(0..trailer_off).ok_or(StorageError::Io)?;
        let digest = compute_slot_mac(&self.dek, body);
        if let Some(s) = self.cache.get_mut(trailer_off..slot_bytes) {
            s.copy_from_slice(&digest);
        }
        let (target_slot, target_offset) = match self.active {
            ActiveSlot::SlotA => (ActiveSlot::SlotB, self.slot_b_offset),
            ActiveSlot::None | ActiveSlot::SlotB => (ActiveSlot::SlotA, self.slot_a_offset),
        };
        let Some(flash) = self.flash.as_mut() else {
            return Err(StorageError::Io);
        };
        let res = erase_slot_sectors(flash, target_offset, self.slot_sectors).and_then(|()| {
            let slot_slice = self.cache.get(..slot_bytes).ok_or(StorageError::Io)?;
            flash.write(target_offset, slot_slice)?;
            verify_flash_readback(flash, target_offset, slot_slice)
        });
        if let Err(e) = res {
            if let Some(s) = self.cache.get_mut(8..16) {
                s.copy_from_slice(&prev_gen_bytes);
            }
            if let Some(s) = self.cache.get_mut(trailer_off..slot_bytes) {
                s.copy_from_slice(&prev_mac);
            }
            return Err(e);
        }
        self.active = target_slot;
        self.generation = next_gen;
        Ok(())
    }
}

impl<F: RawFlash, G: CryptoRng> Drop for KencFlashStorage<F, G> {
    fn drop(&mut self) {
        self.dek.zeroize();
        self.cache.zeroize();
    }
}

/// Fail-closed wrapper around [`KencFlashStorage`] that never panics on boot (`KA-19`).
///
/// If opening NOR flash returns `StorageError::Corrupt` or `StorageError::Io`, this store stays
/// in a persistent fault state where all `read`/`write` calls return the error — causing
/// `BenchApp` to boot into a visible receive-only fault screen rather than halting in `.expect()` —
/// while still permitting an explicit operator `factory_reset()` to erase the three sectors.
#[allow(clippy::large_enum_variant)]
pub enum ResilientFlashStorage<F: RawFlash, G: CryptoRng> {
    /// Healthy authenticated A/B KENC flash store.
    Ready(KencFlashStorage<F, G>),
    /// Corrupt or unreadable flash store; `BenchApp` enters TX-disabled fault mode.
    Fault {
        /// Underlying flash handle retained for explicit operator factory reset.
        flash: F,
        /// Slot A flash offset.
        slot_a_offset: u32,
        /// Slot B flash offset.
        slot_b_offset: u32,
        /// DEK sector flash offset.
        dek_offset: u32,
        /// Captured open error.
        err: StorageError,
    },
    /// Corrupt or unreadable flash store when the raw flash handle was consumed on open error.
    FaultNoFlash(StorageError),
}

impl<F: RawFlash, G: CryptoRng> ResilientFlashStorage<F, G> {
    /// Construct an unopened `ResilientFlashStorage` directly in the caller's slot; call
    /// [`Self::open_in_place`] immediately afterward to initialize KENC without allocating an
    /// `8 KiB` stack staging buffer or returning an `8 KiB` enum by value (`M1`).
    #[allow(clippy::inline_always)]
    #[inline(always)]
    #[must_use]
    pub fn new_unopened(
        flash: F,
        rng: G,
        slot_a_offset: u32,
        slot_b_offset: u32,
        dek_offset: u32,
    ) -> Self {
        Self::Ready(KencFlashStorage::new_unopened(
            flash,
            rng,
            slot_a_offset,
            slot_b_offset,
            dek_offset,
        ))
    }

    /// Initialize an unopened `ResilientFlashStorage` in place without panicking; on error,
    /// zeroizes `dek` & `cache` and transitions `*self` to `Self::Fault` retaining `flash` (`KC-10`).
    #[inline(never)]
    pub fn open_in_place(&mut self) {
        let fault = match self {
            Self::Ready(inner) => match inner.init_in_place() {
                Ok(()) => None,
                Err(err) => {
                    let slot_a_offset = inner.slot_a_offset;
                    let slot_b_offset = inner.slot_b_offset;
                    let dek_offset = inner.dek_offset;
                    match inner.take_flash_and_zeroize() {
                        Some(flash) => Some(Self::Fault {
                            flash,
                            slot_a_offset,
                            slot_b_offset,
                            dek_offset,
                            err,
                        }),
                        None => Some(Self::FaultNoFlash(err)),
                    }
                }
            },
            Self::Fault { .. } | Self::FaultNoFlash(_) => None,
        };
        if let Some(f) = fault {
            *self = f;
        }
    }

    /// Open [`KencFlashStorage`] without panicking and ALWAYS retain the raw flash handle on
    /// error (`Self::Fault`) so explicit operator `factory_reset()` always succeeds (`KC-10`, `KA-19`).
    #[inline(never)]
    #[must_use]
    pub fn open(flash: F, rng: G, slot_a_offset: u32, slot_b_offset: u32, dek_offset: u32) -> Self {
        let mut st = Self::new_unopened(flash, rng, slot_a_offset, slot_b_offset, dek_offset);
        st.open_in_place();
        st
    }

    /// Wrap the result of [`KencFlashStorage::open`] without panicking (`KA-19`).
    #[must_use]
    pub fn from_open_result(res: Result<KencFlashStorage<F, G>, StorageError>) -> Self {
        match res {
            Ok(inner) => Self::Ready(inner),
            Err(err) => Self::FaultNoFlash(err),
        }
    }
    /// Open `KencFlashStorage` without panicking; captures `Corrupt`/`Io` into [`Self::Fault`].
    #[must_use]
    pub fn open_or_fault(
        flash: F,
        rng: G,
        slot_a_offset: u32,
        slot_b_offset: u32,
        dek_offset: u32,
    ) -> Self
    where
        F: Clone,
    {
        match KencFlashStorage::open(flash.clone(), rng, slot_a_offset, slot_b_offset, dek_offset) {
            Ok(inner) => Self::Ready(inner),
            Err(err) => Self::Fault {
                flash,
                slot_a_offset,
                slot_b_offset,
                dek_offset,
                err,
            },
        }
    }

    /// Construct from a `Result<KencFlashStorage<F, G>, StorageError>` when `F` is not `Clone`.
    #[must_use]
    pub fn from_result(
        res: Result<KencFlashStorage<F, G>, StorageError>,
        fallback_flash: Option<(F, u32, u32, u32)>,
    ) -> Option<Self> {
        match res {
            Ok(inner) => Some(Self::Ready(inner)),
            Err(err) => fallback_flash.map(|(flash, slot_a_offset, slot_b_offset, dek_offset)| {
                Self::Fault {
                    flash,
                    slot_a_offset,
                    slot_b_offset,
                    dek_offset,
                    err,
                }
            }),
        }
    }
}

impl<F: RawFlash, G: CryptoRng> SecureStorage for ResilientFlashStorage<F, G> {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        match self {
            Self::Ready(inner) => inner.read(key, out),
            Self::Fault { err, .. } | Self::FaultNoFlash(err) => Err(*err),
        }
    }

    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        match self {
            Self::Ready(inner) => inner.write(key, value),
            Self::Fault { err, .. } | Self::FaultNoFlash(err) => Err(*err),
        }
    }

    fn write_durability_state(&self) -> WriteDurabilityState {
        match self {
            Self::Ready(inner) => inner.write_durability_state(),
            Self::Fault { .. } | Self::FaultNoFlash(_) => WriteDurabilityState::Faulted,
        }
    }
}

impl<F: RawFlash, G: CryptoRng> PersistentStorage for ResilientFlashStorage<F, G> {
    fn is_persistent(&self) -> bool {
        true
    }

    fn generation(&self) -> u64 {
        match self {
            Self::Ready(inner) => inner.generation(),
            Self::Fault { .. } | Self::FaultNoFlash(_) => 0,
        }
    }

    fn factory_reset(&mut self) -> Result<(), StorageError> {
        match self {
            Self::Ready(inner) => inner.factory_reset(),
            Self::Fault {
                flash,
                slot_a_offset,
                slot_b_offset,
                dek_offset,
                ..
            } => {
                let slot_sectors = infer_slot_sectors(*slot_a_offset, *slot_b_offset, *dek_offset);
                let mut first_err: Option<StorageError> = None;
                if let Err(e) = erase_slot_sectors(flash, *slot_a_offset, slot_sectors) {
                    first_err = Some(e);
                }
                if let Err(e) = erase_slot_sectors(flash, *slot_b_offset, slot_sectors) {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                if let Err(e) = flash.erase_sector(*dek_offset) {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                match first_err {
                    Some(e) => Err(e),
                    None => Ok(()),
                }
            }
            Self::FaultNoFlash(err) => Err(*err),
        }
    }

    fn factory_reset_flush_state(&self) -> WipeFlushState {
        match self {
            Self::Ready(inner) => inner.factory_reset_flush_state(),
            Self::Fault { flash, .. } => flash.wipe_flush_state(),
            Self::FaultNoFlash(_) => WipeFlushState::Failed,
        }
    }

    fn commit_dual_slot(&mut self) -> Result<(), StorageError> {
        match self {
            Self::Ready(inner) => inner.commit_dual_slot(),
            Self::Fault { err, .. } | Self::FaultNoFlash(err) => Err(*err),
        }
    }
}

/// Compact RAM mirror size for the KENC DEK sector (`256 B` covering primary `0..72` and
/// backup `128..200`, reclaiming `3,840 B` of guaranteed-`0xFF` tail padding on nRF52840).
pub const KENC_DEK_MIRROR_BYTES: usize = 256;
const _: () = assert!(
    KENC_DEK_MIRROR_BYTES >= (DEK_BACKUP_OFFSET as usize) + DEK_RECORD_LEN
        && KENC_DEK_MIRROR_BYTES <= SECTOR_SIZE
);
/// Total compact KENC RAM mirror bytes: Slot A (`8 KiB`) + Slot B (`8 KiB`) + DEK head (`256 B`).
pub const KENC_COMPACT_MIRROR_BYTES: usize = 2 * MAX_SLOT_SIZE + KENC_DEK_MIRROR_BYTES;
/// Total logical KENC flash span across 5 sectors (`20 KiB`: Slot A + Slot B + DEK sector).
pub const KENC_LOGICAL_FLASH_BYTES: usize = 2 * MAX_SLOT_SIZE + SECTOR_SIZE;

/// Read `dst.len()` bytes at relative KENC offset `rel` from a compact mirror (`16,640 B`),
/// synthesizing `0xFF` for the unmirrored DEK sector tail (`256..4096`).
pub fn compact_mirror_read(
    mirror: &[u8; KENC_COMPACT_MIRROR_BYTES],
    rel: usize,
    dst: &mut [u8],
) -> Result<(), StorageError> {
    let end = rel.checked_add(dst.len()).ok_or(StorageError::Io)?;
    if end > KENC_LOGICAL_FLASH_BYTES {
        return Err(StorageError::Io);
    }
    let mirrored_end = end.min(KENC_COMPACT_MIRROR_BYTES);
    if rel < mirrored_end {
        let copy_len = mirrored_end - rel;
        let src = mirror.get(rel..mirrored_end).ok_or(StorageError::Io)?;
        let out = dst.get_mut(..copy_len).ok_or(StorageError::Io)?;
        out.copy_from_slice(src);
        if let Some(tail) = dst.get_mut(copy_len..) {
            tail.fill(0xFF);
        }
    } else {
        dst.fill(0xFF);
    }
    Ok(())
}

/// Write `src` at relative KENC offset `rel` into a compact mirror (`16,640 B`).
///
/// Fails closed with `StorageError::Io` (mutating zero bytes) if any byte targeting the
/// unmirrored DEK sector tail (`256..4096`) is not `0xFF`.
pub fn compact_mirror_write(
    mirror: &mut [u8; KENC_COMPACT_MIRROR_BYTES],
    rel: usize,
    src: &[u8],
) -> Result<(), StorageError> {
    let end = rel.checked_add(src.len()).ok_or(StorageError::Io)?;
    if end > KENC_LOGICAL_FLASH_BYTES {
        return Err(StorageError::Io);
    }
    let mirrored_end = end.min(KENC_COMPACT_MIRROR_BYTES);
    let tail_start = mirrored_end.saturating_sub(rel);
    if let Some(tail) = src.get(tail_start..) {
        if tail.iter().any(|&b| b != 0xFF) {
            return Err(StorageError::Io);
        }
    }
    if rel < mirrored_end {
        let copy_len = mirrored_end - rel;
        let dst = mirror.get_mut(rel..mirrored_end).ok_or(StorageError::Io)?;
        let head = src.get(..copy_len).ok_or(StorageError::Io)?;
        dst.copy_from_slice(head);
    }
    Ok(())
}

/// Erase one 4 KiB logical KENC page (`0..=3` Slots A/B, `4` DEK head) to `0xFF` in a compact mirror.
pub fn compact_mirror_erase_page(
    mirror: &mut [u8; KENC_COMPACT_MIRROR_BYTES],
    page: usize,
) -> Result<(), StorageError> {
    let range = match page {
        0..=3 => page * SECTOR_SIZE..(page + 1) * SECTOR_SIZE,
        4 => 2 * MAX_SLOT_SIZE..KENC_COMPACT_MIRROR_BYTES,
        _ => return Err(StorageError::Io),
    };
    let dst = mirror.get_mut(range).ok_or(StorageError::Io)?;
    dst.fill(0xFF);
    Ok(())
}

/// Expand the compact DEK head (`256 B`) into a full 4 KiB flash page (`0xFF`-padded tail) for
/// `flush_page_with_verify`.
pub fn compact_mirror_stage_dek(
    mirror: &[u8; KENC_COMPACT_MIRROR_BYTES],
    stage_page: &mut [u8; SECTOR_SIZE],
) {
    stage_page.fill(0xFF);
    if let (Some(dst), Some(src)) = (
        stage_page.get_mut(..KENC_DEK_MIRROR_BYTES),
        mirror.get(2 * MAX_SLOT_SIZE..KENC_COMPACT_MIRROR_BYTES),
    ) {
        dst.copy_from_slice(src);
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use kestrel_hal::RngError;

    struct DummyRng(u8);
    impl CryptoRng for DummyRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            self.0 = self.0.wrapping_add(1);
            for (i, b) in dest.iter_mut().enumerate() {
                *b = self.0.wrapping_add(i as u8).wrapping_mul(37);
            }
            Ok(())
        }
    }

    struct CountingFailFlash {
        mem: [u8; SECTOR_SIZE * 5],
        fail_erase: Option<u32>,
        writes: u32,
    }
    impl RawFlash for CountingFailFlash {
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
            let off = offset as usize;
            buf.copy_from_slice(&self.mem[off..off + buf.len()]);
            Ok(())
        }
        fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
            if self.fail_erase == Some(offset) {
                return Err(StorageError::Io);
            }
            let off = offset as usize;
            self.mem[off..off + SECTOR_SIZE].fill(0xFF);
            Ok(())
        }
        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
            self.writes += 1;
            let off = offset as usize;
            self.mem[off..off + data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    /// Unmasks mutants R1 (`write` ignores `poisoned`), R2 (`commit_dual_slot` ignores `poisoned`),
    /// and R3 (`factory_reset` does not set `poisoned`): even if a non-zero DEK and active slot
    /// were present, a poisoned store MUST fail closed on both `write` and `commit_dual_slot` with
    /// zero flash writes.
    #[test]
    fn poisoned_latch_blocks_write_and_commit_even_with_nonzero_dek() {
        let mut store = KencFlashStorage::open(
            CountingFailFlash {
                mem: [0xFFu8; SECTOR_SIZE * 5],
                fail_erase: None,
                writes: 0,
            },
            DummyRng(0x10),
            0,
            (SECTOR_SIZE * 2) as u32,
            (SECTOR_SIZE * 4) as u32,
        )
        .expect("open");
        assert!(store.write("role.bin", &[1]).is_ok());

        // Trigger a failed factory_reset (sector 0 erase error).
        store.flash.as_mut().unwrap().fail_erase = Some(0);
        assert_eq!(store.factory_reset(), Err(StorageError::Io));
        assert!(store.poisoned, "factory_reset must latch poisoned=true");

        // Restore non-zero DEK + active slot strictly inside this unit test so the zero-DEK
        // guard cannot mask `self.poisoned`.
        store.dek = [0x5Au8; 32];
        store.active = ActiveSlot::SlotA;
        let writes_before = store.flash.as_ref().unwrap().writes;

        assert_eq!(store.write("role.bin", &[2]), Err(StorageError::Io));
        assert_eq!(store.commit_dual_slot(), Err(StorageError::Io));
        assert_eq!(
            store.flash.as_ref().unwrap().writes,
            writes_before,
            "poisoned store must perform zero flash writes"
        );
    }

    /// M1 stack-trim regression: `KencFlashStorage::init_in_place` uses `self.cache` directly
    /// (zero 8 KiB stack buffer), zeroizes `dek` and `cache` on every error path, and
    /// `take_flash_and_zeroize` leaves both `dek` and `cache` all-zero.
    #[test]
    fn kenc_init_in_place_error_and_take_flash_zeroizes_dek_and_cache() {
        let mut store = KencFlashStorage::new_unopened(
            CountingFailFlash {
                mem: [0xFFu8; SECTOR_SIZE * 5],
                fail_erase: None,
                writes: 0,
            },
            DummyRng(0x33),
            0,
            (SECTOR_SIZE * 2) as u32,
            (SECTOR_SIZE * 4) as u32,
        );
        store.init_in_place().expect("in-place open");
        assert!(store.write("role.bin", &[2]).is_ok());
        assert!(
            !store.debug_cache_is_zeroized(),
            "cache holds active KENC data after write"
        );
        assert_ne!(store.dek, [0u8; 32], "DEK must be non-zero while open");

        // `take_flash_and_zeroize` must return the flash and scrub both `dek` and `cache`.
        let flash = store.take_flash_and_zeroize().expect("take flash");
        assert_eq!(
            store.dek, [0u8; 32],
            "DEK must be zeroized after take_flash"
        );
        assert!(
            store.debug_cache_is_zeroized(),
            "cache must be zeroized after take_flash"
        );
        assert!(store.poisoned);

        // Error path: reopen on flash where sector 0 erase fails during fresh-DEK provisioning.
        let mut failing = KencFlashStorage::new_unopened(
            CountingFailFlash {
                mem: [0xFFu8; SECTOR_SIZE * 5],
                fail_erase: Some(0),
                writes: 0,
            },
            DummyRng(0x44),
            0,
            (SECTOR_SIZE * 2) as u32,
            (SECTOR_SIZE * 4) as u32,
        );
        // Pre-seed cache with non-zero bytes to prove error path actively scrubs `self.cache`.
        failing.cache.fill(0xA5);
        assert_eq!(failing.init_in_place(), Err(StorageError::Io));
        assert_eq!(
            failing.dek, [0u8; 32],
            "DEK must be zeroized on init_in_place error"
        );
        assert!(
            failing.debug_cache_is_zeroized(),
            "cache must be zeroized on init_in_place error"
        );
        assert!(failing.poisoned);
        // Verify flash retention still works when reopened via `ResilientFlashStorage::open_in_place`.
        let mut resilient = ResilientFlashStorage::new_unopened(
            flash,
            DummyRng(0x55),
            0,
            (SECTOR_SIZE * 2) as u32,
            (SECTOR_SIZE * 4) as u32,
        );
        resilient.open_in_place();
        let mut out = [0u8; 8];
        let n = resilient
            .read("role.bin", &mut out)
            .expect("read persisted");
        assert_eq!(&out[..n], &[2]);
    }

    /// K1–K9 tracking closure: directly exercise EVERY error-return branch inside
    /// `KencFlashStorage::init_in_place` and verify `self.dek` and `self.cache` are
    /// unconditionally zeroized and `self.poisoned` remains `true`:
    /// 1. `self.flash == None` (after `take_flash_and_zeroize`)
    /// 2. `flash.read(slot_a_offset)` I/O error after DEK loaded
    /// 3. `flash.read(slot_b_offset)` I/O error after DEK + Slot A loaded
    /// 4. Second `flash.read(slot_a_offset)` I/O error when selecting `ActiveSlot::SlotA`
    /// 5. `existing_dek` with non-erased corrupt slots (`StorageError::Corrupt`)
    #[test]
    fn k1_k9_init_in_place_all_error_branches_zeroize_dek_and_cache() {
        struct ScriptedReadFailFlash {
            mem: [u8; SECTOR_SIZE * 5],
            fail_on_offset_call: Option<(u32, usize)>,
            calls_at_offset: usize,
        }
        impl RawFlash for ScriptedReadFailFlash {
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
                if let Some((target_off, target_call)) = self.fail_on_offset_call {
                    if offset == target_off {
                        self.calls_at_offset += 1;
                        if self.calls_at_offset == target_call {
                            return Err(StorageError::Io);
                        }
                    }
                }
                let off = offset as usize;
                buf.copy_from_slice(&self.mem[off..off + buf.len()]);
                Ok(())
            }
            fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
                let off = offset as usize;
                self.mem[off..off + SECTOR_SIZE].fill(0xFF);
                Ok(())
            }
            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
                let off = offset as usize;
                self.mem[off..off + data.len()].copy_from_slice(data);
                Ok(())
            }
        }

        let slot_a = 0u32;
        let slot_b = (SECTOR_SIZE * 2) as u32;
        let dek_off = (SECTOR_SIZE * 4) as u32;

        // Provision a valid KENC flash image with Slot A active (generation 1) and a valid DEK.
        let mut seeded = KencFlashStorage::new_unopened(
            ScriptedReadFailFlash {
                mem: [0xFFu8; SECTOR_SIZE * 5],
                fail_on_offset_call: None,
                calls_at_offset: 0,
            },
            DummyRng(0x77),
            slot_a,
            slot_b,
            dek_off,
        );
        seeded.init_in_place().expect("seed open");
        seeded.write("role.bin", &[3]).expect("seed write");
        let valid_mem = seeded.flash.as_ref().unwrap().mem;

        // Branch 1: `self.flash == None` (after `take_flash_and_zeroize`) scrubs `self.cache`.
        let _ = seeded.take_flash_and_zeroize().expect("take flash");
        seeded.cache.fill(0xA5);
        assert_eq!(seeded.init_in_place(), Err(StorageError::Io));
        assert_eq!(
            seeded.dek, [0u8; 32],
            "K1: None-flash path must zeroize dek"
        );
        assert!(
            seeded.debug_cache_is_zeroized(),
            "K1: None-flash path must zeroize cache"
        );
        assert!(seeded.poisoned);

        // Branch 2: first `flash.read(slot_a)` fails AFTER DEK was loaded into `self.dek`.
        let mut s_slot_a = KencFlashStorage::new_unopened(
            ScriptedReadFailFlash {
                mem: valid_mem,
                fail_on_offset_call: Some((slot_a, 1)),
                calls_at_offset: 0,
            },
            DummyRng(0x78),
            slot_a,
            slot_b,
            dek_off,
        );
        assert_eq!(s_slot_a.init_in_place(), Err(StorageError::Io));
        assert_eq!(
            s_slot_a.dek, [0u8; 32],
            "K2: Slot A read fail must zeroize dek"
        );
        assert!(
            s_slot_a.debug_cache_is_zeroized(),
            "K2: Slot A read fail must zeroize cache"
        );
        assert!(s_slot_a.poisoned);

        // Branch 3: `flash.read(slot_b)` fails AFTER DEK + Slot A loaded into `self.cache`.
        let mut s_slot_b = KencFlashStorage::new_unopened(
            ScriptedReadFailFlash {
                mem: valid_mem,
                fail_on_offset_call: Some((slot_b, 1)),
                calls_at_offset: 0,
            },
            DummyRng(0x79),
            slot_a,
            slot_b,
            dek_off,
        );
        assert_eq!(s_slot_b.init_in_place(), Err(StorageError::Io));
        assert_eq!(
            s_slot_b.dek, [0u8; 32],
            "K3: Slot B read fail must zeroize dek"
        );
        assert!(
            s_slot_b.debug_cache_is_zeroized(),
            "K3: Slot B read fail must zeroize cache"
        );
        assert!(s_slot_b.poisoned);

        // Branch 4: second `flash.read(slot_a)` fails when reloading winning `ActiveSlot::SlotA`.
        let mut s_reload_a = KencFlashStorage::new_unopened(
            ScriptedReadFailFlash {
                mem: valid_mem,
                fail_on_offset_call: Some((slot_a, 2)),
                calls_at_offset: 0,
            },
            DummyRng(0x7A),
            slot_a,
            slot_b,
            dek_off,
        );
        assert_eq!(s_reload_a.init_in_place(), Err(StorageError::Io));
        assert_eq!(
            s_reload_a.dek, [0u8; 32],
            "K4: Slot A reload fail must zeroize dek"
        );
        assert!(
            s_reload_a.debug_cache_is_zeroized(),
            "K4: Slot A reload fail must zeroize cache"
        );
        assert!(s_reload_a.poisoned);

        // Branch 5: `existing_dek` with corrupted (non-erased) Slot A returns `Corrupt` & scrubs.
        let mut corrupt_mem = valid_mem;
        corrupt_mem[0] ^= 0xFF;
        let mut s_corrupt = KencFlashStorage::new_unopened(
            ScriptedReadFailFlash {
                mem: corrupt_mem,
                fail_on_offset_call: None,
                calls_at_offset: 0,
            },
            DummyRng(0x7B),
            slot_a,
            slot_b,
            dek_off,
        );
        assert_eq!(s_corrupt.init_in_place(), Err(StorageError::Corrupt));
        assert_eq!(
            s_corrupt.dek, [0u8; 32],
            "K5: Corrupt slot path must zeroize dek"
        );
        assert!(
            s_corrupt.debug_cache_is_zeroized(),
            "K5: Corrupt slot path must zeroize cache"
        );
        assert!(s_corrupt.poisoned);
    }

    struct ProbeFlash {
        mem: [u8; SECTOR_SIZE * 5],
        a_off: u32,
        b_off: u32,
        dek_off: u32,
        a_reads: usize,
        b_reads: usize,
        dek_reads: usize,
        fail_a_from: usize,
        fail_b_from: usize,
        fail_dek_from: usize,
    }

    impl RawFlash for ProbeFlash {
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
            if offset == self.a_off {
                self.a_reads += 1;
                if self.fail_a_from != 0 && self.a_reads >= self.fail_a_from {
                    return Err(StorageError::Io);
                }
            } else if offset == self.b_off {
                self.b_reads += 1;
                if self.fail_b_from != 0 && self.b_reads >= self.fail_b_from {
                    return Err(StorageError::Io);
                }
            } else if offset == self.dek_off {
                self.dek_reads += 1;
                if self.fail_dek_from != 0 && self.dek_reads >= self.fail_dek_from {
                    return Err(StorageError::Io);
                }
            }
            let off = offset as usize;
            buf.copy_from_slice(&self.mem[off..off + buf.len()]);
            Ok(())
        }

        fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
            let off = offset as usize;
            self.mem[off..off + SECTOR_SIZE].fill(0xFF);
            Ok(())
        }

        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
            let off = offset as usize;
            self.mem[off..off + data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    fn probe_store(
        mem: [u8; SECTOR_SIZE * 5],
        fa: usize,
        fb: usize,
        fd: usize,
    ) -> KencFlashStorage<ProbeFlash, DummyRng> {
        let a = 0u32;
        let b = (SECTOR_SIZE * 2) as u32;
        let d = (SECTOR_SIZE * 4) as u32;
        KencFlashStorage::new_unopened(
            ProbeFlash {
                mem,
                a_off: a,
                b_off: b,
                dek_off: d,
                a_reads: 0,
                b_reads: 0,
                dek_reads: 0,
                fail_a_from: fa,
                fail_b_from: fb,
                fail_dek_from: fd,
            },
            DummyRng(0x91),
            a,
            b,
            d,
        )
    }

    fn probe_valid_image() -> [u8; SECTOR_SIZE * 5] {
        let mut s = probe_store([0xFFu8; SECTOR_SIZE * 5], 0, 0, 0);
        s.init_in_place().expect("probe seed open");
        s.write("role.bin", &[3]).expect("probe seed write");
        s.flash.as_ref().unwrap().mem
    }

    /// Audit gap probe K2: Corrupt branch where BOTH legacy-migration attempts fail on I/O (so the
    /// migration never scrubs `cache` itself). Only `init_in_place`'s own Corrupt-branch
    /// `self.cache.zeroize()` can leave the cache zeroized.
    #[test]
    fn probe_k2_corrupt_with_migration_io_error_zeroizes_cache() {
        let mut mem = probe_valid_image();
        mem[0] ^= 0xFF;
        // a: call 1 = probe read OK, call 2 = migration read fails; b likewise.
        let mut s = probe_store(mem, 2, 2, 0);
        assert_eq!(s.init_in_place(), Err(StorageError::Corrupt));
        assert_eq!(s.dek, [0u8; 32]);
        assert!(
            s.debug_cache_is_zeroized(),
            "K2: Corrupt branch must zeroize cache itself"
        );
        assert!(s.poisoned);
    }

    /// Audit gap probe P1 / K0b+entry: re-running `init_in_place` on an OPEN store whose DEK read
    /// now fails must re-latch `poisoned` and leave `dek` zeroized.
    #[test]
    fn probe_p1_reinit_of_open_store_failing_dek_read_relatches_and_zeroizes() {
        let mem = probe_valid_image();
        // dek call 1 (first open) OK, dek call 2 (re-init) fails.
        let mut s = probe_store(mem, 0, 0, 2);
        s.init_in_place().expect("first open");
        assert!(!s.poisoned);
        assert_ne!(s.dek, [0u8; 32]);
        assert_eq!(s.init_in_place(), Err(StorageError::Io));
        assert!(s.poisoned, "P1: failed re-init must re-latch poisoned");
        assert_eq!(
            s.dek, [0u8; 32],
            "K0b+entry: failed re-init must zeroize dek"
        );
        assert!(s.write("role.bin", &[1]).is_err());
    }

    /// S-2 (`Y15`, `Y16`): Verify `RawFlash::wipe_flush_state()` (`Pending`, `Failed`, `Complete`)
    /// propagates faithfully through `KencFlashStorage::factory_reset_flush_state()` AND through
    /// BOTH `ResilientFlashStorage::Ready` and `ResilientFlashStorage::Fault` (the nRF boot
    /// `STORAGE FAULT` / `WIPE INCOMPLETE` 5 s hold path).
    #[test]
    fn s2_y15_y16_wipe_flush_state_propagates_kenc_and_resilient_ready_and_fault() {
        extern crate std;
        use core::cell::Cell;
        use std::rc::Rc;

        struct AsyncMockFlash {
            mem: [u8; SECTOR_SIZE * 5],
            flush_state: Rc<Cell<WipeFlushState>>,
        }

        impl RawFlash for AsyncMockFlash {
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
                let off = offset as usize;
                let end = off.checked_add(buf.len()).ok_or(StorageError::Io)?;
                let src = self.mem.get(off..end).ok_or(StorageError::Io)?;
                buf.copy_from_slice(src);
                Ok(())
            }

            fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
                let off = offset as usize;
                let end = off.checked_add(SECTOR_SIZE).ok_or(StorageError::Io)?;
                let dst = self.mem.get_mut(off..end).ok_or(StorageError::Io)?;
                dst.fill(0xFF);
                Ok(())
            }

            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
                let off = offset as usize;
                let end = off.checked_add(data.len()).ok_or(StorageError::Io)?;
                let dst = self.mem.get_mut(off..end).ok_or(StorageError::Io)?;
                dst.copy_from_slice(data);
                Ok(())
            }

            fn wipe_flush_state(&self) -> WipeFlushState {
                self.flush_state.get()
            }
        }

        let a = 0u32;
        let b = (SECTOR_SIZE * 2) as u32;
        let d = (SECTOR_SIZE * 4) as u32;

        // 1. Y15: `KencFlashStorage::factory_reset_flush_state()` forwards `RawFlash::wipe_flush_state()`.
        let state_k = Rc::new(Cell::new(WipeFlushState::Complete));
        let mut ks = KencFlashStorage::new_unopened(
            AsyncMockFlash {
                mem: [0xFFu8; SECTOR_SIZE * 5],
                flush_state: state_k.clone(),
            },
            DummyRng(0xA1),
            a,
            b,
            d,
        );
        ks.init_in_place().expect("kenc open");
        for expected in [
            WipeFlushState::Pending,
            WipeFlushState::Failed,
            WipeFlushState::Complete,
        ] {
            state_k.set(expected);
            assert_eq!(
                ks.factory_reset_flush_state(),
                expected,
                "Y15: KencFlashStorage must forward WipeFlushState::{expected:?}"
            );
        }

        // 2. Y16 (Ready): `ResilientFlashStorage::Ready` forwards `RawFlash::wipe_flush_state()`.
        let state_r = Rc::new(Cell::new(WipeFlushState::Complete));
        let mut rs = ResilientFlashStorage::new_unopened(
            AsyncMockFlash {
                mem: [0xFFu8; SECTOR_SIZE * 5],
                flush_state: state_r.clone(),
            },
            DummyRng(0xA2),
            a,
            b,
            d,
        );
        rs.open_in_place();
        assert!(
            matches!(rs, ResilientFlashStorage::Ready(_)),
            "expected Ready variant"
        );
        for expected in [
            WipeFlushState::Pending,
            WipeFlushState::Failed,
            WipeFlushState::Complete,
        ] {
            state_r.set(expected);
            assert_eq!(
                rs.factory_reset_flush_state(),
                expected,
                "Y16 (Ready): ResilientFlashStorage::Ready must forward WipeFlushState::{expected:?}"
            );
        }

        // 3. Y16 (Fault): `ResilientFlashStorage::Fault` (corrupt KENC -> KA-16 boot STORAGE FAULT
        //    recovery) MUST ALSO forward `RawFlash::wipe_flush_state()` after `factory_reset()`.
        let state_f = Rc::new(Cell::new(WipeFlushState::Pending));
        let mut corrupt_mem = [0xFFu8; SECTOR_SIZE * 5];
        corrupt_mem[0..4].copy_from_slice(b"KSTF");
        let mut rf = ResilientFlashStorage::new_unopened(
            AsyncMockFlash {
                mem: corrupt_mem,
                flush_state: state_f.clone(),
            },
            DummyRng(0xA3),
            a,
            b,
            d,
        );
        rf.open_in_place();
        assert!(
            matches!(rf, ResilientFlashStorage::Fault { .. }),
            "expected Fault variant after KA-16 corrupt open"
        );
        assert!(rf.factory_reset().is_ok());
        for expected in [
            WipeFlushState::Pending,
            WipeFlushState::Failed,
            WipeFlushState::Complete,
        ] {
            state_f.set(expected);
            assert_eq!(
                rf.factory_reset_flush_state(),
                expected,
                "Y16 (Fault): ResilientFlashStorage::Fault must forward WipeFlushState::{expected:?}"
            );
        }
    }

    #[test]
    fn chunked_verify_page_and_erased_catch_bad_bytes_wrong_offsets_and_read_errors() {
        const BASE: u32 = 0x000F_A000;
        // Distinct non-repeating pattern across all 16 chunks of a 4 KiB page so reading the
        // wrong chunk offset (e.g. always reading offset 0) can never accidentally match.
        let mut page = [0u8; SECTOR_SIZE];
        for (i, b) in page.iter_mut().enumerate() {
            *b = ((i as u32).wrapping_mul(37).wrapping_add((i >> 8) as u32) & 0xFF) as u8;
        }

        // 1. Happy path: reads every 256-byte chunk at exact base + offset and returns true.
        let mut seen_addrs = [0u32; SECTOR_SIZE / VERIFY_CHUNK_SIZE];
        let mut seen_count = 0usize;
        assert!(verify_page_chunked(
            BASE,
            &page,
            |addr, dst| -> Result<(), ()> {
                assert_eq!(dst.len(), VERIFY_CHUNK_SIZE);
                let off = usize::try_from(addr.checked_sub(BASE).ok_or(())?).map_err(|_| ())?;
                seen_addrs[seen_count] = addr;
                seen_count += 1;
                dst.copy_from_slice(&page[off..off + dst.len()]);
                Ok(())
            }
        ));
        assert_eq!(seen_count, SECTOR_SIZE / VERIFY_CHUNK_SIZE);
        for (idx, &addr) in seen_addrs.iter().enumerate() {
            assert_eq!(addr, BASE + (idx * VERIFY_CHUNK_SIZE) as u32);
        }

        // 2. Single-bit flip in chunk 0, chunk boundary, mid-page, and final byte (4095) all fail.
        for bad_idx in [0usize, 1, 255, 256, 2048, 3840, SECTOR_SIZE - 1] {
            let mut corrupt = page;
            corrupt[bad_idx] ^= 0x01;
            assert!(
                !verify_page_chunked(BASE, &page, |addr, dst| -> Result<(), ()> {
                    let off = usize::try_from(addr - BASE).unwrap();
                    dst.copy_from_slice(&corrupt[off..off + dst.len()]);
                    Ok(())
                }),
                "must detect mismatch at byte offset {bad_idx}"
            );
        }

        // 3. Wrong-offset reader (always serving chunk 0) fails on chunk 1 even though chunk 0 matches.
        assert!(
            !verify_page_chunked(BASE, &page, |_addr, dst| -> Result<(), ()> {
                dst.copy_from_slice(&page[..dst.len()]);
                Ok(())
            }),
            "wrong chunk offset must fail verification"
        );

        // 4. Flash read error on first, middle, or final chunk fails verification.
        //    Also test uniform pages (all-0x00 on chunk 0 where `chunk` starts zeroed, and
        //    all-0xFF on middle/final chunks where the prior chunk left identical 0xFF bytes in
        //    the reused stack buffer) with a mock that returns `Err` WITHOUT touching `dst`, so
        //    ignoring `read_chunk(...).is_err()` cannot accidentally fail via stale-buffer mismatch.
        for fail_chunk in [0usize, 7, (SECTOR_SIZE / VERIFY_CHUNK_SIZE) - 1] {
            let mut idx = 0usize;
            assert!(
                !verify_page_chunked(BASE, &page, |addr, dst| -> Result<(), ()> {
                    let cur = idx;
                    idx += 1;
                    if cur == fail_chunk {
                        return Err(());
                    }
                    let off = usize::try_from(addr - BASE).unwrap();
                    dst.copy_from_slice(&page[off..off + dst.len()]);
                    Ok(())
                }),
                "flash read error on chunk {fail_chunk} must fail"
            );
        }
        let all_zero = [0x00u8; SECTOR_SIZE];
        assert!(
            !verify_page_chunked(BASE, &all_zero, |_addr, _dst| -> Result<(), ()> { Err(()) }),
            "read error on chunk 0 without touching zero-initialized buffer must fail"
        );
        let all_ff = [0xFFu8; SECTOR_SIZE];
        for fail_chunk in [1usize, 7, (SECTOR_SIZE / VERIFY_CHUNK_SIZE) - 1] {
            let mut idx = 0usize;
            assert!(
                !verify_page_chunked(BASE, &all_ff, |_addr, dst| -> Result<(), ()> {
                    let cur = idx;
                    idx += 1;
                    if cur == fail_chunk {
                        return Err(());
                    }
                    dst.fill(0xFF);
                    Ok(())
                }),
                "read error on uniform all-0xFF chunk {fail_chunk} without touching buffer must fail"
            );
        }

        // 5. Non-multiple-of-256 tail length checks the trailing byte.
        let mut tail_corrupt = [0u8; VERIFY_CHUNK_SIZE + 1];
        tail_corrupt.copy_from_slice(&page[..VERIFY_CHUNK_SIZE + 1]);
        tail_corrupt[VERIFY_CHUNK_SIZE] ^= 0x80;
        assert!(verify_page_chunked(
            BASE,
            &page[..VERIFY_CHUNK_SIZE + 1],
            |addr, dst| -> Result<(), ()> {
                let off = usize::try_from(addr - BASE).unwrap();
                dst.copy_from_slice(&page[off..off + dst.len()]);
                Ok(())
            }
        ));
        assert!(!verify_page_chunked(
            BASE,
            &page[..VERIFY_CHUNK_SIZE + 1],
            |addr, dst| -> Result<(), ()> {
                let off = usize::try_from(addr - BASE).unwrap();
                dst.copy_from_slice(&tail_corrupt[off..off + dst.len()]);
                Ok(())
            }
        ));

        // 6. Address overflow fails closed without wrapping (expected matches `dst.fill(0)` so
        //    only `checked_add` rejects the wraparound on chunk 1).
        assert!(!verify_page_chunked(
            u32::MAX - 128,
            &[0u8; VERIFY_CHUNK_SIZE + 1],
            |_addr, dst| -> Result<(), ()> {
                dst.fill(0);
                Ok(())
            }
        ));

        // 7. `verify_erased_chunked`: all-0xFF page passes and visits every chunk offset.
        let erased = [0xFFu8; SECTOR_SIZE];
        let mut erased_addrs = [0u32; SECTOR_SIZE / VERIFY_CHUNK_SIZE];
        let mut erased_count = 0usize;
        assert!(verify_erased_chunked(
            BASE,
            SECTOR_SIZE,
            |addr, dst| -> Result<(), ()> {
                assert_eq!(dst.len(), VERIFY_CHUNK_SIZE);
                let off = usize::try_from(addr.checked_sub(BASE).ok_or(())?).map_err(|_| ())?;
                erased_addrs[erased_count] = addr;
                erased_count += 1;
                dst.copy_from_slice(&erased[off..off + dst.len()]);
                Ok(())
            }
        ));
        assert_eq!(erased_count, SECTOR_SIZE / VERIFY_CHUNK_SIZE);
        for (idx, &addr) in erased_addrs.iter().enumerate() {
            assert_eq!(addr, BASE + (idx * VERIFY_CHUNK_SIZE) as u32);
        }

        // 8. `verify_erased_chunked`: single non-0xFF byte anywhere in the page fails.
        for bad_idx in [0usize, 255, 256, 2048, 3840, SECTOR_SIZE - 1] {
            let mut dirty = erased;
            dirty[bad_idx] = 0xFE;
            assert!(
                !verify_erased_chunked(BASE, SECTOR_SIZE, |addr, dst| -> Result<(), ()> {
                    let off = usize::try_from(addr - BASE).unwrap();
                    dst.copy_from_slice(&dirty[off..off + dst.len()]);
                    Ok(())
                }),
                "must detect non-0xFF byte at offset {bad_idx}"
            );
        }

        // 9. `verify_erased_chunked`: read error on chunk 0, mid, or final fails; tail & overflow fail.
        for fail_chunk in [0usize, 7, (SECTOR_SIZE / VERIFY_CHUNK_SIZE) - 1] {
            let mut idx = 0usize;
            assert!(
                !verify_erased_chunked(BASE, SECTOR_SIZE, |_addr, dst| -> Result<(), ()> {
                    let cur = idx;
                    idx += 1;
                    if cur == fail_chunk {
                        return Err(());
                    }
                    dst.fill(0xFF);
                    Ok(())
                }),
                "erased verify read error on chunk {fail_chunk} must fail"
            );
        }
        let mut tail_dirty = [0xFFu8; VERIFY_CHUNK_SIZE + 1];
        tail_dirty[VERIFY_CHUNK_SIZE] = 0x00;
        assert!(!verify_erased_chunked(
            BASE,
            VERIFY_CHUNK_SIZE + 1,
            |addr, dst| -> Result<(), ()> {
                let off = usize::try_from(addr - BASE).unwrap();
                dst.copy_from_slice(&tail_dirty[off..off + dst.len()]);
                Ok(())
            }
        ));
        assert!(!verify_erased_chunked(
            u32::MAX - 128,
            VERIFY_CHUNK_SIZE + 1,
            |_addr, dst| -> Result<(), ()> {
                dst.fill(0xFF);
                Ok(())
            }
        ));
    }

    #[test]
    fn compact_kenc_mirror_handles_slots_dek_head_and_fail_closed_tail() {
        let mut mirror = [0xFFu8; KENC_COMPACT_MIRROR_BYTES];
        let dek_off = 2 * MAX_SLOT_SIZE;

        // Slot A/B read/write + erase round-trip.
        compact_mirror_write(&mut mirror, 0, &[0x11, 0x22, 0x33, 0x44]).unwrap();
        compact_mirror_write(&mut mirror, MAX_SLOT_SIZE + 4, &[0xAA, 0xBB]).unwrap();
        let mut out4 = [0u8; 4];
        compact_mirror_read(&mirror, 0, &mut out4).unwrap();
        assert_eq!(out4, [0x11, 0x22, 0x33, 0x44]);

        // DEK primary (0..72) and backup (128..200) inside mirrored head + 0xFF tail read.
        let dek_rec = [0x5Au8; DEK_RECORD_LEN];
        compact_mirror_write(&mut mirror, dek_off, &dek_rec).unwrap();
        compact_mirror_write(&mut mirror, dek_off + DEK_BACKUP_OFFSET as usize, &dek_rec).unwrap();
        let mut full_dek = [0u8; SECTOR_SIZE];
        compact_mirror_read(&mirror, dek_off, &mut full_dek).unwrap();
        assert_eq!(&full_dek[..DEK_RECORD_LEN], &dek_rec);
        assert_eq!(
            &full_dek[DEK_BACKUP_OFFSET as usize..DEK_BACKUP_OFFSET as usize + DEK_RECORD_LEN],
            &dek_rec
        );
        assert!(full_dek[KENC_DEK_MIRROR_BYTES..].iter().all(|&b| b == 0xFF));

        // Cross-boundary write with 0xFF tail succeeds; non-0xFF tail fails closed with ZERO mutation.
        let mut cross_ok = [0xFFu8; 16];
        cross_ok[..4].copy_from_slice(&[1, 2, 3, 4]);
        compact_mirror_write(&mut mirror, KENC_COMPACT_MIRROR_BYTES - 4, &cross_ok).unwrap();
        let mut chk = [0u8; 8];
        compact_mirror_read(&mirror, KENC_COMPACT_MIRROR_BYTES - 4, &mut chk).unwrap();
        assert_eq!(chk, [1, 2, 3, 4, 0xFF, 0xFF, 0xFF, 0xFF]);

        let mut cross_bad = [0xFFu8; 16];
        cross_bad[..4].copy_from_slice(&[9, 9, 9, 9]);
        cross_bad[8] = 0x00;
        assert_eq!(
            compact_mirror_write(&mut mirror, KENC_COMPACT_MIRROR_BYTES - 4, &cross_bad),
            Err(StorageError::Io)
        );
        compact_mirror_read(&mirror, KENC_COMPACT_MIRROR_BYTES - 4, &mut chk).unwrap();
        assert_eq!(
            chk,
            [1, 2, 3, 4, 0xFF, 0xFF, 0xFF, 0xFF],
            "failed tail write must not partially mutate mirrored DEK head"
        );

        // Stage DEK page produces exact 4 KiB image with 0xFF tail.
        let mut staged = [0u8; SECTOR_SIZE];
        compact_mirror_stage_dek(&mirror, &mut staged);
        assert_eq!(&staged[..DEK_RECORD_LEN], &dek_rec);
        assert!(staged[KENC_DEK_MIRROR_BYTES..].iter().all(|&b| b == 0xFF));

        // Erase DEK page (page 4) + out-of-bounds page (page 5) + overflow checks.
        compact_mirror_erase_page(&mut mirror, 4).unwrap();
        assert!(mirror[dek_off..].iter().all(|&b| b == 0xFF));
        assert_eq!(
            compact_mirror_erase_page(&mut mirror, 5),
            Err(StorageError::Io)
        );
        assert_eq!(
            compact_mirror_read(&mirror, KENC_LOGICAL_FLASH_BYTES, &mut [0u8; 1]),
            Err(StorageError::Io)
        );
        assert_eq!(
            compact_mirror_write(&mut mirror, usize::MAX, &[0xFF]),
            Err(StorageError::Io)
        );
    }

    /// P0 #1: Exhaustive truth table for `mpsl_write_durability_state` plus propagation through
    /// `KencFlashStorage` (including `poisoned` -> `Faulted`) and `ResilientFlashStorage`
    /// (`Ready`, `Fault`, `FaultNoFlash`).
    #[test]
    fn p0_1_write_durability_state_mpsl_truth_table_and_storage_propagation() {
        extern crate std;
        use core::cell::Cell;
        use std::rc::Rc;

        // 1. Exhaustive MPSL durability truth table.
        for &mpsl_mode in &[false, true] {
            for &dirty_mask in &[
                0u8,
                FLUSH_DIRTY_A,
                FLUSH_DIRTY_B,
                1 << 2,
                FLUSH_DIRTY_A | FLUSH_DIRTY_B,
                0x07,
            ] {
                for &flush_busy in &[false, true] {
                    for &flush_fault in &[false, true] {
                        let expected = if flush_fault {
                            WriteDurabilityState::Faulted
                        } else if !mpsl_mode {
                            WriteDurabilityState::Clean
                        } else if dirty_mask != 0 || flush_busy {
                            WriteDurabilityState::Pending
                        } else {
                            WriteDurabilityState::Clean
                        };
                        assert_eq!(
                            mpsl_write_durability_state(
                                mpsl_mode,
                                dirty_mask,
                                flush_busy,
                                flush_fault
                            ),
                            expected,
                            "mpsl={mpsl_mode} dirty={dirty_mask:#x} busy={flush_busy} fault={flush_fault}"
                        );
                    }
                }
            }
        }

        // 2. Default EphemeralStorage reports Clean.
        assert_eq!(
            EphemeralStorage.write_durability_state(),
            WriteDurabilityState::Clean
        );

        struct DurabilityMockFlash {
            mem: [u8; SECTOR_SIZE * 5],
            durability: Rc<Cell<WriteDurabilityState>>,
        }

        impl RawFlash for DurabilityMockFlash {
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
                let off = offset as usize;
                let end = off.checked_add(buf.len()).ok_or(StorageError::Io)?;
                let src = self.mem.get(off..end).ok_or(StorageError::Io)?;
                buf.copy_from_slice(src);
                Ok(())
            }

            fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
                let off = offset as usize;
                let end = off.checked_add(SECTOR_SIZE).ok_or(StorageError::Io)?;
                let dst = self.mem.get_mut(off..end).ok_or(StorageError::Io)?;
                dst.fill(0xFF);
                Ok(())
            }

            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
                let off = offset as usize;
                let end = off.checked_add(data.len()).ok_or(StorageError::Io)?;
                let dst = self.mem.get_mut(off..end).ok_or(StorageError::Io)?;
                dst.copy_from_slice(data);
                Ok(())
            }

            fn write_durability_state(&self) -> WriteDurabilityState {
                self.durability.get()
            }
        }

        let a = 0u32;
        let b = (SECTOR_SIZE * 2) as u32;
        let d = (SECTOR_SIZE * 4) as u32;

        // 3. `KencFlashStorage` forwards `RawFlash::write_durability_state`, and returns `Faulted`
        //    once `factory_reset()` latches `poisoned`.
        let dur_k = Rc::new(Cell::new(WriteDurabilityState::Clean));
        let mut ks = KencFlashStorage::new_unopened(
            DurabilityMockFlash {
                mem: [0xFFu8; SECTOR_SIZE * 5],
                durability: dur_k.clone(),
            },
            DummyRng(0xB1),
            a,
            b,
            d,
        );
        ks.init_in_place().expect("kenc open");
        for expected in [
            WriteDurabilityState::Pending,
            WriteDurabilityState::Faulted,
            WriteDurabilityState::Clean,
        ] {
            dur_k.set(expected);
            assert_eq!(ks.write_durability_state(), expected);
        }
        dur_k.set(WriteDurabilityState::Clean);
        ks.factory_reset().expect("factory reset");
        assert_eq!(
            ks.write_durability_state(),
            WriteDurabilityState::Faulted,
            "poisoned KencFlashStorage must report Faulted even if RawFlash reports Clean"
        );

        // 4. `ResilientFlashStorage::Ready` forwards; `Fault` and `FaultNoFlash` report `Faulted`.
        let dur_r = Rc::new(Cell::new(WriteDurabilityState::Clean));
        let mut rs = ResilientFlashStorage::new_unopened(
            DurabilityMockFlash {
                mem: [0xFFu8; SECTOR_SIZE * 5],
                durability: dur_r.clone(),
            },
            DummyRng(0xB2),
            a,
            b,
            d,
        );
        rs.open_in_place();
        assert!(matches!(rs, ResilientFlashStorage::Ready(_)));
        for expected in [
            WriteDurabilityState::Pending,
            WriteDurabilityState::Faulted,
            WriteDurabilityState::Clean,
        ] {
            dur_r.set(expected);
            assert_eq!(rs.write_durability_state(), expected);
        }

        let dur_f = Rc::new(Cell::new(WriteDurabilityState::Clean));
        let mut corrupt_mem = [0xFFu8; SECTOR_SIZE * 5];
        corrupt_mem[0..4].copy_from_slice(b"KSTF");
        let mut rf = ResilientFlashStorage::new_unopened(
            DurabilityMockFlash {
                mem: corrupt_mem,
                durability: dur_f,
            },
            DummyRng(0xB3),
            a,
            b,
            d,
        );
        rf.open_in_place();
        assert!(matches!(rf, ResilientFlashStorage::Fault { .. }));
        assert_eq!(rf.write_durability_state(), WriteDurabilityState::Faulted);

        let rnf: ResilientFlashStorage<DurabilityMockFlash, DummyRng> =
            ResilientFlashStorage::FaultNoFlash(StorageError::Io);
        assert_eq!(rnf.write_durability_state(), WriteDurabilityState::Faulted);
    }
}
