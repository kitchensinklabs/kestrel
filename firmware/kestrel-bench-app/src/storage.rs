// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Crash-safe A/B ping-pong NOR flash store wrapping every record in an
//! RFC-0005 §4 `KENC` v1 (`ChaCha20-Poly1305`) authenticated envelope.
//!
//! Layout across three 4096-byte flash sectors (inside the standard `nvs`
//! partition at `0x9000..0xF000` on ESP32-S3 and ESP32-P4):
//! - `slot_a_offset` (e.g. `0x9000`): 4096 B atomic snapshot slot A
//! - `slot_b_offset` (e.g. `0xA000`): 4096 B atomic snapshot slot B
//! - `dek_offset`    (e.g. `0xB000`): 4096 B sector storing hardware-TRNG DEK
//!   (protected by hardware XTS-AES Flash Encryption in production; bench dev
//!   boards do not burn irreversible eFuses).

use kestrel_core::crypto::{blake2s_256_parts, hkdf_expand_32};
use kestrel_core::storage::{kenc_open, kenc_seal, KENC_MAX_FILENAME_LEN, KENC_OVERHEAD};
use kestrel_hal::{CryptoRng, SecureStorage, StorageError};
use zeroize::Zeroize;

/// Standard NOR flash erase sector size (4 KiB).
pub const SECTOR_SIZE: usize = 4096;

const SLOT_MAGIC: [u8; 4] = *b"KSTF";
const SLOT_VERSION: u16 = 2;
const SLOT_HEADER_LEN: usize = 16;
const SLOT_TRAILER_OFFSET: usize = SECTOR_SIZE - 32;
const SLOT_BODY_CAPACITY: usize = SLOT_TRAILER_OFFSET - SLOT_HEADER_LEN;

const DEK_MAGIC: [u8; 4] = *b"KDEK";
const DEK_VERSION: u16 = 1;
const DEK_RECORD_LEN: usize = 72; // magic(4) + ver(2) + rsv(2) + dek(32) + mac(32)

/// Maximum single record plaintext size supported by the compact flash KV store
/// (accommodates 16-peer `peers.bin`, `replay_tbl.bin`, and 2-group `groups.bin`).
pub const MAX_RECORD_PLAINTEXT_LEN: usize = 1536;
const MAX_ENVELOPE_LEN: usize = MAX_RECORD_PLAINTEXT_LEN + KENC_OVERHEAD;

/// Minimal 4 KiB NOR flash abstraction implemented by board firmware (`esp-storage`).
pub trait RawFlash {
    /// Read `buf.len()` bytes starting at absolute flash byte offset `offset`.
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError>;
    /// Erase the single 4096-byte sector beginning at `offset` (4 KiB aligned).
    fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError>;
    /// Program `data` bytes starting at `offset` (caller guarantees prior erase).
    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError>;
}

/// Extension trait over `SecureStorage` adding factory reset and generation metadata.
pub trait PersistentStorage: SecureStorage {
    /// Whether this backend actually persists across reboots.
    fn is_persistent(&self) -> bool;
    /// Current atomic commit generation (`0` on virgin flash).
    fn generation(&self) -> u64;
    /// Erase all persisted sectors (identity, epochs, role, DEK).
    fn factory_reset(&mut self) -> Result<(), StorageError>;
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
    flash: F,
    rng: G,
    slot_a_offset: u32,
    slot_b_offset: u32,
    dek_offset: u32,
    dek: [u8; 32],
    active: ActiveSlot,
    generation: u64,
    cache: [u8; SECTOR_SIZE],
    scratch: [u8; SECTOR_SIZE],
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

fn validate_slot_image(dek: &[u8; 32], img: &[u8; SECTOR_SIZE]) -> Option<u64> {
    if img.get(0..4) != Some(SLOT_MAGIC.as_slice()) {
        return None;
    }
    let ver = u16::from_le_bytes([*img.get(4)?, *img.get(5)?]);
    if ver != SLOT_VERSION {
        return None;
    }
    let body = img.get(0..SLOT_TRAILER_OFFSET)?;
    let stored_digest = img.get(SLOT_TRAILER_OFFSET..SECTOR_SIZE)?;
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
    /// Open or initialize the A/B `KENC` v1 flash store at the three 4 KiB sector offsets.
    pub fn open(
        mut flash: F,
        mut rng: G,
        slot_a_offset: u32,
        slot_b_offset: u32,
        dek_offset: u32,
    ) -> Result<Self, StorageError> {
        let dek = Self::load_or_init_dek(
            &mut flash,
            &mut rng,
            slot_a_offset,
            slot_b_offset,
            dek_offset,
        )?;

        let mut store = Self {
            flash,
            rng,
            slot_a_offset,
            slot_b_offset,
            dek_offset,
            dek,
            active: ActiveSlot::None,
            generation: 0,
            cache: [0xFFu8; SECTOR_SIZE],
            scratch: [0xFFu8; SECTOR_SIZE],
        };

        // Load Slot A into `cache`, Slot B into `scratch`, and select highest valid generation.
        store.flash.read(slot_a_offset, &mut store.cache)?;
        let gen_a = validate_slot_image(&store.dek, &store.cache);

        store.flash.read(slot_b_offset, &mut store.scratch)?;
        let gen_b = validate_slot_image(&store.dek, &store.scratch);

        match (gen_a, gen_b) {
            (Some(a), Some(b)) if b > a => {
                store.cache.copy_from_slice(&store.scratch);
                store.active = ActiveSlot::SlotB;
                store.generation = b;
            }
            (Some(a), _) => {
                store.active = ActiveSlot::SlotA;
                store.generation = a;
            }
            (None, Some(b)) => {
                store.cache.copy_from_slice(&store.scratch);
                store.active = ActiveSlot::SlotB;
                store.generation = b;
            }
            (None, None) => {
                store.init_empty_cache();
                store.active = ActiveSlot::None;
                store.generation = 0;
            }
        }
        store.scratch.fill(0xFF);
        Ok(store)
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

    fn load_or_init_dek(
        flash: &mut F,
        rng: &mut G,
        slot_a_offset: u32,
        slot_b_offset: u32,
        dek_offset: u32,
    ) -> Result<[u8; 32], StorageError> {
        let mut buf = [0u8; DEK_RECORD_LEN];
        flash.read(dek_offset, &mut buf)?;

        if buf.get(0..4) == Some(DEK_MAGIC.as_slice()) {
            let ver = u16::from_le_bytes([
                *buf.get(4).ok_or(StorageError::Corrupt)?,
                *buf.get(5).ok_or(StorageError::Corrupt)?,
            ]);
            if ver != DEK_VERSION {
                return Err(StorageError::Corrupt);
            }
            let mut dek = [0u8; 32];
            dek.copy_from_slice(buf.get(8..40).ok_or(StorageError::Corrupt)?);
            let expected_mac = compute_dek_mac(&dek);
            let ok = buf
                .get(40..72)
                .is_some_and(|s| ct_eq_32(s, &expected_mac));
            buf.zeroize();
            if !ok {
                dek.zeroize();
                return Err(StorageError::Corrupt);
            }
            return Ok(dek);
        }

        // First Kestrel boot on virgin or pre-Kestrel factory NVS flash:
        // erase A/B slots and provision a fresh hardware-TRNG DEK with integrity MAC.
        let mut dek = [0u8; 32];
        rng.fill_bytes(&mut dek).map_err(|_| StorageError::Io)?;
        let mac = compute_dek_mac(&dek);
        buf.fill(0);
        if let Some(s) = buf.get_mut(0..4) {
            s.copy_from_slice(&DEK_MAGIC);
        }
        if let Some(s) = buf.get_mut(4..6) {
            s.copy_from_slice(&DEK_VERSION.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(8..40) {
            s.copy_from_slice(&dek);
        }
        if let Some(s) = buf.get_mut(40..72) {
            s.copy_from_slice(&mac);
        }
        let res = flash
            .erase_sector(slot_a_offset)
            .and_then(|()| flash.erase_sector(slot_b_offset))
            .and_then(|()| flash.erase_sector(dek_offset))
            .and_then(|()| flash.write(dek_offset, &buf))
            .and_then(|()| verify_flash_readback(flash, dek_offset, &buf));
        buf.zeroize();
        if let Err(e) = res {
            dek.zeroize();
            return Err(e);
        }
        Ok(dek)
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

        let mut cursor = SLOT_HEADER_LEN;
        for _ in 0..entry_count {
            if cursor + 3 > SLOT_TRAILER_OFFSET {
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
            if end > SLOT_TRAILER_OFFSET {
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

    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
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

        // Assemble updated atomic snapshot inside `self.scratch`.
        self.scratch.fill(0xFF);
        let mut out_cursor = SLOT_HEADER_LEN;
        let mut out_count: u16 = 0;

        if self.active != ActiveSlot::None {
            let old_count = u16::from_le_bytes([
                *self.cache.get(6).ok_or(StorageError::Corrupt)?,
                *self.cache.get(7).ok_or(StorageError::Corrupt)?,
            ]) as usize;
            let mut in_cursor = SLOT_HEADER_LEN;
            for _ in 0..old_count {
                if in_cursor + 3 > SLOT_TRAILER_OFFSET {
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
                if rec_end > SLOT_TRAILER_OFFSET {
                    return Err(StorageError::Corrupt);
                }
                let rec_key = self
                    .cache
                    .get(in_cursor + 3..in_cursor + 3 + klen)
                    .ok_or(StorageError::Corrupt)?;
                if rec_key != key_bytes {
                    if out_cursor + rec_len > SLOT_HEADER_LEN + SLOT_BODY_CAPACITY {
                        return Err(StorageError::Io);
                    }
                    let src = self
                        .cache
                        .get(in_cursor..rec_end)
                        .ok_or(StorageError::Corrupt)?;
                    let dst = self
                        .scratch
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
        if out_cursor + new_rec_len > SLOT_HEADER_LEN + SLOT_BODY_CAPACITY {
            return Err(StorageError::Io);
        }
        if let Some(b) = self.scratch.get_mut(out_cursor) {
            *b = key_bytes.len() as u8;
        }
        if let Some(s) = self.scratch.get_mut(out_cursor + 1..out_cursor + 3) {
            s.copy_from_slice(&(new_env_len as u16).to_le_bytes());
        }
        if let Some(s) = self
            .scratch
            .get_mut(out_cursor + 3..out_cursor + 3 + key_bytes.len())
        {
            s.copy_from_slice(key_bytes);
        }
        if let Some(s) = self
            .scratch
            .get_mut(out_cursor + 3 + key_bytes.len()..out_cursor + new_rec_len)
        {
            let env_slice = new_env.get(..new_env_len).ok_or(StorageError::Io)?;
            s.copy_from_slice(env_slice);
        }
        out_count = out_count.saturating_add(1);

        // Finalize header + BLAKE2s-256 integrity trailer.
        let next_gen = self.generation.checked_add(1).ok_or(StorageError::Io)?;
        if let Some(s) = self.scratch.get_mut(0..4) {
            s.copy_from_slice(&SLOT_MAGIC);
        }
        if let Some(s) = self.scratch.get_mut(4..6) {
            s.copy_from_slice(&SLOT_VERSION.to_le_bytes());
        }
        if let Some(s) = self.scratch.get_mut(6..8) {
            s.copy_from_slice(&out_count.to_le_bytes());
        }
        if let Some(s) = self.scratch.get_mut(8..16) {
            s.copy_from_slice(&next_gen.to_le_bytes());
        }
        let body = self
            .scratch
            .get(0..SLOT_TRAILER_OFFSET)
            .ok_or(StorageError::Io)?;
        let digest = compute_slot_mac(&self.dek, body);
        if let Some(s) = self.scratch.get_mut(SLOT_TRAILER_OFFSET..SECTOR_SIZE) {
            s.copy_from_slice(&digest);
        }

        // Write to the INACTIVE slot so active slot stays intact if power fails mid-erase/write.
        let (target_slot, target_offset) = match self.active {
            ActiveSlot::SlotA => (ActiveSlot::SlotB, self.slot_b_offset),
            ActiveSlot::None | ActiveSlot::SlotB => (ActiveSlot::SlotA, self.slot_a_offset),
        };

        self.flash.erase_sector(target_offset)?;
        self.flash.write(target_offset, &self.scratch)?;
        verify_flash_readback(&mut self.flash, target_offset, &self.scratch)?;

        // Commit in RAM only after verified flash write.
        self.cache.copy_from_slice(&self.scratch);
        self.scratch.fill(0xFF);
        self.active = target_slot;
        self.generation = next_gen;
        Ok(())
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
        self.flash.erase_sector(self.slot_a_offset)?;
        self.flash.erase_sector(self.slot_b_offset)?;
        self.flash.erase_sector(self.dek_offset)?;
        self.dek.zeroize();
        self.init_empty_cache();
        self.active = ActiveSlot::None;
        self.generation = 0;
        Ok(())
    }
}

impl<F: RawFlash, G: CryptoRng> Drop for KencFlashStorage<F, G> {
    fn drop(&mut self) {
        self.dek.zeroize();
        self.cache.zeroize();
        self.scratch.zeroize();
    }
}
