// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0004 zero-amplification rules, NaN-proof CSMA/CA backoff, AN1200.13
//! LoRa airtime, and 70/30 hourly duty-cycle reservation.

use crate::crypto::blake2s_256_parts;
use crate::wire::{
    immutable_header_slice, FrameHeader, FrameType, HEADER_LEN, LORA_MAX_FRAME_LEN, LORA_MAX_HOPS,
};

/// Minimum CSMA/CA contention-window exponent (`2^3 = 8` slots).
pub const CW_MIN: u8 = 3;
/// Maximum CSMA/CA contention-window exponent (`2^8 = 256` slots).
pub const CW_MAX: u8 = 8;

/// Node forwarding role (`RFC-0004 §2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRole {
    /// Never relays third-party frames.
    Leaf,
    /// Standard SNR-weighted managed flood + directed relay.
    Client,
    /// Elevated backbone site using early contention window.
    RouterBackbone,
    /// Late fill-in site strictly after worst-case `Client` window.
    RouterFill,
}

/// Inclusive contention window in slot units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotWindow {
    /// Earliest backoff slot (inclusive).
    pub min_slots: u32,
    /// Latest backoff slot (inclusive).
    pub max_slots: u32,
}

/// RFC-0004 §2.4 zero-amplification gate: broadcasts never elicit ACKs or error replies.
#[must_use]
pub fn should_emit_error_or_ack(hdr: &FrameHeader, our_node_id: &[u8; 8]) -> bool {
    if hdr.is_broadcast || !hdr.want_ack {
        return false;
    }
    if hdr.frame_type == FrameType::AckReceipt {
        return false;
    }
    hdr.src_id != *our_node_id
}

/// RFC-0004 §2.4 ACK hop budget bounded by authenticated `hop_start`.
#[must_use]
pub fn compute_ack_hop_budget(hdr: &FrameHeader, local_max_hops: u8) -> u8 {
    let taken = hdr.hop_start.saturating_sub(hdr.hop_limit);
    let cap = if local_max_hops > LORA_MAX_HOPS {
        LORA_MAX_HOPS
    } else {
        local_max_hops
    };
    if taken > cap {
        cap
    } else {
        taken
    }
}

/// NaN-proof clamped contention-window exponent `[CW_MIN, CW_MAX]` from channel utilization.
#[must_use]
pub fn csma_tx_cw(channel_util_pct: f32) -> u8 {
    let util = if channel_util_pct.is_finite() {
        channel_util_pct.clamp(0.0, 100.0)
    } else {
        100.0
    };
    let cw_f = f32::from(CW_MIN) + f32::from(CW_MAX - CW_MIN) * (util / 100.0);
    (cw_f as u8).clamp(CW_MIN, CW_MAX)
}

/// NaN-proof clamped SNR contention-window exponent `[CW_MIN, CW_MAX]`.
#[must_use]
pub fn csma_snr_cw(snr_db: f32) -> u8 {
    let snr = if snr_db.is_finite() {
        snr_db.clamp(-20.0, 10.0)
    } else {
        -20.0
    };
    let cw_f = f32::from(CW_MIN) + f32::from(CW_MAX - CW_MIN) * ((snr + 20.0) / 30.0);
    (cw_f as u8).clamp(CW_MIN, CW_MAX)
}

/// Compute inclusive rebroadcast slot window for `role` and `snr_db` (`None` for `Leaf`).
#[must_use]
pub fn csma_rebroadcast_window(role: NodeRole, snr_db: f32) -> Option<SlotWindow> {
    if role == NodeRole::Leaf {
        return None;
    }
    let cw = u32::from(csma_snr_cw(snr_db));
    let cw_max = u32::from(CW_MAX);
    match role {
        NodeRole::Leaf => None,
        NodeRole::RouterBackbone => Some(SlotWindow {
            min_slots: 0,
            max_slots: (2 * cw).saturating_sub(1),
        }),
        NodeRole::Client => {
            let base = 2 * cw_max;
            let span = 1u32 << cw;
            Some(SlotWindow {
                min_slots: base,
                max_slots: base + span - 1,
            })
        }
        NodeRole::RouterFill => {
            let base = (2 * cw_max) + (1u32 << cw_max);
            let span = 1u32 << cw;
            Some(SlotWindow {
                min_slots: base,
                max_slots: base + span - 1,
            })
        }
    }
}

/// RFC-0004 §3.2 60-minute hourly duty-cycle tracker reserving 30% for local TX.
#[derive(Debug, Clone)]
pub struct DutyCycleTracker {
    max_hourly_ms: u32,
    relay_budget_ms: u32,
    minutes_tx_ms: [u32; 60],
    current_minute: usize,
}

impl DutyCycleTracker {
    /// Construct a tracker for `max_hourly_duty_permille` (e.g., `100` = 10.0%, `10` = 1.0%)
    /// and `relay_share_pct` (e.g., `70` = 70% max for relays, 30% reserved for local TX).
    #[must_use]
    pub const fn new(max_hourly_duty_permille: u32, relay_share_pct: u32) -> Self {
        let clamped_permille = if max_hourly_duty_permille > 1000 {
            1000
        } else {
            max_hourly_duty_permille
        };
        let clamped_share = if relay_share_pct > 100 {
            100
        } else {
            relay_share_pct
        };
        let max_hourly_ms = (3_600_000u64 * clamped_permille as u64 / 1000) as u32;
        let relay_budget_ms = (max_hourly_ms as u64 * clamped_share as u64 / 100) as u32;
        Self {
            max_hourly_ms,
            relay_budget_ms,
            minutes_tx_ms: [0u32; 60],
            current_minute: 0,
        }
    }

    /// Total TX airtime logged across the rolling 60-minute window.
    #[must_use]
    pub fn total_tx_ms(&self) -> u32 {
        let mut sum = 0u32;
        for &m in &self.minutes_tx_ms {
            sum = sum.saturating_add(m);
        }
        sum
    }

    /// Returns `true` if `airtime_ms` fits within the local or relay budget.
    #[must_use]
    pub fn can_transmit(&self, airtime_ms: u32, is_local: bool) -> bool {
        let projected = self.total_tx_ms().saturating_add(airtime_ms);
        if is_local {
            projected <= self.max_hourly_ms
        } else {
            projected <= self.relay_budget_ms
        }
    }

    /// Record completed TX airtime into the current minute bucket.
    pub fn record_tx(&mut self, airtime_ms: u32) {
        if let Some(slot) = self.minutes_tx_ms.get_mut(self.current_minute) {
            *slot = slot.saturating_add(airtime_ms);
        }
    }

    /// Advance the rolling window by one minute, clearing the new bucket.
    pub fn advance_minute(&mut self) {
        self.current_minute = (self.current_minute + 1) % 60;
        if let Some(slot) = self.minutes_tx_ms.get_mut(self.current_minute) {
            *slot = 0;
        }
    }

    /// Minutes until `needed_ms` fits in the local budget, walking strictly from the oldest bucket.
    #[must_use]
    pub fn silent_minutes_until_budget(&self, needed_ms: u32) -> u8 {
        let total = self.total_tx_ms();
        if total.saturating_add(needed_ms) <= self.max_hourly_ms {
            return 0;
        }
        let mut freed = 0u32;
        let mut step = 1usize;
        while step <= 60 {
            let idx = (self.current_minute + step) % 60;
            if let Some(&bucket) = self.minutes_tx_ms.get(idx) {
                freed = freed.saturating_add(bucket);
            }
            if total.saturating_sub(freed).saturating_add(needed_ms) <= self.max_hourly_ms {
                return step as u8;
            }
            step += 1;
        }
        60
    }
}

/// Semtech AN1200.13 explicit-header + CRC LoRa airtime in milliseconds.
#[must_use]
pub fn lora_airtime_ms(
    payload_bytes: usize,
    sf: u8,
    bw_khz: f32,
    cr_denom: u8,
    preamble_syms: u16,
) -> Option<u32> {
    if payload_bytes > LORA_MAX_FRAME_LEN
        || !(5..=12).contains(&sf)
        || !bw_khz.is_finite()
        || bw_khz <= 0.0
        || cr_denom < 5
    {
        return None;
    }
    let t_sym_ms = (1u32 << sf) as f32 / bw_khz;
    let de: i32 = i32::from(bw_khz <= 125.0 && sf >= 11);
    let num = 8 * (payload_bytes as i32) - 4 * i32::from(sf) + 28 + 16;
    let denom = 4 * (i32::from(sf) - 2 * de);
    if denom <= 0 {
        return None;
    }
    let payload_syms = if num <= 0 {
        8
    } else {
        8 + ((num + denom - 1) / denom) * i32::from(cr_denom)
    };
    let total_syms = f32::from(preamble_syms) + 4.25 + (payload_syms as f32);
    let ms = total_syms * t_sym_ms;
    // Match Python round() half-to-even / nearest integer for positive values
    Some((ms + 0.5) as u32)
}

#[derive(Clone, Copy)]
struct RelaySeenEntry {
    used: bool,
    digest: [u8; 12],
    best_hop_limit: u8,
    relayed: bool,
    last_ms: u64,
}

impl RelaySeenEntry {
    const fn empty() -> Self {
        Self {
            used: false,
            digest: [0u8; 12],
            best_hop_limit: 0,
            relayed: false,
            last_ms: 0,
        }
    }
}

/// RFC-0004 §1.2 fixed-size body-hashed relay deduplication ring with upgraded-hop anti-eclipse.
#[derive(Clone)]
pub struct RelaySeenRing<const CAP: usize> {
    entries: [RelaySeenEntry; CAP],
    len: usize,
    ttl_ms: u64,
}

impl<const CAP: usize> RelaySeenRing<CAP> {
    /// Create a new relay deduplication ring with the given expiry TTL.
    #[must_use]
    pub const fn new(ttl_ms: u64) -> Self {
        Self {
            entries: [RelaySeenEntry::empty(); CAP],
            len: 0,
            ttl_ms,
        }
    }

    /// Compute the 12-byte body-hashed relay digest (`BLAKE2s-256(frame[6..26] || body[..32])[..12]`).
    #[must_use]
    pub fn frame_digest(frame: &[u8]) -> Option<[u8; 12]> {
        let imm = immutable_header_slice(frame).ok()?;
        let body = frame.get(HEADER_LEN..)?;
        let prefix_len = if body.len() > 32 { 32 } else { body.len() };
        let body_prefix = body.get(..prefix_len)?;
        let full = blake2s_256_parts(&[imm, body_prefix]);
        let mut out = [0u8; 12];
        out.copy_from_slice(full.get(..12)?);
        Some(out)
    }

    /// Evaluate whether `frame` should be relayed (new frame or anti-eclipse hop upgrade).
    pub fn evaluate_relay(&mut self, frame: &[u8], now_ms: u64) -> bool {
        let Ok(hdr) = FrameHeader::decode(frame, LORA_MAX_FRAME_LEN) else {
            return false;
        };
        if hdr.frame_type == FrameType::LinkControl {
            return false;
        }
        let Some(digest) = Self::frame_digest(frame) else {
            return false;
        };

        let mut found = None;
        for i in 0..self.len {
            if let Some(e) = self.entries.get(i) {
                if e.used && e.digest == digest {
                    found = Some(i);
                    break;
                }
            }
        }

        if let Some(idx) = found {
            if let Some(e) = self.entries.get_mut(idx) {
                if now_ms.saturating_sub(e.last_ms) >= self.ttl_ms {
                    let can_relay = hdr.hop_limit > 0;
                    e.best_hop_limit = hdr.hop_limit;
                    e.relayed = can_relay;
                    e.last_ms = now_ms;
                    return can_relay;
                }
                if hdr.hop_limit > e.best_hop_limit && !e.relayed && hdr.hop_limit > 0 {
                    e.best_hop_limit = hdr.hop_limit;
                    e.relayed = true;
                    e.last_ms = now_ms;
                    return true;
                }
                e.last_ms = now_ms;
                return false;
            }
        }

        let can_relay = hdr.hop_limit > 0;
        if CAP == 0 {
            return can_relay;
        }
        if self.len >= CAP {
            self.entries.copy_within(1.., 0);
            self.len = CAP - 1;
        }
        if let Some(slot) = self.entries.get_mut(self.len) {
            *slot = RelaySeenEntry {
                used: true,
                digest,
                best_hop_limit: hdr.hop_limit,
                relayed: can_relay,
                last_ms: now_ms,
            };
            self.len += 1;
        }
        can_relay
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nan_safe_csma_and_role_separation() {
        assert_eq!(csma_tx_cw(f32::NAN), CW_MAX);
        assert_eq!(csma_snr_cw(f32::NAN), CW_MIN);
        let client_worst = csma_rebroadcast_window(NodeRole::Client, 10.0);
        let fill_best = csma_rebroadcast_window(NodeRole::RouterFill, -20.0);
        assert!(client_worst.is_some() && fill_best.is_some());
        if let (Some(c), Some(f)) = (client_worst, fill_best) {
            assert!(f.min_slots > c.max_slots);
        }
    }

    #[test]
    fn duty_cycle_reserves_local_headroom() {
        let mut dc = DutyCycleTracker::new(100, 70); // 10% hourly, 70% relay cap
        dc.record_tx(dc.relay_budget_ms);
        assert!(!dc.can_transmit(100, false));
        assert!(dc.can_transmit(100, true));
    }
}
