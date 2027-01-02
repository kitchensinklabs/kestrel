// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0004 zero-amplification rules, NaN-proof CSMA/CA backoff, AN1200.13
//! LoRa airtime, and 70/30 hourly duty-cycle reservation.

use crate::crypto::{blake2s_256_parts, hkdf_expand_32};
use crate::wire::{
    FrameHeader, FrameType, HEADER_LEN, LORA_MAX_FRAME_LEN, LORA_MAX_HOPS, TRANSIT_FALLBACK_FLOOD,
};
use zeroize::Zeroize;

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

/// Maximum percentage of the regional hourly LoRa duty-cycle budget available to BLE->LoRa
/// bridging (`RFC-0006 §2.3.4`): strictly subordinate to local TX (30% reserve) and LoRa relays (70% cap).
pub const BLE_BRIDGE_BUDGET_SHARE_PCT: u32 = 20;

/// RFC-0004 §3.2 60-minute hourly duty-cycle tracker reserving 30% for local TX, capping
/// BLE->LoRa bridging to a dedicated 20% sub-budget, and tracking background SKD recovery TX
/// in its own rolling 60-minute counters.
#[derive(Debug, Clone)]
pub struct DutyCycleTracker {
    max_hourly_ms: u32,
    relay_budget_ms: u32,
    bridge_budget_ms: u32,
    minutes_tx_ms: [u32; 60],
    bridge_minutes_tx_ms: [u16; 60],
    recovery_minutes_tx_ms: [u16; 60],
    recovery_reply_minutes_tx_ms: [u16; 60],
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
        let raw_bridge_ms =
            (max_hourly_ms as u64 * BLE_BRIDGE_BUDGET_SHARE_PCT as u64 / 100) as u32;
        let bridge_budget_ms = if raw_bridge_ms < relay_budget_ms {
            raw_bridge_ms
        } else {
            relay_budget_ms
        };
        Self {
            max_hourly_ms,
            relay_budget_ms,
            bridge_budget_ms,
            minutes_tx_ms: [0u32; 60],
            bridge_minutes_tx_ms: [0u16; 60],
            recovery_minutes_tx_ms: [0u16; 60],
            recovery_reply_minutes_tx_ms: [0u16; 60],
            current_minute: 0,
        }
    }

    /// Update the hourly duty-cycle limit and relay share WITHOUT resetting the accumulated
    /// rolling 60-minute airtime buckets (`KC-12`).
    pub fn set_limit(&mut self, max_hourly_duty_permille: u32, relay_share_pct: u32) {
        let clamped_permille = max_hourly_duty_permille.min(1000);
        let clamped_share = relay_share_pct.min(100);
        let max_hourly_ms = (3_600_000u64 * u64::from(clamped_permille) / 1000) as u32;
        let relay_budget_ms = (u64::from(max_hourly_ms) * u64::from(clamped_share) / 100) as u32;
        let raw_bridge_ms =
            (u64::from(max_hourly_ms) * u64::from(BLE_BRIDGE_BUDGET_SHARE_PCT) / 100) as u32;
        self.max_hourly_ms = max_hourly_ms;
        self.relay_budget_ms = relay_budget_ms;
        self.bridge_budget_ms = raw_bridge_ms.min(relay_budget_ms);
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

    /// Total BLE->LoRa bridged TX airtime logged across the rolling 60-minute window.
    #[must_use]
    pub fn total_bridge_tx_ms(&self) -> u32 {
        let mut sum = 0u32;
        for &m in &self.bridge_minutes_tx_ms {
            sum = sum.saturating_add(u32::from(m));
        }
        sum
    }

    /// Maximum hourly TX airtime budget in milliseconds.
    #[must_use]
    pub const fn max_hourly_ms(&self) -> u32 {
        self.max_hourly_ms
    }

    /// Maximum hourly relay TX airtime budget in milliseconds (70% ceiling).
    #[must_use]
    pub const fn relay_budget_ms(&self) -> u32 {
        self.relay_budget_ms
    }

    /// Dedicated hourly BLE->LoRa bridge sub-budget cap in milliseconds (20% ceiling).
    #[must_use]
    pub const fn bridge_budget_ms(&self) -> u32 {
        self.bridge_budget_ms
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

    /// Returns `true` if a BLE->LoRa bridged frame fits within BOTH the dedicated 20% bridge
    /// sub-budget AND the shared 70% non-local relay/bridge ceiling (protecting the 30% local TX
    /// reserve; bridge airtime draws from the shared 70% relay/bridge pool).
    #[must_use]
    pub fn can_transmit_ble_bridge(&self, airtime_ms: u32) -> bool {
        self.total_bridge_tx_ms().saturating_add(airtime_ms) <= self.bridge_budget_ms
            && self.total_tx_ms().saturating_add(airtime_ms) <= self.relay_budget_ms
    }

    /// Total recovery TX airtime logged across the rolling 60-minute window.
    #[must_use]
    pub fn recovery_tx_ms(&self) -> u32 {
        let mut sum = 0u32;
        for &m in &self.recovery_minutes_tx_ms {
            sum = sum.saturating_add(u32::from(m));
        }
        sum
    }

    /// Total `SenderKeyReq` reply TX airtime logged across the rolling 60-minute window.
    #[must_use]
    pub fn recovery_reply_tx_ms(&self) -> u32 {
        let mut sum = 0u32;
        for &m in &self.recovery_reply_minutes_tx_ms {
            sum = sum.saturating_add(u32::from(m));
        }
        sum
    }

    /// Returns `true` if `airtime_ms` fits within BOTH recovery's own `max_share_pct` (`0..=100`)
    /// rolling hourly sub-budget AND the node's overall hourly regulatory duty budget minus an
    /// owner reserve (`overall_cap_pct`, e.g., `90` leaves `10%` pure reserve for owner texts).
    #[must_use]
    pub fn can_transmit_recovery(&self, airtime_ms: u32, max_share_pct: u32) -> bool {
        let cap = (u64::from(self.max_hourly_ms) * u64::from(max_share_pct.min(100)) / 100) as u32;
        let overall_cap = (u64::from(self.max_hourly_ms) * 90 / 100) as u32;
        self.recovery_tx_ms().saturating_add(airtime_ms) <= cap
            && self.total_tx_ms().saturating_add(airtime_ms) <= overall_cap
    }

    /// Returns `true` if a `SenderKeyReq` reply (or its reliable retry) fits within BOTH the
    /// responder reply sub-cap (`reply_share_pct`, e.g., `35%`), total recovery `<= 50%`, AND
    /// overall `<= 75%` (guaranteeing `15%` dedicated own-recovery headroom up to the `90%`
    /// recovery ceiling even when relays are maxed at `70%`, plus `>= 10%` non-background headroom).
    #[must_use]
    pub fn can_transmit_recovery_reply(
        &self,
        airtime_ms: u32,
        reply_share_pct: u32,
        total_recovery_pct: u32,
    ) -> bool {
        let reply_cap =
            (u64::from(self.max_hourly_ms) * u64::from(reply_share_pct.min(100)) / 100) as u32;
        let rec_cap =
            (u64::from(self.max_hourly_ms) * u64::from(total_recovery_pct.min(100)) / 100) as u32;
        let overall_cap = (u64::from(self.max_hourly_ms) * 75 / 100) as u32;
        self.recovery_reply_tx_ms().saturating_add(airtime_ms) <= reply_cap
            && self.recovery_tx_ms().saturating_add(airtime_ms) <= rec_cap
            && self.total_tx_ms().saturating_add(airtime_ms) <= overall_cap
    }

    /// Record completed TX airtime into the current minute bucket.
    pub fn record_tx(&mut self, airtime_ms: u32) {
        if let Some(slot) = self.minutes_tx_ms.get_mut(self.current_minute) {
            *slot = slot.saturating_add(airtime_ms);
        }
    }

    /// Record completed BLE->LoRa bridged TX airtime into BOTH the overall rolling window
    /// and the dedicated bridge sub-budget rolling window.
    pub fn record_ble_bridge_tx(&mut self, airtime_ms: u32) {
        self.record_tx(airtime_ms);
        if let Some(slot) = self.bridge_minutes_tx_ms.get_mut(self.current_minute) {
            let add = airtime_ms.min(u32::from(u16::MAX)) as u16;
            *slot = slot.saturating_add(add);
        }
    }

    /// Record completed background recovery TX airtime into recovery's dedicated minute bucket.
    pub fn record_recovery_tx(&mut self, airtime_ms: u32) {
        if let Some(slot) = self.recovery_minutes_tx_ms.get_mut(self.current_minute) {
            let add = airtime_ms.min(u32::from(u16::MAX)) as u16;
            *slot = slot.saturating_add(add);
        }
    }

    /// Record completed `SenderKeyReq` reply TX airtime into both reply and recovery buckets.
    pub fn record_recovery_reply_tx(&mut self, airtime_ms: u32) {
        self.record_recovery_tx(airtime_ms);
        if let Some(slot) = self
            .recovery_reply_minutes_tx_ms
            .get_mut(self.current_minute)
        {
            let add = airtime_ms.min(u32::from(u16::MAX)) as u16;
            *slot = slot.saturating_add(add);
        }
    }

    /// Advance the rolling window by one minute, clearing the new bucket.
    pub fn advance_minute(&mut self) {
        self.current_minute = (self.current_minute + 1) % 60;
        if let Some(slot) = self.minutes_tx_ms.get_mut(self.current_minute) {
            *slot = 0;
        }
        if let Some(slot) = self.bridge_minutes_tx_ms.get_mut(self.current_minute) {
            *slot = 0;
        }
        if let Some(slot) = self.recovery_minutes_tx_ms.get_mut(self.current_minute) {
            *slot = 0;
        }
        if let Some(slot) = self
            .recovery_reply_minutes_tx_ms
            .get_mut(self.current_minute)
        {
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

/// Rolling LoRa channel occupancy observation window in milliseconds (`RFC-0004 §3.2`).
pub const CHANNEL_OCCUPANCY_WINDOW_MS: u64 = 60_000;
/// Number of sub-buckets partitioning [`CHANNEL_OCCUPANCY_WINDOW_MS`] (`12 × 5 s`).
pub const CHANNEL_OCCUPANCY_BUCKETS: usize = 12;
/// Duration of one occupancy sub-bucket in milliseconds (`5,000 ms`).
pub const CHANNEL_OCCUPANCY_BUCKET_MS: u64 =
    CHANNEL_OCCUPANCY_WINDOW_MS / CHANNEL_OCCUPANCY_BUCKETS as u64;

/// Sliding-window LoRa RX channel occupancy meter (`RFC-0004 §3.2`).
///
/// Tracks incoming LoRa PHY airtime (valid `RxDone` frames, `HeaderValid | CrcErr` frames,
/// and `HeaderErr` header-floor airtime) over a rolling `60 s` window partitioned into
/// `12 × 5 s` sub-buckets. Strictly excludes local TX and non-LoRa transports (e.g. BLE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelOccupancyMeter {
    buckets_ms: [u16; CHANNEL_OCCUPANCY_BUCKETS],
    last_bucket_tick: u64,
    current_bucket: u8,
    initialized: bool,
}

const _: () = assert!(core::mem::size_of::<ChannelOccupancyMeter>() <= 40);

impl Default for ChannelOccupancyMeter {
    fn default() -> Self {
        Self::new()
    }
}

impl ChannelOccupancyMeter {
    /// Construct an empty occupancy meter (`0.0%`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets_ms: [0u16; CHANNEL_OCCUPANCY_BUCKETS],
            last_bucket_tick: 0,
            current_bucket: 0,
            initialized: false,
        }
    }

    /// Clear all accumulated RX occupancy (called on RF channel/modem switch).
    pub fn reset(&mut self) {
        self.buckets_ms = [0u16; CHANNEL_OCCUPANCY_BUCKETS];
        self.last_bucket_tick = 0;
        self.current_bucket = 0;
        self.initialized = false;
    }

    fn advance(&mut self, now_ms: u64) {
        let tick = now_ms / CHANNEL_OCCUPANCY_BUCKET_MS;
        if !self.initialized {
            self.last_bucket_tick = tick;
            self.current_bucket = 0;
            self.initialized = true;
            return;
        }
        if tick <= self.last_bucket_tick {
            return;
        }
        let delta = tick - self.last_bucket_tick;
        self.last_bucket_tick = tick;
        if delta >= CHANNEL_OCCUPANCY_BUCKETS as u64 {
            self.buckets_ms = [0u16; CHANNEL_OCCUPANCY_BUCKETS];
            self.current_bucket = 0;
            return;
        }
        let steps = delta as usize;
        let mut idx = usize::from(self.current_bucket);
        for _ in 0..steps {
            idx = (idx + 1) % CHANNEL_OCCUPANCY_BUCKETS;
            if let Some(slot) = self.buckets_ms.get_mut(idx) {
                *slot = 0;
            }
        }
        self.current_bucket = idx as u8;
    }

    /// Record completed or aborted incoming LoRa PHY RX airtime (`airtime_ms`) at `now_ms`.
    ///
    /// Own TX and non-LoRa transports MUST NOT call this method.
    pub fn record_rx_airtime(&mut self, airtime_ms: u32, now_ms: u64) {
        if airtime_ms == 0 {
            return;
        }
        self.advance(now_ms);
        let add = u16::try_from(airtime_ms).unwrap_or(u16::MAX);
        let idx = usize::from(self.current_bucket);
        if let Some(slot) = self.buckets_ms.get_mut(idx) {
            *slot = slot.saturating_add(add);
        }
    }

    /// Occupied LoRa RX airtime (ms) across the active `60 s` window at `now_ms`, clamped to
    /// `0..=60_000 ms`. Projects bucket expiry without mutating internal state.
    #[must_use]
    pub fn occupied_ms(&self, now_ms: u64) -> u32 {
        if !self.initialized {
            return 0;
        }
        let tick = now_ms / CHANNEL_OCCUPANCY_BUCKET_MS;
        let expired = tick.saturating_sub(self.last_bucket_tick);
        if expired >= CHANNEL_OCCUPANCY_BUCKETS as u64 {
            return 0;
        }
        let keep = CHANNEL_OCCUPANCY_BUCKETS - (expired as usize);
        let cur = usize::from(self.current_bucket);
        let mut sum = 0u32;
        for back in 0..keep {
            let idx = (cur + CHANNEL_OCCUPANCY_BUCKETS - back) % CHANNEL_OCCUPANCY_BUCKETS;
            if let Some(&bucket) = self.buckets_ms.get(idx) {
                sum = sum.saturating_add(u32::from(bucket));
            }
        }
        sum.min(CHANNEL_OCCUPANCY_WINDOW_MS as u32)
    }

    /// Channel RX utilization in tenths of a percent (`0..=1000`, e.g. `125` = `12.5%`).
    #[must_use]
    pub fn util_tenths_pct(&self, now_ms: u64) -> u16 {
        let occ = u64::from(self.occupied_ms(now_ms));
        let tenths = (occ * 1_000 + CHANNEL_OCCUPANCY_WINDOW_MS / 2) / CHANNEL_OCCUPANCY_WINDOW_MS;
        tenths.min(1_000) as u16
    }

    /// Channel RX utilization percentage (`0.0..=100.0`).
    #[must_use]
    pub fn util_pct(&self, now_ms: u64) -> f32 {
        let occ = self.occupied_ms(now_ms) as f32;
        (occ * (100.0 / CHANNEL_OCCUPANCY_WINDOW_MS as f32)).clamp(0.0, 100.0)
    }
}

/// Kestrel US915 500 kHz DTS channel-0 center frequency (`RFC-0004 §4.1`).
pub const KESTREL_US915_CHANNEL_BASE_HZ: u32 = 902_750_000;
/// Kestrel US915 DTS channel spacing (`500 kHz`, FCC Part 15.247(a)(2)).
pub const KESTREL_US915_CHANNEL_STEP_HZ: u32 = 500_000;
/// Number of non-overlapping 500 kHz DTS channels in `902.500..=927.500 MHz` (`500 kHz` band-edge guards).
pub const KESTREL_US915_CHANNEL_COUNT: u8 = 50;
/// Default US915 channel index (`ch = 29` -> `917.250 MHz`, inside the 915.0–923.0 MHz LoRaWAN-free gap & +0.25% from 915 MHz resonance).
pub const KESTREL_US915_DEFAULT_CHANNEL: u8 = 29;
/// Default US915 center frequency in Hz (`917.250 MHz`, exact SX1262 PLL register `0x3954_0000`).
pub const KESTREL_US915_DEFAULT_FREQ_HZ: u32 = KESTREL_US915_CHANNEL_BASE_HZ
    + (KESTREL_US915_DEFAULT_CHANNEL as u32) * KESTREL_US915_CHANNEL_STEP_HZ;

/// Return the center frequency in Hz for Kestrel US915 500 kHz DTS channel `ch` (`0..50`).
#[must_use]
pub const fn us915_channel_freq_hz(ch: u8) -> Option<u32> {
    if ch < KESTREL_US915_CHANNEL_COUNT {
        Some(KESTREL_US915_CHANNEL_BASE_HZ + (ch as u32) * KESTREL_US915_CHANNEL_STEP_HZ)
    } else {
        None
    }
}

/// Regulatory region identifier for LoRa RF profile selection (`KA-40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionId {
    /// Conducted/shielded bench test profile ONLY (917.250 MHz, BW 250 kHz, SF9, +14 dBm max; not an over-the-air regulated profile; RFC-0004 §4.1).
    BenchUnlicensed,
    /// US 915 MHz FCC Part 15.247(a)(2) DTS wideband (917.250 MHz ch 29, BW 500 kHz, SF9, 400 ms Kestrel airtime policy cap).
    Us915Wide500k,
    /// EU 868 MHz ETSI EN 300 220-2 Band P (v3.2.1; Band O in v3.3.1) / g3 center (869.525 MHz, BW 125 kHz, 10% duty, Kestrel LBT policy).
    Eu868SubG3,
    /// EU 868 MHz ETSI EN 300 220-2 Band M / g1 (868.100 MHz, BW 125 kHz, 1% duty, Kestrel LBT policy).
    Eu868SubG1,
    /// AU 915 MHz wideband DTS (916.800 MHz, BW 500 kHz, SF9, 400 ms Kestrel airtime policy cap).
    Au915Wide500k,
}

/// Regional LoRa RF parameters and regulatory limits enforced at the TX boundary (`KA-40`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RegionProfile {
    /// Region identifier.
    pub id: RegionId,
    /// Short ASCII region code.
    pub code: &'static str,
    /// Center frequency in Hz.
    pub frequency_hz: u32,
    /// Bandwidth in kHz.
    pub bandwidth_khz: f32,
    /// Default spreading factor.
    pub spreading_factor: u8,
    /// Coding rate denominator (`5..=8`).
    pub coding_rate_denom: u8,
    /// Maximum conducted TX power in dBm before antenna gain.
    pub max_tx_power_dbm: i8,
    /// Hourly TX duty-cycle cap in permille (`10` = 1%, `100` = 10%, `1000` = 100%).
    pub max_hourly_duty_permille: u32,
    /// Maximum single-frame dwell time in ms (`0` = uncapped by dwell rule).
    pub max_dwell_ms: u32,
    /// Whether listen-before-talk / CAD is required prior to TX.
    pub require_lbt: bool,
}

impl RegionProfile {
    /// Return the static regulatory profile for `id`.
    #[must_use]
    pub const fn for_region(id: RegionId) -> Self {
        match id {
            RegionId::BenchUnlicensed => Self {
                id,
                code: "BENCH",
                frequency_hz: KESTREL_US915_DEFAULT_FREQ_HZ,
                bandwidth_khz: 250.0,
                spreading_factor: 9,
                coding_rate_denom: 5,
                max_tx_power_dbm: 14,
                max_hourly_duty_permille: 1000,
                max_dwell_ms: 0,
                require_lbt: true,
            },
            RegionId::Us915Wide500k => Self {
                id,
                code: "US915",
                frequency_hz: KESTREL_US915_DEFAULT_FREQ_HZ,
                bandwidth_khz: 500.0,
                spreading_factor: 9,
                coding_rate_denom: 5,
                max_tx_power_dbm: 22,
                max_hourly_duty_permille: 1000,
                max_dwell_ms: 400,
                require_lbt: true,
            },
            RegionId::Eu868SubG3 => Self {
                id,
                code: "EU868_G3",
                frequency_hz: 869_525_000,
                bandwidth_khz: 125.0,
                spreading_factor: 9,
                coding_rate_denom: 5,
                max_tx_power_dbm: 14,
                max_hourly_duty_permille: 100,
                max_dwell_ms: 0,
                require_lbt: true,
            },
            RegionId::Eu868SubG1 => Self {
                id,
                code: "EU868_G1",
                frequency_hz: 868_100_000,
                bandwidth_khz: 125.0,
                spreading_factor: 9,
                coding_rate_denom: 5,
                max_tx_power_dbm: 14,
                max_hourly_duty_permille: 10,
                max_dwell_ms: 0,
                require_lbt: true,
            },
            RegionId::Au915Wide500k => Self {
                id,
                code: "AU915",
                frequency_hz: 916_800_000,
                bandwidth_khz: 500.0,
                spreading_factor: 9,
                coding_rate_denom: 5,
                max_tx_power_dbm: 22,
                max_hourly_duty_permille: 1000,
                max_dwell_ms: 400,
                require_lbt: true,
            },
        }
    }

    /// Parse a short ASCII region name (`"bench"`, `"us915"`, `"eu868"`, `"eu868_1"`, `"au915"`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("bench") {
            Some(Self::for_region(RegionId::BenchUnlicensed))
        } else if name.eq_ignore_ascii_case("us915") {
            Some(Self::for_region(RegionId::Us915Wide500k))
        } else if name.eq_ignore_ascii_case("eu868") || name.eq_ignore_ascii_case("eu868_g3") {
            Some(Self::for_region(RegionId::Eu868SubG3))
        } else if name.eq_ignore_ascii_case("eu868_1") || name.eq_ignore_ascii_case("eu868_g1") {
            Some(Self::for_region(RegionId::Eu868SubG1))
        } else if name.eq_ignore_ascii_case("au915") {
            Some(Self::for_region(RegionId::Au915Wide500k))
        } else {
            None
        }
    }

    /// Returns `true` iff transmitting `frame_len` bytes fits within this region's dwell cap.
    #[must_use]
    pub fn allows_frame_dwell(&self, frame_len: usize, preamble_syms: u16) -> bool {
        if self.max_dwell_ms == 0 {
            return true;
        }
        lora_airtime_ms(
            frame_len,
            self.spreading_factor,
            self.bandwidth_khz,
            self.coding_rate_denom,
            preamble_syms,
        )
        .is_some_and(|ms| ms <= self.max_dwell_ms)
    }

    /// Return the immutable per-region SOS rendezvous preset (`RFC-0004 §4.3`).
    ///
    /// Note: Both `EU868_G3` and `EU868_G1` rendezvous on `EU868_G3` (`869.525 MHz`, `10%` duty)
    /// because G1 (`1%` duty) cannot sustain DISTRESS relay reserves.
    #[must_use]
    pub const fn sos_rendezvous(&self) -> SosRendezvousPreset {
        match self.id {
            RegionId::Us915Wide500k => SosRendezvousPreset {
                frequency_hz: KESTREL_US915_DEFAULT_FREQ_HZ,
                bandwidth_khz: 500.0,
                spreading_factor: 9,
                coding_rate_denom: 5,
                preamble_syms: 16,
                sync_word_16: crate::wire::LORA_SYNC_WORD_SX126X,
                max_tx_power_dbm: 22,
                max_hourly_duty_permille: 1000,
                max_dwell_ms: 400,
                hw_band: HwBand::SubGhz868_915,
            },
            RegionId::Au915Wide500k => SosRendezvousPreset {
                frequency_hz: 916_800_000,
                bandwidth_khz: 500.0,
                spreading_factor: 9,
                coding_rate_denom: 5,
                preamble_syms: 16,
                sync_word_16: crate::wire::LORA_SYNC_WORD_SX126X,
                max_tx_power_dbm: 22,
                max_hourly_duty_permille: 1000,
                max_dwell_ms: 400,
                hw_band: HwBand::SubGhz868_915,
            },
            RegionId::Eu868SubG3 | RegionId::Eu868SubG1 => SosRendezvousPreset {
                frequency_hz: 869_525_000,
                bandwidth_khz: 125.0,
                spreading_factor: 9,
                coding_rate_denom: 5,
                preamble_syms: 16,
                sync_word_16: crate::wire::LORA_SYNC_WORD_SX126X,
                max_tx_power_dbm: 14,
                max_hourly_duty_permille: 100,
                max_dwell_ms: 0,
                hw_band: HwBand::SubGhz868_915,
            },
            RegionId::BenchUnlicensed => SosRendezvousPreset {
                frequency_hz: KESTREL_US915_DEFAULT_FREQ_HZ,
                bandwidth_khz: 250.0,
                spreading_factor: 9,
                coding_rate_denom: 5,
                preamble_syms: 16,
                sync_word_16: crate::wire::LORA_SYNC_WORD_SX126X,
                max_tx_power_dbm: 14,
                max_hourly_duty_permille: 1000,
                max_dwell_ms: 0,
                hw_band: HwBand::SubGhz868_915,
            },
        }
    }
}

/// Hardware RF front-end band family (`RFC-0004 §4.0a`).
///
/// Reflects physical RF matching and filter network (not raw transceiver silicon tuning range).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwBand {
    /// Shared 868/915 MHz sub-GHz RF front end (US915, EU868, AU915).
    SubGhz868_915,
    /// Dedicated 433 MHz sub-GHz RF front end (opt-in `band-433` SKU builds).
    SubGhz433,
    /// Reserved CN470 RF front end.
    SubGhz470,
    /// Radio-less BLE-only board (no sub-GHz LoRa transceiver).
    BleOnly,
}

impl HwBand {
    /// Short ASCII identifier printed as `hw_band=` in boot banners.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SubGhz868_915 => "868_915",
            Self::SubGhz433 => "433",
            Self::SubGhz470 => "470",
            Self::BleOnly => "ble_only",
        }
    }
}

/// Immutable per-region / per-band SOS rendezvous LoRa preset (`RFC-0004 §4.3`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SosRendezvousPreset {
    /// Rendezvous center frequency in Hz.
    pub frequency_hz: u32,
    /// Bandwidth in kHz.
    pub bandwidth_khz: f32,
    /// Spreading factor (`7..=12`).
    pub spreading_factor: u8,
    /// Coding rate denominator (`5..=8`).
    pub coding_rate_denom: u8,
    /// Preamble symbol count.
    pub preamble_syms: u16,
    /// SX126x 16-bit LoRa sync word (`LORA_SYNC_WORD_SX126X = 0x5464`).
    pub sync_word_16: u16,
    /// Maximum conducted TX power in dBm.
    pub max_tx_power_dbm: i8,
    /// Hourly TX duty-cycle cap in permille.
    pub max_hourly_duty_permille: u32,
    /// Maximum single-frame dwell cap in ms (`0` = uncapped).
    pub max_dwell_ms: u32,
    /// Hardware RF front-end family serving this preset.
    pub hw_band: HwBand,
}

impl SosRendezvousPreset {
    /// Native `SubGhz433` DISTRESS rendezvous preset (`RFC-0004 §4.3`):
    /// `434.475 MHz / BW 125 kHz / SF10 / CR 4/5`, `10 mW` ERP / `<= 10%` duty.
    #[must_use]
    pub const fn for_433_native() -> Self {
        Self {
            frequency_hz: 434_475_000,
            bandwidth_khz: 125.0,
            spreading_factor: 10,
            coding_rate_denom: 5,
            preamble_syms: 16,
            sync_word_16: crate::wire::LORA_SYNC_WORD_SX126X,
            max_tx_power_dbm: 10,
            max_hourly_duty_permille: 100,
            max_dwell_ms: 0,
            hw_band: HwBand::SubGhz433,
        }
    }
}

/// Determine whether LoRa Low Data Rate Optimization must be enabled
/// (`T_sym >= 16.38 ms`, Semtech SX126x DS §6.1.1.4).
///
/// Shared between `lora_airtime_ms` and `kestrel-radio-sx126x` so driver modulation
/// and airtime accounting never diverge (`KA-41`).
#[must_use]
pub fn lora_should_enable_ldro(sf: u8, bw_khz: f32) -> bool {
    if !bw_khz.is_finite() || bw_khz <= 0.0 || !(5..=12).contains(&sf) {
        return false;
    }
    let sym_ms = f32::from(1u16 << u32::from(sf)) / bw_khz;
    sym_ms >= 16.38
}

/// Minimum explicit-header LoRa PHY header floor airtime in milliseconds: preamble +
/// `4.25` sync symbols + `8` explicit-header symbols (`RFC-0004 §3.2`).
///
/// Credited on `IRQ_HEADER_ERR` or out-of-range RX lengths where FIFO length cannot be trusted,
/// ensuring malformed-header floods cannot report `0%` channel occupancy while never over-counting.
#[must_use]
pub fn lora_header_floor_airtime_ms(sf: u8, bw_khz: f32, preamble_syms: u16) -> Option<u32> {
    if !(5..=12).contains(&sf) || !bw_khz.is_finite() || bw_khz <= 0.0 {
        return None;
    }
    let t_sym_ms = (1u32 << sf) as f32 / bw_khz;
    let total_syms = f32::from(preamble_syms) + 4.25 + 8.0;
    let ms = total_syms * t_sym_ms;
    Some((ms + 0.5) as u32)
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
    let de: i32 = i32::from(lora_should_enable_ldro(sf, bw_khz));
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

/// Minimum cooldown (ms) before a relay forwards a timed retry of the same `want_ack` DM digest (`KA-04`).
///
/// Kept flat at `1,500 ms` (`N2-1c` hop-scaling withdrawn so `r = 0` direct-link Attempt 2 retries
/// at `2,200 + 2*airtime + jitter` are never suppressed; `N2-1a` `fallback_best_hop_limit` +
/// `N2-1b` rollback carry anti-burn protection).
pub const RETRY_RELAY_COOLDOWN_MS: u64 = 1_500;
/// Hard cap on timed retry re-forwards per digest in `RelaySeenRing` (`KA-04`).
pub const MAX_RETRY_RELAYS: u8 = 2;

/// Classification of the `RelaySeenRing` allowance granted when admitting a relay frame (`N2-1`).
///
/// Carried on queued TX slots so cancelling or dropping a queued relay before it actually goes
/// on air can roll back unspent retry / fallback / hop-upgrade allowances via
/// [`RelaySeenRing::rollback_grant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayGrant {
    /// No relay allowance was granted (or non-relay frame).
    None,
    /// Initial admission of a new digest (or expired-TTL refresh).
    Initial,
    /// Single anti-eclipse hop-limit upgrade (`KA-37`).
    HopUpgrade {
        /// Prior `best_hop_limit` before this upgrade.
        prev_best_hop_limit: u8,
        /// `best_hop_limit` written by this upgrade (compare-and-restore guard).
        granted_best_hop_limit: u8,
        /// Prior `relayed` flag before this upgrade.
        prev_relayed: bool,
        /// Low 32 bits of `last_relay_ms` written when `!prev_relayed` (`0` otherwise).
        granted_ms_lo: u32,
        /// Prior `last_relay_ms` before this upgrade.
        prev_last_relay_ms: u64,
    },
    /// Ascending `TRANSIT_FALLBACK_FLOOD` allowance (`KA-04` / `KC-58` / `N2-1a`).
    Fallback {
        /// Prior `fallback_best_hop_limit` before this fallback grant.
        prev_fallback_best_hop_limit: u8,
        /// `fallback_best_hop_limit` written by this fallback grant (compare-and-restore guard).
        granted_fallback_best_hop_limit: u8,
        /// Prior `relayed` flag before this fallback grant.
        prev_relayed: bool,
        /// Low 32 bits of `last_relay_ms` written by this fallback grant.
        granted_ms_lo: u32,
        /// Prior `last_relay_ms` before this fallback grant.
        prev_last_relay_ms: u64,
    },
    /// Bounded timed retry allowance for `want_ack` `DM_DATA` (`KA-04`).
    Retry {
        /// Prior `relayed` flag before this retry grant.
        prev_relayed: bool,
        /// Low 32 bits of `last_relay_ms` written by this retry grant.
        granted_ms_lo: u32,
        /// Prior `last_relay_ms` before this retry grant.
        prev_last_relay_ms: u64,
    },
}

// Pin `RelayGrant` at exactly 16 B so the compare-and-restore fields reuse existing enum padding
// with `+0 B` RAM impact across `KestrelNode` and `BenchApp` TX queues.
const _: () = assert!(core::mem::size_of::<RelayGrant>() == 16);

#[derive(Clone, Copy)]
struct RelaySeenEntry {
    used: bool,
    digest: [u8; 12],
    best_hop_limit: u8,
    /// Highest `hop_limit` already relayed with `TRANSIT_FALLBACK_FLOOD` (`0` = none yet,
    /// `<= LORA_MAX_HOPS`). Replaces 1-bit `fallback_relayed` (`N2-1a`) so degraded `hop_limit=1`
    /// copies cannot burn higher-hop honest fallback, pre-race inflated Attempt 1 cannot block
    /// honest 1-hop fallback, and direct->1-hop fade works while bounding fallback to `<= 3`
    /// strictly ascending steps.
    fallback_best_hop_limit: u8,
    relayed: bool,
    hop_upgraded: bool,
    retry_relays: u8,
    /// Millisecond offset from `RelaySeenRing::base_ms` when this digest was last seen.
    last_delta_ms: u32,
    /// Millisecond offset from `RelaySeenRing::base_ms` when this digest was last relayed
    /// (valid when `relayed == true`; `0` otherwise).
    last_relay_delta_ms: u32,
}

// Reclaim 12 B per slot (1,536 B across CAP=128) on both 32-bit ARM and 64-bit host targets
// while preserving exact 64-bit monotonic timestamp semantics via `RelaySeenRing::base_ms`.
const _: () = assert!(
    core::mem::size_of::<RelaySeenEntry>() == 28 && core::mem::align_of::<RelaySeenEntry>() == 4
);

impl RelaySeenEntry {
    const fn empty() -> Self {
        Self {
            used: false,
            digest: [0u8; 12],
            best_hop_limit: 0,
            fallback_best_hop_limit: 0,
            relayed: false,
            hop_upgraded: false,
            retry_relays: 0,
            last_delta_ms: 0,
            last_relay_delta_ms: 0,
        }
    }
}

/// Rebase threshold (`2^30 ms` ≈ 12.4 days): rebasing well below `u32::MAX` keeps every live
/// entry's `base_ms + delta` bit-for-bit exact across arbitrary 64-bit timestamps and rollovers.
const RELAY_SEEN_REBASE_SPAN_MS: u64 = 1u64 << 30;

/// RFC-0004 §1.2 fixed-size full-frame body-hashed relay deduplication ring with
/// upgraded-hop anti-eclipse and bounded reliable-DM retry / fallback-flood support.
#[derive(Clone)]
pub struct RelaySeenRing<const CAP: usize> {
    entries: [RelaySeenEntry; CAP],
    len: usize,
    ttl_ms: u64,
    base_ms: u64,
}

/// Returns `true` when `hdr` is a unicast frame subject to the D1(a) `relay_id == dst` check and
/// self-learned cancel guard (`DmData`, `AckReceipt`, `DmHandshake`, `!is_broadcast`, non-zero
/// `dst_tag`). Broadcast frames (`GroupData`, `BeaconIdentity`) keep the unguarded cancel rule.
#[inline]
const fn is_unicast_cancel_frame(hdr: &FrameHeader) -> bool {
    !hdr.is_broadcast
        && !matches!(hdr.dst_tag, [0, 0, 0, 0])
        && matches!(
            hdr.frame_type,
            FrameType::DmData | FrameType::AckReceipt | FrameType::DmHandshake
        )
}

/// D1(a) self-learned last-hop relay evidence freshness window (`600 s`, inclusive).
pub const LAST_HOP_EVIDENCE_TTL_S: u32 = 600;
/// Default fixed capacity for [`LastHopEvidence`] (`64` entries = `768 B` RAM, approved A1 pick).
pub const DEFAULT_LAST_HOP_EVIDENCE_CAP: usize = 64;

#[derive(Clone, Copy)]
struct LastHopEntry {
    seen_s: u32,
    dst_tag: [u8; 4],
    relay_id: u16,
    used: bool,
}

const _: () = assert!(
    core::mem::size_of::<LastHopEntry>() == 12 && core::mem::align_of::<LastHopEntry>() == 4
);

impl LastHopEntry {
    const fn empty() -> Self {
        Self {
            seen_s: 0,
            dst_tag: [0u8; 4],
            relay_id: 0,
            used: false,
        }
    }
}

/// D1(a) volatile fixed-size last-hop relay evidence table (`arm B` self-learned cancel guard).
///
/// Records `(origin_tag, relay_id, seen_s)` pairs observed on strictly first-relayed LoRa RF
/// frames (`hop_limit + 1 == hop_start && hop_start > 0`). When full, evicts the entry with the
/// smallest `seen_s` (expired entries naturally first, then oldest fresh entry); eviction fails
/// safe because missing evidence causes the cancel guard to keep the queued relay.
#[derive(Clone)]
pub struct LastHopEvidence<const CAP: usize> {
    entries: [LastHopEntry; CAP],
}

const _: () =
    assert!(core::mem::size_of::<LastHopEvidence<DEFAULT_LAST_HOP_EVIDENCE_CAP>>() == 768);

impl<const CAP: usize> LastHopEvidence<CAP> {
    /// Create an empty volatile last-hop evidence table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [LastHopEntry::empty(); CAP],
        }
    }

    /// Clear all volatile last-hop evidence entries.
    pub fn clear(&mut self) {
        for slot in &mut self.entries {
            *slot = LastHopEntry::empty();
        }
    }

    /// Record or refresh an observed `(origin_tag, relay_id)` first-relay pair at `now_ms`.
    ///
    /// Rejects `CAP == 0`, all-zero `origin_tag`, `relay_id == 0`, `relay_id == our_handle`, and
    /// `relay_id == node_handle_from_tag(origin_tag)` (a destination never relays its own frame).
    pub fn record(
        &mut self,
        origin_tag: [u8; 4],
        relay_id: u16,
        our_handle: u16,
        now_ms: u64,
    ) -> bool {
        if CAP == 0
            || origin_tag == [0u8; 4]
            || relay_id == 0
            || relay_id == our_handle
            || relay_id == crate::wire::node_handle_from_tag(origin_tag)
        {
            return false;
        }
        let cur_sec = ms_to_s(now_ms);
        // 1. Refresh existing pair in place (no duplicates).
        for slot in &mut self.entries {
            if slot.used && slot.dst_tag == origin_tag && slot.relay_id == relay_id {
                slot.seen_s = cur_sec;
                return true;
            }
        }
        // 2. Claim first free slot, otherwise evict oldest `seen_s` (expired naturally first).
        let mut target_idx = 0usize;
        let mut oldest_s = u32::MAX;
        for (i, slot) in self.entries.iter().enumerate() {
            if !slot.used {
                target_idx = i;
                break;
            }
            if slot.seen_s < oldest_s {
                oldest_s = slot.seen_s;
                target_idx = i;
            }
        }
        if let Some(slot) = self.entries.get_mut(target_idx) {
            *slot = LastHopEntry {
                seen_s: cur_sec,
                dst_tag: origin_tag,
                relay_id,
                used: true,
            };
            return true;
        }
        false
    }

    /// Returns `true` iff `(dst_tag, relay_id)` has a fresh sighting within
    /// `LAST_HOP_EVIDENCE_TTL_S` (`<= 600 s`, inclusive) and `relay_id` does not name `dst_tag`.
    #[must_use]
    pub fn has_fresh(&self, dst_tag: [u8; 4], relay_id: u16, now_ms: u64) -> bool {
        if dst_tag == [0u8; 4]
            || relay_id == 0
            || relay_id == crate::wire::node_handle_from_tag(dst_tag)
        {
            return false;
        }
        let cur_sec = ms_to_s(now_ms);
        self.entries.iter().any(|slot| {
            slot.used
                && slot.dst_tag == dst_tag
                && slot.relay_id == relay_id
                && cur_sec.saturating_sub(slot.seen_s) <= LAST_HOP_EVIDENCE_TTL_S
        })
    }
}

impl<const CAP: usize> Default for LastHopEvidence<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> RelaySeenRing<CAP> {
    /// Create a new relay deduplication ring with the given expiry TTL.
    #[must_use]
    pub const fn new(ttl_ms: u64) -> Self {
        Self {
            entries: [RelaySeenEntry::empty(); CAP],
            len: 0,
            ttl_ms,
            base_ms: 0,
        }
    }

    #[inline]
    const fn entry_last_ms(&self, e: &RelaySeenEntry) -> u64 {
        self.base_ms.saturating_add(e.last_delta_ms as u64)
    }

    #[inline]
    const fn entry_last_relay_ms(&self, e: &RelaySeenEntry) -> u64 {
        if e.relayed {
            self.base_ms.saturating_add(e.last_relay_delta_ms as u64)
        } else {
            0
        }
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn encode_delta(&self, ts_ms: u64) -> u32 {
        ts_ms.saturating_sub(self.base_ms).min(u64::from(u32::MAX)) as u32
    }

    /// Rebase `self.base_ms` whenever the ring is empty, `now_ms` advances by `>= 2^30 ms`, or
    /// a synthetic clock steps below `self.base_ms`, so `base_ms + delta` stays exact for all
    /// monotonic `u64` timestamps without losing any unexpired entries.
    fn rebase_if_needed(&mut self, now_ms: u64) {
        if self.len == 0 {
            self.base_ms = now_ms;
            return;
        }
        if now_ms < self.base_ms {
            let shift = self.base_ms - now_ms;
            if shift < RELAY_SEEN_REBASE_SPAN_MS {
                let shift32 = shift as u32;
                for i in 0..self.len {
                    if let Some(e) = self.entries.get_mut(i) {
                        e.last_delta_ms = e.last_delta_ms.saturating_add(shift32);
                        if e.relayed {
                            e.last_relay_delta_ms = e.last_relay_delta_ms.saturating_add(shift32);
                        }
                    }
                }
                self.base_ms = now_ms;
            }
            return;
        }
        if now_ms.saturating_sub(self.base_ms) < RELAY_SEEN_REBASE_SPAN_MS {
            return;
        }
        let old_base = self.base_ms;
        let retain_span = self.ttl_ms.clamp(6_000, RELAY_SEEN_REBASE_SPAN_MS / 2);
        let new_base = now_ms.saturating_sub(retain_span);
        let mut write = 0usize;
        for read in 0..self.len {
            let Some(mut e) = self.entries.get(read).copied() else {
                break;
            };
            if !e.used {
                continue;
            }
            let abs_last = old_base.saturating_add(u64::from(e.last_delta_ms));
            if now_ms.saturating_sub(abs_last) >= self.ttl_ms {
                continue;
            }
            #[allow(clippy::cast_possible_truncation)]
            {
                e.last_delta_ms = abs_last.saturating_sub(new_base).min(u64::from(u32::MAX)) as u32;
                if e.relayed {
                    let abs_relay = old_base.saturating_add(u64::from(e.last_relay_delta_ms));
                    e.last_relay_delta_ms =
                        abs_relay.saturating_sub(new_base).min(u64::from(u32::MAX)) as u32;
                } else {
                    e.last_relay_delta_ms = 0;
                }
            }
            if let Some(dst) = self.entries.get_mut(write) {
                *dst = e;
            }
            write += 1;
        }
        for i in write..self.len {
            if let Some(dst) = self.entries.get_mut(i) {
                *dst = RelaySeenEntry::empty();
            }
        }
        self.len = write;
        self.base_ms = if write == 0 { now_ms } else { new_base };
    }

    /// Set the replay/dedup TTL window in milliseconds (allows all-zero `const` construction
    /// without emitting a multi-KiB `.rodata` template in embedded flash).
    pub fn set_ttl_ms(&mut self, ttl_ms: u64) {
        self.ttl_ms = ttl_ms;
    }

    /// Compute the 12-byte full immutable frame digest (`BLAKE2s-256(frame[6..])[..12]`, `KA-37`).
    #[must_use]
    pub fn frame_digest(frame: &[u8]) -> Option<[u8; 12]> {
        if frame.len() < HEADER_LEN {
            return None;
        }
        let imm_and_body = frame.get(6..)?;
        let full = blake2s_256_parts(&[imm_and_body]);
        let mut out = [0u8; 12];
        out.copy_from_slice(full.get(..12)?);
        Some(out)
    }

    /// Read-only check returning `true` when `frame` is already suppressed by the ring
    /// (allowing relays to skip `OpaqueRelayLimiter` for duplicates while checking the limiter
    /// before inserting new entries, `KA-37`).
    #[must_use]
    pub fn would_suppress(&self, frame: &[u8], now_ms: u64) -> bool {
        let Ok(hdr) = FrameHeader::decode(frame, LORA_MAX_FRAME_LEN) else {
            return true;
        };
        if hdr.frame_type == FrameType::LinkControl || hdr.hop_limit == 0 {
            return true;
        }
        let Some(digest) = Self::frame_digest(frame) else {
            return true;
        };
        let is_fallback = (hdr.transit_flags & TRANSIT_FALLBACK_FLOOD) != 0;
        for i in 0..self.len {
            if let Some(e) = self.entries.get(i) {
                if e.used && e.digest == digest {
                    let e_last_ms = self.entry_last_ms(e);
                    let e_last_relay_ms = self.entry_last_relay_ms(e);
                    if now_ms.saturating_sub(e_last_ms) >= self.ttl_ms {
                        return false;
                    }
                    if !e.hop_upgraded
                        && hdr.hop_limit > e.best_hop_limit
                        && hdr.hop_limit <= hdr.hop_start
                    {
                        return false;
                    }
                    if is_fallback
                        && hdr.hop_limit > e.fallback_best_hop_limit
                        && hdr.hop_limit <= hdr.hop_start
                        && hdr.hop_limit <= LORA_MAX_HOPS
                        && (!e.relayed
                            || now_ms.saturating_sub(e_last_relay_ms) >= RETRY_RELAY_COOLDOWN_MS)
                    {
                        return false;
                    }
                    let retry_cooldown = if hdr.hop_limit >= e.best_hop_limit {
                        RETRY_RELAY_COOLDOWN_MS
                    } else {
                        // Longer-path timed retry: require >= 6 s separation so immediate
                        // downstream rebroadcast echoes (< 4 s) stay suppressed (`KC-07`), while
                        // genuine longer-path retries still forward (`KA-04`, `KC-58`).
                        6_000
                    };
                    if hdr.frame_type == FrameType::DmData
                        && hdr.want_ack
                        && e.retry_relays < MAX_RETRY_RELAYS
                        && now_ms.saturating_sub(e_last_relay_ms) >= retry_cooldown
                    {
                        return false;
                    }
                    return true;
                }
            }
        }
        false
    }

    /// Evaluate whether `frame` should be relayed (new frame, anti-eclipse hop upgrade,
    /// single `TRANSIT_FALLBACK_FLOOD` transition, or bounded timed `want_ack` DM retry).
    pub fn evaluate_relay(&mut self, frame: &[u8], now_ms: u64) -> bool {
        self.evaluate_relay_with_grant(frame, now_ms) != RelayGrant::None
    }

    /// Like [`Self::evaluate_relay`], returning the exact [`RelayGrant`] admitted so callers
    /// that queue relays behind CSMA backoff can call [`Self::rollback_grant`] if the queued
    /// relay is cancelled or dropped before transmitting (`N2-1`).
    #[allow(clippy::too_many_lines)]
    pub fn evaluate_relay_with_grant(&mut self, frame: &[u8], now_ms: u64) -> RelayGrant {
        let Ok(hdr) = FrameHeader::decode(frame, LORA_MAX_FRAME_LEN) else {
            return RelayGrant::None;
        };
        if hdr.frame_type == FrameType::LinkControl {
            return RelayGrant::None;
        }
        let Some(digest) = Self::frame_digest(frame) else {
            return RelayGrant::None;
        };
        let is_fallback = (hdr.transit_flags & TRANSIT_FALLBACK_FLOOD) != 0;

        self.rebase_if_needed(now_ms);
        let now_delta = self.encode_delta(now_ms);
        let base_ms = self.base_ms;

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
                let e_last_ms = base_ms.saturating_add(u64::from(e.last_delta_ms));
                let e_last_relay_ms = if e.relayed {
                    base_ms.saturating_add(u64::from(e.last_relay_delta_ms))
                } else {
                    0
                };
                if now_ms.saturating_sub(e_last_ms) >= self.ttl_ms {
                    let can_relay = hdr.hop_limit > 0;
                    e.best_hop_limit = hdr.hop_limit;
                    e.fallback_best_hop_limit = if can_relay && is_fallback {
                        hdr.hop_limit.min(LORA_MAX_HOPS)
                    } else {
                        0
                    };
                    e.relayed = can_relay;
                    e.hop_upgraded = false;
                    e.retry_relays = 0;
                    e.last_delta_ms = now_delta;
                    if can_relay {
                        e.last_relay_delta_ms = now_delta;
                        return RelayGrant::Initial;
                    }
                    e.last_relay_delta_ms = 0;
                    return RelayGrant::None;
                }
                // Anti-eclipse hop upgrade (KA-37, bounded to once per digest so an attacker
                // cannot repeatedly trigger relays, burn fallback allowance, or reset
                // `last_relay_ms` to starve honest attempt 2 / attempt 3 retries — KC-58).
                if !e.hop_upgraded
                    && hdr.hop_limit > e.best_hop_limit
                    && hdr.hop_limit <= hdr.hop_start
                    && hdr.hop_limit > 0
                {
                    let prev_best_hop_limit = e.best_hop_limit;
                    let prev_relayed = e.relayed;
                    let prev_last_relay_ms = e_last_relay_ms;
                    e.best_hop_limit = hdr.hop_limit;
                    e.hop_upgraded = true;
                    e.relayed = true;
                    e.last_delta_ms = now_delta;
                    if !prev_relayed {
                        e.last_relay_delta_ms = now_delta;
                    }
                    #[allow(clippy::cast_possible_truncation)]
                    let granted_ms_lo = if prev_relayed { 0 } else { now_ms as u32 };
                    return RelayGrant::HopUpgrade {
                        prev_best_hop_limit,
                        granted_best_hop_limit: hdr.hop_limit,
                        prev_relayed,
                        granted_ms_lo,
                        prev_last_relay_ms,
                    };
                }
                // KA-04 / KC-58 / N2-1a: admit `TRANSIT_FALLBACK_FLOOD` strictly on ascending
                // `hop_limit > e.fallback_best_hop_limit` (capped at `<= LORA_MAX_HOPS`, flat
                // `1,500 ms` cooldown). Degraded `hop_limit = 1` replays cannot burn higher-hop
                // (`2`/`3`) honest fallbacks, pre-race inflated `hop_limit = 3` on Attempt 1 cannot
                // block honest 1-hop fallback (`hop_limit = 2`), and direct->1-hop fade works while
                // fallback remains strictly bounded (`<= 3` ascending steps).
                if is_fallback
                    && hdr.hop_limit > 0
                    && hdr.hop_limit > e.fallback_best_hop_limit
                    && hdr.hop_limit <= hdr.hop_start
                    && hdr.hop_limit <= LORA_MAX_HOPS
                    && (!e.relayed
                        || now_ms.saturating_sub(e_last_relay_ms) >= RETRY_RELAY_COOLDOWN_MS)
                {
                    let prev_fallback_best_hop_limit = e.fallback_best_hop_limit;
                    let prev_relayed = e.relayed;
                    let prev_last_relay_ms = e_last_relay_ms;
                    e.fallback_best_hop_limit = hdr.hop_limit;
                    e.relayed = true;
                    e.last_delta_ms = now_delta;
                    e.last_relay_delta_ms = now_delta;
                    #[allow(clippy::cast_possible_truncation)]
                    let granted_ms_lo = now_ms as u32;
                    return RelayGrant::Fallback {
                        prev_fallback_best_hop_limit,
                        granted_fallback_best_hop_limit: hdr.hop_limit,
                        prev_relayed,
                        granted_ms_lo,
                        prev_last_relay_ms,
                    };
                }
                // KA-04 / KC-07 / KC-58 / N2-1: permit bounded timed retries for reliable
                // `want_ack` DM_DATA frames. Immediate downstream rebroadcast echoes (< 6 s with
                // lower `hop_limit`) stay suppressed (`KC-07`), while honest longer-path retries
                // arriving >= 6 s later still forward (`KA-04`).
                let retry_cooldown = if hdr.hop_limit >= e.best_hop_limit {
                    RETRY_RELAY_COOLDOWN_MS
                } else {
                    6_000
                };
                if hdr.frame_type == FrameType::DmData
                    && hdr.want_ack
                    && hdr.hop_limit > 0
                    && e.retry_relays < MAX_RETRY_RELAYS
                    && now_ms.saturating_sub(e_last_relay_ms) >= retry_cooldown
                {
                    let prev_relayed = e.relayed;
                    let prev_last_relay_ms = e_last_relay_ms;
                    e.retry_relays = e.retry_relays.saturating_add(1);
                    e.relayed = true;
                    e.last_delta_ms = now_delta;
                    e.last_relay_delta_ms = now_delta;
                    #[allow(clippy::cast_possible_truncation)]
                    let granted_ms_lo = now_ms as u32;
                    return RelayGrant::Retry {
                        prev_relayed,
                        granted_ms_lo,
                        prev_last_relay_ms,
                    };
                }
                e.last_delta_ms = now_delta;
                return RelayGrant::None;
            }
        }

        let can_relay = hdr.hop_limit > 0;
        if CAP == 0 {
            return if can_relay {
                RelayGrant::Initial
            } else {
                RelayGrant::None
            };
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
                fallback_best_hop_limit: if can_relay && is_fallback {
                    hdr.hop_limit.min(LORA_MAX_HOPS)
                } else {
                    0
                },
                relayed: can_relay,
                hop_upgraded: false,
                retry_relays: 0,
                last_delta_ms: now_delta,
                last_relay_delta_ms: if can_relay { now_delta } else { 0 },
            };
            self.len += 1;
        }
        if can_relay {
            RelayGrant::Initial
        } else {
            RelayGrant::None
        }
    }

    /// Roll back a `Fallback`, `Retry`, or `HopUpgrade` allowance when a queued relay is
    /// cancelled or dropped before reaching the air (`N2-1`). `Initial` admissions stay
    /// recorded so immediate duplicate echoes cannot re-flood Attempt 1.
    ///
    /// Uses compare-and-restore against the granted hop-limit and low-32-bit grant timestamp so
    /// out-of-order rollbacks never clobber a newer live grant's `relayed`, `last_relay_ms`,
    /// `best_hop_limit`, or `fallback_best_hop_limit`. Returns `true` iff at least one field was
    /// restored.
    #[allow(clippy::too_many_lines)]
    pub fn rollback_grant(&mut self, frame: &[u8], grant: RelayGrant) -> bool {
        if matches!(grant, RelayGrant::None | RelayGrant::Initial) {
            return false;
        }
        let Some(digest) = Self::frame_digest(frame) else {
            return false;
        };
        let base_ms = self.base_ms;
        for i in 0..self.len {
            if let Some(e) = self.entries.get_mut(i) {
                if e.used && e.digest == digest {
                    let cur_last_relay_ms = if e.relayed {
                        base_ms.saturating_add(u64::from(e.last_relay_delta_ms))
                    } else {
                        0
                    };
                    #[allow(clippy::cast_possible_truncation)]
                    let cur_ms_lo = cur_last_relay_ms as u32;
                    let mut restored = false;
                    match grant {
                        RelayGrant::None | RelayGrant::Initial => return false,
                        RelayGrant::HopUpgrade {
                            prev_best_hop_limit,
                            granted_best_hop_limit,
                            prev_relayed,
                            granted_ms_lo,
                            prev_last_relay_ms,
                        } => {
                            if e.hop_upgraded && e.best_hop_limit == granted_best_hop_limit {
                                e.hop_upgraded = false;
                                e.best_hop_limit = prev_best_hop_limit;
                                restored = true;
                            }
                            if !prev_relayed
                                && (e.relayed != prev_relayed
                                    || cur_last_relay_ms != prev_last_relay_ms)
                                && cur_last_relay_ms >= prev_last_relay_ms
                                && cur_ms_lo == granted_ms_lo
                            {
                                e.relayed = false;
                                e.last_relay_delta_ms = 0;
                                restored = true;
                            }
                            return restored;
                        }
                        RelayGrant::Fallback {
                            prev_fallback_best_hop_limit,
                            granted_fallback_best_hop_limit,
                            prev_relayed,
                            granted_ms_lo,
                            prev_last_relay_ms,
                        } => {
                            if e.fallback_best_hop_limit == granted_fallback_best_hop_limit {
                                e.fallback_best_hop_limit = prev_fallback_best_hop_limit;
                                restored = true;
                            }
                            if (e.relayed != prev_relayed
                                || cur_last_relay_ms != prev_last_relay_ms)
                                && cur_last_relay_ms >= prev_last_relay_ms
                                && cur_ms_lo == granted_ms_lo
                            {
                                e.relayed = prev_relayed;
                                #[allow(clippy::cast_possible_truncation)]
                                {
                                    e.last_relay_delta_ms = if prev_relayed {
                                        prev_last_relay_ms
                                            .saturating_sub(base_ms)
                                            .min(u64::from(u32::MAX))
                                            as u32
                                    } else {
                                        0
                                    };
                                }
                                restored = true;
                            }
                            return restored;
                        }
                        RelayGrant::Retry {
                            prev_relayed,
                            granted_ms_lo,
                            prev_last_relay_ms,
                        } => {
                            if e.retry_relays > 0 {
                                e.retry_relays -= 1;
                                restored = true;
                            }
                            if (e.relayed != prev_relayed
                                || cur_last_relay_ms != prev_last_relay_ms)
                                && cur_last_relay_ms >= prev_last_relay_ms
                                && cur_ms_lo == granted_ms_lo
                            {
                                e.relayed = prev_relayed;
                                #[allow(clippy::cast_possible_truncation)]
                                {
                                    e.last_relay_delta_ms = if prev_relayed {
                                        prev_last_relay_ms
                                            .saturating_sub(base_ms)
                                            .min(u64::from(u32::MAX))
                                            as u32
                                    } else {
                                        0
                                    };
                                }
                                restored = true;
                            }
                            return restored;
                        }
                    }
                }
            }
        }
        false
    }

    /// RFC-0004 §3.1 Duplicate Relay Cancellation check.
    ///
    /// A `Client` cancels a queued relay only if an overheard frame carries the exact same
    /// 12-byte body-hashed digest, `overheard.hop_limit <= queued.hop_limit`, and a distinct
    /// non-zero `relay_id`. `RouterBackbone` never cancels on client duplicates.
    #[must_use]
    pub fn should_cancel_queued_relay(
        queued_frame: &[u8],
        overheard_frame: &[u8],
        our_role: NodeRole,
    ) -> bool {
        if our_role != NodeRole::Client {
            return false;
        }
        let (Ok(q_hdr), Ok(o_hdr)) = (
            FrameHeader::decode(queued_frame, LORA_MAX_FRAME_LEN),
            FrameHeader::decode(overheard_frame, LORA_MAX_FRAME_LEN),
        ) else {
            return false;
        };
        if o_hdr.relay_id == 0 || o_hdr.relay_id == q_hdr.relay_id {
            return false;
        }
        // KC-07: An overheard frame with `hop_limit == 0` cannot propagate downstream and must
        // never cancel a queued relay that still has `hop_limit > 0` to propagate.
        if o_hdr.hop_limit == 0 && q_hdr.hop_limit > 0 {
            return false;
        }
        if o_hdr.hop_limit > q_hdr.hop_limit {
            return false;
        }
        // N2-2: An overheard copy directed to a different (or dead) handle without
        // `TRANSIT_FALLBACK_FLOOD` will be dropped by non-matching listeners and must never
        // cancel a queued managed flood (`q_hdr.next_hop == 0`) or a different directed relay.
        if o_hdr.next_hop != 0
            && (o_hdr.transit_flags & TRANSIT_FALLBACK_FLOOD) == 0
            && o_hdr.next_hop != q_hdr.next_hop
        {
            return false;
        }
        // D1(a) unconditional `relay_id == dst` fix: a destination never relays a unicast frame
        // addressed to itself; refuse any cancel copy whose `relay_id` names `q_hdr.dst_tag`.
        if is_unicast_cancel_frame(&q_hdr)
            && o_hdr.relay_id == crate::wire::node_handle_from_tag(q_hdr.dst_tag)
        {
            return false;
        }
        matches!(
            (Self::frame_digest(queued_frame), Self::frame_digest(overheard_frame)),
            (Some(a), Some(b)) if a == b
        )
    }

    /// D1(a) `arm B` self-learned cancel guard, strictly AND-ed with
    /// [`Self::should_cancel_queued_relay`] (`existing_rule && guard`).
    ///
    /// When this `Client` directly hears `q_hdr.dst_tag` over 1-hop LoRa RF (any role including
    /// `Leaf`, probationary or established, age `< 1,800 s`), a unicast queued relay is cancelled
    /// ONLY if `evidence` holds a fresh (`<= 600 s`) first-relay sighting for
    /// `(q_hdr.dst_tag, o_hdr.relay_id)`. Missing, expired, or evicted evidence fails safe by
    /// keeping the queued relay; poisoned evidence degrades at worst to `G0 + relay_id == dst`.
    #[must_use]
    pub fn should_cancel_queued_relay_guarded<const NBR_CAP: usize, const EV_CAP: usize>(
        queued_frame: &[u8],
        overheard_frame: &[u8],
        our_role: NodeRole,
        neighbors: &NeighborTable<NBR_CAP>,
        evidence: &LastHopEvidence<EV_CAP>,
        now_ms: u64,
    ) -> bool {
        if !Self::should_cancel_queued_relay(queued_frame, overheard_frame, our_role) {
            return false;
        }
        let (Ok(q_hdr), Ok(o_hdr)) = (
            FrameHeader::decode(queued_frame, LORA_MAX_FRAME_LEN),
            FrameHeader::decode(overheard_frame, LORA_MAX_FRAME_LEN),
        ) else {
            return false;
        };
        if !is_unicast_cancel_frame(&q_hdr) {
            return true;
        }
        if !neighbors.hears_dst_tag(q_hdr.dst_tag, now_ms) {
            return true;
        }
        evidence.has_fresh(q_hdr.dst_tag, o_hdr.relay_id, now_ms)
    }
}

/// RFC-0004 §2.3 learned route expiry TTL (30 minutes).
pub const ROUTE_TTL_MS: u64 = 30 * 60 * 1000;
/// RFC-0004 §2.3 maximum consecutive directed failures before clearing route & flooding.
pub const ROUTE_MAX_FAILURES: u8 = 2;

#[derive(Clone, Copy)]
struct NextHopEntry {
    used: bool,
    /// `true` for reverse routes learned from verified `DM_DATA` (usable only by forward
    /// `want_ack` DMs which self-evict after 2 failures; never by best-effort DMs or
    /// third-party `lookup_by_tag` forwarding until an `ACK_RECEIPT` or `LINK_CONTROL` confirms).
    dm_only: bool,
    dest_id: [u8; 8],
    next_hop: u16,
    learned_ms: u64,
    failures: u8,
}

impl NextHopEntry {
    const fn empty() -> Self {
        Self {
            used: false,
            dm_only: false,
            dest_id: [0u8; 8],
            next_hop: 0,
            learned_ms: 0,
            failures: 0,
        }
    }
}

/// RFC-0004 §2.3 authenticated `NextHopTable` learned strictly from verified `ACK_RECEIPT`s,
/// authenticated 1-hop `LINK_CONTROL` probes, or (`dm_only`) verified multi-hop `DM_DATA` frames
/// — never from unverified headers or broadcasts.
#[derive(Clone)]
pub struct NextHopTable<const CAP: usize> {
    entries: [NextHopEntry; CAP],
    ttl_ms: u64,
}

impl<const CAP: usize> NextHopTable<CAP> {
    /// Create an empty `NextHopTable` with `ttl_ms` route expiry (default [`ROUTE_TTL_MS`]).
    #[must_use]
    pub const fn new(ttl_ms: u64) -> Self {
        Self {
            entries: [NextHopEntry::empty(); CAP],
            ttl_ms,
        }
    }

    /// Set the route expiry TTL in milliseconds (allows all-zero `const` initialization).
    pub fn set_ttl_ms(&mut self, ttl_ms: u64) {
        self.ttl_ms = ttl_ms;
    }

    /// Learn or refresh a confirmed authenticated next-hop 16-bit relay handle for `dest_id`
    /// (from verified `ACK_RECEIPT` or 1-hop `LINK_CONTROL`). Ignores `relay_handle == 0`.
    pub fn learn(&mut self, dest_id: [u8; 8], relay_handle: u16, now_ms: u64) {
        self.learn_inner(dest_id, relay_handle, now_ms, false);
    }

    /// Learn a `want_ack`-only reverse next-hop handle from a verified inbound `DM_DATA`.
    /// Usable only by forward reliable (`want_ack = true`) DMs (which self-evict after 2 failures);
    /// skipped by best-effort (`want_ack = false`) DMs and `lookup_by_tag`.
    pub fn learn_want_ack_only(&mut self, dest_id: [u8; 8], relay_handle: u16, now_ms: u64) {
        self.learn_inner(dest_id, relay_handle, now_ms, true);
    }

    fn learn_inner(&mut self, dest_id: [u8; 8], relay_handle: u16, now_ms: u64, dm_only: bool) {
        if relay_handle == 0 || CAP == 0 {
            return;
        }
        for slot in &mut self.entries {
            if slot.used && slot.dest_id == dest_id {
                slot.dm_only = dm_only;
                slot.next_hop = relay_handle;
                slot.learned_ms = now_ms;
                slot.failures = 0;
                return;
            }
        }
        for slot in &mut self.entries {
            if !slot.used {
                *slot = NextHopEntry {
                    used: true,
                    dm_only,
                    dest_id,
                    next_hop: relay_handle,
                    learned_ms: now_ms,
                    failures: 0,
                };
                return;
            }
        }
        // Evict oldest entry (LRU by learned_ms)
        let mut oldest_idx = 0usize;
        let mut oldest_ms = u64::MAX;
        for (i, slot) in self.entries.iter().enumerate() {
            if slot.learned_ms < oldest_ms {
                oldest_ms = slot.learned_ms;
                oldest_idx = i;
            }
        }
        if let Some(slot) = self.entries.get_mut(oldest_idx) {
            *slot = NextHopEntry {
                used: true,
                dm_only,
                dest_id,
                next_hop: relay_handle,
                learned_ms: now_ms,
                failures: 0,
            };
        }
    }

    /// Look up a fresh, healthy next-hop handle for `dest_id` (includes `dm_only` reverse routes
    /// for forward reliable `want_ack` DMs).
    #[must_use]
    pub fn lookup(&self, dest_id: [u8; 8], now_ms: u64) -> Option<u16> {
        for slot in &self.entries {
            if slot.used && slot.dest_id == dest_id {
                if slot.failures >= ROUTE_MAX_FAILURES {
                    return None;
                }
                if now_ms.saturating_sub(slot.learned_ms) >= self.ttl_ms {
                    return None;
                }
                return Some(slot.next_hop);
            }
        }
        None
    }

    /// Look up a fresh, confirmed (`!dm_only`, learned via `ACK_RECEIPT` or `LINK_CONTROL`)
    /// next-hop handle for best-effort (`want_ack = false`) DMs to `dest_id`.
    #[must_use]
    pub fn lookup_confirmed(&self, dest_id: [u8; 8], now_ms: u64) -> Option<u16> {
        for slot in &self.entries {
            if slot.used && !slot.dm_only && slot.dest_id == dest_id {
                if slot.failures >= ROUTE_MAX_FAILURES {
                    return None;
                }
                if now_ms.saturating_sub(slot.learned_ms) >= self.ttl_ms {
                    return None;
                }
                return Some(slot.next_hop);
            }
        }
        None
    }

    /// Reset consecutive failure count and refresh TTL for `dest_id` after a verified ACK (`KC-04`).
    pub fn record_success(&mut self, dest_id: [u8; 8], now_ms: u64) {
        for slot in &mut self.entries {
            if slot.used && slot.dest_id == dest_id {
                slot.failures = 0;
                slot.learned_ms = now_ms;
                return;
            }
        }
    }

    /// Record a directed delivery failure for `dest_id`.
    /// Returns `true` when `failures` reaches [`ROUTE_MAX_FAILURES`] and the route is cleared
    /// (signaling the caller to emit retry #3 as a managed flood with `TRANSIT_FALLBACK_FLOOD`).
    pub fn record_failure(&mut self, dest_id: [u8; 8]) -> bool {
        for slot in &mut self.entries {
            if slot.used && slot.dest_id == dest_id {
                slot.failures = slot.failures.saturating_add(1);
                if slot.failures >= ROUTE_MAX_FAILURES {
                    *slot = NextHopEntry::empty();
                    return true;
                }
                return false;
            }
        }
        false
    }

    /// Clear any cached route for `dest_id`.
    pub fn clear(&mut self, dest_id: [u8; 8]) {
        for slot in &mut self.entries {
            if slot.used && slot.dest_id == dest_id {
                *slot = NextHopEntry::empty();
                return;
            }
        }
    }

    /// Look up a fresh, confirmed (`!dm_only`), healthy next-hop handle by 32-bit `dst_tag` (`KA-05`).
    /// Returns `Some(next_hop)` only when a unique fresh confirmed entry matches `dst_tag`.
    #[must_use]
    pub fn lookup_by_tag(&self, dst_tag: [u8; 4], now_ms: u64) -> Option<u16> {
        let mut found: Option<u16> = None;
        for slot in &self.entries {
            if slot.used
                && !slot.dm_only
                && slot.failures < ROUTE_MAX_FAILURES
                && now_ms.saturating_sub(slot.learned_ms) < self.ttl_ms
                && slot.dest_id[0..4] == dst_tag
            {
                if found.is_some() {
                    return None; // ambiguous 32-bit prefix -> fall back to flood
                }
                found = Some(slot.next_hop);
            }
        }
        found
    }

    /// Count currently valid, unexpired learned routes.
    #[must_use]
    pub fn active_count(&self, now_ms: u64) -> usize {
        self.entries
            .iter()
            .filter(|s| {
                s.used
                    && s.failures < ROUTE_MAX_FAILURES
                    && now_ms.saturating_sub(s.learned_ms) < self.ttl_ms
            })
            .count()
    }
}

/// Ruled 1-hop verified neighbor table capacity (`Draft 3.1 S1`, separate from `MAX_PEERS`).
pub const MAX_NEIGHBORS: usize = 128;
/// Ruled tenure-evicted watermark tombstone store capacity (`Draft 3.1 A3`).
pub const MAX_WATERMARK_TOMBSTONES: usize = 128;
/// Retention and eviction freshness window (`45 min`, `Draft 3.2 E3`).
pub const NEIGHBOR_FRESH_MS: u64 = 45 * 60 * 1_000;
/// Counting (`N`) and route-learning (`KA-36`) freshness window (`30 min`, `Draft 3.2 E3`).
pub const NEIGHBOR_ROUTE_TTL_MS: u64 = 30 * 60 * 1_000;
const _: () = assert!(NEIGHBOR_ROUTE_TTL_MS == ROUTE_TTL_MS);
/// Minimum receiver-clock gap (`570 s` = `600 s - 30 s` margin) between first and graduating
/// hop-0 LoRa sightings (`Draft 3.1 E1`).
pub const NEIGHBOR_GRADUATION_MIN_GAP_S: u32 = 570;
/// Reservoir sampling period length (`600 s` = `10 min`, `Draft 3.1 E2`).
pub const NEIGHBOR_RESERVOIR_PERIOD_S: u32 = 600;
/// Post-boot warm-up window (`45 min`, covering `2 * 1,320 s` cadence + margin) during which
/// `lora_neighbor_count` reports `None` (unknown) rather than a falsely sparse count (`TEF-03`).
pub const NEIGHBOR_WARMUP_MS: u64 = 45 * 60 * 1_000;

/// Three-valued neighbor forwarding role (`Draft 3.1 E4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NeighborRole {
    /// Learned only from beacons (no role carried on wire); eligible for KA-36 once established.
    Unknown = 0,
    /// Explicitly advertised as `Leaf` via verified `LINK_CONTROL` probe; never a KA-36 relay.
    Leaf = 1,
    /// Explicitly advertised as relay-capable via verified `LINK_CONTROL` probe.
    Relay = 2,
}

impl NeighborRole {
    #[inline]
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            1 => Self::Leaf,
            2 => Self::Relay,
            _ => Self::Unknown,
        }
    }
}

/// Outcome of neighbor-table processing on an inbound frame (`Draft 3.1 A4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NeighborOutcome {
    /// Frame was not a hop-0 neighbor-table candidate.
    #[default]
    None,
    /// New hop-0 LoRa neighbor admitted in probationary tier (`E1`).
    AdmittedProbationary,
    /// Existing hop-0 LoRa neighbor refreshed (remained in current tier).
    Refreshed,
    /// Existing probationary neighbor graduated to established tier (`E1`).
    Graduated,
    /// Existing neighbor's BLE-first watermark confirmed on LoRa once (`A2`).
    ConfirmedLora,
    /// Rejected because `(epoch, seq)` was not strictly newer than stored watermark (`A2`).
    StaleWatermark,
    /// Rejected because `(epoch, seq)` was at or below a departed-neighbor tombstone (`A3`).
    RejectedTombstone,
    /// Refused because table was full of established / better-ranked entries (`E2`).
    RefusedFull,
    /// Ignored for neighbor-table updates because it arrived over a non-LoRa transport (`A1`).
    IgnoredNonLora,
}

/// Counter deltas produced by a `NeighborTable` admission attempt (`Draft 3.1 O1`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NeighborEvictStats {
    /// Newcomer refused because table was full / lost reservoir comparison.
    pub refusals: u32,
    /// Existing entry evicted (expired, probationary, or protected displacement).
    pub evictions: u32,
    /// Probationary entry evicted by keyed reservoir replacement.
    pub probationary_churn: u32,
}

/// Single-use capability token returned by [`NeighborTable::take_awaiting_lora_confirm`].
///
/// Proves that the one-shot `awaiting_lora_confirm` flag was already atomically consumed for a
/// specific `(node_id, epoch, seq, entry_first_seen_s)` entry generation (`ADM-3`, `R4-d`, `R4-g`);
/// the caller is responsible for verifying the Ed25519 signature before passing this token to
/// [`NeighborTable::apply_lora_confirm`].
#[must_use = "consume LoraConfirmToken via NeighborTable::apply_lora_confirm after signature verification"]
#[derive(Debug, PartialEq, Eq)]
pub struct LoraConfirmToken {
    node_id: [u8; 8],
    epoch: u16,
    seq: u32,
    entry_first_seen_s: u32,
}

const NBR_FLAG_USED: u8 = 1 << 0;
const NBR_FLAG_ESTABLISHED: u8 = 1 << 1;
// Bit 2 reserved (protection is always evaluated via live KeyStore/session/group predicates, TEF-01).
const NBR_ROLE_SHIFT: u8 = 3;
const NBR_ROLE_MASK: u8 = 0x03 << NBR_ROLE_SHIFT;
const NBR_FLAG_AWAITING_LORA_CONFIRM: u8 = 1 << 5;

#[inline]
fn ms_to_s(now_ms: u64) -> u32 {
    u32::try_from(now_ms / 1_000).unwrap_or(u32::MAX)
}

#[derive(Clone, Copy)]
struct NeighborEntry {
    node_id: [u8; 8],
    /// Monotonic-second anchor of the last **counted** hop-0 LoRa sighting (`R2` / `A3`):
    /// initialized at admission (defining the step-2 reservoir period `first_seen_s / 600` for
    /// probationary entries) and advanced only when a counted sighting (`>= 570 s` gap, or the
    /// first beacon after a probe-only admission) increments `hop0_count`. Uncounted refreshes
    /// leave this field unchanged so probationary reservoir rank never re-rolls across periods.
    first_seen_s: u32,
    last_lora_s: u32,
    last_seq: u32,
    last_epoch: u16,
    flags: u8,
    hop0_count: u8,
}

// Draft 3.1 S2: exact 24 B, align 4 layout on every target.
const _: () = assert!(
    core::mem::size_of::<NeighborEntry>() == 24 && core::mem::align_of::<NeighborEntry>() == 4
);

impl NeighborEntry {
    const fn empty() -> Self {
        Self {
            node_id: [0u8; 8],
            first_seen_s: 0,
            last_lora_s: 0,
            last_seq: 0,
            last_epoch: 0,
            flags: 0,
            hop0_count: 0,
        }
    }

    #[inline]
    const fn is_used(&self) -> bool {
        (self.flags & NBR_FLAG_USED) != 0
    }

    #[inline]
    const fn is_established(&self) -> bool {
        (self.flags & NBR_FLAG_ESTABLISHED) != 0
    }

    #[inline]
    const fn is_awaiting_lora_confirm(&self) -> bool {
        (self.flags & NBR_FLAG_AWAITING_LORA_CONFIRM) != 0
    }

    #[inline]
    const fn role(&self) -> NeighborRole {
        NeighborRole::from_bits((self.flags & NBR_ROLE_MASK) >> NBR_ROLE_SHIFT)
    }

    #[inline]
    fn set_role(&mut self, role: NeighborRole) {
        self.flags = (self.flags & !NBR_ROLE_MASK) | (((role as u8) & 0x03) << NBR_ROLE_SHIFT);
    }

    #[inline]
    fn set_established(&mut self, established: bool) {
        if established {
            self.flags |= NBR_FLAG_ESTABLISHED;
        } else {
            self.flags &= !NBR_FLAG_ESTABLISHED;
        }
    }

    #[inline]
    fn set_awaiting_lora_confirm(&mut self, awaiting: bool) {
        if awaiting {
            self.flags |= NBR_FLAG_AWAITING_LORA_CONFIRM;
        } else {
            self.flags &= !NBR_FLAG_AWAITING_LORA_CONFIRM;
        }
    }

    /// Presence-based tenure in minutes (`hop0_count * 10 min`, saturating, `A3-1`).
    /// Measures verified beacon presence rather than silent elapsed time.
    #[inline]
    const fn tenure_min(&self) -> u16 {
        (self.hop0_count as u16).saturating_mul(10)
    }
}

/// 16 B tenure-ranked watermark tombstone for a departed established neighbor (`Draft 3.1 A3`).
///
/// `last_epoch == 0` marks an empty slot (wire header invariants forbid `epoch == 0`).
#[derive(Clone, Copy)]
struct WatermarkTombstone {
    node_id: [u8; 8],
    last_seq: u32,
    last_epoch: u16,
    tenure_min: u16,
}

const _: () = assert!(
    core::mem::size_of::<WatermarkTombstone>() == 16
        && core::mem::align_of::<WatermarkTombstone>() == 4
);

impl WatermarkTombstone {
    const fn empty() -> Self {
        Self {
            node_id: [0u8; 8],
            last_seq: 0,
            last_epoch: 0,
            tenure_min: 0,
        }
    }

    #[inline]
    const fn is_used(&self) -> bool {
        self.last_epoch != 0
    }
}

/// Fixed-capacity tenure-evicted watermark tombstone store (`Draft 3.1 A3`).
///
/// Stores `(node_id, epoch, seq, tenure_min)` for departed **established** neighbors. When full,
/// evicts the oldest-inserted entry with the **lowest `tenure_min`** so short-lived graduate-and-
/// depart identities cannot flush a long-lived neighbor's replay watermark.
#[derive(Clone)]
pub struct WatermarkStore<const CAP: usize> {
    entries: [WatermarkTombstone; CAP],
}

// Draft 3.1 S3/A3: per-component size assert for `WatermarkStore<128>` (`<= 2,064 B`).
const _: () = assert!(core::mem::size_of::<WatermarkStore<MAX_WATERMARK_TOMBSTONES>>() <= 2_064);

impl<const CAP: usize> WatermarkStore<CAP> {
    /// Create an empty `WatermarkStore`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [WatermarkTombstone::empty(); CAP],
        }
    }

    /// Returns `true` iff `node_id` has a recorded tombstone whose `(epoch, seq)` is `>=` the
    /// candidate `(epoch, seq)` (indicating a replayed departed neighbor).
    #[must_use]
    pub fn is_stale(&self, node_id: &[u8; 8], epoch: u16, seq: u32) -> bool {
        for slot in &self.entries {
            if slot.is_used() && slot.node_id == *node_id {
                return (epoch, seq) <= (slot.last_epoch, slot.last_seq);
            }
        }
        false
    }

    /// Returns `true` iff `node_id` currently has a tombstone entry.
    #[must_use]
    pub fn contains(&self, node_id: &[u8; 8]) -> bool {
        self.entries
            .iter()
            .any(|slot| slot.is_used() && slot.node_id == *node_id)
    }

    /// Monotonically advance an existing tombstone's watermark `(last_epoch, last_seq)` without
    /// altering its recorded tenure or insertion order.
    ///
    /// Used on Draft 3.4 A4 tombstoned-established re-entry so that if the re-admitted
    /// probationary entry is later evicted before graduating, replaying that re-entry beacon
    /// still hits `is_stale` and cannot repeatedly bypass KA-25.
    pub fn advance_watermark(&mut self, node_id: &[u8; 8], epoch: u16, seq: u32) -> bool {
        if epoch == 0 {
            return false;
        }
        for slot in &mut self.entries {
            if slot.is_used() && slot.node_id == *node_id {
                if (epoch, seq) > (slot.last_epoch, slot.last_seq) {
                    slot.last_epoch = epoch;
                    slot.last_seq = seq;
                    return true;
                }
                return false;
            }
        }
        false
    }

    /// Record or update a departed established neighbor's watermark and tenure.
    ///
    /// Maintains insertion order (`index 0` = oldest) so ties on minimum `tenure_min` always
    /// evict the oldest-inserted lowest-tenure entry.
    pub fn record_departure(
        &mut self,
        node_id: [u8; 8],
        last_epoch: u16,
        last_seq: u32,
        tenure_min: u16,
    ) {
        if CAP == 0 || last_epoch == 0 {
            return;
        }
        // Update existing tombstone in place without lowering watermark or tenure.
        for slot in &mut self.entries {
            if slot.is_used() && slot.node_id == node_id {
                if (last_epoch, last_seq) > (slot.last_epoch, slot.last_seq) {
                    slot.last_epoch = last_epoch;
                    slot.last_seq = last_seq;
                }
                if tenure_min > slot.tenure_min {
                    slot.tenure_min = tenure_min;
                }
                return;
            }
        }
        // Append into first free slot.
        for slot in &mut self.entries {
            if !slot.is_used() {
                *slot = WatermarkTombstone {
                    node_id,
                    last_seq,
                    last_epoch,
                    tenure_min,
                };
                return;
            }
        }
        // Full: find the oldest-inserted entry with the lowest tenure_min.
        // A3-4: if the incoming departure has strictly lower tenure than every resident,
        // drop the newcomer instead of evicting a longer-lived neighbor's watermark.
        let mut victim_idx = 0usize;
        let mut min_tenure = u16::MAX;
        for (i, slot) in self.entries.iter().enumerate() {
            if slot.tenure_min < min_tenure {
                min_tenure = slot.tenure_min;
                victim_idx = i;
            }
        }
        if tenure_min < min_tenure {
            return;
        }
        if victim_idx + 1 < CAP {
            self.entries.copy_within(victim_idx + 1..CAP, victim_idx);
        }
        if let Some(tail) = self.entries.get_mut(CAP - 1) {
            *tail = WatermarkTombstone {
                node_id,
                last_seq,
                last_epoch,
                tenure_min,
            };
        }
    }
}

impl<const CAP: usize> Default for WatermarkStore<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

/// RFC-0004 §2.3 verified 1-hop LoRa neighbor table (`KA-36`, `KA-38`, `Draft 3.1`).
///
/// Populated strictly from Ed25519-verified hop-0 LoRa `BEACON_IDENTITY` frames (`hop_start == 0
/// && hop_limit == 0`) or verified hop-0 LoRa `LINK_CONTROL` probes, with per-entry replay
/// watermarks (`A2`), probationary-to-established graduation (`E1`), keyed-reservoir eviction
/// (`E2`), split counting (`45 min`) vs route-TTL (`30 min`) freshness (`E3`), three-valued
/// roles (`E4`), and protected-wins handle-collision fail-safety (`K1`).
pub struct NeighborTable<const CAP: usize> {
    entries: [NeighborEntry; CAP],
    fresh_s: u32,
    route_ttl_s: u32,
    reservoir_key: [u8; 32],
}

// Draft 3.1 S3: per-component size assert for `NeighborTable<128>` (`<= 3,200 B`).
const _: () = assert!(core::mem::size_of::<NeighborTable<MAX_NEIGHBORS>>() <= 3_200);

impl<const CAP: usize> Drop for NeighborTable<CAP> {
    fn drop(&mut self) {
        self.reservoir_key.zeroize();
    }
}

impl<const CAP: usize> NeighborTable<CAP> {
    /// Create an empty `NeighborTable` with `fresh_ms` counting/eviction expiry and
    /// `NEIGHBOR_ROUTE_TTL_MS` (`30 min`, clamped to `<= fresh_ms`) route-match expiry.
    #[must_use]
    pub const fn new(fresh_ms: u64) -> Self {
        Self::new_with_windows(fresh_ms, NEIGHBOR_ROUTE_TTL_MS)
    }

    /// Create an empty `NeighborTable` with explicit counting/eviction (`fresh_ms`) and
    /// KA-36 route-match (`route_ttl_ms`) windows.
    #[must_use]
    pub const fn new_with_windows(fresh_ms: u64, route_ttl_ms: u64) -> Self {
        let fresh_sec = if (fresh_ms / 1_000) > u32::MAX as u64 {
            u32::MAX
        } else {
            (fresh_ms / 1_000) as u32
        };
        let route_raw = if (route_ttl_ms / 1_000) > u32::MAX as u64 {
            u32::MAX
        } else {
            (route_ttl_ms / 1_000) as u32
        };
        let route_sec = if route_raw > fresh_sec {
            fresh_sec
        } else {
            route_raw
        };
        Self {
            entries: [NeighborEntry::empty(); CAP],
            fresh_s: fresh_sec,
            route_ttl_s: route_sec,
            reservoir_key: [0u8; 32],
        }
    }

    /// Configure neighbor freshness and route-match windows in milliseconds after all-zero `const`
    /// initialization (avoids emitting a multi-KiB `.rodata` template in embedded flash).
    pub fn set_windows_ms(&mut self, fresh_ms: u64, route_ttl_ms: u64) {
        let fresh_sec = if (fresh_ms / 1_000) > u64::from(u32::MAX) {
            u32::MAX
        } else {
            (fresh_ms / 1_000) as u32
        };
        let route_raw = if (route_ttl_ms / 1_000) > u64::from(u32::MAX) {
            u32::MAX
        } else {
            (route_ttl_ms / 1_000) as u32
        };
        self.fresh_s = fresh_sec;
        self.route_ttl_s = if route_raw > fresh_sec {
            fresh_sec
        } else {
            route_raw
        };
    }

    /// Install the boot-ephemeral HKDF-derived reservoir sampling key (`Draft 3.1 E2`).
    pub fn set_reservoir_key(&mut self, mut key: [u8; 32]) {
        self.reservoir_key = key;
        key.zeroize();
    }

    #[inline]
    fn reservoir_rank(&self, first_seen_s: u32, node_id: [u8; 8]) -> [u8; 32] {
        let period_idx = first_seen_s / NEIGHBOR_RESERVOIR_PERIOD_S;
        blake2s_256_parts(&[&self.reservoir_key, &period_idx.to_le_bytes(), &node_id])
    }

    /// Returns `true` iff `node_id` currently occupies a slot in the table (fresh or lapsed).
    #[must_use]
    pub fn contains(&self, node_id: &[u8; 8]) -> bool {
        self.entries
            .iter()
            .any(|slot| slot.is_used() && slot.node_id == *node_id)
    }

    /// Returns `true` iff `node_id` is a live **established** neighbor within the `fresh_s`
    /// (`45 min`) retention window (`ADM-2`). Probationary and lapsed entries return `false`.
    #[must_use]
    pub fn is_live_established(&self, node_id: &[u8; 8], now_ms: u64) -> bool {
        let cur_sec = ms_to_s(now_ms);
        self.entries.iter().any(|slot| {
            slot.is_used()
                && slot.node_id == *node_id
                && slot.is_established()
                && cur_sec.saturating_sub(slot.last_lora_s) < self.fresh_s
        })
    }

    /// Returns `true` iff `node_id` is resident in the table and `(epoch, seq)` is at or below
    /// its stored per-entry replay watermark (`A2`).
    #[must_use]
    pub fn is_stale_watermark(&self, node_id: &[u8; 8], epoch: u16, seq: u32) -> bool {
        for slot in &self.entries {
            if slot.is_used() && slot.node_id == *node_id {
                return (epoch, seq) <= (slot.last_epoch, slot.last_seq);
            }
        }
        false
    }

    /// Atomically consume the one-shot BLE-first `awaiting_lora_confirm` flag for `(node_id, epoch,
    /// seq)` BEFORE Ed25519 verification (`ADM-3`). Forged copies with a matching cleartext header
    /// therefore consume the flag on the first attempt and cannot buy repeated verifications.
    ///
    /// ```
    /// #![deny(unused_must_use)]
    /// use kestrel_core::routing::{LoraConfirmToken, NeighborTable};
    /// fn get(t: &mut NeighborTable<1>) -> Option<LoraConfirmToken> {
    ///     t.take_awaiting_lora_confirm(&[0u8; 8], 1, 1)
    /// }
    /// let mut t = NeighborTable::<1>::new(1_000);
    /// let _ = get(&mut t);
    /// ```
    ///
    /// Discarding the returned `Option<LoraConfirmToken>` is a compile error under `unused_must_use`:
    ///
    /// ```compile_fail
    /// #![deny(unused_must_use)]
    /// use kestrel_core::routing::NeighborTable;
    /// let mut t = NeighborTable::<1>::new(1_000);
    /// t.take_awaiting_lora_confirm(&[0u8; 8], 1, 1);
    /// ```
    ///
    /// Discarding a bare `LoraConfirmToken` is also a compile error under `unused_must_use`:
    ///
    /// ```compile_fail
    /// #![deny(unused_must_use)]
    /// use kestrel_core::routing::{LoraConfirmToken, NeighborTable};
    /// fn get(t: &mut NeighborTable<1>) -> LoraConfirmToken {
    ///     t.take_awaiting_lora_confirm(&[0u8; 8], 1, 1).unwrap()
    /// }
    /// let mut t = NeighborTable::<1>::new(1_000);
    /// get(&mut t);
    /// ```
    #[must_use]
    pub fn take_awaiting_lora_confirm(
        &mut self,
        node_id: &[u8; 8],
        epoch: u16,
        seq: u32,
    ) -> Option<LoraConfirmToken> {
        for slot in &mut self.entries {
            if slot.is_used() && slot.node_id == *node_id {
                if slot.is_awaiting_lora_confirm()
                    && slot.last_epoch == epoch
                    && slot.last_seq == seq
                {
                    slot.set_awaiting_lora_confirm(false);
                    return Some(LoraConfirmToken {
                        node_id: *node_id,
                        epoch,
                        seq,
                        entry_first_seen_s: slot.first_seen_s,
                    });
                }
                return None;
            }
        }
        None
    }

    /// Record a strictly newer BLE-first watermark on an existing neighbor entry so a single
    /// matching LoRa copy may confirm `last_lora_s` (`Draft 3.1 A2`). Does NOT touch `last_lora_s`,
    /// `hop0_count`, or `established`.
    pub fn mark_awaiting_lora_confirm(&mut self, node_id: [u8; 8], epoch: u16, seq: u32) -> bool {
        for slot in &mut self.entries {
            if slot.is_used() && slot.node_id == node_id {
                if (epoch, seq) > (slot.last_epoch, slot.last_seq) {
                    slot.last_epoch = epoch;
                    slot.last_seq = seq;
                    slot.set_awaiting_lora_confirm(true);
                    return true;
                }
                return false;
            }
        }
        false
    }

    /// Apply verified LoRa freshness using the single-use [`LoraConfirmToken`] returned by
    /// [`Self::take_awaiting_lora_confirm`] after Ed25519 verification passed (`A2` / `ADM-3`).
    /// Does NOT count as a new sighting or advance graduation.
    #[allow(clippy::needless_pass_by_value)]
    pub fn apply_lora_confirm(&mut self, token: LoraConfirmToken, now_ms: u64) -> bool {
        let cur_sec = ms_to_s(now_ms);
        for slot in &mut self.entries {
            if slot.is_used() && slot.node_id == token.node_id {
                if slot.last_epoch == token.epoch
                    && slot.last_seq == token.seq
                    && slot.first_seen_s == token.entry_first_seen_s
                {
                    slot.last_lora_s = cur_sec;
                    slot.set_awaiting_lora_confirm(false);
                    return true;
                }
                return false;
            }
        }
        false
    }

    /// Refresh an existing hop-0 LoRa neighbor entry using its own per-entry watermark (`A2`, `A4`).
    ///
    /// Returns `None` if `node_id` is not in the table. When present:
    /// - refuses `(epoch, seq) <= (last_epoch, last_seq)` with `NeighborOutcome::StaleWatermark`;
    /// - updates `last_lora_s`, watermark, and optional explicit probe `role_hint`
    ///   (beacons pass `None` so `Leaf` / `Relay` roles are never overwritten, `E4`);
    /// - when `can_graduate` is `true` (beacons only; `LINK_CONTROL` probes pass `false` per `A5`
    ///   / `T-17`), applies Draft 3.3 `A3` / `E1` spacing: increments `hop0_count` (and advances
    ///   the `first_seen_s` counted-sighting anchor) ONLY when at least `NEIGHBOR_GRADUATION_MIN_GAP_S`
    ///   (`570 s`) has elapsed since the previous counted sighting, graduating once `hop0_count >= 2`.
    pub fn refresh_existing(
        &mut self,
        node_id: [u8; 8],
        epoch: u16,
        seq: u32,
        role_hint: Option<NeighborRole>,
        can_graduate: bool,
        now_ms: u64,
    ) -> Option<NeighborOutcome> {
        let cur_sec = ms_to_s(now_ms);
        for slot in &mut self.entries {
            if slot.is_used() && slot.node_id == node_id {
                if (epoch, seq) <= (slot.last_epoch, slot.last_seq) {
                    return Some(NeighborOutcome::StaleWatermark);
                }
                slot.last_epoch = epoch;
                slot.last_seq = seq;
                slot.last_lora_s = cur_sec;
                slot.set_awaiting_lora_confirm(false);
                if let Some(role) = role_hint {
                    slot.set_role(role);
                }
                if can_graduate {
                    if slot.hop0_count == 0 {
                        // First real beacon sighting for an entry originally created by a probe (`R5`).
                        slot.first_seen_s = cur_sec;
                        slot.hop0_count = 1;
                    } else if cur_sec.saturating_sub(slot.first_seen_s)
                        >= NEIGHBOR_GRADUATION_MIN_GAP_S
                    {
                        // Draft 3.3 A3 (`R2`): count a sighting for graduation and tenure ONLY when
                        // >= 570 s have elapsed since the previous counted sighting so rapid
                        // beaconing cannot buy inflated tenure with airtime.
                        slot.hop0_count = slot.hop0_count.saturating_add(1);
                        slot.first_seen_s = cur_sec;
                        if !slot.is_established() && slot.hop0_count >= 2 {
                            slot.set_established(true);
                            return Some(NeighborOutcome::Graduated);
                        }
                    }
                }
                return Some(NeighborOutcome::Refreshed);
            }
        }
        None
    }

    /// Admit a new hop-0 LoRa neighbor entry following Draft 3.2 `A3` (tombstone check) and
    /// `E2` (eviction order: empty -> expired -> keyed-reservoir unprotected probationary ->
    /// protected displacement of oldest unprotected established -> refuse).
    #[allow(clippy::too_many_arguments)]
    pub fn admit_new<const W: usize>(
        &mut self,
        node_id: [u8; 8],
        epoch: u16,
        seq: u32,
        role: NeighborRole,
        is_protected: bool,
        counts_toward_graduation: bool,
        now_ms: u64,
        tombstones: &mut WatermarkStore<W>,
    ) -> (NeighborOutcome, NeighborEvictStats) {
        self.admit_new_with_protected(
            node_id,
            epoch,
            seq,
            role,
            is_protected,
            counts_toward_graduation,
            now_ms,
            tombstones,
            |_| false,
        )
    }

    /// Like [`Self::admit_new`], consulting a live `is_existing_protected` predicate (`TEF-01` /
    /// `TEF-02`) before evicting probationary or established incumbents.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn admit_new_with_protected<const W: usize, F>(
        &mut self,
        node_id: [u8; 8],
        epoch: u16,
        seq: u32,
        role: NeighborRole,
        is_protected: bool,
        counts_toward_graduation: bool,
        now_ms: u64,
        tombstones: &mut WatermarkStore<W>,
        is_existing_protected: F,
    ) -> (NeighborOutcome, NeighborEvictStats)
    where
        F: Fn(&[u8; 8]) -> bool,
    {
        let mut stats = NeighborEvictStats::default();
        if CAP == 0 {
            stats.refusals = 1;
            return (NeighborOutcome::RefusedFull, stats);
        }
        if tombstones.is_stale(&node_id, epoch, seq) {
            stats.refusals = 1;
            return (NeighborOutcome::RejectedTombstone, stats);
        }
        let cur_sec = ms_to_s(now_ms);
        let flags = NBR_FLAG_USED | (((role as u8) & 0x03) << NBR_ROLE_SHIFT);
        let fresh_entry = NeighborEntry {
            node_id,
            first_seen_s: cur_sec,
            last_lora_s: cur_sec,
            last_seq: seq,
            last_epoch: epoch,
            flags,
            hop0_count: u8::from(counts_toward_graduation),
        };

        // 0. Free slot.
        for slot in &mut self.entries {
            if !slot.is_used() {
                *slot = fresh_entry;
                return (NeighborOutcome::AdmittedProbationary, stats);
            }
        }

        // 1. Expired slot (`cur_sec - last_lora_s >= fresh_s`, 45 min retention): pick oldest.
        let mut expired_idx: Option<usize> = None;
        let mut oldest_expired_s = u32::MAX;
        for (i, slot) in self.entries.iter().enumerate() {
            if cur_sec.saturating_sub(slot.last_lora_s) >= self.fresh_s
                && slot.last_lora_s <= oldest_expired_s
            {
                oldest_expired_s = slot.last_lora_s;
                expired_idx = Some(i);
            }
        }
        if let Some(idx) = expired_idx {
            if let Some(slot) = self.entries.get_mut(idx) {
                if slot.is_established() {
                    tombstones.record_departure(
                        slot.node_id,
                        slot.last_epoch,
                        slot.last_seq,
                        slot.tenure_min(),
                    );
                }
                *slot = fresh_entry;
                stats.evictions = 1;
                return (NeighborOutcome::AdmittedProbationary, stats);
            }
        }

        // 2. Unprotected probationary slot via bottom-P keyed reservoir (`E2`, `TEF-02`).
        // Protected probationary entries are excluded so minted identities cannot displace
        // pinned, DM, or group peers while they are still in probation.
        let mut worst_prob_idx: Option<usize> = None;
        let mut worst_prob_rank = [0u8; 32];
        for (i, slot) in self.entries.iter().enumerate() {
            if !slot.is_established() && !is_existing_protected(&slot.node_id) {
                let rank = self.reservoir_rank(slot.first_seen_s, slot.node_id);
                if worst_prob_idx.is_none() || rank > worst_prob_rank {
                    worst_prob_idx = Some(i);
                    worst_prob_rank = rank;
                }
            }
        }
        if let Some(idx) = worst_prob_idx {
            let candidate_rank = self.reservoir_rank(cur_sec, node_id);
            if is_protected || candidate_rank < worst_prob_rank {
                if let Some(slot) = self.entries.get_mut(idx) {
                    *slot = fresh_entry;
                    stats.evictions = 1;
                    stats.probationary_churn = 1;
                    return (NeighborOutcome::AdmittedProbationary, stats);
                }
            }
            stats.refusals = 1;
            return (NeighborOutcome::RefusedFull, stats);
        }

        // 3. No evictable probationary slots: only a protected peer may displace the oldest
        // unprotected established entry (`E2`, `TEF-01` live predicate only).
        if is_protected {
            let mut victim_idx: Option<usize> = None;
            let mut oldest_s = u32::MAX;
            for (i, slot) in self.entries.iter().enumerate() {
                if slot.is_established()
                    && !is_existing_protected(&slot.node_id)
                    && slot.last_lora_s <= oldest_s
                {
                    oldest_s = slot.last_lora_s;
                    victim_idx = Some(i);
                }
            }
            if let Some(idx) = victim_idx {
                if let Some(slot) = self.entries.get_mut(idx) {
                    tombstones.record_departure(
                        slot.node_id,
                        slot.last_epoch,
                        slot.last_seq,
                        slot.tenure_min(),
                    );
                    *slot = fresh_entry;
                    stats.evictions = 1;
                    return (NeighborOutcome::AdmittedProbationary, stats);
                }
            }
        }

        stats.refusals = 1;
        (NeighborOutcome::RefusedFull, stats)
    }

    /// Evaluate `KA-36` / `K1` handle matching and collision detection, consulting a live
    /// `is_existing_protected` predicate (`TEF-01` — never relies on a sticky flag, so revoked
    /// group members or ended DM sessions lose KA-36 priority immediately).
    #[must_use]
    pub fn check_fresh_relay_handle_with<F>(
        &self,
        handle: u16,
        now_ms: u64,
        is_existing_protected: F,
    ) -> (bool, bool)
    where
        F: Fn(&[u8; 8]) -> bool,
    {
        if handle == 0 {
            return (false, false);
        }
        let cur_sec = ms_to_s(now_ms);
        let mut total_fresh = 0usize;
        let mut protected_eligible = 0usize;
        let mut unprotected_eligible = 0usize;
        for slot in &self.entries {
            if !slot.is_used() {
                continue;
            }
            let age_s = cur_sec.saturating_sub(slot.last_lora_s);
            if age_s >= self.fresh_s {
                continue;
            }
            if crate::wire::node_handle(&slot.node_id) != handle {
                continue;
            }
            total_fresh += 1;
            if age_s < self.route_ttl_s && slot.role() != NeighborRole::Leaf {
                if is_existing_protected(&slot.node_id) {
                    protected_eligible += 1;
                } else if slot.is_established() {
                    unprotected_eligible += 1;
                }
            }
        }
        match total_fresh.cmp(&1) {
            core::cmp::Ordering::Greater => (protected_eligible == 1, true),
            core::cmp::Ordering::Equal => {
                (protected_eligible == 1 || unprotected_eligible == 1, false)
            }
            core::cmp::Ordering::Less => (false, false),
        }
    }

    /// Evaluate `KA-36` / `K1` handle matching and collision detection assuming no protected peers.
    #[must_use]
    pub fn check_fresh_relay_handle(&self, handle: u16, now_ms: u64) -> (bool, bool) {
        self.check_fresh_relay_handle_with(handle, now_ms, |_| false)
    }

    /// Returns `true` iff `handle` uniquely matches a fresh non-leaf 1-hop neighbor (`KA-36`/`K1`).
    #[must_use]
    pub fn is_fresh_relay_handle(&self, handle: u16, now_ms: u64) -> bool {
        self.check_fresh_relay_handle(handle, now_ms).0
    }

    /// Returns `true` iff any fresh hop-0 1-hop LoRa neighbor (`age < route_ttl_s`, `1,800 s`,
    /// any role including `Leaf`, probationary or established) matches the 32-bit `dst_tag`
    /// (`node_id[..4]`). Used strictly by the D1(a) self-learned cancel guard (`KA-36` untouched).
    #[must_use]
    pub fn hears_dst_tag(&self, dst_tag: [u8; 4], now_ms: u64) -> bool {
        if dst_tag == [0u8; 4] {
            return false;
        }
        let cur_sec = ms_to_s(now_ms);
        self.entries.iter().any(|slot| {
            slot.is_used()
                && [
                    slot.node_id[0],
                    slot.node_id[1],
                    slot.node_id[2],
                    slot.node_id[3],
                ] == dst_tag
                && cur_sec.saturating_sub(slot.last_lora_s) < self.route_ttl_s
        })
    }

    /// Count of established direct neighbors heard within `route_ttl_s` (`30 min`, `Draft 3.2 E3`
    /// retain-45 / count-30 split) across all roles (`E1`/`E3`/`E4`).
    ///
    /// Diagnostic / test helper without warm-up; density/governor callers MUST use
    /// [`Self::lora_neighbor_count`].
    #[must_use]
    pub fn established_count(&self, now_ms: u64) -> usize {
        let cur_sec = ms_to_s(now_ms);
        self.entries
            .iter()
            .filter(|slot| {
                slot.is_used()
                    && slot.is_established()
                    && cur_sec.saturating_sub(slot.last_lora_s) < self.route_ttl_s
            })
            .count()
    }

    /// Count of established, LoRa-fresh neighbors for density/governor reporting (`O1`/`G3`),
    /// returning `None` during post-boot warm-up (`now_ms < NEIGHBOR_WARMUP_MS`).
    #[must_use]
    pub fn lora_neighbor_count(&self, now_ms: u64) -> Option<usize> {
        if now_ms < NEIGHBOR_WARMUP_MS {
            None
        } else {
            Some(self.established_count(now_ms))
        }
    }

    /// Inspect an entry's current role (for unit/regression testing and diagnostics).
    #[must_use]
    pub fn role_of(&self, node_id: &[u8; 8]) -> Option<NeighborRole> {
        for slot in &self.entries {
            if slot.is_used() && slot.node_id == *node_id {
                return Some(slot.role());
            }
        }
        None
    }

    /// Returns `true` iff `node_id` is currently in the table and graduated (`established`).
    #[must_use]
    pub fn is_established(&self, node_id: &[u8; 8]) -> bool {
        for slot in &self.entries {
            if slot.is_used() && slot.node_id == *node_id {
                return slot.is_established();
            }
        }
        false
    }
}

/// Fixed 10-second KA-25 brand-new admission window (`Draft 3.4 A7`).
pub const KA25_WINDOW_MS: u64 = 10_000;
/// Number of equal sub-windows per 10-second KA-25 window (`Draft 3.4 A7`).
pub const KA25_SUBWINDOWS: u8 = 8;
/// Duration of each KA-25 sub-window (`10_000 / 8 = 1_250 ms`).
pub const KA25_SUBWINDOW_MS: u64 = 1_250;
/// Maximum slots held at any time (current sub-window slot + at most 1 carried slot).
pub const KA25_MAX_CARRY_SLOTS: u8 = 2;

/// Outcome of the Draft 3.4 `A7` KA-25 brand-new admission gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ka25Decision {
    /// Identity is already known (KeyStore-resident, live established `< 45 min`,
    /// tombstoned established re-entry, or protected); bypassed KA-25 untouched.
    Known,
    /// Brand-new attempt passed pacing, slot availability, and per-window cap (`<= 8`).
    Pass,
    /// Brand-new attempt refused by keyed pacing (`prev_count > 8`).
    RefusedPaced,
    /// Brand-new attempt refused because no sub-window slot was available (`avail == 0`).
    RefusedNoSlot,
    /// Brand-new attempt refused by the fixed 10 s window hard cap (`admitted >= 8`; no slot used).
    RefusedCap,
}

impl Ka25Decision {
    /// Returns `true` iff the attempt was refused by KA-25 (every refusal increments `rate_limit_drops`).
    #[must_use]
    pub const fn is_refused(self) -> bool {
        matches!(
            self,
            Self::RefusedPaced | Self::RefusedNoSlot | Self::RefusedCap
        )
    }
}

/// Source of per-window sub-window grid phase (`[0, 1250)`) and per-`(identity, window)`
/// pacing draw (`u32`) for the Draft 3.4 `A7` KA-25 gate.
///
/// Production `KestrelNode` always evaluates [`Ka25Gate::evaluate`] using its internal keyed
/// BLAKE2s oracle (seeded from a per-boot TRNG secret, domain-separated from the neighbor
/// reservoir key, kept strictly in internal SRAM, zeroized on drop, never exposed or logged).
/// Tests can supply a deterministic oracle to [`Ka25Gate::evaluate_with`] to replay
/// `A7-VECTORS.json` frame-for-frame without adding any runtime key/phase setter to `KestrelNode`.
pub trait Ka25Oracle {
    /// Return the sub-window release phase `phi_w` in `[0, 1250)` ms for 10 s window `window_idx`.
    fn phase_ms(&self, window_idx: u64) -> u16;
    /// Return the `u32` pacing draw for `(node_id, window_idx)`.
    fn pacing_draw_u32(&self, node_id: &[u8; 8], window_idx: u64) -> u32;
}

struct InternalKeyedKa25Oracle<'a>(&'a [u8; 32]);

impl Ka25Oracle for InternalKeyedKa25Oracle<'_> {
    fn phase_ms(&self, window_idx: u64) -> u16 {
        let digest = hkdf_expand_32(
            self.0,
            &[b"kestrel-v1-ka25-phase", &window_idx.to_le_bytes()],
        );
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = digest;
        let word = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
        (word % KA25_SUBWINDOW_MS) as u16
    }

    fn pacing_draw_u32(&self, node_id: &[u8; 8], window_idx: u64) -> u32 {
        let digest = hkdf_expand_32(
            self.0,
            &[
                b"kestrel-v1-ka25-pacing",
                node_id,
                &window_idx.to_le_bytes(),
            ],
        );
        let [b0, b1, b2, b3, ..] = digest;
        u32::from_le_bytes([b0, b1, b2, b3])
    }
}

#[derive(Debug, Clone, Copy)]
struct Ka25State {
    last_t_ms: u64,
    last_window: u64,
    attempts_in_window: u32,
    prev_count: u32,
    paced_drops: u32,
    noslot_drops: u32,
    cap8_drops: u32,
    avail: u8,
    admitted_in_window: u8,
    has_last: bool,
}

impl Ka25State {
    const fn new() -> Self {
        Self {
            last_t_ms: 0,
            last_window: 0,
            attempts_in_window: 0,
            prev_count: 0,
            paced_drops: 0,
            noslot_drops: 0,
            cap8_drops: 0,
            avail: KA25_MAX_CARRY_SLOTS,
            admitted_in_window: 0,
            has_last: false,
        }
    }

    fn evaluate_with<O: Ka25Oracle>(
        &mut self,
        now_ms: u64,
        node_id: [u8; 8],
        oracle: &O,
    ) -> Ka25Decision {
        let w = now_ms / KA25_WINDOW_MS;
        let prev_has_last = self.has_last;
        let prev_t_ms = self.last_t_ms;
        let prev_window = self.last_window;

        if !prev_has_last {
            self.has_last = true;
            self.last_window = w;
            self.last_t_ms = now_ms;
            self.prev_count = 0;
            self.attempts_in_window = 0;
            self.admitted_in_window = 0;
        } else if w > prev_window {
            self.prev_count = if w == prev_window.saturating_add(1) {
                self.attempts_in_window
            } else {
                0
            };
            self.attempts_in_window = 0;
            self.admitted_in_window = 0;
        }

        // Attempts count EVERY brand-new unprotected frame reaching KA-25 in window `w`
        // (passed, pacing-refused, no-slot, or cap-refused).
        self.attempts_in_window = self.attempts_in_window.saturating_add(1);

        // Advance held slots by releases `r` strictly in `(prev_t_ms, now_ms]`, capped at 2.
        // No wrap: window `v` releases at `v*10_000 + phi_v + 1_250*k` for `k = 0..8`.
        // Carry does NOT reset across 10 s window boundaries.
        if prev_has_last && now_ms > prev_t_ms {
            if w > prev_window.saturating_add(1) {
                // At least one full empty 10 s window (8 releases) elapsed -> cap at 2 in O(1).
                self.avail = KA25_MAX_CARRY_SLOTS;
            } else {
                let mut releases = 0u8;
                let mut v = prev_window;
                while v <= w {
                    let phi = u64::from(oracle.phase_ms(v)) % KA25_SUBWINDOW_MS;
                    let base = v.saturating_mul(KA25_WINDOW_MS).saturating_add(phi);
                    for k in 0..u64::from(KA25_SUBWINDOWS) {
                        let r = base.saturating_add(k.saturating_mul(KA25_SUBWINDOW_MS));
                        if r > prev_t_ms && r <= now_ms {
                            releases = releases.saturating_add(1);
                            if releases >= KA25_MAX_CARRY_SLOTS {
                                break;
                            }
                        }
                    }
                    if releases >= KA25_MAX_CARRY_SLOTS || v == u64::MAX {
                        break;
                    }
                    v = v.saturating_add(1);
                }
                self.avail = self
                    .avail
                    .saturating_add(releases)
                    .min(KA25_MAX_CARRY_SLOTS);
            }
            self.last_t_ms = now_ms;
            if w > prev_window {
                self.last_window = w;
            }
        }

        // 1. Keyed pacing: active strictly when `prev_count > 8`.
        //    Pass iff `draw_u32(id, w) * prev_count < 8 * 2^32`.
        if self.prev_count > u32::from(KA25_SUBWINDOWS) {
            let draw = oracle.pacing_draw_u32(&node_id, w);
            let lhs = u128::from(draw) * u128::from(self.prev_count);
            let rhs = u128::from(KA25_SUBWINDOWS) << 32;
            if lhs >= rhs {
                self.paced_drops = self.paced_drops.saturating_add(1);
                return Ka25Decision::RefusedPaced;
            }
        }

        // 2. Sub-window slot availability (`avail >= 1`).
        if self.avail < 1 {
            self.noslot_drops = self.noslot_drops.saturating_add(1);
            return Ka25Decision::RefusedNoSlot;
        }

        // 3. Per-window hard cap (`admitted_in_window < 8`; refusal does NOT consume a slot).
        if self.admitted_in_window >= KA25_SUBWINDOWS {
            self.cap8_drops = self.cap8_drops.saturating_add(1);
            return Ka25Decision::RefusedCap;
        }

        self.avail -= 1;
        self.admitted_in_window = self.admitted_in_window.saturating_add(1);
        Ka25Decision::Pass
    }
}

/// Draft 3.4 `A7` keyed-phase sub-window + keyed-pacing KA-25 brand-new admission gate.
///
/// Holds a per-boot 32-byte secret inline in internal SRAM (never PSRAM), zeroized on [`Drop`],
/// redacted in [`core::fmt::Debug`], and never exposed via any accessor.
pub struct Ka25Gate {
    boot_secret: [u8; 32],
    state: Ka25State,
}

const _: () = assert!(core::mem::size_of::<Ka25Gate>() <= 96);

impl core::fmt::Debug for Ka25Gate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ka25Gate")
            .field("boot_secret", &"<redacted>")
            .field("state", &self.state)
            .finish()
    }
}

impl Drop for Ka25Gate {
    fn drop(&mut self) {
        self.boot_secret.zeroize();
    }
}

impl Zeroize for Ka25Gate {
    fn zeroize(&mut self) {
        self.boot_secret.zeroize();
    }
}

impl Ka25Gate {
    /// Construct a new KA-25 gate seeded with a per-boot secret (`avail = 2`, no prior window).
    #[must_use]
    pub const fn new(boot_secret: [u8; 32]) -> Self {
        Self {
            boot_secret,
            state: Ka25State::new(),
        }
    }

    /// Evaluate a brand-new unprotected attempt using the internal domain-separated keyed BLAKE2s
    /// phase and pacing oracle.
    pub fn evaluate(&mut self, now_ms: u64, node_id: &[u8; 8]) -> Ka25Decision {
        let oracle = InternalKeyedKa25Oracle(&self.boot_secret);
        self.state.evaluate_with(now_ms, *node_id, &oracle)
    }

    /// Evaluate a brand-new unprotected attempt using an explicit [`Ka25Oracle`] (deterministic
    /// test-vector seam for Draft 3.4 Test 9b).
    pub fn evaluate_with<O: Ka25Oracle>(
        &mut self,
        now_ms: u64,
        node_id: &[u8; 8],
        oracle: &O,
    ) -> Ka25Decision {
        self.state.evaluate_with(now_ms, *node_id, oracle)
    }

    /// Currently held sub-window slots (`0..=2`).
    #[must_use]
    pub const fn avail(&self) -> u8 {
        self.state.avail
    }

    /// Brand-new admissions granted in the current fixed 10 s window (`0..=8`).
    #[must_use]
    pub const fn admitted_in_window(&self) -> u8 {
        self.state.admitted_in_window
    }

    /// Total brand-new unprotected attempts in the current fixed 10 s window.
    #[must_use]
    pub const fn attempts_in_window(&self) -> u32 {
        self.state.attempts_in_window
    }

    /// Previous window's brand-new attempt count currently governing pacing (`0` if gap `>= 2`).
    #[must_use]
    pub const fn prev_count(&self) -> u32 {
        self.state.prev_count
    }

    /// Most recent 10 s window index seen, or `None` before the first brand-new attempt.
    #[must_use]
    pub const fn last_window(&self) -> Option<u64> {
        if self.state.has_last {
            Some(self.state.last_window)
        } else {
            None
        }
    }

    /// Cumulative refusals by keyed pacing.
    #[must_use]
    pub const fn paced_drops(&self) -> u32 {
        self.state.paced_drops
    }

    /// Cumulative refusals by empty sub-window slot (`avail == 0`).
    #[must_use]
    pub const fn noslot_drops(&self) -> u32 {
        self.state.noslot_drops
    }

    /// Cumulative refusals by per-window cap (`admitted >= 8`).
    #[must_use]
    pub const fn cap8_drops(&self) -> u32 {
        self.state.cap8_drops
    }

    /// Cumulative KA-25 refusals (`paced + noslot + cap8`).
    #[must_use]
    pub const fn total_drops(&self) -> u32 {
        self.state
            .paced_drops
            .saturating_add(self.state.noslot_drops)
            .saturating_add(self.state.cap8_drops)
    }
}

#[derive(Clone, Copy)]
struct RateBucket {
    used: bool,
    src_id: [u8; 8],
    window_start_ms: u64,
    count: u16,
}

impl RateBucket {
    const fn empty() -> Self {
        Self {
            used: false,
            src_id: [0u8; 8],
            window_start_ms: 0,
            count: 0,
        }
    }
}

/// Default RFC-0004 §2.2 global opaque relay budget (`20` frames / `10 s`).
///
/// Exported as a named `const` so node capacity constants can enforce
/// `DEFAULT_MAX_OPAQUE_SOURCES >= 2 * OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL` at compile time
/// (buckets are only created after the global tumbling window passes, so at most
/// `2 * max_global` buckets can be live simultaneously across a window boundary).
pub const OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL: u16 = 20;

/// RFC-0004 §2.2 fixed-size per-source and global opaque/blind relay token bucket.
///
/// Default RFC parameters: max `4` frames / `10s` per `src_id`, max `20` frames / `10s` global.
#[derive(Clone)]
pub struct OpaqueRelayLimiter<const MAX_SOURCES: usize> {
    window_ms: u64,
    max_per_source: u16,
    max_global: u16,
    global_window_start_ms: u64,
    global_count: u16,
    unknown_global_count: u16,
    sources: [RateBucket; MAX_SOURCES],
}

impl<const MAX_SOURCES: usize> OpaqueRelayLimiter<MAX_SOURCES> {
    /// Construct a limiter with custom window and per-source / global caps.
    #[must_use]
    pub const fn new(window_ms: u64, max_per_source: u16, max_global: u16) -> Self {
        Self {
            window_ms,
            max_per_source,
            max_global,
            global_window_start_ms: 0,
            global_count: 0,
            unknown_global_count: 0,
            sources: [RateBucket::empty(); MAX_SOURCES],
        }
    }

    /// Configure window and caps after all-zero `const` initialization (avoids `.rodata` template).
    pub fn configure(&mut self, window_ms: u64, max_per_source: u16, max_global: u16) {
        self.window_ms = window_ms;
        self.max_per_source = max_per_source;
        self.max_global = max_global;
    }

    /// Apply RFC-0004 §2.2 default limits (`4` / `10s` per source, `20` / `10s` global) after
    /// all-zero `const` initialization.
    pub fn configure_rfc_default(&mut self) {
        self.configure(10_000, 4, OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL);
    }

    /// Default RFC-0004 §2.2 limits: `4` opaque relays / `10s` per source, `20` / `10s` global.
    #[must_use]
    pub const fn rfc_default() -> Self {
        Self::new(10_000, 4, OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL)
    }

    /// Evaluate and consume 1 relay token for `src_id` at `now_ms` (treats source as known).
    pub fn allow(&mut self, src_id: [u8; 8], now_ms: u64) -> bool {
        self.allow_classified(src_id, true, now_ms)
    }

    /// Evaluate and consume 1 relay token for `src_id` at `now_ms`, partitioning `max_global`
    /// so unknown-source floods cannot consume more than half the global budget (`N2-3` / `KST-17`
    /// precedent), reserving at least half exclusively for known/established sources.
    pub fn allow_classified(
        &mut self,
        src_id: [u8; 8],
        is_known_source: bool,
        now_ms: u64,
    ) -> bool {
        if self.global_count == 0
            || now_ms.saturating_sub(self.global_window_start_ms) >= self.window_ms
        {
            self.global_window_start_ms = now_ms;
            self.global_count = 0;
            self.unknown_global_count = 0;
        }
        if self.global_count >= self.max_global {
            return false;
        }
        if !is_known_source {
            let unknown_cap = (self.max_global / 2).max(1);
            if self.unknown_global_count >= unknown_cap {
                return false;
            }
        }
        if MAX_SOURCES == 0 {
            self.global_count = self.global_count.saturating_add(1);
            if !is_known_source {
                self.unknown_global_count = self.unknown_global_count.saturating_add(1);
            }
            return true;
        }

        // Look for existing source bucket
        for slot in &mut self.sources {
            if slot.used && slot.src_id == src_id {
                if now_ms.saturating_sub(slot.window_start_ms) >= self.window_ms {
                    slot.window_start_ms = now_ms;
                    slot.count = 0;
                }
                if slot.count >= self.max_per_source {
                    return false;
                }
                slot.count = slot.count.saturating_add(1);
                self.global_count = self.global_count.saturating_add(1);
                if !is_known_source {
                    self.unknown_global_count = self.unknown_global_count.saturating_add(1);
                }
                return true;
            }
        }

        // Allocate empty slot or evict oldest window
        let mut target_idx = 0usize;
        let mut found_empty = false;
        let mut oldest_ms = u64::MAX;
        for (i, slot) in self.sources.iter().enumerate() {
            if !slot.used {
                target_idx = i;
                found_empty = true;
                break;
            }
            if slot.window_start_ms < oldest_ms {
                oldest_ms = slot.window_start_ms;
                target_idx = i;
            }
        }
        let _ = found_empty;
        if let Some(slot) = self.sources.get_mut(target_idx) {
            *slot = RateBucket {
                used: true,
                src_id,
                window_start_ms: now_ms,
                count: 1,
            };
        }
        self.global_count = self.global_count.saturating_add(1);
        if !is_known_source {
            self.unknown_global_count = self.unknown_global_count.saturating_add(1);
        }
        true
    }
}

/// RFC-0003 §3.1 `DM_HANDSHAKE` X25519 DoS rate limiter.
///
/// Enforces max `4` handshakes/sec globally and max `1` per `10s` per unknown `src_id`.
#[derive(Clone)]
pub struct HandshakeRateLimiter<const MAX_SOURCES: usize> {
    global_window_ms: u64,
    max_global: u16,
    unknown_src_window_ms: u64,
    global_window_start_ms: u64,
    global_count: u16,
    unknown_global_count: u16,
    unknown_sources: [RateBucket; MAX_SOURCES],
}

impl<const MAX_SOURCES: usize> HandshakeRateLimiter<MAX_SOURCES> {
    /// Default RFC-0003 §3.1 limits: `4` handshakes / `1s` global, `1` / `10s` per unknown `src_id`.
    #[must_use]
    pub const fn rfc_default() -> Self {
        Self {
            global_window_ms: 1_000,
            max_global: 4,
            unknown_src_window_ms: 10_000,
            global_window_start_ms: 0,
            global_count: 0,
            unknown_global_count: 0,
            unknown_sources: [RateBucket::empty(); MAX_SOURCES],
        }
    }

    /// All-zero `const` constructor paired with [`Self::configure_rfc_default`] to avoid emitting
    /// a multi-KiB `.rodata` initializer template in embedded flash.
    #[must_use]
    pub const fn new_zeroed() -> Self {
        Self {
            global_window_ms: 0,
            max_global: 0,
            unknown_src_window_ms: 0,
            global_window_start_ms: 0,
            global_count: 0,
            unknown_global_count: 0,
            unknown_sources: [RateBucket::empty(); MAX_SOURCES],
        }
    }

    /// Apply RFC-0003 §3.1 default handshake rate limits (`4/1s` global, `1/10s` per unknown).
    pub fn configure_rfc_default(&mut self) {
        self.global_window_ms = 1_000;
        self.max_global = 4;
        self.unknown_src_window_ms = 10_000;
    }

    /// Evaluate and consume 1 handshake admission token against ONLY the global unknown-source
    /// X25519 DoS ceiling (`max_global / 2` per second), without touching any per-source bucket.
    ///
    /// Used by the RFC-0003 §6.4 `open_x25519` post-SOS rescue responder before AEAD verification
    /// so an unauthenticated spoofer forging `src_id = honest_sar_id` can NEVER exhaust the
    /// honest rescuer's per-source 10 s bucket pre-auth (per-id 10 s spacing, `K = 2` slots, and
    /// 300 s cooldowns are enforced strictly post-AEAD in `PostSosDmWindow`).
    pub fn allow_global_unknown(&mut self, now_ms: u64) -> bool {
        if self.global_count == 0
            || now_ms.saturating_sub(self.global_window_start_ms) >= self.global_window_ms
        {
            self.global_window_start_ms = now_ms;
            self.global_count = 0;
            self.unknown_global_count = 0;
        }
        let unknown_cap = (self.max_global / 2).max(1);
        if self.global_count >= self.max_global || self.unknown_global_count >= unknown_cap {
            return false;
        }
        self.global_count = self.global_count.saturating_add(1);
        self.unknown_global_count = self.unknown_global_count.saturating_add(1);
        true
    }

    /// Evaluate and consume 1 handshake admission token for `src_id`.
    /// Security (`KST-17`): reserves at least half of `max_global` exclusively for known/pinned peers
    /// so unknown-source floods cannot starve legitimate peer handshakes.
    pub fn allow(&mut self, src_id: [u8; 8], is_known_peer: bool, now_ms: u64) -> bool {
        if self.global_count == 0
            || now_ms.saturating_sub(self.global_window_start_ms) >= self.global_window_ms
        {
            self.global_window_start_ms = now_ms;
            self.global_count = 0;
            self.unknown_global_count = 0;
        }
        if self.global_count >= self.max_global {
            return false;
        }
        if !is_known_peer {
            let unknown_cap = (self.max_global / 2).max(1);
            if self.unknown_global_count >= unknown_cap {
                return false;
            }
            if MAX_SOURCES > 0 {
                for slot in &mut self.unknown_sources {
                    if slot.used && slot.src_id == src_id {
                        if now_ms.saturating_sub(slot.window_start_ms) < self.unknown_src_window_ms
                        {
                            return false;
                        }
                        slot.window_start_ms = now_ms;
                        slot.count = 1;
                        self.global_count = self.global_count.saturating_add(1);
                        self.unknown_global_count = self.unknown_global_count.saturating_add(1);
                        return true;
                    }
                }
                let mut target_idx = 0usize;
                let mut oldest_ms = u64::MAX;
                for (i, slot) in self.unknown_sources.iter().enumerate() {
                    if !slot.used {
                        target_idx = i;
                        break;
                    }
                    if slot.window_start_ms < oldest_ms {
                        oldest_ms = slot.window_start_ms;
                        target_idx = i;
                    }
                }
                if let Some(slot) = self.unknown_sources.get_mut(target_idx) {
                    *slot = RateBucket {
                        used: true,
                        src_id,
                        window_start_ms: now_ms,
                        count: 1,
                    };
                }
            }
            self.unknown_global_count = self.unknown_global_count.saturating_add(1);
        }
        self.global_count = self.global_count.saturating_add(1);
        true
    }
}

/// Number of BLE piconet slots isolated in [`HandshakeAdmissionLimiter`].
pub const HANDSHAKE_BLE_SLOTS: usize = 4;

/// Compact integer millisecond smooth token bucket (`16 B`, zero-heap, zero-float).
#[derive(Clone, Copy, Debug)]
struct SmoothTokenBucket {
    last_refill_ms: u64,
    rem_ms: u16,
    tokens: u8,
    initialized: bool,
}

impl SmoothTokenBucket {
    const fn empty() -> Self {
        Self {
            last_refill_ms: 0,
            rem_ms: 0,
            tokens: 0,
            initialized: false,
        }
    }

    fn refill(&mut self, now_ms: u64, refill_interval_ms: u16, burst: u8) {
        if burst == 0 || refill_interval_ms == 0 {
            self.tokens = 0;
            self.rem_ms = 0;
            return;
        }
        if !self.initialized {
            self.initialized = true;
            self.last_refill_ms = now_ms;
            self.tokens = burst;
            self.rem_ms = 0;
            return;
        }
        if self.tokens > burst {
            self.tokens = burst;
        }
        let elapsed = now_ms.saturating_sub(self.last_refill_ms);
        if elapsed == 0 {
            return;
        }
        self.last_refill_ms = now_ms;
        let interval = u64::from(refill_interval_ms);
        let total = elapsed.saturating_add(u64::from(self.rem_ms));
        let added = total / interval;
        if added > 0 {
            let add_u8 = if added >= u64::from(burst) {
                burst
            } else {
                added as u8
            };
            self.tokens = self.tokens.saturating_add(add_u8).min(burst);
            self.rem_ms = if self.tokens >= burst {
                0
            } else {
                (total % interval) as u16
            };
        } else {
            self.rem_ms = total as u16;
        }
    }

    fn try_take(&mut self, now_ms: u64, refill_interval_ms: u16, burst: u8) -> bool {
        self.refill(now_ms, refill_interval_ms, burst);
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// Option B lane-isolated handshake admission limiter (`RFC-0003 §3.1` + `§6.4`).
///
/// Decouples cheap pre-AEAD single-DH check budgets (smooth token buckets, isolated across
/// Rescue / Pinned+per-slot / Observed / per-BLE-slot) from the post-AEAD `4/s` accepted-handshake
/// / Msg2 TX cap so full-length (`>= 96 B`) junk floods cannot starve pinned friends or SOS
/// rescuers, while throttling the pinned LoRa check lane from `16/s` to `4/s` below 20% battery.
#[derive(Clone)]
pub struct HandshakeAdmissionLimiter<const MAX_PINNED: usize> {
    accepted_window_start_ms: u64,
    accepted_count: u16,
    max_accepted_per_sec: u16,
    low_battery: bool,
    pinned_global: SmoothTokenBucket,
    observed_global: SmoothTokenBucket,
    rescue_global: SmoothTokenBucket,
    ble_slots: [SmoothTokenBucket; HANDSHAKE_BLE_SLOTS],
    pinned_peers: [SmoothTokenBucket; MAX_PINNED],
}

impl<const MAX_PINNED: usize> HandshakeAdmissionLimiter<MAX_PINNED> {
    /// Normal-battery pinned LoRa pre-AEAD check refill interval (`62 ms` ≈ `16/s`, burst `4`).
    pub const PINNED_GLOBAL_INTERVAL_MS: u16 = 62;
    /// Normal-battery pinned LoRa global burst capacity.
    pub const PINNED_GLOBAL_BURST: u8 = 4;
    /// Normal-battery per-pinned-slot LoRa check refill interval (`125 ms` = `8/s`, burst `4`).
    pub const PINNED_PEER_INTERVAL_MS: u16 = 125;
    /// Normal-battery per-pinned-slot LoRa burst capacity.
    pub const PINNED_PEER_BURST: u8 = 4;
    /// Low-battery (`< 20%` / battery-critical) pinned LoRa global interval (`250 ms` = `4/s`).
    pub const PINNED_LOW_BATT_GLOBAL_INTERVAL_MS: u16 = 250;
    /// Low-battery pinned LoRa global burst capacity.
    pub const PINNED_LOW_BATT_GLOBAL_BURST: u8 = 2;
    /// Low-battery per-pinned-slot LoRa interval (`500 ms` = `2/s`, burst `2`).
    pub const PINNED_LOW_BATT_PEER_INTERVAL_MS: u16 = 500;
    /// Low-battery per-pinned-slot LoRa burst capacity.
    pub const PINNED_LOW_BATT_PEER_BURST: u8 = 2;
    /// Observed (unpinned beacon-learned) LoRa check interval (`250 ms` = `4/s`, burst `2`).
    pub const OBSERVED_INTERVAL_MS: u16 = 250;
    /// Observed LoRa burst capacity.
    pub const OBSERVED_BURST: u8 = 2;
    /// Dedicated SOS open-rescue LoRa check interval (`125 ms` = `8/s`, burst `4`; never low-batt throttled).
    pub const RESCUE_INTERVAL_MS: u16 = 125;
    /// Dedicated SOS open-rescue LoRa burst capacity.
    pub const RESCUE_BURST: u8 = 4;
    /// Per-BLE-slot pre-AEAD check interval (`250 ms` = `4/s`, burst `2`), isolated from LoRa.
    pub const BLE_SLOT_INTERVAL_MS: u16 = 250;
    /// Per-BLE-slot burst capacity.
    pub const BLE_SLOT_BURST: u8 = 2;
    /// Post-AEAD accepted regular DM handshake / Msg2 TX ceiling (`4/s` global, `RFC-0003 §3.1`).
    pub const MAX_ACCEPTED_PER_SEC: u16 = 4;

    /// Construct with RFC-0003 / Option B defaults.
    #[must_use]
    pub const fn rfc_default() -> Self {
        Self {
            accepted_window_start_ms: 0,
            accepted_count: 0,
            max_accepted_per_sec: Self::MAX_ACCEPTED_PER_SEC,
            low_battery: false,
            pinned_global: SmoothTokenBucket::empty(),
            observed_global: SmoothTokenBucket::empty(),
            rescue_global: SmoothTokenBucket::empty(),
            ble_slots: [SmoothTokenBucket::empty(); HANDSHAKE_BLE_SLOTS],
            pinned_peers: [SmoothTokenBucket::empty(); MAX_PINNED],
        }
    }

    /// All-zero `const` constructor paired with [`Self::configure_rfc_default`] to avoid `.rodata`
    /// initializer bloat in embedded flash.
    #[must_use]
    pub const fn new_zeroed() -> Self {
        Self {
            accepted_window_start_ms: 0,
            accepted_count: 0,
            max_accepted_per_sec: 0,
            low_battery: false,
            pinned_global: SmoothTokenBucket::empty(),
            observed_global: SmoothTokenBucket::empty(),
            rescue_global: SmoothTokenBucket::empty(),
            ble_slots: [SmoothTokenBucket::empty(); HANDSHAKE_BLE_SLOTS],
            pinned_peers: [SmoothTokenBucket::empty(); MAX_PINNED],
        }
    }

    /// Apply RFC-0003 / Option B defaults after [`Self::new_zeroed`].
    pub fn configure_rfc_default(&mut self) {
        self.max_accepted_per_sec = Self::MAX_ACCEPTED_PER_SEC;
    }

    /// Toggle low-battery mode (`< 20%` or `battery_critical`), slowing the pinned LoRa check
    /// lane from `16/s` (per-slot `8/s`) to `4/s` (per-slot `2/s`) without slowing SOS rescue.
    pub fn set_low_battery(&mut self, low: bool) {
        self.low_battery = low;
    }

    /// Current low-battery throttling state.
    #[must_use]
    pub const fn is_low_battery(&self) -> bool {
        self.low_battery
    }

    /// Admit one pre-AEAD single-DH check for a regular `DM_HANDSHAKE` Msg1 whose `src_id` is
    /// already present in `KeyStore`.
    ///
    /// - `ble_slot == Some(slot)`: meters strictly in that BLE slot's own bucket (`4/s`), isolated
    ///   from all LoRa lanes.
    /// - `pinned_slot == Some(slot)`: atomically requires both a per-pinned-slot token (`8/s`
    ///   normal, `2/s` low-battery) and a pinned-global token (`16/s` normal, `4/s` low-battery)
    ///   so spoofing Friend A never drains Friend B's global headroom.
    /// - `pinned_slot == None` (observed peer): meters in the separate `4/s` observed lane.
    pub fn allow_dm_check(
        &mut self,
        pinned_slot: Option<usize>,
        ble_slot: Option<usize>,
        now_ms: u64,
    ) -> bool {
        if let Some(slot) = ble_slot {
            return self.ble_slots.get_mut(slot).is_some_and(|b| {
                b.try_take(now_ms, Self::BLE_SLOT_INTERVAL_MS, Self::BLE_SLOT_BURST)
            });
        }
        if let Some(slot) = pinned_slot {
            let (g_int, g_burst, p_int, p_burst) = if self.low_battery {
                (
                    Self::PINNED_LOW_BATT_GLOBAL_INTERVAL_MS,
                    Self::PINNED_LOW_BATT_GLOBAL_BURST,
                    Self::PINNED_LOW_BATT_PEER_INTERVAL_MS,
                    Self::PINNED_LOW_BATT_PEER_BURST,
                )
            } else {
                (
                    Self::PINNED_GLOBAL_INTERVAL_MS,
                    Self::PINNED_GLOBAL_BURST,
                    Self::PINNED_PEER_INTERVAL_MS,
                    Self::PINNED_PEER_BURST,
                )
            };
            self.pinned_global.refill(now_ms, g_int, g_burst);
            if let Some(peer_b) = self.pinned_peers.get_mut(slot) {
                peer_b.refill(now_ms, p_int, p_burst);
                if peer_b.tokens == 0 || self.pinned_global.tokens == 0 {
                    return false;
                }
                peer_b.tokens -= 1;
                self.pinned_global.tokens -= 1;
                return true;
            }
            if self.pinned_global.tokens == 0 {
                return false;
            }
            self.pinned_global.tokens -= 1;
            return true;
        }
        self.observed_global
            .try_take(now_ms, Self::OBSERVED_INTERVAL_MS, Self::OBSERVED_BURST)
    }

    /// Admit one pre-AEAD single-DH check for an `open_x25519` post-SOS rescue Msg1.
    ///
    /// Uses a dedicated LoRa rescue lane (`8/s`, burst `4`) that is never shared with regular DM
    /// lanes and never throttled on low battery. BLE rescue frames meter in their own BLE slot.
    pub fn allow_rescue_check(&mut self, ble_slot: Option<usize>, now_ms: u64) -> bool {
        if let Some(slot) = ble_slot {
            return self.ble_slots.get_mut(slot).is_some_and(|b| {
                b.try_take(now_ms, Self::BLE_SLOT_INTERVAL_MS, Self::BLE_SLOT_BURST)
            });
        }
        self.rescue_global
            .try_take(now_ms, Self::RESCUE_INTERVAL_MS, Self::RESCUE_BURST)
    }

    /// Post-AEAD accepted regular DM handshake / Msg2 TX cap (`4/s` global, `RFC-0003 §3.1`).
    ///
    /// Called strictly *after* `NoiseHandshake::read_msg1_bound` succeeds so forged junk frames
    /// never spend accepted-handshake slots.
    pub fn allow_dm_accept(&mut self, now_ms: u64) -> bool {
        if self.max_accepted_per_sec == 0 {
            return false;
        }
        if self.accepted_count == 0 || now_ms.saturating_sub(self.accepted_window_start_ms) >= 1_000
        {
            self.accepted_window_start_ms = now_ms;
            self.accepted_count = 0;
        }
        if self.accepted_count >= self.max_accepted_per_sec {
            return false;
        }
        self.accepted_count = self.accepted_count.saturating_add(1);
        true
    }
}

/// Default RFC-0004 §2.3 bounded local reliable DM queue capacity (`MAX_LOCAL_PENDING = 8`).
pub const MAX_LOCAL_PENDING_DM: usize = 8;
/// Maximum total transmission attempts per reliable DM (initial + 1 directed retry + 1 fallback flood).
pub const MAX_RELIABLE_DM_ATTEMPTS: u8 = 3;

/// Isolation class for DM sessions and pending reliable DM retries (`RFC-0003 §6.4`, `DE-01 §2.5`).
///
/// Kept `#[repr(u8)]` (`1 B`) so `SessionSlot` and `PendingReliableDm` retain zero RAM growth on
/// nRF52840 (`techo,ble-peripheral`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DmSessionKind {
    /// Standard private node-identity DM session (`dst_tag == node_id[0..4]`).
    Private = 0,
    /// Victim-side RFC-0003 §6.4 `open_x25519` rescue responder session (`dst_tag == open_src_id[0..4]`).
    OpenRescueResponder = 1,
    /// Rescuer-side DE-01 §2.5 `open_x25519` rescue initiator session (`dst_tag == node_id[0..4]`,
    /// strictly isolated from private sessions: no owner eviction, no SKD/Admin/Gateway, no pinning).
    OpenRescueInitiator = 2,
}

impl DmSessionKind {
    /// Returns `true` for either victim-side or rescuer-side open-rescue sessions.
    #[must_use]
    pub const fn is_any_open_rescue(self) -> bool {
        !matches!(self, Self::Private)
    }

    /// Returns `true` iff this is a victim-side `open_x25519` rescue responder session.
    #[must_use]
    pub const fn is_open_rescue_responder(self) -> bool {
        matches!(self, Self::OpenRescueResponder)
    }

    /// Returns `true` iff this is a rescuer-side `DE-01` open-rescue initiator session.
    #[must_use]
    pub const fn is_open_rescue_initiator(self) -> bool {
        matches!(self, Self::OpenRescueInitiator)
    }
}

/// Maximum number of ordinary private DMs held per peer for R-07 v2.3 §5.5 heartbeat delivery
/// (prevents one victim's DMs from exhausting the shared queue).
pub const MAX_HELD_DMS_PER_PEER: usize = 2;
/// Maximum total number of heartbeat-held / deferred private DMs across ALL peers
/// (`R-07 Part 1 v4 B2`: caps held DMs at 4 of `MAX_LOCAL_PENDING_DM = 8` so 4 off-home victims
/// can never fill the entire reliable queue and starve rescue-class DMs).
pub const MAX_HELD_DMS_TOTAL: usize = 4;

#[derive(Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
struct PendingReliableDm {
    used: bool,
    via_ble: bool,
    is_recovery_reply: bool,
    hold_for_heartbeat: bool,
    session_kind: DmSessionKind,
    peer_id: [u8; 8],
    epoch: u16,
    seq: u32,
    attempts_sent: u8,
    /// `true` when `frame[..frame_len]` holds unencrypted CBOR plaintext deferred until
    /// heartbeat/cancel/expiry release (`R-07 Part 1 v3`: encrypts with a fresh `(epoch, seq)`
    /// at release time so hours of intervening traffic never cause `RejectReplay`).
    held_plaintext: bool,
    /// Original `hop_start` saved for deferred plaintext encryption at release time.
    held_hop_start: u8,
    retry_interval_ms: u64,
    next_retry_ms: u64,
    frame_len: usize,
    frame: [u8; LORA_MAX_FRAME_LEN],
}

impl PendingReliableDm {
    const fn empty() -> Self {
        Self {
            used: false,
            via_ble: false,
            is_recovery_reply: false,
            hold_for_heartbeat: false,
            session_kind: DmSessionKind::Private,
            peer_id: [0u8; 8],
            epoch: 0,
            seq: 0,
            attempts_sent: 0,
            held_plaintext: false,
            held_hop_start: 0,
            retry_interval_ms: 0,
            next_retry_ms: 0,
            frame_len: 0,
            frame: [0u8; LORA_MAX_FRAME_LEN],
        }
    }
}

/// Action emitted when a reliable DM retry timer fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ReliableRetryTx {
    /// Destination `NodeId`.
    pub peer_id: [u8; 8],
    /// Wire byte length copied into caller's output buffer.
    pub frame_len: usize,
    /// Attempt number (`2` = directed retry, `3` = final `TRANSIT_FALLBACK_FLOOD`).
    pub attempt: u8,
    /// `true` when `NextHopTable` cleared after 2 failures and frame was switched to managed flood.
    pub is_fallback_flood: bool,
    /// `true` when this reliable DM was originated on BLE (`KS-BLE-1`) and MUST retry over BLE
    /// only (never leaking onto LoRa RF).
    pub via_ble: bool,
    /// `true` when this retry belongs to a `SenderKeyReq` reply (metered under the reply budget).
    pub is_recovery_reply: bool,
    /// `true` when this retry belongs to an RFC-0003 §6.4 `open_x25519` rescue DM (either victim
    /// responder or rescuer initiator — must retry on the SOS rendezvous preset and never trigger
    /// private node-identity re-handshakes).
    pub is_open_rescue: bool,
    /// Exact three-way DM session kind (`Private`, `OpenRescueResponder`, or `OpenRescueInitiator`).
    pub session_kind: DmSessionKind,
}

/// RFC-0004 §2.3 & §2.4 zero-heap bounded reliable DM retransmission queue.
///
/// Cancelled strictly by cryptographically verified `ACK_RECEIPT`s — never by unverified echoes.
#[derive(Clone)]
pub struct ReliableDmQueue<const CAP: usize> {
    slots: [PendingReliableDm; CAP],
}

impl<const CAP: usize> ReliableDmQueue<CAP> {
    /// Create an empty reliable DM queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [PendingReliableDm::empty(); CAP],
        }
    }

    /// Returns `true` when all reliable DM queue slots are currently occupied (`KC-45`).
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.slots.iter().all(|s| s.used)
    }

    /// Returns `true` when at least one unacknowledged reliable DM for `peer_id` is in flight (`KC-22`).
    #[must_use]
    pub fn has_pending_for(&self, peer_id: &[u8; 8]) -> bool {
        self.slots.iter().any(|s| s.used && &s.peer_id == peer_id)
    }

    /// Returns `true` when at least one unacknowledged reliable DM of exact `kind` is in flight for
    /// `peer_id`.
    #[must_use]
    pub fn has_pending_for_session_kind(&self, peer_id: &[u8; 8], kind: DmSessionKind) -> bool {
        self.slots
            .iter()
            .any(|s| s.used && &s.peer_id == peer_id && s.session_kind == kind)
    }

    /// Remove all pending reliable DMs for `peer_id` matching `is_open_rescue` (`Private` vs
    /// `OpenRescueResponder`) so tearing down a private session never purges an active rescue DM
    /// (and vice versa).
    pub fn purge_peer_kind(&mut self, peer_id: &[u8; 8], is_open_rescue: bool) -> usize {
        let kind = if is_open_rescue {
            DmSessionKind::OpenRescueResponder
        } else {
            DmSessionKind::Private
        };
        self.purge_peer_session_kind(peer_id, kind)
    }

    /// Remove all pending reliable DMs for `peer_id` matching the exact [`DmSessionKind`]
    /// (`Private`, `OpenRescueResponder`, or `OpenRescueInitiator`).
    pub fn purge_peer_session_kind(&mut self, peer_id: &[u8; 8], kind: DmSessionKind) -> usize {
        let mut purged = 0usize;
        for slot in &mut self.slots {
            if slot.used && &slot.peer_id == peer_id && slot.session_kind == kind {
                if slot.held_plaintext {
                    slot.frame.zeroize();
                }
                *slot = PendingReliableDm::empty();
                purged += 1;
            }
        }
        purged
    }

    /// Remove stale **already-encrypted** reliable DMs for `peer_id` matching `kind` (`KC-46`)
    /// while preserving unencrypted `held_plaintext` heartbeat slots so a same-peer re-handshake or
    /// pending-session promotion encrypts the held plaintext under the fresh session keys on release.
    pub fn purge_peer_encrypted_session_kind(
        &mut self,
        peer_id: &[u8; 8],
        kind: DmSessionKind,
    ) -> usize {
        let mut purged = 0usize;
        for slot in &mut self.slots {
            if slot.used
                && !slot.held_plaintext
                && &slot.peer_id == peer_id
                && slot.session_kind == kind
            {
                *slot = PendingReliableDm::empty();
                purged += 1;
            }
        }
        purged
    }

    /// Purge all pending reliable DMs addressed to `peer_id` (called on session teardown or
    /// replacement so stale DMs from an old session never tear down a fresh one, `KC-46`).
    pub fn purge_peer(&mut self, peer_id: &[u8; 8]) -> usize {
        let mut purged = 0usize;
        for slot in &mut self.slots {
            if slot.used && &slot.peer_id == peer_id {
                if slot.held_plaintext {
                    slot.frame.zeroize();
                }
                *slot = PendingReliableDm::empty();
                purged += 1;
            }
        }
        purged
    }

    /// Track an outbound `want_ack` DM frame (attempt 1 already sent at `now_ms`).
    ///
    /// Security (`KC-45`, RFC-0004 §2.3): NEVER silently overwrite an unreported pending or
    /// awaiting-exhaustion slot — returns `false` when full so the caller surfaces an explicit
    /// error/counter and `poll_exhausted` always fires.
    pub fn track(
        &mut self,
        peer_id: [u8; 8],
        epoch: u16,
        seq: u32,
        frame: &[u8],
        retry_interval_ms: u64,
        now_ms: u64,
    ) -> bool {
        self.track_with_opts(
            peer_id,
            epoch,
            seq,
            frame,
            retry_interval_ms,
            now_ms,
            false,
            false,
        )
    }

    /// Track an outbound `want_ack` DM frame together with its originating transport (`via_ble`),
    /// ensuring BLE-originated reliable DMs retry strictly over BLE and never leak onto LoRa RF.
    #[allow(clippy::too_many_arguments)]
    pub fn track_with_transport(
        &mut self,
        peer_id: [u8; 8],
        epoch: u16,
        seq: u32,
        frame: &[u8],
        retry_interval_ms: u64,
        now_ms: u64,
        via_ble: bool,
    ) -> bool {
        self.track_with_opts(
            peer_id,
            epoch,
            seq,
            frame,
            retry_interval_ms,
            now_ms,
            via_ble,
            false,
        )
    }

    /// Track an outbound `want_ack` DM frame with explicit `is_recovery_reply` classification.
    #[allow(clippy::too_many_arguments)]
    pub fn track_with_recovery(
        &mut self,
        peer_id: [u8; 8],
        epoch: u16,
        seq: u32,
        frame: &[u8],
        retry_interval_ms: u64,
        now_ms: u64,
        is_recovery_reply: bool,
    ) -> bool {
        self.track_with_opts(
            peer_id,
            epoch,
            seq,
            frame,
            retry_interval_ms,
            now_ms,
            false,
            is_recovery_reply,
        )
    }

    /// Track an outbound `want_ack` DM frame with both `via_ble` and `is_recovery_reply` tags.
    #[allow(clippy::too_many_arguments)]
    pub fn track_with_opts(
        &mut self,
        peer_id: [u8; 8],
        epoch: u16,
        seq: u32,
        frame: &[u8],
        retry_interval_ms: u64,
        now_ms: u64,
        via_ble: bool,
        is_recovery_reply: bool,
    ) -> bool {
        self.track_with_rescue_opts(
            peer_id,
            epoch,
            seq,
            frame,
            retry_interval_ms,
            now_ms,
            via_ble,
            is_recovery_reply,
            false,
        )
    }

    /// Track an outbound `want_ack` DM frame with `via_ble`, `is_recovery_reply`, and
    /// `is_open_rescue` tags (`Private` vs `OpenRescueResponder`).
    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    pub fn track_with_rescue_opts(
        &mut self,
        peer_id: [u8; 8],
        epoch: u16,
        seq: u32,
        frame: &[u8],
        retry_interval_ms: u64,
        now_ms: u64,
        via_ble: bool,
        is_recovery_reply: bool,
        is_open_rescue: bool,
    ) -> bool {
        let kind = if is_open_rescue {
            DmSessionKind::OpenRescueResponder
        } else {
            DmSessionKind::Private
        };
        self.track_with_session_kind(
            peer_id,
            epoch,
            seq,
            frame,
            retry_interval_ms,
            now_ms,
            via_ble,
            is_recovery_reply,
            kind,
        )
    }

    /// Returns `true` when the queue has capacity for a `want_ack` DM of `session_kind`
    /// (`R-07 Part 1 v4 B2`: open-rescue DMs can reclaim a heartbeat-held/deferred `Private` slot
    /// if the queue is full so held DMs can NEVER block rescue-initiator or rescue-responder DMs,
    /// while preserving existing active in-flight private DM `TableFull` semantics).
    #[must_use]
    pub fn has_capacity_for(&self, session_kind: DmSessionKind) -> bool {
        if !self.is_full() {
            return true;
        }
        session_kind.is_any_open_rescue()
            && self.slots.iter().any(|s| {
                s.used
                    && s.session_kind == DmSessionKind::Private
                    && (s.hold_for_heartbeat || s.held_plaintext)
            })
    }

    /// Track an outbound `want_ack` DM frame with exact three-way [`DmSessionKind`] isolation.
    #[allow(clippy::too_many_arguments)]
    pub fn track_with_session_kind(
        &mut self,
        peer_id: [u8; 8],
        epoch: u16,
        seq: u32,
        frame: &[u8],
        retry_interval_ms: u64,
        now_ms: u64,
        via_ble: bool,
        is_recovery_reply: bool,
        session_kind: DmSessionKind,
    ) -> bool {
        self.track_with_session_kind_evict(
            peer_id,
            epoch,
            seq,
            frame,
            retry_interval_ms,
            now_ms,
            via_ble,
            is_recovery_reply,
            session_kind,
        )
        .0
    }

    /// Track an outbound `want_ack` DM frame with exact three-way [`DmSessionKind`] isolation,
    /// returning `(tracked, evicted_held_peer)` where `evicted_held_peer` is `Some(peer_id)` if
    /// a rescue DM reclaimed an occupied heartbeat-held `Private` slot (`R-07 Part 1 v4b Q1`).
    #[allow(clippy::too_many_arguments)]
    pub fn track_with_session_kind_evict(
        &mut self,
        peer_id: [u8; 8],
        epoch: u16,
        seq: u32,
        frame: &[u8],
        retry_interval_ms: u64,
        now_ms: u64,
        via_ble: bool,
        is_recovery_reply: bool,
        session_kind: DmSessionKind,
    ) -> (bool, Option<[u8; 8]>) {
        if frame.is_empty() || frame.len() > LORA_MAX_FRAME_LEN {
            return (false, None);
        }
        let target_idx = self.slots.iter().position(|s| !s.used).or_else(|| {
            if !session_kind.is_any_open_rescue() {
                return None;
            }
            // Rescue priority (`R-07 Part 1 v4 B2`): if all 8 slots are occupied, reclaim a
            // heartbeat-held/deferred `Private` slot (zeroizing its plaintext buffer before reuse)
            // so held DMs can never block rescue DMs.
            self.slots
                .iter()
                .enumerate()
                .filter(|(_, s)| {
                    s.used
                        && s.session_kind == DmSessionKind::Private
                        && (s.hold_for_heartbeat || s.held_plaintext)
                })
                .min_by_key(|(_, s)| (u8::from(!s.hold_for_heartbeat), s.seq))
                .map(|(i, _)| i)
        });
        if let Some(idx) = target_idx {
            if let Some(slot) = self.slots.get_mut(idx) {
                let evicted_peer = if slot.used {
                    let prev_peer = slot.peer_id;
                    slot.frame.zeroize();
                    Some(prev_peer)
                } else {
                    None
                };
                slot.used = true;
                slot.via_ble = via_ble;
                slot.is_recovery_reply = is_recovery_reply;
                slot.hold_for_heartbeat = false;
                slot.held_plaintext = false;
                slot.held_hop_start = 0;
                slot.session_kind = session_kind;
                slot.peer_id = peer_id;
                slot.epoch = epoch;
                slot.seq = seq;
                slot.attempts_sent = 1;
                slot.retry_interval_ms = retry_interval_ms.max(500);
                slot.next_retry_ms = now_ms.saturating_add(slot.retry_interval_ms);
                slot.frame_len = frame.len();
                if let Some(dst) = slot.frame.get_mut(..frame.len()) {
                    dst.copy_from_slice(frame);
                }
                return (true, evicted_peer);
            }
        }
        (false, None)
    }

    /// Number of currently heartbeat-held private DMs queued for `peer_id` (`R-07 v2.3 §2`).
    #[must_use]
    pub fn held_count_for(&self, peer_id: &[u8; 8]) -> usize {
        self.slots
            .iter()
            .filter(|s| {
                s.used
                    && s.hold_for_heartbeat
                    && s.session_kind == DmSessionKind::Private
                    && &s.peer_id == peer_id
            })
            .count()
    }

    /// Returns `true` iff `peer_id` has any heartbeat-held or released-awaiting-encryption
    /// deferred plaintext `Private` DM slot (`Medium #5`).
    #[must_use]
    pub fn has_held_or_deferred_for(&self, peer_id: &[u8; 8]) -> bool {
        self.slots.iter().any(|s| {
            s.used
                && (s.hold_for_heartbeat || s.held_plaintext)
                && s.session_kind == DmSessionKind::Private
                && &s.peer_id == peer_id
        })
    }

    /// Total number of currently heartbeat-held or deferred plaintext private DMs across all peers
    /// (`R-07 Part 1 v4 B2`, capped at [`MAX_HELD_DMS_TOTAL`]).
    #[must_use]
    pub fn held_count_total(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| {
                s.used
                    && (s.hold_for_heartbeat || s.held_plaintext)
                    && s.session_kind == DmSessionKind::Private
            })
            .count()
    }

    /// Enqueue an unencrypted private DM CBOR payload held for the recipient's next off-home SOS
    /// heartbeat check-in (`R-07 Part 1 v3/v4`): defers wire sequence allocation and Noise
    /// encryption until release time so hours of intervening group/DM frames never cause
    /// `RejectReplay`. Capped at [`MAX_HELD_DMS_PER_PEER`] (`2`) per peer and
    /// [`MAX_HELD_DMS_TOTAL`] (`4`) globally.
    pub fn track_held_plaintext_for_heartbeat(
        &mut self,
        peer_id: [u8; 8],
        hop_start: u8,
        payload_cbor: &[u8],
        retry_interval_ms: u64,
    ) -> bool {
        if payload_cbor.is_empty()
            || payload_cbor.len() > LORA_MAX_FRAME_LEN
            || self.held_count_for(&peer_id) >= MAX_HELD_DMS_PER_PEER
            || self.held_count_total() >= MAX_HELD_DMS_TOTAL
        {
            return false;
        }
        let next_fifo = self
            .slots
            .iter()
            .filter(|s| {
                s.used
                    && s.hold_for_heartbeat
                    && s.held_plaintext
                    && s.session_kind == DmSessionKind::Private
                    && s.peer_id == peer_id
            })
            .map(|s| s.seq)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let target_idx = self.slots.iter().position(|s| !s.used);
        if let Some(idx) = target_idx {
            if let Some(slot) = self.slots.get_mut(idx) {
                slot.used = true;
                slot.via_ble = false;
                slot.is_recovery_reply = false;
                slot.hold_for_heartbeat = true;
                slot.held_plaintext = true;
                slot.held_hop_start = hop_start;
                slot.session_kind = DmSessionKind::Private;
                slot.peer_id = peer_id;
                slot.epoch = 0;
                slot.seq = next_fifo;
                slot.attempts_sent = 0;
                slot.retry_interval_ms = retry_interval_ms.max(500);
                slot.next_retry_ms = u64::MAX;
                slot.frame_len = payload_cbor.len();
                if let Some(dst) = slot.frame.get_mut(..payload_cbor.len()) {
                    dst.copy_from_slice(payload_cbor);
                }
                return true;
            }
        }
        false
    }

    /// Pop the earliest due released plaintext DM (`!hold_for_heartbeat && held_plaintext`) so
    /// `KestrelNode` can allocate a fresh `(epoch, seq)` and encrypt under the peer's current
    /// `Private` session at transmit time (`R-07 Part 1 v3/v4`), zeroizing the queue slot and
    /// returning `(slot_idx, peer_id, hop_start, fifo_seq, retry_interval_ms, len)` so transient
    /// send failures (`DutyCycleExceeded` / `TableFull`) can restore it cleanly (`B1`).
    pub fn take_due_held_plaintext(
        &mut self,
        now_ms: u64,
        out_payload: &mut [u8],
    ) -> Option<(usize, [u8; 8], u8, u32, u64, usize)> {
        let mut best_idx: Option<usize> = None;
        let mut best_key: (u64, u32) = (u64::MAX, u32::MAX);
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.used
                && !slot.hold_for_heartbeat
                && slot.held_plaintext
                && now_ms >= slot.next_retry_ms
            {
                let key = (slot.next_retry_ms, slot.seq);
                if best_idx.is_none() || key < best_key {
                    best_idx = Some(i);
                    best_key = key;
                }
            }
        }
        let idx = best_idx?;
        let slot = self.slots.get_mut(idx)?;
        let len = slot.frame_len;
        let (src, dst) = (slot.frame.get(..len)?, out_payload.get_mut(..len)?);
        dst.copy_from_slice(src);
        let peer_id = slot.peer_id;
        let hop_start = slot.held_hop_start;
        let fifo_seq = slot.seq;
        let retry_ms = slot.retry_interval_ms;
        slot.frame.zeroize();
        *slot = PendingReliableDm::empty();
        Some((idx, peer_id, hop_start, fifo_seq, retry_ms, len))
    }

    /// Restore a released plaintext DM back into `slot_idx` (or any free slot) with retry backoff
    /// after a transient send error (`DutyCycleExceeded` / `TableFull`) so it is never silently
    /// discarded (`R-07 Part 1 v4 B1`).
    #[allow(clippy::too_many_arguments)]
    pub fn restore_released_held_plaintext(
        &mut self,
        slot_idx: usize,
        peer_id: [u8; 8],
        hop_start: u8,
        fifo_seq: u32,
        payload_cbor: &[u8],
        retry_interval_ms: u64,
        next_retry_ms: u64,
    ) -> bool {
        if payload_cbor.is_empty() || payload_cbor.len() > LORA_MAX_FRAME_LEN {
            return false;
        }
        let target_idx = if self.slots.get(slot_idx).is_some_and(|s| !s.used) {
            Some(slot_idx)
        } else {
            self.slots.iter().position(|s| !s.used)
        };
        if let Some(idx) = target_idx {
            if let Some(slot) = self.slots.get_mut(idx) {
                slot.used = true;
                slot.via_ble = false;
                slot.is_recovery_reply = false;
                slot.hold_for_heartbeat = false;
                slot.held_plaintext = true;
                slot.held_hop_start = hop_start;
                slot.session_kind = DmSessionKind::Private;
                slot.peer_id = peer_id;
                slot.epoch = 0;
                slot.seq = fifo_seq;
                slot.attempts_sent = 0;
                slot.retry_interval_ms = retry_interval_ms.max(500);
                slot.next_retry_ms = next_retry_ms;
                slot.frame_len = payload_cbor.len();
                if let Some(dst) = slot.frame.get_mut(..payload_cbor.len()) {
                    dst.copy_from_slice(payload_cbor);
                }
                return true;
            }
        }
        false
    }

    /// Returns `true` when at least one heartbeat-held DM has been released and is awaiting its
    /// initial transmit window (e.g. during a 0–2 s heartbeat release jitter before R4 listen).
    #[must_use]
    pub fn has_pending_released_held_dm(&self) -> bool {
        self.slots
            .iter()
            .any(|s| s.used && !s.hold_for_heartbeat && (s.held_plaintext || s.attempts_sent == 0))
    }

    /// Release at most ONE heartbeat-held DM for `peer_id` (oldest by `(epoch, seq)`) to send at
    /// `send_at_ms` (`R-07 v2.2 §5.5` rule 3: one held DM per sender per heartbeat window).
    pub fn release_one_held_for_heartbeat(&mut self, peer_id: &[u8; 8], send_at_ms: u64) -> bool {
        let mut best_idx: Option<usize> = None;
        let mut best_key: (u16, u32) = (u16::MAX, u32::MAX);
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.used
                && slot.hold_for_heartbeat
                && slot.session_kind == DmSessionKind::Private
                && &slot.peer_id == peer_id
            {
                let key = (slot.epoch, slot.seq);
                if best_idx.is_none() || key < best_key {
                    best_idx = Some(i);
                    best_key = key;
                }
            }
        }
        if let Some(idx) = best_idx {
            if let Some(slot) = self.slots.get_mut(idx) {
                slot.hold_for_heartbeat = false;
                slot.next_retry_ms = send_at_ms;
                return true;
            }
        }
        false
    }

    /// Release ALL heartbeat-held DMs for `peer_id` (on stand-down, `DISTRESS_CANCEL`, or hold
    /// expiry) so ordinary reliable DM delivery resumes immediately (`R-07 v2.2 §5.5` rule 4).
    pub fn release_all_held_for_peer(&mut self, peer_id: &[u8; 8], now_ms: u64) -> usize {
        let mut released = 0usize;
        for slot in &mut self.slots {
            if slot.used
                && slot.hold_for_heartbeat
                && slot.session_kind == DmSessionKind::Private
                && &slot.peer_id == peer_id
            {
                slot.hold_for_heartbeat = false;
                slot.next_retry_ms = now_ms;
                released += 1;
            }
        }
        released
    }

    /// Release ALL heartbeat-held DMs across all peers (e.g. when this device activates its own
    /// real SOS, `R-07 Part 1 v4 B2`).
    pub fn release_all_held(&mut self, now_ms: u64) -> usize {
        let mut released = 0usize;
        for slot in &mut self.slots {
            if slot.used && slot.hold_for_heartbeat && slot.session_kind == DmSessionKind::Private {
                slot.hold_for_heartbeat = false;
                slot.next_retry_ms = now_ms;
                released += 1;
            }
        }
        released
    }

    /// Cancel a pending reliable DM ONLY after cryptographic `ACK_RECEIPT` verification succeeds.
    pub fn acknowledge(&mut self, peer_id: [u8; 8], acked_epoch: u16, acked_seq: u32) -> bool {
        self.acknowledge_with_sack(peer_id, acked_epoch, acked_seq, 0) > 0
    }

    /// Cancel the primary acknowledged DM `(peer_id, acked_epoch, acked_seq)` plus any pending
    /// reliable DMs from the same `(peer_id, acked_epoch)` indicated by `sack_bitmap`
    /// (`RFC-0003 §4`).
    ///
    /// Bit `i` (`0..16`, mask `1u16 << i`) corresponds to `(acked_epoch, acked_seq - 1 - i)` when
    /// `acked_seq > i + 1`; sequence `0`, other epochs, and other peers are never matched.
    /// Returns the number of cleared queue slots.
    pub fn acknowledge_with_sack(
        &mut self,
        peer_id: [u8; 8],
        acked_epoch: u16,
        acked_seq: u32,
        sack_bitmap: u16,
    ) -> u8 {
        self.acknowledge_with_sack_kind(peer_id, acked_epoch, acked_seq, sack_bitmap, false)
    }

    /// Cancel pending reliable DM(s) matching `(peer_id, acked_epoch, acked_seq / sack_bitmap)`
    /// strictly within the matching session kind (`Private` vs `OpenRescueResponder`).
    pub fn acknowledge_with_sack_kind(
        &mut self,
        peer_id: [u8; 8],
        acked_epoch: u16,
        acked_seq: u32,
        sack_bitmap: u16,
        is_open_rescue: bool,
    ) -> u8 {
        let kind = if is_open_rescue {
            DmSessionKind::OpenRescueResponder
        } else {
            DmSessionKind::Private
        };
        self.acknowledge_with_sack_session_kind(peer_id, acked_epoch, acked_seq, sack_bitmap, kind)
    }

    /// Cancel pending reliable DM(s) matching `(peer_id, acked_epoch, acked_seq / sack_bitmap)`
    /// strictly within the exact [`DmSessionKind`] so private, victim-rescue, and
    /// rescuer-initiator ACKs never cancel across isolation boundaries.
    pub fn acknowledge_with_sack_session_kind(
        &mut self,
        peer_id: [u8; 8],
        acked_epoch: u16,
        acked_seq: u32,
        sack_bitmap: u16,
        session_kind: DmSessionKind,
    ) -> u8 {
        if acked_epoch == 0 || acked_seq == 0 {
            return 0;
        }
        let mut cleared = 0u8;
        for slot in &mut self.slots {
            if !slot.used
                || slot.held_plaintext
                || slot.session_kind != session_kind
                || slot.peer_id != peer_id
                || slot.epoch != acked_epoch
            {
                continue;
            }
            let matched = if slot.seq == acked_seq {
                true
            } else if sack_bitmap != 0 && slot.seq != 0 && slot.seq < acked_seq {
                let delta = acked_seq - slot.seq;
                delta <= 16 && ((sack_bitmap >> (delta - 1)) & 1) != 0
            } else {
                false
            };
            if matched {
                *slot = PendingReliableDm::empty();
                cleared = cleared.saturating_add(1);
            }
        }
        cleared
    }

    /// Poll for a reliable DM whose final attempt (#3) has timed out without receiving an ACK (`KC-04`).
    ///
    /// Fires at most once per exhausted DM, strictly after the final attempt's ACK window expires.
    pub fn poll_exhausted(&mut self, now_ms: u64) -> Option<[u8; 8]> {
        self.poll_exhausted_with_transport(now_ms)
            .map(|(peer_id, _)| peer_id)
    }

    /// Poll for a reliable DM whose final attempt (#3) has timed out without receiving an ACK,
    /// returning `(peer_id, via_ble)` for non-reply DMs while silently dropping exhausted
    /// `is_recovery_reply` slots (preventing hostile responder-side KC-04 teardowns).
    pub fn poll_exhausted_with_transport(&mut self, now_ms: u64) -> Option<([u8; 8], bool)> {
        while let Some((peer_id, via_ble, is_reply)) = self.poll_exhausted_detailed(now_ms) {
            if is_reply {
                continue;
            }
            return Some((peer_id, via_ble));
        }
        None
    }

    /// Silently cancel any pending `is_recovery_reply` slot for `peer_id` (used when the
    /// responder's own reply airtime budget refuses a retry so honest requesters are neither
    /// charged failed attempts nor falsely downgraded to single-shot).
    pub fn cancel_recovery_reply_for(&mut self, peer_id: &[u8; 8]) {
        for slot in &mut self.slots {
            if slot.used && slot.is_recovery_reply && &slot.peer_id == peer_id {
                *slot = PendingReliableDm::empty();
            }
        }
    }

    /// Poll for any exhausted reliable DM slot, returning `(peer_id, via_ble, is_recovery_reply)`
    /// so callers can downgrade unACKed `SenderKeyReq` requesters to single-shot without
    /// triggering responder-side KC-04 DM teardown.
    pub fn poll_exhausted_detailed(&mut self, now_ms: u64) -> Option<([u8; 8], bool, bool)> {
        self.poll_exhausted_with_rescue(now_ms)
            .map(|(peer_id, via_ble, is_reply, _)| (peer_id, via_ble, is_reply))
    }

    /// Poll for an exhausted reliable DM returning `(peer_id, via_ble, is_recovery_reply, is_open_rescue)`.
    pub fn poll_exhausted_with_rescue(
        &mut self,
        now_ms: u64,
    ) -> Option<([u8; 8], bool, bool, bool)> {
        self.poll_exhausted_with_session_kind(now_ms)
            .map(|(peer_id, via_ble, is_reply, kind)| {
                (peer_id, via_ble, is_reply, kind.is_any_open_rescue())
            })
    }

    /// Poll for an exhausted reliable DM returning `(peer_id, via_ble, is_recovery_reply, session_kind)`.
    pub fn poll_exhausted_with_session_kind(
        &mut self,
        now_ms: u64,
    ) -> Option<([u8; 8], bool, bool, DmSessionKind)> {
        for slot in &mut self.slots {
            if slot.used
                && !slot.hold_for_heartbeat
                && !slot.held_plaintext
                && slot.attempts_sent >= MAX_RELIABLE_DM_ATTEMPTS
                && now_ms >= slot.next_retry_ms
            {
                let peer_id = slot.peer_id;
                let via_ble = slot.via_ble;
                let is_reply = slot.is_recovery_reply;
                let kind = slot.session_kind;
                *slot = PendingReliableDm::empty();
                return Some((peer_id, via_ble, is_reply, kind));
            }
        }
        None
    }

    /// Poll for the next due retransmission at `now_ms`.
    ///
    /// On failure #2 (or final attempt #3), clears `next_hops` for `peer_id` and sets
    /// `next_hop = 0` + `TRANSIT_FALLBACK_FLOOD` in the mutable prefix (`RFC-0004 §2.3`).
    pub fn poll_due_retry<const N: usize>(
        &mut self,
        now_ms: u64,
        next_hops: &mut NextHopTable<N>,
        out: &mut [u8],
    ) -> Option<ReliableRetryTx> {
        for slot in &mut self.slots {
            if !slot.used
                || slot.hold_for_heartbeat
                || slot.held_plaintext
                || now_ms < slot.next_retry_ms
            {
                continue;
            }
            if slot.attempts_sent >= MAX_RELIABLE_DM_ATTEMPTS {
                continue;
            }
            let is_initial_release = slot.attempts_sent == 0;
            let cleared =
                if is_initial_release || slot.via_ble || slot.session_kind.is_any_open_rescue() {
                    false
                } else {
                    next_hops.record_failure(slot.peer_id)
                };
            slot.attempts_sent = slot.attempts_sent.saturating_add(1);
            let is_fallback_flood = !is_initial_release
                && !slot.via_ble
                && (cleared || slot.attempts_sent >= MAX_RELIABLE_DM_ATTEMPTS);
            if is_fallback_flood {
                if let Some(tf) = slot.frame.get_mut(1) {
                    *tf |= TRANSIT_FALLBACK_FLOOD;
                }
                if let Some(nh) = slot.frame.get_mut(2..4) {
                    nh.copy_from_slice(&0u16.to_le_bytes());
                }
            }
            let len = slot.frame_len;
            if let (Some(src), Some(dst)) = (slot.frame.get(..len), out.get_mut(..len)) {
                dst.copy_from_slice(src);
            } else {
                return None;
            }
            let tx = ReliableRetryTx {
                peer_id: slot.peer_id,
                frame_len: len,
                attempt: slot.attempts_sent,
                is_fallback_flood,
                via_ble: slot.via_ble,
                is_recovery_reply: slot.is_recovery_reply,
                is_open_rescue: slot.session_kind.is_any_open_rescue(),
                session_kind: slot.session_kind,
            };
            // KA-06 / KC-04: initial release of a heartbeat-held DM uses base `retry_interval_ms`
            // before retry #2; subsequent retries apply 1.5x exponential backoff and retain the
            // slot for one final ACK wait window after attempt #3.
            let next_iv = if is_initial_release {
                slot.retry_interval_ms
            } else {
                slot.retry_interval_ms
                    .saturating_add(slot.retry_interval_ms / 2)
            };
            slot.next_retry_ms = now_ms.saturating_add(next_iv);
            return Some(tx);
        }
        None
    }

    /// Number of currently unacknowledged reliable DMs with retries still remaining.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.used && s.attempts_sent < MAX_RELIABLE_DM_ATTEMPTS)
            .count()
    }
}

impl<const CAP: usize> Default for ReliableDmQueue<CAP> {
    fn default() -> Self {
        Self::new()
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

    #[test]
    fn next_hop_table_ttl_and_two_failure_fallback() {
        let mut nh = NextHopTable::<4>::new(ROUTE_TTL_MS);
        let dest = [0xAA; 8];
        nh.learn(dest, 0, 1_000); // 0-hop direct ignored
        assert_eq!(nh.lookup(dest, 1_000), None);
        nh.learn(dest, 0x1234, 1_000);
        assert_eq!(nh.lookup(dest, 2_000), Some(0x1234));
        assert_eq!(nh.active_count(2_000), 1);
        // Failure #1 keeps route; failure #2 clears route and requests FALLBACK_FLOOD
        assert!(!nh.record_failure(dest));
        assert_eq!(nh.lookup(dest, 2_000), Some(0x1234));
        assert!(nh.record_failure(dest));
        assert_eq!(nh.lookup(dest, 2_000), None);
        // TTL expiration (both `lookup` and `lookup_confirmed`)
        nh.learn(dest, 0x5678, 10_000);
        assert_eq!(nh.lookup(dest, 10_000 + ROUTE_TTL_MS - 1), Some(0x5678));
        assert_eq!(nh.lookup(dest, 10_000 + ROUTE_TTL_MS), None);
        assert_eq!(
            nh.lookup_confirmed(dest, 10_000 + ROUTE_TTL_MS - 1),
            Some(0x5678)
        );
        assert_eq!(nh.lookup_confirmed(dest, 10_000 + ROUTE_TTL_MS), None);
        // `dm_only` routes are visible to `lookup` (want_ack DMs) only, NOT `lookup_confirmed`
        // or `lookup_by_tag`, and `record_success` does NOT promote `dm_only` (only `learn` does).
        nh.learn_want_ack_only(dest, 0x2222, 20_000);
        assert_eq!(nh.lookup(dest, 20_500), Some(0x2222));
        assert_eq!(nh.lookup_confirmed(dest, 20_500), None);
        assert_eq!(nh.lookup_by_tag([0xAA; 4], 20_500), None);
        nh.record_success(dest, 20_600);
        assert_eq!(nh.lookup_confirmed(dest, 20_700), None);
        assert_eq!(nh.lookup_by_tag([0xAA; 4], 20_700), None);
        nh.learn(dest, 0x2222, 20_800);
        assert_eq!(nh.lookup_confirmed(dest, 20_900), Some(0x2222));
        assert_eq!(nh.lookup_by_tag([0xAA; 4], 20_900), Some(0x2222));
    }

    #[test]
    fn opaque_relay_and_handshake_limiters_bound_abuse() {
        let mut rl = OpaqueRelayLimiter::<8>::rfc_default();
        let src_a = [1u8; 8];
        for _ in 0..4 {
            assert!(rl.allow(src_a, 1_000));
        }
        // 5th packet from same source within 10s rejected
        assert!(!rl.allow(src_a, 2_000));
        // Distinct sources allowed up to global cap of 20
        for s in 2u8..=5 {
            for _ in 0..4 {
                assert!(rl.allow([s; 8], 2_000));
            }
        }
        assert!(!rl.allow([9u8; 8], 2_000)); // 21st global rejected
                                             // Window resets cleanly after 10s
        assert!(rl.allow(src_a, 12_000));

        let mut hs = HandshakeRateLimiter::<8>::rfc_default();
        assert!(hs.allow([0xBB; 8], false, 5_000));
        assert!(!hs.allow([0xBB; 8], false, 5_050)); // unknown peer throttled for 10s
        assert!(hs.allow([0xCC; 8], true, 5_100));
        assert!(hs.allow([0xCC; 8], true, 5_200));
        assert!(hs.allow([0xCC; 8], true, 5_300));
        assert!(!hs.allow([0xDD; 8], true, 5_400)); // 5th within 1s global cap rejected
        assert!(hs.allow([0xBB; 8], false, 16_000)); // both windows expired
    }

    #[test]
    fn duty_cycle_recovery_counter_independent_of_relays_and_capped() {
        // EU 1%: max_hourly_ms = 36_000 ms, 50% recovery sub-cap = 18_000 ms.
        let mut dc = DutyCycleTracker::new(10, 70);
        // Relays + owner texts use 22_000 ms (> 50% of 36_000 ms); recovery counter is 0.
        dc.record_tx(22_000);
        assert_eq!(dc.recovery_tx_ms(), 0);
        assert!(
            dc.can_transmit_recovery(600, 50),
            "ordinary/relay airtime above 50% must not starve recovery"
        );
        // Recovery uses 10_000 ms (total 32_000 <= 32_400 = 90%, recovery 10_000 <= 18_000): allowed.
        dc.record_tx(10_000);
        dc.record_recovery_tx(10_000);
        assert!(dc.can_transmit_recovery(400, 50));
        // Exceeding 90% owner-reserve ceiling (32_000 + 401 > 32_400) is refused for recovery while
        // owner local TX still has its reserved 10% (3_600 ms) headroom!
        assert!(!dc.can_transmit_recovery(401, 50));
        assert!(dc.can_transmit(3_600, true));

        // Responder replies cap at 35% (12_600 ms) & 75% overall (27_000 ms), preserving >= 15%
        // own-recovery headroom up to 90% against Relay (70%) + Reply (35%/75%) and >= 10% Local headroom.
        let mut dc_rep = DutyCycleTracker::new(10, 70);
        dc_rep.record_tx(12_200);
        dc_rep.record_recovery_reply_tx(12_200);
        assert!(dc_rep.can_transmit_recovery_reply(400, 35, 50));
        assert!(!dc_rep.can_transmit_recovery_reply(401, 35, 50));
        assert!(
            dc_rep.can_transmit_recovery(5_400, 50),
            "own recovery must keep 15% (5_400 ms) dedicated headroom above 35% reply cap"
        );
        for _ in 0..60 {
            dc_rep.advance_minute();
        }
        assert_eq!(
            dc_rep.recovery_reply_tx_ms(),
            0,
            "T6: rolling 60 minutes must clear recovery_reply counter"
        );
        assert_eq!(dc_rep.recovery_tx_ms(), 0);

        // Fresh window: recovery alone hits its own 50% sub-cap (18_000 ms) while owner TX stays open.
        let mut dc2 = DutyCycleTracker::new(10, 70);
        dc2.record_tx(17_600);
        dc2.record_recovery_tx(17_600);
        assert!(
            dc2.can_transmit_recovery(400, 50),
            "must allow up to 50% (kills 10% sub-cap mutant)"
        );
        assert!(
            !dc2.can_transmit_recovery(401, 50),
            "must refuse recovery above its own 50% share (kills cap-removed mutant)"
        );
        assert!(
            dc2.can_transmit(401, true),
            "owner local TX must still have 50% headroom when recovery hits its sub-cap"
        );
        // Rolling 60 minutes clears recovery counter alongside total counter.
        for _ in 0..60 {
            dc2.advance_minute();
        }
        assert_eq!(dc2.recovery_tx_ms(), 0);
        assert_eq!(dc2.total_tx_ms(), 0);
    }

    #[test]
    fn us915_and_eu868_channel_plan_invariants() {
        assert_eq!(KESTREL_US915_CHANNEL_COUNT, 50);
        assert_eq!(us915_channel_freq_hz(0), Some(902_750_000));
        assert_eq!(
            us915_channel_freq_hz(KESTREL_US915_DEFAULT_CHANNEL),
            Some(917_250_000)
        );
        assert_eq!(us915_channel_freq_hz(49), Some(927_250_000));
        assert_eq!(us915_channel_freq_hz(50), None);
        for ch in 0..KESTREL_US915_CHANNEL_COUNT {
            let f = us915_channel_freq_hz(ch).unwrap_or(0);
            assert!(f > 0, "ch {ch} must resolve to a valid US915 frequency");
            // Occupied +/-250 kHz stays at least 500 kHz inside 902..928 MHz band edges
            assert!((902_500_000..=927_500_000).contains(&(f - 250_000)));
            assert!((902_500_000..=927_500_000).contains(&(f + 250_000)));
            // Exact zero SX1262 PLL quantization error (32_000_000 / 2^25 = 15_625 / 2^14)
            assert_eq!(
                f % 15_625,
                0,
                "ch {ch} ({f} Hz) must synthesize cleanly on SX1262 PLL"
            );
        }
        let us = RegionProfile::for_region(RegionId::Us915Wide500k);
        assert_eq!(us.frequency_hz, 917_250_000);
        assert_eq!(us.bandwidth_khz, 500.0);
        // Occupied 917.000..917.500 MHz sits strictly inside the LoRaWAN-free 915.0..923.0 MHz gap
        assert!(us.frequency_hz - 250_000 >= 917_000_000);
        assert!(us.frequency_hz + 250_000 <= 917_500_000);
        assert_eq!(
            RegionProfile::for_region(RegionId::BenchUnlicensed).frequency_hz,
            917_250_000
        );
        // EU868_G3 is the exact midpoint of ETSI EN 300 220-2 Band P (869.400..869.650 MHz)
        let eu = RegionProfile::for_region(RegionId::Eu868SubG3);
        assert_eq!(eu.frequency_hz, u32::midpoint(869_400_000, 869_650_000));
        // Full 255-byte frame at SF9 / BW500 / CR4/5 with 16-symbol preamble = 321 ms (<= 400 ms policy cap)
        assert_eq!(lora_airtime_ms(255, 9, 500.0, 5, 16), Some(321));
        assert!(us.allows_frame_dwell(255, 16));
    }

    #[test]
    fn reliable_dm_recovery_reply_exhaustion_drops_silently_without_kc04() {
        let mut q = ReliableDmQueue::<4>::new();
        let mut nh = NextHopTable::<4>::new(60_000);
        let reply_peer = [0xAA; 8];
        let normal_peer = [0xBB; 8];
        let frame = [0x11u8; 40];
        assert!(q.track_with_recovery(reply_peer, 1, 1, &frame, 1_000, 1_000, true));
        assert!(q.track_with_recovery(normal_peer, 1, 2, &frame, 1_000, 1_000, false));
        let mut out = [0u8; LORA_MAX_FRAME_LEN];
        let mut t = 1_000u64;
        for _ in 0..8 {
            t += 5_000;
            while let Some(r) = q.poll_due_retry(t, &mut nh, &mut out) {
                assert_eq!(r.is_recovery_reply, r.peer_id == reply_peer);
            }
        }
        t += 20_000;
        let first = q.poll_exhausted(t);
        let second = q.poll_exhausted(t);
        assert_eq!(
            first,
            Some(normal_peer),
            "normal reliable DM exhaustion must fire KC-04"
        );
        assert_eq!(
            second, None,
            "T2: exhausted is_recovery_reply slot must drop silently without firing KC-04"
        );
        assert_eq!(q.pending_count(), 0);
    }

    #[test]
    fn duty_cycle_all_fill_orders_preserve_owner_reserve_and_15pct_own_recovery_headroom() {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum C {
            Local,
            Relay,
            Recovery,
            Reply,
        }
        fn try_tx(dc: &mut DutyCycleTracker, c: C, air: u32) -> bool {
            let ok = match c {
                C::Reply => dc.can_transmit_recovery_reply(air, 35, 50),
                C::Recovery => dc.can_transmit_recovery(air, 50),
                _ => true,
            };
            if !ok || !dc.can_transmit(air, c != C::Relay) {
                return false;
            }
            dc.record_tx(air);
            match c {
                C::Reply => dc.record_recovery_reply_tx(air),
                C::Recovery => dc.record_recovery_tx(air),
                _ => {}
            }
            true
        }
        fn fill(
            dc: &mut DutyCycleTracker,
            c: C,
            air: u32,
            bucket: &mut u32,
            mins: &mut u32,
        ) -> u32 {
            let mut used = 0u32;
            loop {
                if *bucket + air > 60_000 {
                    if *mins >= 59 {
                        break;
                    }
                    dc.advance_minute();
                    *mins += 1;
                    *bucket = 0;
                }
                if try_tx(dc, c, air) {
                    used = used.saturating_add(air);
                    *bucket += air;
                } else {
                    break;
                }
            }
            used
        }

        let orders = [
            [C::Relay, C::Reply, C::Recovery],
            [C::Relay, C::Recovery, C::Reply],
            [C::Reply, C::Relay, C::Recovery],
            [C::Reply, C::Recovery, C::Relay],
            [C::Recovery, C::Relay, C::Reply],
            [C::Recovery, C::Reply, C::Relay],
        ];
        for pm in [10u32, 100, 1000] {
            let max = 3_600 * pm;
            let bw = if pm == 1000 { 500.0 } else { 125.0 };
            for len in [40usize, 255] {
                let air = lora_airtime_ms(len, 9, bw, 5, 16).unwrap_or(100);
                for order in orders {
                    let mut dc = DutyCycleTracker::new(pm, 70);
                    let (mut bucket, mut mins) = (0u32, 0u32);
                    let mut last_used = 0u32;
                    for c in order {
                        last_used = fill(&mut dc, c, air, &mut bucket, &mut mins);
                    }
                    // BT-A: non-owner traffic leaves >= 10% headroom for Local TX in every order
                    let headroom = max - dc.total_tx_ms();
                    assert!(
                        u64::from(headroom) * 100 >= u64::from(max) * 10,
                        "BT-A: pm={pm} len={len} headroom={headroom} < 10% of {max}"
                    );
                    let _ = fill(&mut dc, C::Local, air, &mut bucket, &mut mins);
                    assert!(dc.total_tx_ms() <= max);
                    // BT-B: when Recovery runs AFTER both Relay and Reply, it still gets >= 15%
                    // (within one frame quantization = >= 14.0%) dedicated headroom!
                    if order[2] == C::Recovery {
                        let own_tenths = u64::from(last_used) * 1000 / u64::from(max);
                        assert!(
                            own_tenths >= 140,
                            "BT-B: pm={pm} len={len} own recovery headroom {own_tenths}/1000 < 14%"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn duty_cycle_recovery_reply_exact_boundaries() {
        // Exact boundary checks killing C1-C11:
        let mut dc = DutyCycleTracker::new(10, 70); // max = 36_000; reply 35%=12_600, rec 50%=18_000, reply overall 75%=27_000
        dc.record_tx(17_000);
        dc.record_recovery_tx(17_000);
        // Reply sees rec_tx=17_000 -> only 1_000 ms left under 50% total recovery (kills C2/C6)
        assert!(dc.can_transmit_recovery_reply(1_000, 35, 50));
        assert!(!dc.can_transmit_recovery_reply(1_001, 35, 50));
        // Reply overall cap at 75% (27_000 ms) kills C3/C7:
        let mut dc_ov = DutyCycleTracker::new(10, 70);
        dc_ov.record_tx(26_000);
        assert!(dc_ov.can_transmit_recovery_reply(1_000, 35, 50));
        assert!(!dc_ov.can_transmit_recovery_reply(1_001, 35, 50));
        // Exact <= reply_cap boundary kills C8 & C9 & C11:
        let mut dc_eq = DutyCycleTracker::new(10, 70);
        dc_eq.record_tx(12_000);
        dc_eq.record_recovery_reply_tx(12_000);
        assert_eq!(dc_eq.recovery_reply_tx_ms(), 12_000);
        assert_eq!(dc_eq.recovery_tx_ms(), 12_000);
        assert!(dc_eq.can_transmit_recovery_reply(600, 35, 50));
        assert!(!dc_eq.can_transmit_recovery_reply(601, 35, 50));
    }

    #[test]
    fn reliable_dm_queue_acknowledge_with_sack_boundaries() {
        let mut q = ReliableDmQueue::<8>::new();
        let peer_a = [0xAAu8; 8];
        let peer_b = [0xBBu8; 8];
        let frame = [0x5Au8; 40];

        // Enqueue 5 slots for peer_a in epoch 2 (seqs 9, 10, 15, 25, 26) + 1 in epoch 1 (seq 25)
        // + 1 for peer_b in epoch 2 (seq 25) = 7 total slots.
        assert!(q.track_with_opts(peer_a, 2, 10, &frame, 3_000, 1_000, false, false)); // delta=16 from 26 -> bit 15
        assert!(q.track_with_opts(peer_a, 2, 9, &frame, 3_000, 1_000, false, false)); // delta=17 from 26 -> outside 16-bit window!
        assert!(q.track_with_opts(peer_a, 2, 15, &frame, 3_000, 1_000, false, false)); // delta=11 from 26 -> bit 10 (will leave 0)
        assert!(q.track_with_opts(peer_a, 2, 25, &frame, 3_000, 1_000, false, false)); // delta=1 from 26 -> bit 0
        assert!(q.track_with_opts(peer_a, 2, 26, &frame, 3_000, 1_000, false, false)); // primary
        assert!(q.track_with_opts(peer_a, 1, 25, &frame, 3_000, 1_000, false, false)); // older epoch -> MUST NOT clear
        assert!(q.track_with_opts(peer_b, 2, 25, &frame, 3_000, 1_000, false, false)); // other peer -> MUST NOT clear
        assert_eq!(q.pending_count(), 7);

        // Underflow / zero guards must clear nothing.
        assert_eq!(q.acknowledge_with_sack(peer_a, 0, 26, 0xFFFF), 0);
        assert_eq!(q.acknowledge_with_sack(peer_a, 2, 0, 0xFFFF), 0);
        assert_eq!(q.acknowledge_with_sack(peer_a, 2, 1, 0xFFFF), 0);
        assert_eq!(q.pending_count(), 7);

        // ACK primary (2, 26) with bits 0 (seq 25) and 15 (seq 10) set; bit 10 (seq 15) unset.
        let cleared = q.acknowledge_with_sack(peer_a, 2, 26, (1u16 << 0) | (1u16 << 15));
        assert_eq!(cleared, 3);
        assert_eq!(q.pending_count(), 4);

        // Verify exact survivors: (peer_a, 2, 9), (peer_a, 2, 15), (peer_a, 1, 25), (peer_b, 2, 25).
        assert_eq!(q.acknowledge_with_sack(peer_a, 2, 9, 0), 1);
        assert_eq!(q.acknowledge_with_sack(peer_a, 2, 15, 0), 1);
        assert_eq!(q.acknowledge_with_sack(peer_a, 1, 25, 0), 1);
        assert_eq!(q.acknowledge_with_sack(peer_b, 2, 25, 0), 1);
        assert_eq!(q.pending_count(), 0);
    }

    /// A3-5 + A3-4 + A3-1 unit tests killing `WatermarkStore` mutants M1, M2, M3, M4, M6.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn watermark_store_mutants_m1_m2_m3_m4_m6_a31_a34() {
        let id = |n: u8| [n, 0xA3, 0, 0, 0, 0, 0, n];

        // M1 (oldest-inserted tie-break on equal tenure) & A3-4 (drop strictly lower newcomer):
        let mut wm = WatermarkStore::<3>::new();
        wm.record_departure(id(1), 1, 10, 30);
        wm.record_departure(id(2), 1, 10, 30);
        wm.record_departure(id(3), 1, 10, 50);

        // A3-4: incoming tenure 20 < min resident tenure 30 -> dropped, all 3 residents survive!
        wm.record_departure(id(4), 1, 10, 20);
        assert!(
            !wm.contains(&id(4)),
            "A3-4: lower-tenure newcomer must be dropped when full"
        );
        assert!(wm.contains(&id(1)) && wm.contains(&id(2)) && wm.contains(&id(3)));

        // M1: incoming tenure 30 == min resident tenure 30 -> MUST evict oldest-inserted `id(1)`,
        // keeping `id(2)` (newer equal-tenure) and `id(3)` (higher tenure)!
        wm.record_departure(id(5), 1, 10, 30);
        assert!(
            !wm.contains(&id(1)),
            "M1: oldest-inserted equal-tenure entry must be evicted"
        );
        assert!(
            wm.contains(&id(2)),
            "M1: newer equal-tenure entry must survive tie-break"
        );
        assert!(wm.contains(&id(3)) && wm.contains(&id(5)));

        // M4 (in-place update never lowers watermark or tenure):
        wm.record_departure(id(3), 1, 5, 10);
        assert!(
            wm.is_stale(&id(3), 1, 10),
            "M4: in-place update must not lower seq watermark"
        );
        assert!(!wm.is_stale(&id(3), 1, 11));
        // If M4 lowered id(3)'s tenure from 50 -> 10, a tenure-40 newcomer would evict id(3)!
        wm.record_departure(id(6), 1, 10, 40);
        assert!(
            wm.contains(&id(3)),
            "M4: in-place update must not lower tenure_min"
        );
        assert!(
            !wm.contains(&id(2)),
            "id(2) (oldest tenure=30) must be evicted instead of id(3)"
        );

        // M2 (expired probationary entries are NEVER tombstoned) +
        // M3 (protected displacement of established incumbent DOES tombstone) +
        // M6 (`admit_new_with_protected` directly refuses stale tombstone replay) +
        // A3-1 (tenure = hop0_count * 10 min, silent gap does NOT inflate tenure):
        let mut tbl = NeighborTable::<2>::new(NEIGHBOR_FRESH_MS);
        let mut wm2 = WatermarkStore::<2>::new();

        // Slot 0: probationary `id(10)` at t = 10 s (never graduates).
        let (out_p, _) = tbl.admit_new_with_protected(
            id(10),
            1,
            5,
            NeighborRole::Unknown,
            false,
            true,
            10_000,
            &mut wm2,
            |_| false,
        );
        assert_eq!(out_p, NeighborOutcome::AdmittedProbationary);
        // Slot 1: established `id(11)` with 2 beacons across a 30-min silent gap (t=10s, t=1_810s)
        // -> elapsed time is 30 min, but A3-1 presence tenure is `2 * 10 = 20 min`!
        let _ = tbl.admit_new_with_protected(
            id(11),
            1,
            1,
            NeighborRole::Unknown,
            false,
            true,
            10_000,
            &mut wm2,
            |_| false,
        );
        assert_eq!(
            tbl.refresh_existing(id(11), 1, 2, None, true, 1_810_000),
            Some(NeighborOutcome::Graduated)
        );
        // Advance past 45 min after `id(10)` (t = 2_800 s: `id(10)` expired, `id(11)` still fresh).
        // Admitting `id(12)` evicts expired probationary `id(10)` -> M2: MUST NOT tombstone `id(10)`!
        let (out_12, _) = tbl.admit_new_with_protected(
            id(12),
            1,
            1,
            NeighborRole::Unknown,
            false,
            true,
            2_800_000,
            &mut wm2,
            |_| false,
        );
        assert_eq!(out_12, NeighborOutcome::AdmittedProbationary);
        assert!(
            !wm2.contains(&id(10)),
            "M2: expired probationary entry must NOT be tombstoned"
        );
        // Graduate `id(12)` with 2 counted beacons (`tenure = 20 min`; the +100 s third beacon is
        // uncounted per R2's 570 s spacing rule and only updates `last_lora_s`).
        assert_eq!(
            tbl.refresh_existing(id(12), 1, 2, None, true, 3_400_000),
            Some(NeighborOutcome::Graduated)
        );
        assert_eq!(
            tbl.refresh_existing(id(12), 1, 3, None, true, 3_500_000),
            Some(NeighborOutcome::Refreshed)
        );
        // Refresh `id(11)` at t=3_510s so BOTH `id(11)` and `id(12)` are fresh established;
        // wait: `id(11)` would get 3 beacons if refreshed, so keep `id(11)` fresh at t=3_500s
        // (1_810s + 45m = 4_510s > 3_500s -> `id(11)` IS already fresh with 2 beacons = 20 min!).
        // Protected newcomer `id(13)` at t = 3_550s displaces oldest unprotected established `id(11)`!
        let (out_13, ev13) = tbl.admit_new_with_protected(
            id(13),
            1,
            1,
            NeighborRole::Unknown,
            true,
            true,
            3_550_000,
            &mut wm2,
            |_| false,
        );
        assert_eq!(out_13, NeighborOutcome::AdmittedProbationary);
        assert_eq!(ev13.evictions, 1);
        assert!(
            wm2.contains(&id(11)),
            "M3: protected displacement must tombstone established incumbent"
        );
        assert!(wm2.is_stale(&id(11), 1, 2));

        // M6: direct `admit_new_with_protected` refuses stale replay of tombstoned `id(11)`!
        let (out_replay, ev_rep) = tbl.admit_new_with_protected(
            id(11),
            1,
            2,
            NeighborRole::Unknown,
            false,
            true,
            3_560_000,
            &mut wm2,
            |_| false,
        );
        assert_eq!(
            out_replay,
            NeighborOutcome::RejectedTombstone,
            "M6: admit_new must reject tombstoned replay"
        );
        assert_eq!(ev_rep.refusals, 1);

        // Verify A3-1 tenure of `id(11)` was 20 min (NOT 30 min elapsed):
        // Fill the 2nd slot of `wm2` with tenure 30, then insert a tenure-25 departure ->
        // MUST evict `id(11)` (tenure 20 < 25), proving silent 30m gap did NOT inflate `id(11)`'s tenure!
        wm2.record_departure(id(20), 1, 1, 30);
        wm2.record_departure(id(21), 1, 1, 25);
        assert!(
            !wm2.contains(&id(11)) && wm2.contains(&id(20)) && wm2.contains(&id(21)),
            "A3-1: 2-beacon entry across 30m gap must have tenure 20m (< 25m), not 30m elapsed"
        );
    }

    /// R4-g hardening: a `LoraConfirmToken` is bound to `entry_first_seen_s`, so even if a
    /// probationary entry expires, is evicted, and is re-admitted at an equal watermark at a later
    /// time, the stale token from the prior incarnation CANNOT confirm the replacement entry.
    #[test]
    fn r4g_confirm_token_bound_to_entry_generation_rejects_replaced_entry() {
        let mut tbl = NeighborTable::<1>::new(NEIGHBOR_FRESH_MS);
        let mut wm = WatermarkStore::<4>::new();
        let peer = [0x47u8; 8];
        let other = [0x48u8; 8];

        assert_eq!(
            tbl.admit_new(
                peer,
                1,
                5,
                NeighborRole::Unknown,
                false,
                true,
                10_000,
                &mut wm
            )
            .0,
            NeighborOutcome::AdmittedProbationary
        );
        assert!(tbl.mark_awaiting_lora_confirm(peer, 1, 6));
        let tok_opt = tbl.take_awaiting_lora_confirm(&peer, 1, 6);
        assert!(tok_opt.is_some(), "must mint token for incarnation 1");
        let Some(stale_tok) = tok_opt else {
            return;
        };

        // Expire `peer` (> 45 min), evict with `other` (probationary -> not tombstoned), then
        // expire `other` and re-admit `peer` at the SAME `(epoch=1, seq=6)` at a later timestamp.
        assert_eq!(
            tbl.admit_new(
                other,
                1,
                1,
                NeighborRole::Unknown,
                false,
                true,
                3_000_000,
                &mut wm
            )
            .0,
            NeighborOutcome::AdmittedProbationary
        );
        assert!(!tbl.contains(&peer));
        assert_eq!(
            tbl.admit_new(
                peer,
                1,
                6,
                NeighborRole::Unknown,
                false,
                true,
                6_000_000,
                &mut wm
            )
            .0,
            NeighborOutcome::AdmittedProbationary
        );

        // Stale token from incarnation 1 (first_seen_s=10) MUST NOT apply to incarnation 2 (6000).
        assert!(
            !tbl.apply_lora_confirm(stale_tok, 7_500_000),
            "R4-g: token from evicted incarnation must not confirm replacement entry"
        );
    }

    /// TEF-02 + M09 unit tests:
    /// 1. Step 2 reservoir eviction NEVER evicts a protected probationary entry (`TEF-02`).
    /// 2. Reservoir rank is stable within a 600 s period AND across a 600 s period rollover (`M09`).
    /// 3. Pre-ground identities under a guessed key gain no advantage under an unknown boot key (`M09`).
    #[test]
    #[allow(clippy::too_many_lines)]
    fn neighbor_table_tef02_protected_probationary_and_m09_reservoir_properties() {
        let mk_id = |n: u32| -> [u8; 8] {
            let mut b = [0u8; 8];
            b[..4].copy_from_slice(&n.to_le_bytes());
            b[4..8].copy_from_slice(&(!n).to_le_bytes());
            b
        };

        // 1. TEF-02: fill a 4-slot table with 4 protected probationary entries, then flood 64
        //    unprotected strangers -> NONE of the 4 protected probationary entries may be evicted!
        let mut tbl = NeighborTable::<4>::new(NEIGHBOR_FRESH_MS);
        tbl.set_reservoir_key([0x33; 32]);
        let mut wm = WatermarkStore::<4>::new();
        let prot_ids = [mk_id(1), mk_id(2), mk_id(3), mk_id(4)];
        for (i, pid) in prot_ids.iter().enumerate() {
            let (out, _) = tbl.admit_new_with_protected(
                *pid,
                1,
                1,
                NeighborRole::Unknown,
                true,
                true,
                10_000 + (i as u64) * 1_000,
                &mut wm,
                |id| prot_ids.contains(id),
            );
            assert_eq!(out, NeighborOutcome::AdmittedProbationary);
        }
        for i in 100..164u32 {
            let (out, _) = tbl.admit_new_with_protected(
                mk_id(i),
                1,
                1,
                NeighborRole::Unknown,
                false,
                true,
                20_000 + u64::from(i) * 100,
                &mut wm,
                |id| prot_ids.contains(id),
            );
            assert_eq!(
                out,
                NeighborOutcome::RefusedFull,
                "TEF-02: unprotected newcomer must NOT evict protected probationary entries in Step 2"
            );
        }
        for pid in &prot_ids {
            assert!(
                tbl.contains(pid),
                "TEF-02: protected probationary entry must remain resident"
            );
        }

        // 2. M09 (rank stability within a 600 s period AND across a 600 s rollover):
        //    Because reservoir_rank hashes `first_seen_s / 600`, an incumbent admitted at t=10 s
        //    retains the EXACT SAME rank at t=100 s (same period) AND at t=650 s (next period)!
        let key = [0x77; 32];
        let mut t_roll = NeighborTable::<1>::new(NEIGHBOR_FRESH_MS);
        t_roll.set_reservoir_key(key);
        let mut wm_roll = WatermarkStore::<1>::new();
        // Pick an incumbent with a very strong (low) rank in period 0, and a challenger in period 1
        // whose period-1 rank is worse than incumbent's period-0 rank, YET if incumbent were wrongly
        // re-hashed on `now_s` (period 1) its period-1 rank would be worse than the challenger!
        let mut chosen_inc = None;
        let mut chosen_chal = None;
        for a in 1..2_000u32 {
            let id_a = mk_id(a);
            let inc_p0 = t_roll.reservoir_rank(10, id_a);
            let inc_p1 = t_roll.reservoir_rank(650, id_a);
            if inc_p0[0] < 0x10 && inc_p1[0] > 0xE0 {
                for b in 2_000..4_000u32 {
                    let id_b = mk_id(b);
                    let chal_p1 = t_roll.reservoir_rank(650, id_b);
                    if chal_p1 > inc_p0 && chal_p1 < inc_p1 {
                        chosen_inc = Some(id_a);
                        chosen_chal = Some(id_b);
                        break;
                    }
                }
            }
            if chosen_inc.is_some() {
                break;
            }
        }
        let inc = chosen_inc.unwrap_or_else(|| unreachable!());
        let chal = chosen_chal.unwrap_or_else(|| unreachable!());
        // Admit `inc` at t = 10 s (period 0), then challenge with `chal` at t = 650 s (period 1).
        let _ = t_roll.admit_new_with_protected(
            inc,
            1,
            1,
            NeighborRole::Unknown,
            false,
            true,
            10_000,
            &mut wm_roll,
            |_| false,
        );
        let (out_chal, _) = t_roll.admit_new_with_protected(
            chal,
            1,
            1,
            NeighborRole::Unknown,
            false,
            true,
            650_000,
            &mut wm_roll,
            |_| false,
        );
        assert_eq!(
            out_chal,
            NeighborOutcome::RefusedFull,
            "M09: incumbent rank must stay pinned to first_seen_s across 600s period rollover"
        );
        assert!(t_roll.contains(&inc));

        // 3. M09 (ground identities under a guessed key do no better than honest newcomers under
        //    an unknown per-boot key):
        //    Attacker grinds 4,000 candidates under guessed key `[0xAA; 32]` and picks the best 64;
        //    honest nodes have 64 unground IDs. Race them in a 32-slot table keyed by `[0x5B; 32]`.
        let guessed_key = [0xAA; 32];
        let real_key = [0x5B; 32];
        let mut t_guess = NeighborTable::<1>::new(NEIGHBOR_FRESH_MS);
        t_guess.set_reservoir_key(guessed_key);
        let mut cands: [([u8; 8], [u8; 32]); 256] = [([0u8; 8], [0u8; 32]); 256];
        for (i, slot) in cands.iter_mut().enumerate() {
            let cid = mk_id(10_000 + i as u32);
            *slot = (cid, t_guess.reservoir_rank(1, cid));
        }
        cands.sort_unstable_by_key(|&(_, r)| r);
        let mut t_race = NeighborTable::<32>::new(NEIGHBOR_FRESH_MS);
        t_race.set_reservoir_key(real_key);
        let mut wm_race = WatermarkStore::<32>::new();
        for (i, &(gid, _)) in cands.iter().take(64).enumerate() {
            let _ = t_race.admit_new_with_protected(
                gid,
                1,
                1,
                NeighborRole::Unknown,
                false,
                true,
                1_000 + (i as u64) * 10,
                &mut wm_race,
                |_| false,
            );
        }
        let mut honest_ids = [[0u8; 8]; 64];
        for (i, hid) in honest_ids.iter_mut().enumerate() {
            *hid = mk_id(90_000 + i as u32);
            let _ = t_race.admit_new_with_protected(
                *hid,
                1,
                1,
                NeighborRole::Unknown,
                false,
                true,
                2_000 + (i as u64) * 10,
                &mut wm_race,
                |_| false,
            );
        }
        let honest_survivors = honest_ids.iter().filter(|h| t_race.contains(h)).count();
        // Expected mean is 16 / 32 (sigma ~= 2.8); require honest survivors in [7, 25] (>3 sigma).
        assert!(
            (7..=25).contains(&honest_survivors),
            "M09: ground identities must not dominate unknown per-boot key (honest_survivors={honest_survivors}/32)"
        );
    }

    /// R2 (Draft 3.3 A3 tenure spacing rule) + R4 (`mark_awaiting_lora_confirm` strict `>`):
    /// 1. 300 rapid beacons from a single identity accrue `hop0_count <= 1 + floor(elapsed / 570 s)`
    ///    and its tombstone CANNOT displace long-lived honest watermarks in `WatermarkStore`.
    /// 2. `mark_awaiting_lora_confirm` rejects equal `(epoch, seq)` (`>` vs `>=` mutant killer).
    #[test]
    fn r2_rapid_beacon_tenure_spacing_and_r4_mark_awaiting_strict_gt() {
        let id = |n: u8| [n, 0xD2, 0, 0, 0, 0, 0, n];
        let mut tbl = NeighborTable::<3>::new(NEIGHBOR_FRESH_MS);
        let mut wm = WatermarkStore::<2>::new();

        // Fill WatermarkStore<2> with 2 long-lived honest tombstones (`50 min` tenure = 5 spaced beacons).
        wm.record_departure(id(1), 1, 5, 50);
        wm.record_departure(id(2), 1, 5, 50);

        // Rapid attacker `id(9)`: admits at t = 10 s, graduates at t = 610 s (hop0_count = 2),
        // then sends 300 rapid beacons 1 s apart (t = 611 s .. 910 s -> only 300 s < 570 s elapsed!).
        let (out_a, _) = tbl.admit_new_with_protected(
            id(9),
            1,
            1,
            NeighborRole::Unknown,
            false,
            true,
            10_000,
            &mut wm,
            |_| false,
        );
        assert_eq!(out_a, NeighborOutcome::AdmittedProbationary);
        assert_eq!(
            tbl.refresh_existing(id(9), 1, 2, None, true, 610_000),
            Some(NeighborOutcome::Graduated)
        );
        for seq in 3..=302u32 {
            let now_ms = 610_000 + u64::from(seq - 2) * 1_000;
            assert_eq!(
                tbl.refresh_existing(id(9), 1, seq, None, true, now_ms),
                Some(NeighborOutcome::Refreshed)
            );
        }
        // Check `hop0_count` directly: must still be 2 (`<= 1 + floor(900 / 570)`), tenure = 20 min!
        let attacker_entry = tbl
            .entries
            .iter()
            .find(|e| e.is_used() && e.node_id == id(9))
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            attacker_entry.hop0_count, 2,
            "R2: 300 rapid beacons within <570s must NOT increment hop0_count"
        );
        assert_eq!(attacker_entry.tenure_min(), 20);

        // Now let attacker expire (> 45 min after 910 s -> t = 3_700 s) and be evicted into `wm`:
        // because attacker's tenure is 20 min (< 50 min of honest `id(1)` and `id(2)`), A3-4 MUST
        // drop attacker's tombstone and preserve BOTH honest tombstones!
        let _ = tbl.admit_new_with_protected(
            id(10),
            1,
            1,
            NeighborRole::Unknown,
            false,
            true,
            3_700_000,
            &mut wm,
            |_| false,
        );
        let _ = tbl.admit_new_with_protected(
            id(11),
            1,
            1,
            NeighborRole::Unknown,
            false,
            true,
            3_701_000,
            &mut wm,
            |_| false,
        );
        let _ = tbl.admit_new_with_protected(
            id(12),
            1,
            1,
            NeighborRole::Unknown,
            false,
            true,
            3_702_000,
            &mut wm,
            |_| false,
        );
        assert!(
            wm.contains(&id(1)) && wm.contains(&id(2)) && !wm.contains(&id(9)),
            "R2: rapid-beacon attacker tombstone (20m) must NOT displace 50m honest tombstones"
        );

        // R4 (`mark_awaiting_lora_confirm` strict `>` vs `>=` mutant killer):
        // `id(10)` currently has watermark `(epoch=1, seq=1)` -> equal `(1, 1)` MUST return `false`
        // and MUST NOT arm `take_awaiting_lora_confirm`!
        assert!(
            !tbl.mark_awaiting_lora_confirm(id(10), 1, 1),
            "R4: mark_awaiting_lora_confirm must reject equal (epoch, seq)"
        );
        assert!(tbl.take_awaiting_lora_confirm(&id(10), 1, 1).is_none());
        // Strictly newer `(1, 2)` arms once and yields a single-use token.
        assert!(tbl.mark_awaiting_lora_confirm(id(10), 1, 2));
        let tok = tbl.take_awaiting_lora_confirm(&id(10), 1, 2);
        assert!(tok.is_some());
        assert!(tbl.take_awaiting_lora_confirm(&id(10), 1, 2).is_none());
        assert!(tbl.apply_lora_confirm(tok.unwrap_or_else(|| unreachable!()), 3_705_000));
    }

    /// Draft 3.4 Test 9b (vi) internal checks:
    /// - `Zeroize::zeroize` wipes all 32 bytes of `Ka25Gate.boot_secret` to zero,
    /// - `Ka25Gate::boot_secret` is never leaked in `Debug`,
    /// - Phase and pacing derivations use distinct domain labels (producing independent outputs).
    #[test]
    fn test_9b_vi_ka25_internal_zeroize_and_domain_separation() {
        use zeroize::Zeroize;
        let secret = [0xA7u8; 32];
        let mut gate = Ka25Gate::new(secret);
        assert_eq!(gate.boot_secret, secret);

        // Phase vs pacing domain separation: hash the same window/bytes with the two domains.
        let oracle = InternalKeyedKa25Oracle(&gate.boot_secret);
        let phi = oracle.phase_ms(7);
        assert!(phi < KA25_SUBWINDOW_MS as u16);
        let draw_a = oracle.pacing_draw_u32(&[0x01; 8], 7);
        let draw_b = oracle.pacing_draw_u32(&[0x02; 8], 7);
        assert_ne!(draw_a, draw_b, "pacing draw must vary across node_ids");

        // Zeroize wipes the entire 32-byte per-boot secret in place.
        gate.zeroize();
        assert_eq!(
            gate.boot_secret, [0u8; 32],
            "Test 9b (vi): Zeroize must wipe all 32 bytes of Ka25Gate.boot_secret"
        );
    }

    /// V5 coverage closure: fill `NextHopTable<16>` to capacity, refresh the oldest entry so the
    /// second-oldest becomes the LRU victim, then learn a 17th route and assert the true oldest
    /// entry was evicted while all other 15 routes + the newcomer remain intact.
    #[test]
    fn v5_next_hop_table_lru_eviction_when_full() {
        let mut nh = NextHopTable::<16>::new(ROUTE_TTL_MS);
        let dest = |i: u8| [0xD0, i, 0, 0, 0, 0, 0, i];

        for i in 0..16u8 {
            nh.learn(dest(i), 0x1000 + u16::from(i), u64::from(i + 1) * 1_000);
        }
        assert_eq!(nh.active_count(16_500), 16);

        // Refresh dest(0) at t=17_000 so dest(1) (learned at t=2_000) is now the oldest LRU entry.
        nh.learn(dest(0), 0x2000, 17_000);
        assert_eq!(nh.lookup_confirmed(dest(0), 17_500), Some(0x2000));

        // 17th distinct destination MUST evict dest(1) (oldest `learned_ms = 2_000`).
        nh.learn(dest(16), 0x1010, 18_000);
        assert_eq!(nh.active_count(18_500), 16);
        assert_eq!(
            nh.lookup(dest(1), 18_500),
            None,
            "V5: oldest entry dest(1) must be evicted when NextHopTable<16> is full"
        );
        assert_eq!(nh.lookup_confirmed(dest(0), 18_500), Some(0x2000));
        assert_eq!(nh.lookup_confirmed(dest(16), 18_500), Some(0x1010));
        for i in 2..16u8 {
            assert_eq!(
                nh.lookup_confirmed(dest(i), 18_500),
                Some(0x1000 + u16::from(i)),
                "V5: non-oldest entry dest({i}) must survive LRU eviction"
            );
        }
    }

    /// Audit gap probe R4-g (API level): evict and re-admit the same node in the SAME second
    /// (protected candidates always displace an unprotected probationary entry), then re-arm.
    /// The stale token's `(epoch, seq, first_seen_s)` match the new incarnation, so `apply`
    /// succeeds; the arming must still be consumable only once (`apply` must clear the flag).
    #[test]
    fn probe_r4g_same_second_readmit_one_arming_one_use() {
        let mut tbl = NeighborTable::<1>::new(NEIGHBOR_FRESH_MS);
        let mut wm = WatermarkStore::<4>::new();
        let x = [0x61u8; 8];
        let y = [0x62u8; 8];
        let t = 50_000u64;
        assert_eq!(
            tbl.admit_new(x, 1, 5, NeighborRole::Unknown, false, true, t, &mut wm)
                .0,
            NeighborOutcome::AdmittedProbationary
        );
        assert!(tbl.mark_awaiting_lora_confirm(x, 1, 6));
        let tok = tbl
            .take_awaiting_lora_confirm(&x, 1, 6)
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            tbl.admit_new(y, 1, 1, NeighborRole::Unknown, true, true, t + 100, &mut wm)
                .0,
            NeighborOutcome::AdmittedProbationary
        );
        assert!(!tbl.contains(&x));
        assert_eq!(
            tbl.admit_new(x, 1, 5, NeighborRole::Unknown, true, true, t + 200, &mut wm)
                .0,
            NeighborOutcome::AdmittedProbationary
        );
        assert!(tbl.mark_awaiting_lora_confirm(x, 1, 6));
        let applied = tbl.apply_lora_confirm(tok, t + 300);
        let second = tbl.take_awaiting_lora_confirm(&x, 1, 6);
        assert!(
            applied,
            "same-second re-admission: generation binding cannot tell incarnations apart"
        );
        assert!(
            !(applied && second.is_some()),
            "R4-g: one arming must not yield both a confirm and a second token"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn n2_1_degraded_fallback_cannot_burn_allowance_and_rollback_restores_grants() {
        let mut ring = RelaySeenRing::<16>::new(600_000);
        let mk_dm = |hop_limit: u8, transit_flags: u8| {
            let hdr = FrameHeader {
                hop_limit,
                transit_flags,
                next_hop: 0,
                relay_id: 0,
                frame_type: FrameType::DmData,
                hop_start: 3,
                want_ack: true,
                ok_to_bridge: false,
                is_broadcast: false,
                qos_class: 1,
                src_id: [0x11u8; 8],
                dst_tag: [0x22u8; 4],
                epoch: 1,
                seq: 7,
            };
            let mut buf = [0u8; 48];
            hdr.encode(&mut buf).unwrap_or_else(|_| unreachable!());
            buf[HEADER_LEN..48].fill(0x5A);
            buf
        };

        let att1 = mk_dm(3, 0);
        assert_eq!(
            ring.evaluate_relay_with_grant(&att1, 10_000),
            RelayGrant::Initial
        );

        // N2-1(a): Degraded `hop_limit = 1` + `TRANSIT_FALLBACK_FLOOD` only raises
        // `fallback_best_hop_limit` to `1` (duplicate `hop_limit = 1` suppressed) and MUST NOT
        // block higher-hop honest fallback (`hop_limit = 2` or `3`)!
        let bad_fb1 = mk_dm(1, TRANSIT_FALLBACK_FLOOD);
        assert!(ring.would_suppress(&bad_fb1, 11_000)); // < 1,500 ms cooldown
        let g_fb1 = ring.evaluate_relay_with_grant(&bad_fb1, 11_600);
        assert!(matches!(
            g_fb1,
            RelayGrant::Fallback {
                prev_fallback_best_hop_limit: 0,
                granted_fallback_best_hop_limit: 1,
                prev_relayed: true,
                granted_ms_lo: 11_600,
                prev_last_relay_ms: 10_000,
            }
        ));
        // Duplicate `hop_limit = 1` fallback is now suppressed.
        assert!(ring.would_suppress(&bad_fb1, 15_000));
        // Rollback restores `fallback_best_hop_limit = 0` and `last_relay_ms = 10_000`.
        assert!(ring.rollback_grant(&bad_fb1, g_fb1));

        // Even if degraded `hop_limit = 1` fallback actually airs (not rolled back), honest
        // 1-hop (`hop_limit = 2`) and direct (`hop_limit = 3`) fallbacks BOTH still admit!
        assert!(matches!(
            ring.evaluate_relay_with_grant(&bad_fb1, 11_600),
            RelayGrant::Fallback { .. }
        ));
        let fb_h2 = mk_dm(2, TRANSIT_FALLBACK_FLOOD);
        assert!(!ring.would_suppress(&fb_h2, 13_200));
        let g_fb2 = ring.evaluate_relay_with_grant(&fb_h2, 13_200);
        assert!(matches!(
            g_fb2,
            RelayGrant::Fallback {
                prev_fallback_best_hop_limit: 1,
                granted_fallback_best_hop_limit: 2,
                ..
            }
        ));
        // Roll back `fb_h2` and `bad_fb1` in LIFO order -> restores `0` cleanly.
        assert!(ring.rollback_grant(&fb_h2, g_fb2));
        assert!(ring.rollback_grant(&bad_fb1, g_fb1));

        // N2-1(b): Retry admitted at flat 1,500 ms (`N2-1c` withdrawn) and rolled back on cancel
        // restores allowance AND `last_relay_ms`; repeated replay+cancel cannot exhaust Attempt 2
        // or Attempt 3 fallback.
        for t in [11_600u64, 12_000, 13_000] {
            let g = ring.evaluate_relay_with_grant(&att1, t);
            #[allow(clippy::cast_possible_truncation)]
            let t_lo = t as u32;
            assert_eq!(
                g,
                RelayGrant::Retry {
                    prev_relayed: true,
                    granted_ms_lo: t_lo,
                    prev_last_relay_ms: 10_000,
                }
            );
            assert!(ring.rollback_grant(&att1, g));
        }
        let fb_full = mk_dm(3, TRANSIT_FALLBACK_FLOOD);
        let g_fb = ring.evaluate_relay_with_grant(&fb_full, 13_500);
        assert!(matches!(
            g_fb,
            RelayGrant::Fallback {
                prev_fallback_best_hop_limit: 0,
                granted_fallback_best_hop_limit: 3,
                prev_relayed: true,
                granted_ms_lo: 13_500,
                prev_last_relay_ms: 10_000,
            }
        ));
        assert!(ring.rollback_grant(&fb_full, g_fb));

        // Honest Attempt 2 & Attempt 3 fallback both admit cleanly; once `hop_limit = 3` fallback
        // airs, no further fallback step is permitted (`<= LORA_MAX_HOPS` ascending bound).
        assert!(!ring.would_suppress(&att1, 14_000));
        assert!(matches!(
            ring.evaluate_relay_with_grant(&att1, 14_000),
            RelayGrant::Retry { .. }
        ));
        assert!(!ring.would_suppress(&fb_full, 16_000));
        assert!(matches!(
            ring.evaluate_relay_with_grant(&fb_full, 16_000),
            RelayGrant::Fallback { .. }
        ));
        // Second `fb_full` does NOT get another `Fallback` grant (falls through to remaining
        // `Retry` #2 slot only); once `retry_relays == MAX_RETRY_RELAYS`, fully suppressed!
        assert!(matches!(
            ring.evaluate_relay_with_grant(&fb_full, 20_000),
            RelayGrant::Retry { .. }
        ));
        assert!(ring.would_suppress(&fb_full, 25_000));

        // Direct->1-hop fade & pre-race inflated Attempt 1 (`hop_limit = 3` first, then honest
        // 1-hop `TRANSIT_FALLBACK_FLOOD` at `hop_limit = 2` -> MUST admit!).
        let mut ring_fade = RelaySeenRing::<8>::new(600_000);
        assert_eq!(
            ring_fade.evaluate_relay_with_grant(&att1, 1_000),
            RelayGrant::Initial
        );
        assert!(!ring_fade.would_suppress(&fb_h2, 3_000));
        assert!(matches!(
            ring_fade.evaluate_relay_with_grant(&fb_h2, 3_000),
            RelayGrant::Fallback {
                prev_fallback_best_hop_limit: 0,
                ..
            }
        ));

        // KC-58 preservation: initial hop_limit = 2, attacker bumps best_hop_limit -> 3 via
        // hop_upgrade, honest Attempt 3 fallback at hop_limit = 2 still admits.
        let mut ring2 = RelaySeenRing::<8>::new(600_000);
        let h2 = mk_dm(2, 0);
        let h3_upg = mk_dm(3, 0);
        let h2_fb = mk_dm(2, TRANSIT_FALLBACK_FLOOD);
        assert_eq!(
            ring2.evaluate_relay_with_grant(&h2, 1_000),
            RelayGrant::Initial
        );
        assert!(matches!(
            ring2.evaluate_relay_with_grant(&h3_upg, 1_100),
            RelayGrant::HopUpgrade { .. }
        ));
        assert!(!ring2.would_suppress(&h2_fb, 10_000));
        assert!(matches!(
            ring2.evaluate_relay_with_grant(&h2_fb, 10_000),
            RelayGrant::Fallback { .. }
        ));
    }

    #[test]
    fn n2_2_overheard_directed_copy_cannot_cancel_queued_flood_or_other_next_hop() {
        let mk = |next_hop: u16, relay_id: u16, transit_flags: u8| {
            let hdr = FrameHeader {
                hop_limit: 2,
                transit_flags,
                next_hop,
                relay_id,
                frame_type: FrameType::DmData,
                hop_start: 3,
                want_ack: true,
                ok_to_bridge: false,
                is_broadcast: false,
                qos_class: 1,
                src_id: [0x33u8; 8],
                dst_tag: [0x44u8; 4],
                epoch: 1,
                seq: 9,
            };
            let mut buf = [0u8; 48];
            hdr.encode(&mut buf).unwrap_or_else(|_| unreachable!());
            buf[HEADER_LEN..48].fill(0xA5);
            buf
        };

        let q_flood = mk(0, 0x1001, 0);
        let o_dead_dir = mk(0xDEAD, 0x2002, 0);
        let o_flood = mk(0, 0x2002, 0);
        let o_fallback = mk(0xDEAD, 0x2002, TRANSIT_FALLBACK_FLOOD);
        assert!(
            !RelaySeenRing::<1>::should_cancel_queued_relay(
                &q_flood,
                &o_dead_dir,
                NodeRole::Client
            ),
            "N2-2: directed copy to 0xDEAD must NOT cancel a queued flood"
        );
        assert!(
            RelaySeenRing::<1>::should_cancel_queued_relay(&q_flood, &o_flood, NodeRole::Client),
            "legitimate overheard flood still cancels queued Client flood"
        );
        assert!(
            RelaySeenRing::<1>::should_cancel_queued_relay(&q_flood, &o_fallback, NodeRole::Client),
            "TRANSIT_FALLBACK_FLOOD copy floods all listeners and may cancel queued flood"
        );

        let q_dir = mk(0x1111, 0x1001, 0);
        let o_other_dir = mk(0x2222, 0x2002, 0);
        let o_same_dir = mk(0x1111, 0x2002, 0);
        assert!(
            !RelaySeenRing::<1>::should_cancel_queued_relay(&q_dir, &o_other_dir, NodeRole::Client),
            "N2-2: copy directed to a different handle must NOT cancel queued directed relay"
        );
        assert!(RelaySeenRing::<1>::should_cancel_queued_relay(
            &q_dir,
            &o_same_dir,
            NodeRole::Client
        ));
    }

    #[test]
    fn n2_3_opaque_limiter_reserves_half_global_budget_for_known_sources() {
        let mut lim = OpaqueRelayLimiter::<16>::rfc_default();
        // 5 unknown spoofed sources flood 20 frames in 10 s -> capped at 10 (half of max_global=20).
        let mut unknown_ok = 0u32;
        for s in 0..5u8 {
            let src = [0xE0 + s; 8];
            for _ in 0..4 {
                if lim.allow_classified(src, false, 1_000) {
                    unknown_ok += 1;
                }
            }
        }
        assert_eq!(
            unknown_ok, 10,
            "unknown sources capped at half of max_global=20"
        );
        assert!(!lim.allow_classified([0xFF; 8], false, 1_000));

        // Known sources STILL retain the remaining 10/20 global tokens in the same 10 s window!
        let mut known_ok = 0u32;
        for s in 0..3u8 {
            let src = [0x10 + s; 8];
            for _ in 0..4 {
                if lim.allow_classified(src, true, 1_000) {
                    known_ok += 1;
                }
            }
        }
        assert_eq!(
            known_ok, 10,
            "known sources keep reserved 10/20 global capacity"
        );
        assert!(!lim.allow_classified([0x20; 8], true, 1_000));
    }

    #[test]
    fn lora_header_floor_airtime_matches_sf11_bw250_and_never_exceeds_frame_airtime() {
        // SF11 / BW250 / 16-sym preamble: T_sym = 8.192 ms, (16 + 4.25 + 8) * 8.192 = 231.424 -> 231 ms.
        assert_eq!(lora_header_floor_airtime_ms(11, 250.0, 16), Some(231));
        assert_eq!(lora_header_floor_airtime_ms(4, 250.0, 16), None);
        assert_eq!(lora_header_floor_airtime_ms(13, 250.0, 16), None);
        assert_eq!(lora_header_floor_airtime_ms(9, 0.0, 16), None);
        assert_eq!(lora_header_floor_airtime_ms(9, f32::NAN, 16), None);

        for sf in 5..=12u8 {
            for bw in [125.0f32, 250.0, 500.0] {
                let floor_opt = lora_header_floor_airtime_ms(sf, bw, 16);
                let frame_1b_opt = lora_airtime_ms(1, sf, bw, 5, 16);
                let frame_255b_opt = lora_airtime_ms(255, sf, bw, 8, 16);
                assert!(floor_opt.is_some() && frame_1b_opt.is_some() && frame_255b_opt.is_some());
                if let (Some(floor), Some(frame_1b), Some(frame_255b)) =
                    (floor_opt, frame_1b_opt, frame_255b_opt)
                {
                    assert!(
                        floor > 0 && floor <= frame_1b && frame_1b <= frame_255b,
                        "sf={sf} bw={bw}: floor={floor} frame_1b={frame_1b} frame_255b={frame_255b}"
                    );
                }
            }
        }
    }

    #[test]
    fn channel_occupancy_meter_sliding_window_decay_straddle_clamp_and_reset() {
        assert!(core::mem::size_of::<ChannelOccupancyMeter>() <= 40);
        let mut m = ChannelOccupancyMeter::new();
        assert_eq!(m.occupied_ms(0), 0);
        assert_eq!(m.util_tenths_pct(0), 0);
        assert_eq!(m.util_pct(0), 0.0);

        // Zero airtime is a no-op.
        m.record_rx_airtime(0, 1_000);
        assert_eq!(m.occupied_ms(1_000), 0);

        // Bucket 0 [0..5s): record 3,000 ms (5.0% of 60 s).
        m.record_rx_airtime(3_000, 1_000);
        assert_eq!(m.occupied_ms(1_000), 3_000);
        assert_eq!(m.util_tenths_pct(1_000), 50);
        assert!((m.util_pct(1_000) - 5.0).abs() < 0.01);

        // Bucket 1 [5s..10s): two long frames straddling bucket edge totaling 5,400 ms (> 5 s)
        // must NOT be truncated at 5,000 ms per bucket before summing into the 60 s window.
        m.record_rx_airtime(2_700, 5_100);
        m.record_rx_airtime(2_700, 9_900);
        assert_eq!(m.occupied_ms(9_900), 8_400);
        assert_eq!(m.util_tenths_pct(9_900), 140); // 14.0%

        // Still inside 60 s of bucket 0 at t = 59,999 ms (tick 11): both buckets retained.
        assert_eq!(m.occupied_ms(59_999), 8_400);

        // At t = 60,000 ms (tick 12): bucket 0 [0..5s) expires via read-only projection,
        // bucket 1 [5s..10s) remains.
        assert_eq!(m.occupied_ms(60_000), 5_400);
        assert_eq!(m.util_tenths_pct(60_000), 90); // 9.0%

        // At t = 65,000 ms (tick 13): bucket 1 also expires cleanly to 0% without any new RX.
        assert_eq!(m.occupied_ms(65_000), 0);
        assert_eq!(m.util_tenths_pct(65_000), 0);
        assert_eq!(m.util_pct(65_000), 0.0);

        // Ring wraparound via small steps (`1 <= delta < 12`) onto a previously populated bucket
        // MUST clear stale airtime in every stepped bucket (kills M1: omitting `*slot = 0`).
        let mut wrap = ChannelOccupancyMeter::new();
        wrap.record_rx_airtime(3_000, 1_000); // tick 0 -> bucket 0 = 3,000
        wrap.record_rx_airtime(1_000, 56_000); // tick 11 (delta = 11 < 12) -> bucket 11 = 1,000
        assert_eq!(wrap.occupied_ms(56_000), 4_000);
        wrap.record_rx_airtime(500, 61_000); // tick 12 (delta = 1) wraps onto bucket 0 -> must clear old 3,000!
        assert_eq!(
            wrap.occupied_ms(61_000),
            1_500,
            "wraparound step onto bucket 0 must clear stale 3,000 ms (got old + new if uncleared)"
        );
        // Also verify an intermediate skipped bucket is cleared when stepping `delta = 3`.
        wrap.record_rx_airtime(2_000, 66_000); // tick 13 -> bucket 1 = 2,000
        wrap.record_rx_airtime(400, 121_000); // tick 24 (delta = 11) -> bucket 0 = 400 (clears 500 at tick 24)
        wrap.record_rx_airtime(300, 136_000); // tick 27 (delta = 3) -> skips over bucket 1 (2,000) and clears it!
        assert_eq!(
            wrap.occupied_ms(136_000),
            700,
            "multi-bucket advance (delta = 3) must clear skipped intermediate bucket 1"
        );

        // Backwards clock never panics or loses current state.
        m.record_rx_airtime(6_000, 100_000);
        assert_eq!(m.occupied_ms(100_000), 6_000);
        assert_eq!(m.occupied_ms(50_000), 6_000);
        m.record_rx_airtime(600, 90_000);
        assert_eq!(m.occupied_ms(100_000), 6_600);

        // Huge idle jump clears in O(12) and never hangs or overflows.
        m.record_rx_airtime(1_200, 100_000 + 86_400_000);
        assert_eq!(m.occupied_ms(100_000 + 86_400_000), 1_200);

        // Saturation clamp at 60,000 ms / 1000 tenths / 100.0%.
        for i in 0..20u64 {
            m.record_rx_airtime(10_000, 200_000 + i * 500);
        }
        assert_eq!(m.occupied_ms(210_000), 60_000);
        assert_eq!(m.util_tenths_pct(210_000), 1_000);
        assert_eq!(m.util_pct(210_000), 100.0);

        // Reset clears all occupancy cleanly.
        m.reset();
        assert_eq!(m.occupied_ms(210_000), 0);
        assert_eq!(m.util_tenths_pct(210_000), 0);
    }

    fn mk_cas_dm_frame(hop_limit: u8, transit_flags: u8, seq: u32) -> [u8; 40] {
        let hdr = FrameHeader {
            hop_limit,
            transit_flags,
            next_hop: 0,
            relay_id: 0x1111,
            frame_type: FrameType::DmData,
            hop_start: 3,
            want_ack: true,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 1,
            src_id: [0x5Au8; 8],
            dst_tag: [0xA5u8; 4],
            epoch: 2,
            seq,
        };
        let mut frame = [0x33u8; 40];
        let _ = hdr.encode(&mut frame);
        frame
    }

    #[test]
    fn rollback_grant_compare_and_restore_fallback_and_retry() {
        assert_eq!(core::mem::size_of::<RelayGrant>(), 16);

        // 1. Out-of-order Fallback #1 (hop=1) rollback after higher live Fallback #2 (hop=2) aired:
        //    MUST be a complete no-op (`false`), preserving `fallback_best_hop_limit = 2` AND
        //    `last_relay_ms = 13_200` (so hop=2 stays suppressed and hop=3 obeys cooldown from 13_200).
        let mut ring = RelaySeenRing::<8>::new(600_000);
        let att1 = mk_cas_dm_frame(3, 0, 1);
        let fb_h1 = mk_cas_dm_frame(1, TRANSIT_FALLBACK_FLOOD, 1);
        let fb_h2 = mk_cas_dm_frame(2, TRANSIT_FALLBACK_FLOOD, 1);
        let fb_h3 = mk_cas_dm_frame(3, TRANSIT_FALLBACK_FLOOD, 1);
        assert_eq!(
            ring.evaluate_relay_with_grant(&att1, 10_000),
            RelayGrant::Initial
        );
        let g_fb1 = ring.evaluate_relay_with_grant(&fb_h1, 11_600);
        let g_fb2 = ring.evaluate_relay_with_grant(&fb_h2, 13_200);
        assert!(matches!(g_fb1, RelayGrant::Fallback { .. }));
        assert!(matches!(g_fb2, RelayGrant::Fallback { .. }));
        assert!(!ring.rollback_grant(&fb_h1, g_fb1));
        // At t=15_000 (`1_800 ms >= 1_500 ms` fallback cooldown, `< 6_000 ms` lower-hop retry
        // cooldown), both `fb_h1` and `fb_h2` stay suppressed because `fallback_best_hop_limit`
        // remained `2` (had it been clobbered to `0`, both would admit as Fallback!).
        assert!(ring.would_suppress(&fb_h1, 15_000));
        assert!(ring.would_suppress(&fb_h2, 15_000));
        // `last_relay_ms` stayed 13_200 -> fb_h3 suppressed at 14_000 (< 1_500 ms), admitted at 14_800.
        assert!(ring.would_suppress(&fb_h3, 14_000));
        assert!(!ring.would_suppress(&fb_h3, 14_800));

        // 2. Out-of-order Fallback rollback after a newer Retry aired: refunds
        //    `fallback_best_hop_limit` (`2 -> 0`, returning `true`) WITHOUT clobbering newer
        //    `last_relay_ms` (`13_200`); second rollback is idempotent (`false`).
        let mut ring2 = RelaySeenRing::<8>::new(600_000);
        let r2_dm = mk_cas_dm_frame(3, 0, 2);
        let r2_fb = mk_cas_dm_frame(2, TRANSIT_FALLBACK_FLOOD, 2);
        assert_eq!(
            ring2.evaluate_relay_with_grant(&r2_dm, 10_000),
            RelayGrant::Initial
        );
        let g_fb = ring2.evaluate_relay_with_grant(&r2_fb, 11_600);
        assert!(matches!(
            g_fb,
            RelayGrant::Fallback {
                prev_fallback_best_hop_limit: 0,
                granted_fallback_best_hop_limit: 2,
                prev_relayed: true,
                granted_ms_lo: 11_600,
                prev_last_relay_ms: 10_000,
            }
        ));
        let g_retry = ring2.evaluate_relay_with_grant(&r2_dm, 13_200);
        assert!(matches!(g_retry, RelayGrant::Retry { .. }));
        assert!(ring2.rollback_grant(&r2_fb, g_fb));
        // `last_relay_ms` stayed `13_200` -> suppressed at 14_000 (< 1_500 ms).
        assert!(ring2.would_suppress(&r2_fb, 14_000));
        // `fallback_best_hop_limit` was refunded -> admits again at 14_800 (>= 1_500 ms).
        assert!(!ring2.would_suppress(&r2_fb, 14_800));
        assert!(!ring2.rollback_grant(&r2_fb, g_fb));

        // 3. Out-of-order Retry #1 rollback after Retry #2 aired: decrements `retry_relays`
        //    (`2 -> 1`, returning `true`) WITHOUT clobbering Retry #2's `last_relay_ms` (`14_000`).
        let mut ring3 = RelaySeenRing::<8>::new(600_000);
        let dm3 = mk_cas_dm_frame(3, 0, 3);
        assert_eq!(
            ring3.evaluate_relay_with_grant(&dm3, 10_000),
            RelayGrant::Initial
        );
        let g_r1 = ring3.evaluate_relay_with_grant(&dm3, 12_000);
        let g_r2 = ring3.evaluate_relay_with_grant(&dm3, 14_000);
        assert!(matches!(g_r1, RelayGrant::Retry { .. }));
        assert!(matches!(g_r2, RelayGrant::Retry { .. }));
        assert!(ring3.would_suppress(&dm3, 20_000)); // retry_relays == MAX_RETRY_RELAYS
        assert!(ring3.rollback_grant(&dm3, g_r1));
        assert!(ring3.would_suppress(&dm3, 14_500)); // cooldown still anchored at Retry #2 (14_000)
        assert!(!ring3.would_suppress(&dm3, 15_600)); // 1 refunded retry slot admits after cooldown

        // 4. Normal LIFO Retry rollback restores `retry_relays` (`1 -> 0`) AND `last_relay_ms`
        //    (`12_000 -> 10_000`); re-rolling back when `retry_relays == 0` returns `false`.
        let mut ring4 = RelaySeenRing::<8>::new(600_000);
        let d4_dm = mk_cas_dm_frame(3, 0, 4);
        assert_eq!(
            ring4.evaluate_relay_with_grant(&d4_dm, 10_000),
            RelayGrant::Initial
        );
        let g_r = ring4.evaluate_relay_with_grant(&d4_dm, 12_000);
        assert!(matches!(
            g_r,
            RelayGrant::Retry {
                prev_relayed: true,
                granted_ms_lo: 12_000,
                prev_last_relay_ms: 10_000,
            }
        ));
        assert!(ring4.rollback_grant(&d4_dm, g_r));
        assert!(!ring4.rollback_grant(&d4_dm, g_r));
        // `last_relay_ms` restored to `10_000` -> admits immediately at t=12_100 (`2_100 ms >= 1_500 ms`).
        assert!(!ring4.would_suppress(&d4_dm, 12_100));
    }

    #[test]
    fn rollback_grant_compare_and_restore_hop_upgrade_and_edge_cases() {
        // 1. Out-of-order HopUpgrade (prev_relayed=false) rollback after live Fallback aired:
        //    refunds `hop_upgraded` & `best_hop_limit` (`2 -> 0`) WITHOUT clobbering Fallback's
        //    `relayed = true` / `last_relay_ms = 3_100`; second rollback returns `false`.
        let mut ring = RelaySeenRing::<8>::new(600_000);
        let h0 = mk_cas_dm_frame(0, 0, 10);
        let h1 = mk_cas_dm_frame(1, 0, 10);
        let h2 = mk_cas_dm_frame(2, 0, 10);
        let fb_h2 = mk_cas_dm_frame(2, TRANSIT_FALLBACK_FLOOD, 10);
        let fb_h3 = mk_cas_dm_frame(3, TRANSIT_FALLBACK_FLOOD, 10);
        assert_eq!(ring.evaluate_relay_with_grant(&h0, 1_000), RelayGrant::None);
        let g_up = ring.evaluate_relay_with_grant(&h2, 1_500);
        assert!(matches!(
            g_up,
            RelayGrant::HopUpgrade {
                prev_best_hop_limit: 0,
                granted_best_hop_limit: 2,
                prev_relayed: false,
                granted_ms_lo: 1_500,
                prev_last_relay_ms: 0,
            }
        ));
        let g_fb = ring.evaluate_relay_with_grant(&fb_h2, 3_100);
        assert!(matches!(g_fb, RelayGrant::Fallback { .. }));
        assert!(ring.rollback_grant(&h2, g_up));
        // `hop_upgraded` / `best_hop_limit` refunded -> h1 (> 0) admits as HopUpgrade, AND its
        // returned grant proves Fallback's `relayed = true` and `last_relay_ms = 3_100` survived!
        assert!(matches!(
            ring.evaluate_relay_with_grant(&h1, 3_200),
            RelayGrant::HopUpgrade {
                prev_best_hop_limit: 0,
                granted_best_hop_limit: 1,
                prev_relayed: true,
                granted_ms_lo: 0,
                prev_last_relay_ms: 3_100,
            }
        ));
        // With `hop_upgraded` consumed, fb_h3 obeys Fallback's intact `last_relay_ms = 3_100`:
        // suppressed at 3_500 (< 1_500 ms), admitted at 4_700 (>= 1_500 ms).
        assert!(ring.would_suppress(&fb_h3, 3_500));
        assert!(!ring.would_suppress(&fb_h3, 4_700));
        // Stale re-rollback of `g_up` (granted_best_hop_limit=2 != current 1) MUST NOT clobber h1!
        assert!(!ring.rollback_grant(&h2, g_up));
        assert!(ring.would_suppress(&h2, 3_700)); // h1's `hop_upgraded = true` stayed intact

        // 2. Normal LIFO HopUpgrade rollback when `prev_relayed == false` restores BOTH
        //    `relayed = false` and `last_relay_ms = 0` (directly verified via re-admission grant).
        let mut ring2 = RelaySeenRing::<8>::new(600_000);
        let b_h0 = mk_cas_dm_frame(0, 0, 11);
        let b_h2 = mk_cas_dm_frame(2, 0, 11);
        assert_eq!(
            ring2.evaluate_relay_with_grant(&b_h0, 1_000),
            RelayGrant::None
        );
        let g_up2 = ring2.evaluate_relay_with_grant(&b_h2, 1_500);
        assert!(ring2.rollback_grant(&b_h2, g_up2));
        assert!(!ring2.rollback_grant(&b_h2, g_up2));
        assert_eq!(
            ring2.evaluate_relay_with_grant(&b_h2, 1_600),
            RelayGrant::HopUpgrade {
                prev_best_hop_limit: 0,
                granted_best_hop_limit: 2,
                prev_relayed: false,
                granted_ms_lo: 1_600,
                prev_last_relay_ms: 0,
            }
        );

        // 3. Low-32-bit zero edge cases: `HopUpgrade` (`prev_relayed = true` at `t = 0`,
        //    `granted_ms_lo = 0`) and `Fallback` right at the 32-bit wrap boundary (`t = 1 << 32`,
        //    `granted_ms_lo = 0`): first rollback restores, second rollback MUST return `false`.
        let mut ring3 = RelaySeenRing::<8>::new(600_000);
        let z_h1 = mk_cas_dm_frame(1, 0, 12);
        let z_h3 = mk_cas_dm_frame(3, 0, 12);
        assert_eq!(
            ring3.evaluate_relay_with_grant(&z_h1, 0),
            RelayGrant::Initial
        );
        let zero_upgrade = ring3.evaluate_relay_with_grant(&z_h3, 500);
        assert!(ring3.rollback_grant(&z_h3, zero_upgrade));
        assert!(!ring3.rollback_grant(&z_h3, zero_upgrade));

        let mut ring4 = RelaySeenRing::<8>::new(600_000);
        let wrap_boundary = 1u64 << 32;
        let z_dm = mk_cas_dm_frame(3, 0, 13);
        let z_fb = mk_cas_dm_frame(2, TRANSIT_FALLBACK_FLOOD, 13);
        assert_eq!(
            ring4.evaluate_relay_with_grant(&z_dm, wrap_boundary - 2_000),
            RelayGrant::Initial
        );
        let zero_fallback = ring4.evaluate_relay_with_grant(&z_fb, wrap_boundary);
        assert!(matches!(
            zero_fallback,
            RelayGrant::Fallback {
                granted_ms_lo: 0,
                ..
            }
        ));
        assert!(ring4.rollback_grant(&z_fb, zero_fallback));
        assert!(!ring4.rollback_grant(&z_fb, zero_fallback));

        // 4. Timestamps above `u32::MAX` (49.7-day wrap) compare cleanly, and `None`/`Initial`/
        //    unknown digest return `false`.
        let mut ring5 = RelaySeenRing::<8>::new(600_000);
        let base = (1u64 << 32) + 10_000;
        let w_dm = mk_cas_dm_frame(3, 0, 14);
        let w_fb1 = mk_cas_dm_frame(1, TRANSIT_FALLBACK_FLOOD, 14);
        let w_fb2 = mk_cas_dm_frame(2, TRANSIT_FALLBACK_FLOOD, 14);
        let w_unknown = mk_cas_dm_frame(3, 0, 99);
        assert_eq!(
            ring5.evaluate_relay_with_grant(&w_dm, base),
            RelayGrant::Initial
        );
        assert!(!ring5.rollback_grant(&w_dm, RelayGrant::None));
        assert!(!ring5.rollback_grant(&w_dm, RelayGrant::Initial));
        let g_w1 = ring5.evaluate_relay_with_grant(&w_fb1, base + 1_600);
        assert!(!ring5.rollback_grant(&w_unknown, g_w1));
        assert!(ring5.rollback_grant(&w_fb1, g_w1));
        // Full 64-bit `prev_last_relay_ms` (`base`) restored -> fb2 admits at `base + 1_600`.
        assert!(!ring5.would_suppress(&w_fb2, base + 1_600));
    }

    fn mk_d1a_frame(
        frame_type: FrameType,
        is_broadcast: bool,
        dst_tag: [u8; 4],
        hop_limit: u8,
        relay_id: u16,
        next_hop: u16,
    ) -> [u8; 40] {
        let hdr = FrameHeader {
            hop_limit,
            transit_flags: 0,
            next_hop,
            relay_id,
            frame_type,
            hop_start: 3,
            want_ack: frame_type == FrameType::DmData,
            ok_to_bridge: false,
            is_broadcast,
            qos_class: 1,
            src_id: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            dst_tag,
            epoch: 1,
            seq: 42,
        };
        let mut buf = [0x6Au8; 40];
        let _ = hdr.encode(&mut buf);
        buf
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn d1a_cancel_guard_core_rules_hears_dst_tag_and_relay_id_eq_dst() {
        use crate::wire::{node_handle, node_handle_from_tag};

        // 1. `node_handle_from_tag` matches `node_handle` on regular and zero-prefix IDs.
        let zero_id = [0x00, 0x00, 0xAA, 0xBB, 0x11, 0x22, 0x33, 0x44];
        assert_eq!(node_handle_from_tag([0x00, 0x00, 0xAA, 0xBB]), 1);
        assert_eq!(
            node_handle_from_tag([0x00, 0x00, 0xAA, 0xBB]),
            node_handle(&zero_id)
        );
        let dst_id = [0x34, 0x12, 0x78, 0x56, 0x9A, 0xBC, 0xDE, 0xF0];
        let dst_tag = [0x34, 0x12, 0x78, 0x56];
        let dst_handle = node_handle_from_tag(dst_tag);
        assert_eq!(dst_handle, 0x1234);
        assert_eq!(dst_handle, node_handle(&dst_id));
        assert_eq!(core::mem::size_of::<LastHopEvidence<64>>(), 768);

        // 2. Unconditional `relay_id == dst` fix on DmData, AckReceipt, and DmHandshake
        //    (even when `hears_dst_tag == false`), while broadcast GroupData/BeaconIdentity
        //    keep the existing unguarded rule.
        let mut neighbors = NeighborTable::<8>::new_with_windows(2_700_000, 1_800_000);
        let mut evidence = LastHopEvidence::<8>::new();
        for ft in [
            FrameType::DmData,
            FrameType::AckReceipt,
            FrameType::DmHandshake,
        ] {
            let q = mk_d1a_frame(ft, false, dst_tag, 2, 0x2222, 0);
            let o_dst = mk_d1a_frame(ft, false, dst_tag, 2, dst_handle, 0);
            let o_other = mk_d1a_frame(ft, false, dst_tag, 2, 0x3333, 0);
            assert!(!RelaySeenRing::<1>::should_cancel_queued_relay(
                &q,
                &o_dst,
                NodeRole::Client
            ));
            assert!(!RelaySeenRing::<1>::should_cancel_queued_relay_guarded(
                &q,
                &o_dst,
                NodeRole::Client,
                &neighbors,
                &evidence,
                100_000,
            ));
            assert!(RelaySeenRing::<1>::should_cancel_queued_relay_guarded(
                &q,
                &o_other,
                NodeRole::Client,
                &neighbors,
                &evidence,
                100_000,
            ));
        }

        // Write/read guards on `LastHopEvidence`: reject zero tag, relay=0, relay=our_handle,
        // and relay=dst_handle.
        assert!(!evidence.record([0; 4], 0x3333, 0x9999, 100_000));
        assert!(!evidence.record(dst_tag, 0, 0x9999, 100_000));
        assert!(!evidence.record(dst_tag, 0x9999, 0x9999, 100_000));
        assert!(!evidence.record(dst_tag, dst_handle, 0x9999, 100_000));
        assert!(!evidence.has_fresh(dst_tag, dst_handle, 100_000));

        // 3. `hears_dst_tag`: probationary `NeighborRole::Leaf` entry counts (< 1,800 s) while
        //    leaving `KA-36` `is_fresh_relay_handle` strictly false!
        let mut tombstones = WatermarkStore::<8>::new();
        let (out, _) = neighbors.admit_new(
            dst_id,
            1,
            1,
            NeighborRole::Leaf,
            false,
            true,
            100_000,
            &mut tombstones,
        );
        assert_eq!(out, NeighborOutcome::AdmittedProbationary);
        assert!(!neighbors.hears_dst_tag([0; 4], 100_000));
        assert!(neighbors.hears_dst_tag(dst_tag, 100_000));
        assert!(!neighbors.is_fresh_relay_handle(dst_handle, 100_000)); // KA-36 untouched!
        assert!(neighbors.hears_dst_tag(dst_tag, 100_000 + 1_799_000));
        assert!(!neighbors.hears_dst_tag(dst_tag, 100_000 + 1_800_000));

        // 4. With `hears_dst_tag == true`: unicast cancel refused without evidence, allowed with
        //    fresh evidence up to exact 600 s inclusive, refused at 601 s; RouterBackbone never
        //    cancels; broadcast GroupData/BeaconIdentity ignore the guard.
        let q_dm = mk_d1a_frame(FrameType::DmData, false, dst_tag, 2, 0x2222, 0);
        let o_dm = mk_d1a_frame(FrameType::DmData, false, dst_tag, 2, 0x3333, 0);
        assert!(!RelaySeenRing::<1>::should_cancel_queued_relay_guarded(
            &q_dm,
            &o_dm,
            NodeRole::Client,
            &neighbors,
            &evidence,
            100_000,
        ));
        assert!(evidence.record(dst_tag, 0x3333, 0x9999, 100_000));
        assert!(RelaySeenRing::<1>::should_cancel_queued_relay_guarded(
            &q_dm,
            &o_dm,
            NodeRole::Client,
            &neighbors,
            &evidence,
            100_000 + 600_000,
        ));
        assert!(!RelaySeenRing::<1>::should_cancel_queued_relay_guarded(
            &q_dm,
            &o_dm,
            NodeRole::Client,
            &neighbors,
            &evidence,
            100_000 + 601_000,
        ));
        assert!(!RelaySeenRing::<1>::should_cancel_queued_relay_guarded(
            &q_dm,
            &o_dm,
            NodeRole::RouterBackbone,
            &neighbors,
            &evidence,
            100_000,
        ));
        for ft in [FrameType::GroupData, FrameType::BeaconIdentity] {
            let q_bc = mk_d1a_frame(ft, true, dst_tag, 2, 0x2222, 0);
            let o_bc = mk_d1a_frame(ft, true, dst_tag, 2, dst_handle, 0);
            assert!(RelaySeenRing::<1>::should_cancel_queued_relay_guarded(
                &q_bc,
                &o_bc,
                NodeRole::Client,
                &neighbors,
                &evidence,
                100_000,
            ));
        }
    }

    #[test]
    fn d1a_cancel_guard_eviction_fails_safe_and_poisoning_degrades_at_worst_to_g0_plus_nodst() {
        use crate::wire::node_handle_from_tag;

        let dst_id = [0x78, 0x56, 0x34, 0x12, 0xAA, 0xBB, 0xCC, 0xDD];
        let dst_tag = [0x78, 0x56, 0x34, 0x12];
        let dst_handle = node_handle_from_tag(dst_tag);

        let mut neighbors = NeighborTable::<8>::new_with_windows(2_700_000, 1_800_000);
        let mut tombstones = WatermarkStore::<8>::new();
        let _ = neighbors.admit_new(
            dst_id,
            1,
            1,
            NeighborRole::Relay,
            false,
            true,
            10_000,
            &mut tombstones,
        );

        // Named property A: `existing_rule && guard` strictly AND-ed — even when evidence is
        // poisoned with `(dst_tag, attacker)`, EVERY existing cancel refusal still holds!
        let mut poisoned = LastHopEvidence::<4>::new();
        let attacker = 0x4444u16;
        assert!(poisoned.record(dst_tag, attacker, 0x9999, 10_000));
        let q_flood = mk_d1a_frame(FrameType::DmData, false, dst_tag, 2, 0x2222, 0);
        // Same relay_id -> refused.
        let o_same = mk_d1a_frame(FrameType::DmData, false, dst_tag, 2, 0x2222, 0);
        // relay_id == 0 -> refused.
        let o_zero = mk_d1a_frame(FrameType::DmData, false, dst_tag, 2, 0, 0);
        // KC-07 hop_limit == 0 -> refused.
        let o_hop0 = mk_d1a_frame(FrameType::DmData, false, dst_tag, 0, attacker, 0);
        // Higher hop_limit -> refused.
        let o_higher = mk_d1a_frame(FrameType::DmData, false, dst_tag, 3, attacker, 0);
        // N2-2 directed copy to another handle -> refused.
        let o_directed = mk_d1a_frame(FrameType::DmData, false, dst_tag, 2, attacker, 0x7777);
        // `relay_id == dst` -> refused.
        let o_dst = mk_d1a_frame(FrameType::DmData, false, dst_tag, 2, dst_handle, 0);
        // Mismatched body digest -> refused.
        let mut o_diff_body = mk_d1a_frame(FrameType::DmData, false, dst_tag, 2, attacker, 0);
        o_diff_body[39] ^= 0xFF;

        for o in [
            &o_same,
            &o_zero,
            &o_hop0,
            &o_higher,
            &o_directed,
            &o_dst,
            &o_diff_body,
        ] {
            assert!(!RelaySeenRing::<1>::should_cancel_queued_relay_guarded(
                &q_flood,
                o,
                NodeRole::Client,
                &neighbors,
                &poisoned,
                15_000,
            ));
        }

        // Named property B: `LastHopEvidence` least-recently-written (LRU) refresh + eviction fails
        // safe (keeps queued relay). Kills M06 (omitting `slot.seen_s = cur_sec` on duplicate-pair
        // refresh) and M07 (always evicting slot 0 instead of minimum `seen_s`).
        let mut ev = LastHopEvidence::<4>::new();
        assert!(ev.record(dst_tag, 0x3001, 0x9999, 10_000));
        assert!(ev.record([1, 2, 3, 4], 0x3002, 0x9999, 20_000));
        assert!(ev.record([5, 6, 7, 8], 0x3003, 0x9999, 30_000));
        assert!(ev.record([9, 10, 11, 12], 0x3004, 0x9999, 40_000));
        // Refresh slot 0 (`dst_tag, 0x3001`) at t=45s -> moves its `seen_s` from 10s to 45s in
        // place, making slot 1 (`[1,2,3,4], 0x3002` at 20s) the oldest entry!
        assert!(ev.record(dst_tag, 0x3001, 0x9999, 45_000));
        let o_r1 = mk_d1a_frame(FrameType::DmData, false, dst_tag, 2, 0x3001, 0);
        assert!(RelaySeenRing::<1>::should_cancel_queued_relay_guarded(
            &q_flood,
            &o_r1,
            NodeRole::Client,
            &neighbors,
            &ev,
            45_000,
        ));
        // 5th distinct pair at t=50s MUST evict slot 1 (`0x3002`, oldest at 20s), NOT slot 0!
        assert!(ev.record([13, 14, 15, 16], 0x3005, 0x9999, 50_000));
        assert!(!ev.has_fresh([1, 2, 3, 4], 0x3002, 55_000));
        // Slot 0 survived AND its refreshed `seen_s = 45s` stays fresh at 645s (600s inclusive)
        // and expires at 646s (kills M06 + M07).
        assert!(ev.has_fresh(dst_tag, 0x3001, 645_000));
        assert!(!ev.has_fresh(dst_tag, 0x3001, 646_000));
        assert!(ev.has_fresh([5, 6, 7, 8], 0x3003, 55_000));
        assert!(ev.has_fresh([9, 10, 11, 12], 0x3004, 55_000));
        assert!(ev.has_fresh([13, 14, 15, 16], 0x3005, 55_000));
        // Three more newer entries (60s/70s/80s) evict 0x3003 (30s), 0x3004 (40s), and then
        // `(dst_tag, 0x3001)` (45s) -> eviction fails safe by keeping the queued relay!
        assert!(ev.record([17, 18, 19, 20], 0x3006, 0x9999, 60_000));
        assert!(ev.record([21, 22, 23, 24], 0x3007, 0x9999, 70_000));
        assert!(ev.record([25, 26, 27, 28], 0x3008, 0x9999, 80_000));
        assert!(!ev.has_fresh(dst_tag, 0x3001, 85_000));
        assert!(!RelaySeenRing::<1>::should_cancel_queued_relay_guarded(
            &q_flood,
            &o_r1,
            NodeRole::Client,
            &neighbors,
            &ev,
            85_000,
        ));
    }

    #[test]
    fn n11_reliable_dm_ack_cancel_isolated_by_open_rescue_kind() {
        let mut q: ReliableDmQueue<4> = ReliableDmQueue::new();
        let mut next_hops: NextHopTable<4> = NextHopTable::new(60_000);
        let peer = [0x42; 8];
        let priv_frame = [0x11u8; 40];
        let rescue_frame = [0x22u8; 40];
        assert!(q.track_with_rescue_opts(
            peer,
            1,
            7,
            &priv_frame,
            5_000,
            1_000,
            false,
            false,
            false,
        ));
        assert!(q.track_with_rescue_opts(
            peer,
            1,
            7,
            &rescue_frame,
            5_000,
            1_000,
            false,
            false,
            true,
        ));
        // Private ACK MUST cancel ONLY the private slot, leaving the rescue slot intact (kills N11).
        assert_eq!(q.acknowledge_with_sack_kind(peer, 1, 7, 0, false), 1);
        assert_eq!(q.acknowledge_with_sack_kind(peer, 1, 7, 0, false), 0);
        let mut out = [0u8; 64];
        let retry = q.poll_due_retry(30_000, &mut next_hops, &mut out);
        assert!(
            retry.is_some_and(|r| r.is_open_rescue),
            "rescue DM slot must survive private ACK for identical (peer, epoch, seq)"
        );
        // Rescue ACK cancels the rescue slot cleanly.
        assert_eq!(q.acknowledge_with_sack_kind(peer, 1, 7, 0, true), 1);
        assert!(q.poll_due_retry(60_000, &mut next_hops, &mut out).is_none());

        // M08 killer: `purge_peer_kind` MUST purge ONLY the requested session kind.
        assert!(q.track_with_rescue_opts(
            peer,
            1,
            8,
            &rescue_frame,
            5_000,
            61_000,
            false,
            false,
            true,
        ));
        assert!(q.track_with_rescue_opts(
            peer,
            1,
            9,
            &priv_frame,
            5_000,
            61_000,
            false,
            false,
            false,
        ));
        assert_eq!(q.purge_peer_kind(&peer, false), 1);
        assert_eq!(q.pending_count(), 1);
        assert_eq!(q.purge_peer_kind(&peer, true), 1);
        assert_eq!(q.pending_count(), 0);
    }

    #[test]
    fn zero_const_init_plus_setters_match_routing_tables() {
        // 1. RelaySeenRing: zero-const + set_ttl_ms matches RelaySeenRing::new(ttl_ms)
        let mut ring_direct = RelaySeenRing::<8>::new(600_000);
        let mut ring_zero = const { RelaySeenRing::<8>::new(0) };
        ring_zero.set_ttl_ms(600_000);
        let mut frame = [0u8; 48];
        let hdr = FrameHeader {
            hop_limit: 3,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmData,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 1,
            src_id: [0x11; 8],
            dst_tag: [0x22; 4],
            epoch: 1,
            seq: 7,
        };
        assert!(hdr.encode(&mut frame).is_ok());
        let wire = &frame[..];
        assert!(ring_direct.evaluate_relay(wire, 1_000));
        assert!(ring_zero.evaluate_relay(wire, 1_000));
        let mid_direct = ring_direct.evaluate_relay(wire, 500_000);
        let mid_zero = ring_zero.evaluate_relay(wire, 500_000);
        assert_eq!(mid_direct, mid_zero);
        assert!(!mid_zero);
        let exp_direct = ring_direct.evaluate_relay(wire, 1_100_001);
        let exp_zero = ring_zero.evaluate_relay(wire, 1_100_001);
        assert_eq!(exp_direct, exp_zero);
        assert!(exp_zero);

        // 2. NextHopTable: zero-const + set_ttl_ms matches NextHopTable::new(ttl_ms)
        let mut hop_direct = NextHopTable::<8>::new(60_000);
        let mut hop_zero = const { NextHopTable::<8>::new(0) };
        hop_zero.set_ttl_ms(60_000);
        let dest = [0xA5u8; 8];
        hop_direct.learn(dest, 0x1234, 10_000);
        hop_zero.learn(dest, 0x1234, 10_000);
        assert_eq!(
            hop_direct.lookup(dest, 50_000),
            hop_zero.lookup(dest, 50_000)
        );
        assert_eq!(hop_zero.lookup(dest, 50_000), Some(0x1234));
        assert_eq!(
            hop_direct.lookup(dest, 75_000),
            hop_zero.lookup(dest, 75_000)
        );
        assert_eq!(hop_zero.lookup(dest, 75_000), None);

        // 3. NeighborTable: zero-const + set_windows_ms matches new_with_windows (including clamp)
        let mut nbr_direct = NeighborTable::<8>::new_with_windows(1_200_000, 2_000_000);
        let mut nbr_zero = const { NeighborTable::<8>::new_with_windows(0, 0) };
        nbr_zero.set_windows_ms(1_200_000, 2_000_000);
        assert_eq!(nbr_zero.fresh_s, nbr_direct.fresh_s);
        assert_eq!(nbr_zero.route_ttl_s, nbr_direct.route_ttl_s);
        assert_eq!(nbr_zero.route_ttl_s, 1_200);
        let mut tombs_a = WatermarkStore::<8>::new();
        let mut tombs_b = WatermarkStore::<8>::new();
        let peer = [0x11; 8];
        let _ = nbr_direct.admit_new(
            peer,
            1,
            1,
            NeighborRole::Leaf,
            true,
            true,
            10_000,
            &mut tombs_a,
        );
        let _ = nbr_zero.admit_new(
            peer,
            1,
            1,
            NeighborRole::Leaf,
            true,
            true,
            10_000,
            &mut tombs_b,
        );
        let _ = nbr_direct.refresh_existing(peer, 1, 2, None, true, 610_000);
        let _ = nbr_zero.refresh_existing(peer, 1, 2, None, true, 610_000);
        assert_eq!(
            nbr_direct.is_live_established(&peer, 1_200_000),
            nbr_zero.is_live_established(&peer, 1_200_000)
        );
        assert!(nbr_zero.is_live_established(&peer, 1_200_000));
        assert_eq!(
            nbr_direct.is_live_established(&peer, 2_000_000),
            nbr_zero.is_live_established(&peer, 2_000_000)
        );
        assert!(!nbr_zero.is_live_established(&peer, 2_000_000));
        let mut nbr_sat = const { NeighborTable::<4>::new_with_windows(0, 0) };
        nbr_sat.set_windows_ms(u64::MAX, u64::MAX);
        assert_eq!(nbr_sat.fresh_s, u32::MAX);
        assert_eq!(nbr_sat.route_ttl_s, u32::MAX);
    }

    #[test]
    fn zero_const_init_plus_setters_match_rate_limiters() {
        // 4. OpaqueRelayLimiter: zero-const + configure_rfc_default matches rfc_default
        let mut orl_direct = OpaqueRelayLimiter::<8>::rfc_default();
        let mut orl_zero = const { OpaqueRelayLimiter::<8>::new(0, 0, 0) };
        orl_zero.configure_rfc_default();
        let src = [0x55u8; 8];
        for i in 0..6u64 {
            assert_eq!(
                orl_direct.allow(src, 1_000 + i * 100),
                orl_zero.allow(src, 1_000 + i * 100)
            );
        }
        assert_eq!(orl_direct.allow(src, 12_000), orl_zero.allow(src, 12_000));
        assert!(orl_zero.allow(src, 25_000));

        // 5. HandshakeRateLimiter: new_zeroed + configure_rfc_default matches rfc_default
        let mut hrl_direct = HandshakeRateLimiter::<8>::rfc_default();
        let mut hrl_zero = const { HandshakeRateLimiter::<8>::new_zeroed() };
        hrl_zero.configure_rfc_default();
        for i in 0..5u8 {
            let p = [i; 8];
            assert_eq!(
                hrl_direct.allow(p, true, 1_000),
                hrl_zero.allow(p, true, 1_000)
            );
        }
        assert_eq!(
            hrl_direct.allow([0x99; 8], false, 2_500),
            hrl_zero.allow([0x99; 8], false, 2_500)
        );
        assert_eq!(
            hrl_direct.allow([0x99; 8], false, 3_000),
            hrl_zero.allow([0x99; 8], false, 3_000)
        );
        assert_eq!(
            hrl_direct.allow([0x99; 8], false, 13_000),
            hrl_zero.allow([0x99; 8], false, 13_000)
        );

        // 6. HandshakeAdmissionLimiter (Option B): new_zeroed + configure_rfc_default,
        //    now_ms == 0, lane isolation, atomic per-pinned-slot check, low-battery clamp, BLE slot.
        let mut hal = const { HandshakeAdmissionLimiter::<4>::new_zeroed() };
        hal.configure_rfc_default();
        assert_eq!(
            core::mem::size_of::<HandshakeAdmissionLimiter<16>>(),
            384,
            "Option B limiter MUST stay smaller than legacy 416 B HandshakeRateLimiter<16>"
        );
        // Works cleanly at now_ms == 0.
        assert!(hal.allow_dm_check(Some(0), None, 0));
        // Exhaust pinned slot 0 burst (4 total at t=0): 5th at t=0 denied WITHOUT draining global!
        assert!(hal.allow_dm_check(Some(0), None, 0));
        assert!(hal.allow_dm_check(Some(0), None, 0));
        assert!(hal.allow_dm_check(Some(0), None, 0));
        assert!(!hal.allow_dm_check(Some(0), None, 0));
        // Advance 62 ms (1 global token refilled, slot 0 still empty because peer interval=125 ms):
        // slot 0 MUST fail without consuming the refilled global token, so slot 1 succeeds!
        assert!(!hal.allow_dm_check(Some(0), None, 62));
        assert!(hal.allow_dm_check(Some(1), None, 62));
        // Rescue and Observed lanes are completely independent of Pinned exhaustion.
        for _ in 0..4 {
            assert!(hal.allow_rescue_check(None, 62));
        }
        assert!(!hal.allow_rescue_check(None, 62));
        assert!(hal.allow_rescue_check(None, 62 + 125));
        assert!(hal.allow_dm_check(None, None, 62));
        assert!(hal.allow_dm_check(None, None, 62));
        assert!(!hal.allow_dm_check(None, None, 62));
        // BLE slot 0 is isolated from LoRa lanes and from BLE slot 1.
        assert!(hal.allow_dm_check(Some(0), Some(0), 62));
        assert!(hal.allow_dm_check(Some(0), Some(0), 62));
        assert!(!hal.allow_dm_check(Some(0), Some(0), 62));
        assert!(hal.allow_dm_check(Some(0), Some(1), 62));
        // Low-battery (<20%) drops pinned burst to 2 (interval 250 ms / peer 500 ms), rescue stays 8/s.
        hal.set_low_battery(true);
        assert!(hal.is_low_battery());
        assert!(hal.allow_dm_check(Some(2), None, 5_000));
        assert!(hal.allow_dm_check(Some(2), None, 5_000));
        assert!(!hal.allow_dm_check(Some(2), None, 5_000));
        assert!(!hal.allow_dm_check(Some(2), None, 5_250)); // peer 500 ms interval still waiting
        assert!(hal.allow_dm_check(Some(2), None, 5_500));
        // Post-AEAD accepted DM cap: strictly 4/s, independent of failed checks.
        for _ in 0..4 {
            assert!(hal.allow_dm_accept(5_500));
        }
        assert!(!hal.allow_dm_accept(5_900));
        assert!(hal.allow_dm_accept(6_500));
    }

    #[test]
    fn relay_seen_ring_u32_delta_rebase_preserves_ttl_cooldown_and_rollback_across_64bit_spans() {
        let mut ring = RelaySeenRing::<8>::new(60_000);
        let mk_dm = |hop_limit: u8, flags: u8, seq: u32| {
            let mut f = [0u8; 40];
            let hdr = FrameHeader {
                hop_limit,
                hop_start: 3,
                frame_type: FrameType::DmData,
                want_ack: true,
                is_broadcast: false,
                ok_to_bridge: false,
                qos_class: 0,
                transit_flags: flags,
                next_hop: 0,
                relay_id: 0x1111,
                src_id: [1, 2, 3, 4, 5, 6, 7, 8],
                dst_tag: [5, 6, 7, 8],
                epoch: 1,
                seq,
            };
            assert!(hdr.encode(&mut f).is_ok());
            f[30] = (seq & 0xFF) as u8;
            f
        };

        // 1. Entry inserted right before a 2^30 ms rebase (12.4 days) stays live & exact across
        //    rebase, while an older entry from t=1_000 expires cleanly on rebase.
        let f_old = mk_dm(3, 0, 1);
        let f_keep = mk_dm(3, 0, 2);
        let f_keep_fb = mk_dm(2, TRANSIT_FALLBACK_FLOOD, 2);
        assert_eq!(
            ring.evaluate_relay_with_grant(&f_old, 1_000),
            RelayGrant::Initial
        );
        let t_near_rebase = (1u64 << 30) - 500;
        assert_eq!(
            ring.evaluate_relay_with_grant(&f_keep, t_near_rebase),
            RelayGrant::Initial
        );
        // Trigger rebase at t = (1 << 30) + 100 (+600 ms after f_keep, inside 1.5 s retry cooldown).
        let t_after_rebase = (1u64 << 30) + 100;
        let f_new = mk_dm(3, 0, 3);
        assert_eq!(
            ring.evaluate_relay_with_grant(&f_new, t_after_rebase),
            RelayGrant::Initial
        );
        // f_keep is STILL suppressed at +800 ms (< 1,500 ms cooldown), f_old is expired (> 60 s TTL)!
        assert!(ring.would_suppress(&f_keep, t_after_rebase + 200));
        assert!(!ring.would_suppress(&f_old, t_after_rebase + 200));
        // Fallback grant + rollback across the rebase boundary (at +1,700 ms >= 1,500 ms cooldown)
        // restores exact 64-bit timestamp.
        let g = ring.evaluate_relay_with_grant(&f_keep_fb, t_after_rebase + 1_100);
        assert!(matches!(g, RelayGrant::Fallback { .. }));
        assert!(ring.rollback_grant(&f_keep_fb, g));
        assert!(!ring.would_suppress(&f_keep_fb, t_after_rebase + 1_100));

        // 2. Rollover past u32::MAX (49.7 days) and multi-year jump behave identically.
        let t_pre_wrap = u64::from(u32::MAX) - 500;
        let f_wrap = mk_dm(3, 0, 4);
        assert_eq!(
            ring.evaluate_relay_with_grant(&f_wrap, t_pre_wrap),
            RelayGrant::Initial
        );
        assert!(ring.would_suppress(&f_wrap, t_pre_wrap + 1_000));
        assert!(!ring.would_suppress(&f_wrap, t_pre_wrap + 60_500));

        // 3. Rebase mutant-killer (`@claude` 1798771543770): inserting into a POPULATED ring at
        //    `base + 2^33` (> 49.7 days after base) MUST rebase so the new entry is suppressed 1 s
        //    later (without rebase, delta clamps to u32::MAX and reads as expired immediately!).
        let mut ring_far = RelaySeenRing::<8>::new(60_000);
        let f_early = mk_dm(3, 0, 10);
        let f_far = mk_dm(3, 0, 11);
        assert_eq!(
            ring_far.evaluate_relay_with_grant(&f_early, 1_000),
            RelayGrant::Initial
        );
        let t_far = 1_000 + (1u64 << 33);
        assert_eq!(
            ring_far.evaluate_relay_with_grant(&f_far, t_far),
            RelayGrant::Initial
        );
        assert!(
            ring_far.would_suppress(&f_far, t_far + 1_000),
            "RelaySeenRing: entry inserted at base + 2^33 into populated ring must stay suppressed 1 s later"
        );
        assert!(!ring_far.would_suppress(&f_far, t_far + 61_000));
    }
}
