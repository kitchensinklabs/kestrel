// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use kestrel_bench_app::ubx::{
    build_ram_valset_uart1_telemetry, UbxConfigWatchdog, UbxEvent, UbxParser,
    CFG_VALSET_LAYER_RAM_ONLY,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. Feed arbitrary untrusted UART bytes into the streaming UBX parser.
    // Must never panic, OOB, or accept out-of-range coordinates.
    let mut parser = UbxParser::new();
    let mut wd = UbxConfigWatchdog::new();
    let mut now_ms = 0u64;

    for &b in data {
        now_ms = now_ms.saturating_add(10);
        if let Some(UbxEvent::NavPvt(pvt)) = parser.push_byte(b) {
            wd.on_nav_pvt(now_ms);
            if pvt.fix_ok {
                assert!((-900_000_000..=900_000_000).contains(&pvt.lat_e7));
                assert!((-1_800_000_000..=1_800_000_000).contains(&pvt.lon_e7));
                assert!(matches!(pvt.fix_type, 3 | 4));
            }
        }
        let _ = wd.poll(now_ms);
    }

    // 2. Assert RAM-only CFG-VALSET invariant (never touches BBR/Flash).
    let valset = build_ram_valset_uart1_telemetry();
    assert_eq!(valset[7], CFG_VALSET_LAYER_RAM_ONLY);
    assert_eq!(valset[7] & 0x06, 0x00);
});
