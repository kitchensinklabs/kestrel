// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use kestrel_bench_app::ubx::{
    build_ram_valset_car_mode, build_ram_valset_uart1_baud, build_ram_valset_uart1_telemetry,
    UbxAutobaudWatchdog, UbxConfigWatchdog, UbxEvent, UbxParser, UbxRxRing,
    CFG_VALSET_LAYER_RAM_ONLY, M9N_UART1_ROADMAP_BAUD,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. Feed arbitrary untrusted UART bytes through the IRQ ring buffer into the streaming UBX
    //    parser, driving both the 38400 watchdog and the 115200 autobaud state machine.
    let mut ring: UbxRxRing<256> = UbxRxRing::new();
    let mut parser = UbxParser::new();
    let mut wd = UbxConfigWatchdog::new();
    let mut ab = UbxAutobaudWatchdog::new();
    let mut now_ms = 0u64;
    let mut tmp = [0u8; 32];

    for chunk in data.chunks(19) {
        let _ = ring.push_slice(chunk);
        let n = ring.pop_slice(&mut tmp);
        for &b in &tmp[..n] {
            now_ms = now_ms.saturating_add(25);
            if let Some(UbxEvent::NavPvt(pvt)) = parser.push_byte(b) {
                wd.on_nav_pvt(now_ms);
                let _ = ab.on_nav_pvt(now_ms);
                if pvt.fix_ok {
                    assert!((-900_000_000..=900_000_000).contains(&pvt.lat_e7));
                    assert!((-1_800_000_000..=1_800_000_000).contains(&pvt.lon_e7));
                    assert!(matches!(pvt.fix_type, 3 | 4));
                    assert!((-1_000..=30_000).contains(&pvt.alt_m()));
                    if let Some(hdg) = pvt.heading_deg10() {
                        assert!(hdg < 3_600);
                    }
                } else {
                    assert_eq!(pvt.alt_m(), 0);
                    assert_eq!(pvt.speed_cms(), 0);
                    assert_eq!(pvt.heading_deg10(), None);
                }
            }
            let _ = wd.poll(now_ms);
            let _ = ab.poll(now_ms);
        }
    }

    // 2. Assert RAM-only CFG-VALSET invariants across all builders (never touches BBR/Flash).
    let valset_v1 = build_ram_valset_uart1_telemetry();
    assert_eq!(valset_v1[7], CFG_VALSET_LAYER_RAM_ONLY);
    assert_eq!(valset_v1[7] & 0x06, 0x00);

    let valset_baud = build_ram_valset_uart1_baud(M9N_UART1_ROADMAP_BAUD);
    assert_eq!(valset_baud[7], CFG_VALSET_LAYER_RAM_ONLY);
    assert_eq!(valset_baud[7] & 0x06, 0x00);

    let meas_ms = if data.len() >= 2 {
        u16::from_le_bytes([data[0], data[1]])
    } else {
        500
    };
    let valset_car = build_ram_valset_car_mode(meas_ms);
    assert_eq!(valset_car[7], CFG_VALSET_LAYER_RAM_ONLY);
    assert_eq!(valset_car[7] & 0x06, 0x00);
});
