// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Regression probes for G4 (`ADM-3c` and `ADM-3cd`): a LoRa beacon copy with `hop_limit == 0`
//! must NEVER consume the per-source BLE-first LoRa relay mark on either the `DropReason::Replay`
//! or `DropReason::StaleBeacon` path.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use kestrel_core::crypto::{blake2s_256, NodeIdentity};
use kestrel_core::routing::NodeRole;
use kestrel_node::{DropReason, KestrelNode, RxEvent};

type Node = KestrelNode<16, 8, 2>;
type WideKeyStoreNode = KestrelNode<64, 8, 2>;

fn mk_id(tag: &str) -> NodeIdentity {
    NodeIdentity::from_seeds(
        blake2s_256(format!("{tag}-ed").as_bytes()),
        blake2s_256(format!("{tag}-x").as_bytes()),
    )
    .unwrap()
}

fn mk<const P: usize>(tag: &str, role: NodeRole) -> KestrelNode<P, 8, 2> {
    KestrelNode::new(mk_id(tag), role, 1, 1000).unwrap()
}

fn rx<const P: usize>(
    node: &mut KestrelNode<P, 8, 2>,
    f: &[u8],
    now: u64,
    rf: bool,
) -> kestrel_node::RxReport {
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rly = [0u8; 255];
    node.on_rx_frame_with_transport(f, 5.0, now, 255, rf, &mut pt, &mut ack, &mut rly)
}

/// G4 (`ADM-3c`): `DropReason::Replay` arm — a hop-0 LoRa copy of a BLE-first beacon must be
/// counted as a real replay drop and must NOT consume the BLE-first relay mark owed to a later
/// relayable (`hop_limit > 0`) LoRa copy.
#[test]
fn skeptic20_hop0_lora_replay_must_not_consume_ble_first_beacon_mark() {
    let mut b: Node = mk("sk20-b", NodeRole::Client);
    let mut c: Node = mk("sk20-c", NodeRole::Client);
    let mut buf = [0u8; 255];
    let n = c.send_beacon(&[], 3, false, &mut buf).unwrap();
    let beacon = buf[..n].to_vec();
    let mut ble = beacon.clone();
    ble[0] = 2;
    ble[4..6].copy_from_slice(&0x4242u16.to_le_bytes());
    let r = rx(&mut b, &ble, 10_000, false);
    assert!(matches!(r.event, RxEvent::BeaconAccepted { .. }));

    // LoRa copy that arrives with hop_limit already exhausted (e.g. rewritten or from a far relayer).
    let mut lora0 = beacon.clone();
    lora0[0] = 0;
    lora0[4..6].copy_from_slice(&0x5151u16.to_le_bytes());

    let replay0 = b.security_counters().replay_drops;
    let r0 = rx(&mut b, &lora0, 10_100, true);
    assert_eq!(r0.event, RxEvent::Dropped(DropReason::Replay));
    assert_eq!(r0.relay_len, 0);
    assert_eq!(
        b.security_counters().replay_drops,
        replay0 + 1,
        "ADM-3c: hop-0 LoRa replay must stay counted as a real replay drop"
    );

    // A later LoRa copy with hop budget left must still get the single owed BLE-first relay.
    let mut lora2 = beacon.clone();
    lora2[0] = 2;
    lora2[4..6].copy_from_slice(&0x5252u16.to_le_bytes());
    let r2 = rx(&mut b, &lora2, 10_200, true);
    assert!(
        r2.relay_len > 0,
        "ADM-3c: hop-0 LoRa copy must not consume the BLE-first relay mark"
    );
}

/// G4 (`ADM-3cd`): `DropReason::StaleBeacon` arm — after `AuthReplayTable<32>` evicts `c` while
/// `KeyStore<64>` still retains `c` and its unexpired BLE-first mark, a hop-0 LoRa copy hits
/// `DropReason::StaleBeacon` and must NOT consume the BLE-first relay mark owed to a later
/// relayable (`hop_limit > 0`) LoRa copy.
#[test]
fn skeptic20_hop0_lora_stale_beacon_must_not_consume_ble_first_beacon_mark() {
    let mut receiver: WideKeyStoreNode = mk("sk20-stale-b", NodeRole::Client);
    let mut sender: WideKeyStoreNode = mk("sk20-stale-c", NodeRole::Client);
    let mut buf = [0u8; 255];
    let beacon_len = sender.send_beacon(&[], 3, false, &mut buf).unwrap();
    let beacon = buf[..beacon_len].to_vec();

    // 1. BLE copy arrives first at t = 10 s, entering KeyStore<64> and AuthReplayTable<32> and
    //    arming c's 60 s BLE-first LoRa relay mark.
    let mut ble = beacon.clone();
    ble[0] = 2;
    ble[4..6].copy_from_slice(&0x4242u16.to_le_bytes());
    let ble_rep = rx(&mut receiver, &ble, 10_000, false);
    assert!(matches!(ble_rep.event, RxEvent::BeaconAccepted { .. }));

    // 2. Evict `sender` from the 32-slot AuthReplayTable while keeping it in KeyStore<64> and
    //    keeping the 60 s BLE-first mark unexpired (start at t = 20.5 s in a fresh KA-25 window;
    //    4 windows of 8 peers = 32 peers finish at t = 52.14 s, well within the 60 s mark TTL).
    let mut now_ms = 20_500u64;
    for win in 0..4u32 {
        for slot in 0..8u32 {
            let idx = win * 8 + slot;
            let peer = mk_id(&format!("sk20-stale-churn-{idx}"));
            let bn = peer.build_beacon(1, 1, &[], 0, false, &mut buf).unwrap();
            let rep = rx(
                &mut receiver,
                &buf[..bn],
                now_ms + u64::from(slot) * 20,
                true,
            );
            assert!(
                matches!(rep.event, RxEvent::BeaconAccepted { .. }),
                "setup: churn peer {idx} accepted to flush AuthReplayTable"
            );
        }
        now_ms += 10_500;
    }
    assert!(
        receiver
            .keystore()
            .get(sender.identity().node_id())
            .is_some(),
        "setup: sender must still reside in KeyStore<64>"
    );

    // 3. Hop-0 LoRa copy arrives at t = 53 s (43 s <= 60 s mark TTL): replay table forgot sender,
    //    so verify_beacon runs and KeyStore returns StaleBeacon. Must NOT consume the relay mark!
    let mut lora0 = beacon.clone();
    lora0[0] = 0;
    lora0[4..6].copy_from_slice(&0x5151u16.to_le_bytes());
    let r0 = rx(&mut receiver, &lora0, 53_000, true);
    assert_eq!(
        r0.event,
        RxEvent::Dropped(DropReason::StaleBeacon),
        "setup: churned replay table must route sender's LoRa copy into the StaleBeacon arm"
    );
    assert_eq!(r0.relay_len, 0);

    // 4. Genuine relayable LoRa copy (`hop_limit = 2`) arrives 100 ms later -> MUST still relay!
    let mut lora2 = beacon.clone();
    lora2[0] = 2;
    lora2[4..6].copy_from_slice(&0x5252u16.to_le_bytes());
    let r2 = rx(&mut receiver, &lora2, 53_100, true);
    assert_eq!(r2.event, RxEvent::Dropped(DropReason::StaleBeacon));
    assert!(
        r2.relay_len > 0,
        "ADM-3cd: hop-0 LoRa StaleBeacon copy must not consume the BLE-first relay mark"
    );
}
