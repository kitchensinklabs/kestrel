// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use libfuzzer_sys::fuzz_target;

use kestrel_core::crypto::NodeIdentity;
use kestrel_core::routing::NodeRole;
use kestrel_node::bridge::OpaqueBridge;
use kestrel_node::{KestrelNode, RxEvent};

fuzz_target!(|data: &[u8]| {
    let Ok(id) = NodeIdentity::from_seeds([0x11u8; 32], [0x22u8; 32]) else {
        return;
    };
    let Ok(mut node) = KestrelNode::<8, 4, 2>::new(id, NodeRole::RouterBackbone, 1, 1000) else {
        return;
    };
    let mut bridge: OpaqueBridge<16> = OpaqueBridge::new(2, 64, 1_000);
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rel = [0u8; 255];
    let mut dl = [0u8; 255];

    // Feed arbitrary length-prefixed multi-frame sequences into node + bridge state machines.
    let mut pos = 0usize;
    let mut tick = 1_000u64;
    while pos < data.len() {
        let len = usize::from(data[pos]);
        pos += 1;
        let end = pos.saturating_add(len).min(data.len());
        let frame = &data[pos..end];
        pos = end;

        let rep = node.on_rx_frame(frame, 0.0, tick, &mut pt, &mut ack, &mut rel);
        assert!(!matches!(rep.event, RxEvent::DmDelivered { .. }));
        assert!(!matches!(rep.event, RxEvent::AckVerified(_)));
        let _ = bridge.prepare_uplink(frame);
        let _ = bridge.prepare_downlink(frame, tick, &mut dl);
        tick = tick.saturating_add(25);
    }
});
