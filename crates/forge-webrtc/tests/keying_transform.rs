//! The SRTP keying transform: two peers that derive their SRTP keys from
//! the DTLS export and something they agreed elsewhere. Both must apply
//! the same transform; a connection told to wait for one carries no media
//! until it has it.

mod common;

use std::time::Duration;

use bytes::Bytes;
use common::*;
use forge_webrtc::{ConnectionState, KeyingTransform, PeerConfig, PeerConnection, PeerEvent};
use tokio::sync::mpsc;

/// Stands for "mixed with a secret both sides hold".
fn mix(secret: u8) -> Option<KeyingTransform> {
    Some(Box::new(move |mut keying: Vec<u8>| {
        keying.iter_mut().for_each(|b| *b ^= secret);
        keying
    }))
}

fn awaiting() -> PeerConfig {
    let mut cfg = PeerConfig::default();
    cfg.transport.await_keying_transform = true;
    cfg
}

type Events = mpsc::UnboundedReceiver<PeerEvent>;
type Candidates = mpsc::UnboundedReceiver<forge_webrtc::IceCandidate>;

/// Offer and answer exchanged, nothing trickled yet.
async fn negotiated(
    caller_cfg: PeerConfig,
    callee_cfg: PeerConfig,
) -> (
    PeerConnection,
    PeerConnection,
    Events,
    Events,
    Candidates,
    Candidates,
) {
    let mut caller = PeerConnection::with_config(caller_cfg).await.unwrap();
    let mut callee = PeerConnection::with_config(callee_cfg).await.unwrap();
    let offer = caller.create_offer().await.unwrap();
    let (caller_cands, caller_events) = pump(caller.take_events().unwrap(), "caller");
    callee.set_remote_offer(&offer).await.unwrap();
    let answer = callee.create_answer().await.unwrap();
    let (callee_cands, callee_events) = pump(callee.take_events().unwrap(), "callee");
    caller.set_remote_answer(&answer).await.unwrap();
    (
        caller,
        callee,
        caller_events,
        callee_events,
        caller_cands,
        callee_cands,
    )
}

async fn audio_both_ways(
    caller: &PeerConnection,
    callee: &PeerConnection,
    caller_events: &mut Events,
    callee_events: &mut Events,
) {
    let (a, b) = (caller.sender().unwrap(), callee.sender().unwrap());
    for i in 0..5u8 {
        a.send_audio(Bytes::from(vec![0xf8, i, 1, 2, 3]), 960)
            .await
            .unwrap();
        b.send_audio(Bytes::from(vec![0xf9, i, 4, 5, 6]), 960)
            .await
            .unwrap();
    }
    expect_rtp(callee_events, &[0xf8, 4, 1, 2, 3]).await;
    expect_rtp(caller_events, &[0xf9, 4, 4, 5, 6]).await;
}

#[tokio::test]
async fn the_same_transform_on_both_sides_carries_media() {
    init_tracing();
    let (
        mut caller,
        mut callee,
        mut caller_events,
        mut callee_events,
        mut caller_cands,
        mut callee_cands,
    ) = negotiated(PeerConfig::default(), PeerConfig::default()).await;
    caller.set_srtp_keying_transform(mix(0x5a)).unwrap();
    callee.set_srtp_keying_transform(mix(0x5a)).unwrap();
    trickle_until_connected(
        &mut caller,
        &mut callee,
        &mut caller_cands,
        &mut callee_cands,
    )
    .await;
    audio_both_ways(&caller, &callee, &mut caller_events, &mut callee_events).await;
    // once the keys are in, they are not derived again
    assert!(caller.set_srtp_keying_transform(mix(1)).is_err());
    // both sides say the same of what protects the media
    let security = caller.media_security().expect("known once the keys are in");
    assert_eq!(Some(&security), callee.media_security().as_ref());
    assert_eq!(security.dtls_version, "DTLSv1.2");
    assert!(security.dtls_cipher.starts_with("ECDHE-"), "{security:?}");
    assert_eq!(security.srtp_profile, "SRTP_AEAD_AES_256_GCM");
    assert!(security.keys_transformed);
}

#[tokio::test]
async fn a_transform_on_one_side_only_carries_nothing() {
    init_tracing();
    let (
        mut caller,
        mut callee,
        _caller_events,
        mut callee_events,
        mut caller_cands,
        mut callee_cands,
    ) = negotiated(PeerConfig::default(), PeerConfig::default()).await;
    caller.set_srtp_keying_transform(mix(0x5a)).unwrap();
    trickle_until_connected(
        &mut caller,
        &mut callee,
        &mut caller_cands,
        &mut callee_cands,
    )
    .await;
    let a = caller.sender().unwrap();
    for i in 0..5u8 {
        a.send_audio(Bytes::from(vec![0xf8, i, 1, 2, 3]), 960)
            .await
            .unwrap();
    }
    let heard = tokio::time::timeout(Duration::from_millis(700), async {
        loop {
            if let Some(PeerEvent::Rtp(_)) = callee_events.recv().await {
                return;
            }
        }
    })
    .await;
    assert!(
        heard.is_err(),
        "audio under keys the callee does not hold was accepted"
    );
}

#[tokio::test]
async fn a_connection_told_to_wait_connects_when_it_has_its_transform() {
    init_tracing();
    let (
        mut caller,
        mut callee,
        mut caller_events,
        mut callee_events,
        mut caller_cands,
        mut callee_cands,
    ) = negotiated(awaiting(), awaiting()).await;
    // ICE and DTLS complete; the keys wait
    let until = tokio::time::Instant::now() + Duration::from_millis(1500);
    while tokio::time::Instant::now() < until {
        tokio::select! {
            Some(c) = caller_cands.recv() => callee.add_ice_candidate(c).await.unwrap(),
            Some(c) = callee_cands.recv() => caller.add_ice_candidate(c).await.unwrap(),
            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
    }
    assert_ne!(caller.get_state(), ConnectionState::Connected);
    assert_ne!(callee.get_state(), ConnectionState::Connected);
    assert_ne!(caller.get_state(), ConnectionState::Failed);
    // one mixes, the other says the same; `None` would release with RFC 5764's keys
    caller.set_srtp_keying_transform(mix(7)).unwrap();
    callee.set_srtp_keying_transform(mix(7)).unwrap();
    trickle_until_connected(
        &mut caller,
        &mut callee,
        &mut caller_cands,
        &mut callee_cands,
    )
    .await;
    audio_both_ways(&caller, &callee, &mut caller_events, &mut callee_events).await;
}

#[tokio::test]
async fn none_releases_a_waiting_connection_with_the_plain_keys() {
    init_tracing();
    let (
        mut caller,
        mut callee,
        mut caller_events,
        mut callee_events,
        mut caller_cands,
        mut callee_cands,
    ) = negotiated(awaiting(), PeerConfig::default()).await;
    caller.set_srtp_keying_transform(None).unwrap();
    trickle_until_connected(
        &mut caller,
        &mut callee,
        &mut caller_cands,
        &mut callee_cands,
    )
    .await;
    audio_both_ways(&caller, &callee, &mut caller_events, &mut callee_events).await;
    let security = caller.media_security().expect("known once the keys are in");
    assert!(!security.keys_transformed, "{security:?}");
}
