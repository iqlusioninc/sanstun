//! Tailscale's hybrid handshake, including bit 31 on retries.
//! See tailscale/wireguard-go at 5d2f71d36889, device/noise-protocol.go.

use crate::harness::{
    Builder, COOKIE_REPLY_SIZE, HANDSHAKE_INIT_SIZE, HANDSHAKE_RESPONSE_SIZE, Outcome as _, Peer,
    Peer::{A, B},
    Sim, secs,
};
use sanstun::{
    Committed, Error,
    HandshakeProtocol::{TailscaleHybrid, WireGuard},
    Interface, PresharedKey, PublicKey, Received, ReceivedMessage, StaticSecret, Timestamp,
    TunnelConfig,
};
use zeroize::Zeroizing;

fn hybrid(builder: Builder) -> Sim {
    builder.build_with(|_, config| config.with_handshake_protocol(TailscaleHybrid))
}

fn confirm(sim: &mut Sim, initiator: Peer, response: &[u8]) {
    let keepalive = sim.deliver(initiator, response).expect_one_net();
    sim.deliver(initiator.other(), &keepalive).expect_consumed();
    sim.assert_connectivity();
}

// The Go peer at 5d2f71d36889 consumed this deterministic initiation, then
// supplied its wire response, final handshake hash, and first data packet.
// If the initiator RNG changes, record a new exchange with wireguard-go.
#[test]
fn accepts_tailscale_response_and_transport_data() -> Result<(), Error> {
    let now = Timestamp::constant(1_700_000_000, 0);
    let remote = "192.0.2.2:51820".parse().unwrap();
    let mut interface = Interface::new(Zeroizing::new([0x77; 32]), now)
        .with_static_private(StaticSecret::from(Zeroizing::new([0x11; 32])));
    let peer = PublicKey::from(&StaticSecret::from(Zeroizing::new([0x22; 32])));
    let config = TunnelConfig::default()
        .with_preshared_key(PresharedKey::from(Zeroizing::new([0x55; 32])))
        .with_handshake_protocol(TailscaleHybrid);
    let mut tunnel = interface.new_tunnel(peer, config, now)?;
    let initiation = tunnel.initiate_handshake(now).unwrap();
    assert_eq!(
        initiation.len(),
        tunnel.handshake_protocol().initiation_size()
    );

    let response = include_bytes!("vectors/tailscale-response.bin");
    let Received::Message(ReceivedMessage::HandshakeResponse(msg)) =
        interface.receive(remote, response, now)?
    else {
        panic!("expected a response")
    };
    tunnel.handle_handshake_response(msg, now)?;

    let packet = include_bytes!("vectors/tailscale-data.bin");
    let Received::Message(ReceivedMessage::TransportData(msg)) =
        interface.receive(remote, packet, now)?
    else {
        panic!("expected data")
    };
    let batch = tunnel
        .begin_decapsulate(msg, now)?
        .finish()
        .decrypt([(packet.as_slice(), [0; 64])]);
    let mut committed = tunnel.commit_decapsulate(batch, now)?;
    #[cfg(feature = "handshake-hash")]
    assert_eq!(
        committed.handshake_hash().as_ref(),
        Some(include_bytes!("vectors/tailscale-hash.bin"))
    );
    let Committed::Data { buffer, len } = committed.next().unwrap()? else {
        panic!("expected application data")
    };
    assert_eq!(buffer[..len], [0x44; 16]);
    Ok(())
}

#[test]
fn hybrid_rekeys_in_either_direction() {
    let mut sim = hybrid(Sim::builder().psk_a([42; 32]).psk_b([42; 32]));
    #[cfg(feature = "handshake-hash")]
    let mut previous = None;

    for from in [A, B] {
        let to = from.other();
        let init = sim.initiate_handshake(from);
        // Each additional encrypted ML-KEM-768 field carries a 16-byte tag.
        assert_eq!(init.len(), HANDSHAKE_INIT_SIZE + 1184 + 16);
        assert_eq!(&init[..4], &1u32.to_le_bytes());
        let response = sim.deliver(to, &init).expect_one_net();
        assert_eq!(response.len(), HANDSHAKE_RESPONSE_SIZE + 1088 + 16);
        assert_eq!(&response[..4], &2u32.to_le_bytes());
        confirm(&mut sim, from, &response);

        #[cfg(feature = "handshake-hash")]
        {
            let now = sim.now;
            let [a, b] = [A, B].map(|peer| {
                sim.tunn_mut(peer)
                    .begin_encapsulate(now)
                    .unwrap()
                    .handshake_hash()
            });
            assert_eq!(a, b);
            assert_ne!(previous.replace(a), Some(a));
        }
        sim.suspend(secs(1));
    }
}

#[test]
fn hybrid_requires_matching_preshared_keys() {
    let mut sim = hybrid(Sim::builder().psk_a([42; 32]));
    let init = sim.initiate_handshake(A);
    let response = sim.deliver(B, &init).expect_one_net();
    assert!(matches!(
        sim.deliver(A, &response).expect_err(),
        Error::InvalidAeadTag
    ));
}

#[test]
fn only_hybrid_cookie_retries_set_and_echo_the_retry_bit() {
    for (protocol, retry_bit) in [(WireGuard, 0u32), (TailscaleHybrid, 1 << 31)] {
        let mut sim = Sim::builder()
            .responder_under_load()
            .build_with(|_, config| config.with_handshake_protocol(protocol));
        let init = sim.initiate_handshake(A);
        let cookie = sim.deliver(B, &init).expect_one_net();
        assert_eq!(cookie.len(), COOKIE_REPLY_SIZE);
        sim.deliver(A, &cookie).expect_consumed();

        sim.suspend(secs(1));
        let retry = sim.force_handshake_initiation(A);
        assert_eq!(&retry[..4], &(1 | retry_bit).to_le_bytes());
        let response = sim.deliver(B, &retry).expect_one_net();
        assert_eq!(&response[..4], &(2 | retry_bit).to_le_bytes());
        confirm(&mut sim, A, &response);
    }
}

#[test]
fn delayed_response_uses_the_original_kem_key_after_a_retry() {
    let mut sim = hybrid(Sim::builder());
    let init = sim.initiate_handshake(A);
    let first = sim.deliver(B, &init).expect_one_net();
    sim.suspend(secs(1));
    let retry = sim.force_handshake_initiation(A);
    confirm(&mut sim, A, &first);
    let late = sim.deliver(B, &retry).expect_one_net();
    assert!(matches!(
        sim.deliver(A, &late).expect_err(),
        Error::UnexpectedPacket
    ));
    sim.assert_connectivity();
}

#[test]
fn mismatched_protocols_never_fall_back_on_retry() {
    let mut sim = Sim::builder().build_with(|peer, config| match peer {
        A => config.with_handshake_protocol(TailscaleHybrid),
        B => config,
    });
    for peer in [A, B] {
        let init = sim.initiate_handshake(peer);
        sim.suspend(secs(1));
        let retry = sim.force_handshake_initiation(peer);
        for packet in [init, retry] {
            assert!(matches!(
                sim.try_receive(peer.other(), &packet),
                Err(Error::UnexpectedPacket)
            ));
        }
    }
}

#[test]
fn one_interface_can_use_both_protocols_for_different_peers() {
    let now = Timestamp::UNIX_EPOCH;
    let mut alice = Interface::new(Zeroizing::new([1; 32]), now);
    let bob = Interface::new(Zeroizing::new([2; 32]), now).static_public();
    let carol = Interface::new(Zeroizing::new([3; 32]), now).static_public();
    let config = TunnelConfig::default().with_handshake_protocol(TailscaleHybrid);
    let mut hybrid = alice.new_tunnel(bob, config, now).unwrap();
    let mut classic = alice
        .new_tunnel(carol, TunnelConfig::default(), now)
        .unwrap();
    assert_eq!(hybrid.handshake_protocol(), TailscaleHybrid);
    assert_eq!(classic.handshake_protocol(), WireGuard);
    assert_eq!(hybrid.initiate_handshake(now).unwrap().len(), 1348);
    assert_eq!(classic.initiate_handshake(now).unwrap().len(), 148);
}

#[test]
fn active_tunnels_for_the_same_peer_must_agree_on_the_protocol() {
    let now = Timestamp::UNIX_EPOCH;
    let mut alice = Interface::new(Zeroizing::new([1; 32]), now);
    let bob = Interface::new(Zeroizing::new([2; 32]), now).static_public();
    let config = || TunnelConfig::default().with_handshake_protocol(TailscaleHybrid);
    let first = alice.new_tunnel(bob, config(), now).unwrap();
    let second = alice.new_tunnel(bob, config(), now).unwrap();
    drop(first);
    assert!(matches!(
        alice.new_tunnel(bob, TunnelConfig::default(), now),
        Err(Error::UnexpectedPacket)
    ));
    drop(second);
    assert!(alice.new_tunnel(bob, TunnelConfig::default(), now).is_ok());
}
