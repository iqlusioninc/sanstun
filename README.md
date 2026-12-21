# iq-sanstun

iqlusion maintains this fork of [Firezone's sanstun](https://github.com/firezone/sanstun)
for ShellGuard. It adds [optional Noise channel binding](https://github.com/iqlusioninc/sanstun/pull/1)
and an opt-in [Tailscale hybrid handshake](#tailscale-hybrid-handshake).
The default wire format is standard WireGuard. The Rust library is still named `sanstun`.

Enable `handshake-hash` to get the handshake hash of the session that carried
each batch. This lets ShellGuard bind a signed login to that session even
when the tunnel rekeys while a batch is being processed.

```toml
[dependencies]
sanstun = { package = "iq-sanstun", version = "0.2", features = ["handshake-hash"] }
```

If you need neither extension, use the upstream [`sanstun` package](https://crates.io/crates/sanstun).
We plan to switch back once upstream releases equivalent support.

## Upstream history

Firezone's sanstun grew out of a fork of [BoringTun](https://github.com/cloudflare/boringtun) in [firezone/boringtun](https://github.com/firezone/boringtun).
For a long time, the fork retained 100% API-compatibility with upstream to make cherry-picking and usage by other projects easier.

The fork at [firezone/boringtun](https://github.com/firezone/boringtun) is now deprecated in favor of `sanstun`.

## Scope

The `sanstun` project combines our experience of operating WireGuard in production in a sans-IO setting.
It features a re-designed API and internals that are tuned for maximizing throughput whilst making it easy and safe to use.

- Fully sans-IO, including time and RNG seeds
- No internal buffering
- No locks or atomic counters in the protocol state
- Multi-core friendly API: Encapsulating and decapsulating packets performs only the minimal book-keeping necessary.
  The actual crypto operations can be deferred to other threads and thus parallelized when processing packets in batches.

## Features

- `ring` (default): encrypts data with [`ring`](https://crates.io/crates/ring).
- `rust-crypto`: encrypts data with the pure-Rust [`chacha20poly1305`](https://crates.io/crates/chacha20poly1305) crate instead, so depending on `sanstun` doesn't need a C compiler.
  Disable default features to use it. If both are enabled, `ring` is used.
- `std` (default): enables the standard library in dependencies, for example `Timestamp::now()`.
  Disable default features and enable `rust-crypto` to build for targets without the standard library; `sanstun` then only needs `alloc`.
- `precomputed-x25519-tables` (default): speeds up generating X25519 keys, and so handshakes, with about 30 KB of precomputed tables.
  Disable default features to leave them out on targets with little flash.
- Enable `handshake-hash` to use [Noise channel binding](https://noiseprotocol.org/noise.html#channel-binding).
  `EncapsulateBatch::handshake_hash` and `CommittedBatch::handshake_hash` identify the session that carried a message, including during rekeys.
- Enable `ml-kem` to make the Tailscale hybrid handshake available. It works with either AEAD backend and with or without `handshake-hash`.

## Tailscale hybrid handshake

Enable the `ml-kem` Cargo feature and configure **both** peers explicitly.
Even with the feature enabled, `TunnelConfig::default()` still uses standard WireGuard.

```rust
use sanstun::{HandshakeProtocol, TunnelConfig};

let config = TunnelConfig::default()
    .with_handshake_protocol(HandshakeProtocol::TailscaleHybrid);
```

Pass `config` to `Interface::new_tunnel`. All live tunnels to the same static peer
on one interface must agree. Retries and rekeys keep that choice. There is
no in-band negotiation or fallback to classical key exchange.

This implements [Tailscale's wireguard-go handshake](https://github.com/tailscale/wireguard-go/blob/5d2f71d36889/device/noise-protocol.go),
`Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s`. Ephemeral ML-KEM-768
adds forward secrecy for recorded session traffic. Peer authentication and
the protection of the initiator's static identity still rely on X25519.
The optional preshared key and transport packet format are unchanged.

Size receive buffers for the largest handshake and data datagrams you accept.
`HandshakeProtocol::initiation_size()` and `response_size()` give UDP payload
sizes. The hybrid initiation is 1,348 bytes and the response is 1,196 bytes.
The initiation needs an IPv6 path MTU of at least 1,396 bytes without
fragmentation or extension headers. Bit 31 of the message type marks a hybrid
retry and its response. The application supplies any alternate delivery path.
This library does not implement Tailscale's control plane or DERP relays.

## Out-of-scope

Being a sans-IO library, `sanstun` does not perform any kind of IO for you, neither towards the user via a TUN device nor on the network to other peers via UDP.
It needs an event loop to do something useful.

The API design of `sanstun` makes it easy for you to use it correctly.
Nevertheless, there are some things it cannot do for you by virtue of being sans-IO.

### Cryptokey routing

A decrypted packet only proves which peer sent it.
It is your responsibility to verify that the packet came from an allowed IP.

Similarly, `Tunnel` allows you to encrypt packets towards any peer.
It is your responsibility to pick the correct `Tunnel` based on the destination IP.

### Inner IP packet validation

You must parse the decrypted buffer and verify that it contains a valid IP packet.
The buffer may still be padded.

### Randomness

It is your responsibility to supply a seed with enough entropy.
Being sans-IO means the library is fully deterministic including all cryptography operations.
Supplying identical seeds will produce **the same keys, nonces, cookies etc**.
This is great for testing but needs to be taken seriously for production usecases.

With great power comes great responsibility.

### Time

`sanstun` does not read a clock.
Time is passed as `sanstun::Timestamp`, a re-export of [`jiff::Timestamp`](https://docs.rs/jiff/latest/jiff/struct.Timestamp.html): the current Unix time.

The time passed in needs to be monotonically increasing, including across restarts, otherwise other peers might reject handshakes as replays.

## Security

For a WireGuard implementation to be secure, it is not enough to just use sound & audited cryptography primitives.
The API of `sanstun` is designed to guide you towards using it in a safe manner by enforcing many aspects through the type-system.
For example, it is not possible to directly create a `Tunnel`.
Instead, `Interface` serves as a factory for new tunnels and derives all key material from a seed.
It is also not possible to handle inbound traffic in `sanstun` without going through a rate limiter.
This ensures expensive crypto operations like DH cannot be triggered arbitrarily by remote peers.

While we have taken great care to design and implement `sanstun` as secure as possible, it has not received a formal security audit.
Use it at your own risk.

## License

The project is licensed under the [Apache License, Version 2.0](LICENSE).
sanstun started as a fork of [boringtun](https://github.com/cloudflare/boringtun); see [NOTICE.txt](NOTICE.txt) for its license.

<sub>WireGuard is a registered trademark of Jason A. Donenfeld. sanstun is not sponsored or endorsed by Jason A. Donenfeld.</sub>
