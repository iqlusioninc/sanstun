//! Tailscale's implementation of the Noise IKhfs+psk2 pattern.
//!
//! The "e1" token after es sends an ephemeral encapsulation key. The "ekem1"
//! token after ee returns a ciphertext and mixes its secret before se. Both
//! encrypted fields contribute to the transcript, just like the static key.
//! See [Noise HFS sections 4 and 5][hfs] and the [wireguard-go implementation][go].
//!
//! [hfs]: https://github.com/noiseprotocol/noise_hfs_spec/blob/master/noise_hfs.md
//! [go]: https://github.com/tailscale/wireguard-go/blob/5d2f71d36889/device/noise-protocol.go

use crate::Error;
use crate::crypto::{aead_chacha20_open, aead_chacha20_seal, b2s_hash, b2s_hmac, b2s_hmac2};
use crate::message::{
    AEAD_TAG_SZ, HANDSHAKE_INIT, HANDSHAKE_INIT_SZ, HANDSHAKE_RESP, HANDSHAKE_RESP_SZ,
};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, Encapsulate, Generate, Key, KeyExport};
use rand::CryptoRng;
use zeroize::Zeroizing;

// The extra fields are FIPS 203 Table 3 encodings with one Poly1305 tag each.
pub(crate) const INIT_SIZE: usize =
    HANDSHAKE_INIT_SZ + size_of::<Key<EncapsulationKey>>() + AEAD_TAG_SZ;
pub(crate) const RESP_SIZE: usize = HANDSHAKE_RESP_SZ + size_of::<Ciphertext>() + AEAD_TAG_SZ;
pub(crate) const RETRY: u32 = 1 << 31;
pub(crate) const RETRY_INIT: u32 = HANDSHAKE_INIT | RETRY;
pub(crate) const RETRY_RESP: u32 = HANDSHAKE_RESP | RETRY;

/// The Noise name separates the chaining key and transcript from ordinary IKpsk2.
/// The WireGuard identifier (prologue) stays the same.
pub(crate) fn initial() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let ck = b2s_hash(b"Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s", &[]);
    let hash = b2s_hash(&ck, b"WireGuard v1 zx2c4 Jason@zx2c4.com");
    (Zeroizing::new(ck), hash)
}

/// Encrypt e1 with the first nonce under es. Keep the matching decapsulation
/// key with this particular initiation until it completes or expires.
pub(crate) fn seal_key(
    rng: &mut impl CryptoRng,
    key: &[u8; 32],
    hash: &mut [u8; 32],
    field: &mut [u8],
) -> DecapsulationKey {
    let dk = DecapsulationKey::generate_from_rng(rng);
    aead_chacha20_seal(field, key, 0, &dk.encapsulation_key().to_bytes(), hash);
    *hash = b2s_hash(hash, field);
    dk
}

/// Authenticate and validate the FIPS 203 encapsulation key before storing it.
pub(crate) fn open_key(
    key: &[u8; 32],
    hash: &mut [u8; 32],
    field: &[u8],
) -> Result<EncapsulationKey, Error> {
    let mut bytes = Key::<EncapsulationKey>::default();
    aead_chacha20_open(&mut bytes, key, 0, field, hash)?;
    let ek = EncapsulationKey::new(&bytes).map_err(|_| Error::InvalidPacket)?;
    *hash = b2s_hash(hash, field);
    Ok(ek)
}

/// The first output of HKDF(ck, ee) has already replaced ck. Use its second
/// output as the AEAD key for ekem1, then mix the KEM secret into ck.
pub(crate) fn seal_ciphertext(
    ek: &EncapsulationKey,
    rng: &mut impl CryptoRng,
    temp: &[u8; 32],
    ck: &mut Zeroizing<[u8; 32]>,
    hash: &mut [u8; 32],
    field: &mut [u8],
) {
    let key = b2s_hmac2(temp, ck, &[2]);
    let (ct, secret) = ek.encapsulate_with_rng(rng);
    let secret = Zeroizing::new(secret);
    aead_chacha20_seal(field, &key, 0, &ct, hash);
    *hash = b2s_hash(hash, field);
    *ck = b2s_hmac(&b2s_hmac(ck, &secret), &[1]);
}

/// Recover the same chaining key. The final empty payload tag authenticates
/// the result of decapsulation before either transport key is installed.
pub(crate) fn open_ciphertext(
    dk: &DecapsulationKey,
    temp: &[u8; 32],
    ck: &mut Zeroizing<[u8; 32]>,
    hash: &mut [u8; 32],
    field: &[u8],
) -> Result<(), Error> {
    let key = b2s_hmac2(temp, ck, &[2]);
    let mut ct = Ciphertext::default();
    aead_chacha20_open(&mut ct, &key, 0, field, hash)?;
    *hash = b2s_hash(hash, field);
    let secret = Zeroizing::new(dk.decapsulate(&ct));
    *ck = b2s_hmac(&b2s_hmac(ck, &secret), &[1]);
    Ok(())
}
