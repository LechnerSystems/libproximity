// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Layer 3: signatures, authenticated hybrid key exchange and the private equality test.
//!
//! Suite `0x01`: ECDH and ECDSA on P-384, ML-KEM-1024, ML-DSA-87, SHA3-256, HMAC-SHA-256.
//!
//! Each party has an identity key and a KEM key that the identity key signs. The other party checks the
//! signature before the key exchange:
//!
//! ```
//! use libproximity::pairing::{identity, kem};
//!
//! let now = 1_700_000_000;
//! let (id, id_secret) = identity::generate()?;
//! let (kem_public, _kem_secret) = kem::keypair()?;
//! // Valid from a few minutes ago, so a peer whose clock runs a little behind accepts it too.
//! let signed = identity::sign_bundle(&id_secret, &kem_public, now - 300, now + 30 * 86_400)?;
//!
//! // The peer has `id` from a channel it trusts, or checks it with the owner through `id.fingerprint()`
//! // as a QR code or through `identity::safety_number`.
//! assert!(identity::verify_bundle(&id, &signed, now).is_ok());
//! assert!(identity::verify_bundle(&id, &signed, now + 31 * 86_400).is_err());
//! # Ok::<(), libproximity::Error>(())
//! ```
//!
//! [`ake`] turns two such parties into a shared pair key, and [`pet`] runs the private equality test with
//! it. `examples/pairing.rs` in the repository goes through the whole flow, with both devices and the
//! server.

pub mod ake;
#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod constant_time;
/// Shows as ignored where the constant-time test does not exist, and fails if it is asked for.
#[cfg(all(
    test,
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
#[test]
#[ignore = "the constant-time test needs valgrind on x86_64 or arm64 Linux"]
fn constant_time() {
    panic!("the constant-time test exists on x86_64 and arm64 Linux only");
}
pub mod identity;
pub mod kem;
pub mod pet;

use crate::Error;
use crate::wire::Reader;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::Choice;
use zeroize::{Zeroize, Zeroizing};

/// Identifier of a pair of parties. The key exchange returns it. It enters every key derivation.
pub type PairId = [u8; 16];

/// Uncompressed P-384 point: one byte `0x04`, then X and Y with 48 bytes each.
pub(crate) const POINT_LEN: usize = 97;
pub(crate) const SCALAR_LEN: usize = 48;
/// ML-KEM-1024 encapsulation key and ciphertext (FIPS 203, Table 3).
pub(crate) const MLKEM_LEN: usize = 1568;
/// Composite KEM key and composite ciphertext: curve point, then the ML-KEM-1024 part.
pub(crate) const KEM_LEN: usize = POINT_LEN + MLKEM_LEN;
/// ML-DSA-87 public key and signature (FIPS 204, Table 2).
pub(crate) const MLDSA_KEY_LEN: usize = 2592;
pub(crate) const MLDSA_SIG_LEN: usize = 4627;
/// ECDSA signature in the plain format of BSI TR-03111: r and s with 48 bytes each.
pub(crate) const ECDSA_SIG_LEN: usize = 96;
/// Version, suite and type.
pub(crate) const HEADER_LEN: usize = 3;

/// Format version of an exported [`PairKey`].
const PAIR_KEY_VERSION: u8 = 0x04;
const TYPE_PAIR_KEY: u8 = 0x19;

/// A 256-bit symmetric key: the pair key `k_AB` or the key `k_C` a client shares with the server. The key
/// carries its [`Purpose`](ake::Purpose): [`pet::chains`] takes only a `Peer` key and
/// [`pet::ServerKey::new`] only a `Server` key, so the key the server knows never becomes a pair key.
/// Erased when dropped. It leaves the library only through [`PairKey::export`]. It cannot be cloned, so
/// [`pet::chains`] and [`pet::ServerKey::new`], which consume it, leave no copy behind:
///
/// ```compile_fail
/// fn copy(key: &libproximity::pairing::PairKey) -> libproximity::pairing::PairKey {
///     key.clone()
/// }
/// ```
pub struct PairKey {
    key: Zeroizing<[u8; 32]>,
    purpose: ake::Purpose,
    /// The key exchange ran with a peer whose identity key was checked by QR code or typed digits.
    peer_verified: bool,
    /// This side started the key exchange, or drew `k_AB` for another channel. It fixes the directions in
    /// which the side responds and asks, so two sides can never ask with the same chain.
    initiator: bool,
    /// Fingerprint of the identity key the exchange authenticated on the other side. Only a `Server` key
    /// carries it: on the server it names the client, and [`pet::ServerKey`] binds the account to it.
    peer: Option<[u8; 48]>,
}

impl PairKey {
    /// Length of [`PairKey::export`] of a `Peer` key: version, type, purpose, verification, role and the 32
    /// bytes of the key.
    pub const LEN: usize = 37;
    /// Length of [`PairKey::export`] of a `Server` key: [`PairKey::LEN`] and the 48-byte fingerprint of the
    /// peer.
    pub const SERVER_LEN: usize = 85;

    /// The pair key `k_AB` from an existing end-to-end encrypted channel: 32 random bytes that one side drew
    /// and sent to the other there. `drew_key` is `true` on that side, which then takes the role of the
    /// initiator, and `false` on the receiving side. It has the purpose `Peer` and counts as unverified. A key
    /// for the server never comes from another channel, so there is no such constructor for `Server`.
    pub fn from_channel(mut k: [u8; 32], drew_key: bool) -> PairKey {
        let key = PairKey {
            key: Zeroizing::new(k),
            purpose: ake::Purpose::Peer,
            peer_verified: false,
            initiator: drew_key,
            peer: None,
        };
        k.zeroize();
        key
    }

    /// Reads a key that [`PairKey::export`] wrote, with its purpose, verification, role and, for a `Server`
    /// key, the fingerprint of its peer. Only format version `0x04` is accepted.
    pub fn from_bytes(bytes: &[u8]) -> Result<PairKey, Error> {
        let mut r = Reader::header_of_version(bytes, PAIR_KEY_VERSION, None, TYPE_PAIR_KEY)?;
        let purpose = ake::Purpose::try_from(r.u8()?).map_err(|_| Error::Malformed)?;
        let flag = |b: u8| match b {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Malformed),
        };
        let peer_verified = flag(r.u8()?)?;
        let initiator = flag(r.u8()?)?;
        let key = Zeroizing::new(r.array()?);
        let peer = match purpose {
            ake::Purpose::Server => Some(r.array()?),
            ake::Purpose::Peer => None,
        };
        r.end()?;
        Ok(PairKey {
            key,
            purpose,
            peer_verified,
            initiator,
            peer,
        })
    }

    /// What the key is for: `Peer` for `k_AB`, `Server` for `k_C`.
    pub fn purpose(&self) -> ake::Purpose {
        self.purpose
    }

    /// Explicit export, for example into the platform's key store: version `0x04`, type `0x19`, the purpose
    /// (1 `Peer`, 2 `Server`), 1 if the peer was verified, else 0, 1 if this side is the initiator, else 0,
    /// the key, and for a `Server` key the fingerprint of the peer. [`PairKey::LEN`] or
    /// [`PairKey::SERVER_LEN`] bytes. The purpose travels with the key, so an import cannot turn `k_C` into a
    /// pair key, and so do the role and the peer.
    ///
    /// The flags and the fingerprint are not integrity-protected: whoever can change the stored export can
    /// mark a key verified. Store it where only the application can write.
    pub fn export(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(Self::SERVER_LEN));
        out.extend([
            PAIR_KEY_VERSION,
            TYPE_PAIR_KEY,
            self.purpose as u8,
            u8::from(self.peer_verified),
            u8::from(self.initiator),
        ]);
        out.extend(&self.key[..]);
        if let Some(peer) = &self.peer {
            out.extend(peer);
        }
        out
    }

    /// `true` if the key exchange ran with a `Peer` verified by QR code or typed digits.
    pub fn peer_verified(&self) -> bool {
        self.peer_verified
    }

    /// `true` on the side that started the key exchange or drew the key for another channel.
    pub fn initiator(&self) -> bool {
        self.initiator
    }

    /// The key from a key exchange of `purpose`, with the verification state of its peer, the role of this
    /// side and the fingerprint of the peer's identity key, which only a `Server` key keeps. Takes the key in
    /// its erasing wrapper, so no plain copy is left behind.
    pub(crate) fn from_exchange(
        key: Zeroizing<[u8; 32]>,
        purpose: ake::Purpose,
        peer_verified: bool,
        initiator: bool,
        peer: [u8; 48],
    ) -> PairKey {
        PairKey {
            key,
            purpose,
            peer_verified,
            initiator,
            peer: (purpose == ake::Purpose::Server).then_some(peer),
        }
    }

    /// Fingerprint of the identity key the exchange authenticated on the other side, for a `Server` key.
    pub(crate) fn peer(&self) -> Option<&[u8; 48]> {
        self.peer.as_ref()
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.key
    }
}

impl core::fmt::Debug for PairKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PairKey(..)")
    }
}

/// HMAC-SHA-256 over the concatenation of `parts`.
pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    // HMAC accepts keys of any length, so this cannot fail.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC key of any length");
    parts.iter().for_each(|part| mac.update(part));
    Zeroizing::new(mac.finalize().into_bytes().into())
}

/// The result of a comparison of secrets as a `bool`, for a point where the result is public.
///
/// Every caller says why it is public. Anywhere else the result stays a [`Choice`]. The constant-time test
/// takes the value as public from here on and reports every other branch on a secret.
pub(crate) fn reveal(result: Choice) -> bool {
    #[cfg(all(
        test,
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let result = constant_time::declassified(result);
    result.into()
}

/// Random bytes from the operating system's generator, in an array that is erased when dropped.
pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut out = Zeroizing::new([0u8; N]);
    getrandom::fill(&mut out[..]).map_err(|_| Error::RandomFailure)?;
    Ok(out)
}

/// Bytes of a hex string, for the expected values in the tests.
#[cfg(test)]
pub(crate) fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[cfg(test)]
mod pair_key_tests {
    use super::*;

    /// The hash states that hold key material erase themselves when dropped. Without the `zeroize` feature
    /// of `sha2` and `sha3` this does not compile. `Hmac` has no such bound: its inner states are these.
    #[test]
    fn hash_states_erase_themselves() {
        fn erased<T: zeroize::ZeroizeOnDrop>() {}
        erased::<sha2::Sha256>();
        erased::<sha2::Sha384>();
        erased::<sha2::Sha512>();
        erased::<sha3::Sha3_256>();
    }

    /// The export carries purpose, verification and role, and an import keeps all three.
    #[test]
    fn export_keeps_purpose_verification_and_role() {
        let key = PairKey::from_exchange(
            Zeroizing::new([7; 32]),
            ake::Purpose::Server,
            true,
            true,
            [9; 48],
        );
        let bytes = key.export();
        assert_eq!(bytes.len(), PairKey::SERVER_LEN);
        assert_eq!(bytes[..5], [0x04, 0x19, 0x02, 0x01, 0x01]);
        assert_eq!(bytes[5..37], [7; 32]);
        assert_eq!(bytes[37..], [9; 48]);
        let back = PairKey::from_bytes(&bytes).unwrap();
        assert_eq!(
            (back.purpose(), back.peer_verified(), back.initiator()),
            (ake::Purpose::Server, true, true)
        );
        assert_eq!(back.peer(), Some(&[9; 48]));
        // A pair key keeps no fingerprint.
        let peer = PairKey::from_exchange(
            Zeroizing::new([7; 32]),
            ake::Purpose::Peer,
            true,
            true,
            [9; 48],
        );
        assert_eq!(peer.export().len(), PairKey::LEN);
        assert_eq!(peer.peer(), None);
        assert_eq!(
            PairKey::from_channel([5; 32], true).export()[..5],
            [0x04, 0x19, 0x01, 0x00, 0x01]
        );
        assert_eq!(
            PairKey::from_channel([5; 32], false).export()[..5],
            [0x04, 0x19, 0x01, 0x00, 0x00]
        );
        // A Server key without its fingerprint is cut off.
        assert_eq!(
            PairKey::from_bytes(&bytes[..PairKey::LEN]).map(drop),
            Err(Error::Malformed)
        );

        let changed = |at: usize, value: u8| {
            let mut b = bytes.to_vec();
            b[at] = value;
            PairKey::from_bytes(&b).map(drop)
        };
        // The format without the peer of a Server key is no longer read.
        assert_eq!(changed(0, 0x03), Err(Error::UnsupportedVersion));
        assert_eq!(changed(1, 0x18), Err(Error::Malformed));
        assert_eq!(changed(2, 0x03), Err(Error::Malformed));
        assert_eq!(changed(3, 0x02), Err(Error::Malformed));
        assert_eq!(changed(4, 0x02), Err(Error::Malformed));
        assert_eq!(
            PairKey::from_bytes(&bytes[..36]).map(drop),
            Err(Error::Malformed)
        );
        assert_eq!(
            PairKey::from_bytes(&[5; 32]).map(drop),
            Err(Error::UnsupportedVersion)
        );
    }

    #[test]
    fn bytes_after_a_stored_key_are_refused() {
        for purpose in [ake::Purpose::Peer, ake::Purpose::Server] {
            let key =
                PairKey::from_exchange(Zeroizing::new([7; 32]), purpose, false, true, [9; 48]);
            let mut bytes = key.export().to_vec();
            assert!(PairKey::from_bytes(&bytes).is_ok());
            bytes.push(0);
            assert_eq!(PairKey::from_bytes(&bytes).map(drop), Err(Error::Malformed));
        }
    }
}
