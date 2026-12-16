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
//! let signed = identity::sign_bundle(&id_secret, &kem_public, now, now + 30 * 86_400)?;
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
pub mod identity;
pub mod kem;
pub mod pet;

use crate::Error;
use crate::wire::Reader;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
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
const PAIR_KEY_VERSION: u8 = 0x02;
const TYPE_PAIR_KEY: u8 = 0x19;

/// A 256-bit symmetric key: the pair key `k_AB` or the key `k_C` a client shares with the server. The key
/// carries its [`Purpose`](ake::Purpose): [`pet::chains`] takes only a `Peer` key and
/// [`pet::ServerKey::new`] only a `Server` key, so the key the server knows never becomes a pair key.
/// Erased when dropped. It leaves the library only through [`PairKey::export`]. A clone is erased on its own.
#[derive(Clone)]
pub struct PairKey {
    key: Zeroizing<[u8; 32]>,
    purpose: ake::Purpose,
    /// The key exchange ran with a peer whose identity key was checked by QR code or typed digits.
    peer_verified: bool,
}

impl PairKey {
    /// Length of [`PairKey::export`]: version, type, purpose, verification and the 32 bytes of the key.
    pub const LEN: usize = 36;

    /// The pair key `k_AB` from an existing end-to-end encrypted channel: 32 random bytes both sides agreed
    /// on there. It has the purpose `Peer` and counts as unverified. A key for the server never comes from
    /// another channel, so there is no such constructor for `Server`.
    pub fn from_channel(mut k: [u8; 32]) -> PairKey {
        let key = PairKey {
            key: Zeroizing::new(k),
            purpose: ake::Purpose::Peer,
            peer_verified: false,
        };
        k.zeroize();
        key
    }

    /// Reads a key that [`PairKey::export`] wrote, with its purpose and verification. Only format version
    /// `0x02` is accepted.
    pub fn from_bytes(bytes: &[u8]) -> Result<PairKey, Error> {
        let mut r = Reader::header_of_version(bytes, PAIR_KEY_VERSION, None, TYPE_PAIR_KEY)?;
        let purpose = ake::Purpose::try_from(r.u8()?).map_err(|_| Error::Malformed)?;
        let peer_verified = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Error::Malformed),
        };
        let key = Zeroizing::new(r.array()?);
        r.end()?;
        Ok(PairKey {
            key,
            purpose,
            peer_verified,
        })
    }

    /// What the key is for: `Peer` for `k_AB`, `Server` for `k_C`.
    pub fn purpose(&self) -> ake::Purpose {
        self.purpose
    }

    /// Explicit export, for example into the platform's key store: version `0x02`, type `0x19`, the purpose
    /// (1 `Peer`, 2 `Server`), 1 if the peer was verified, else 0, and the key. [`PairKey::LEN`] bytes. The
    /// purpose travels with the key, so an import cannot turn `k_C` into a pair key.
    pub fn export(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(Self::LEN));
        out.extend([
            PAIR_KEY_VERSION,
            TYPE_PAIR_KEY,
            self.purpose as u8,
            u8::from(self.peer_verified),
        ]);
        out.extend(&self.key[..]);
        out
    }

    /// `true` if the key exchange ran with a `Peer` verified by QR code or typed digits.
    pub fn peer_verified(&self) -> bool {
        self.peer_verified
    }

    /// The key from a key exchange of `purpose`, with the verification state of its peer.
    /// Takes the key in its erasing wrapper, so no plain copy is left behind.
    pub(crate) fn from_exchange(
        key: Zeroizing<[u8; 32]>,
        purpose: ake::Purpose,
        peer_verified: bool,
    ) -> PairKey {
        PairKey {
            key,
            purpose,
            peer_verified,
        }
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

    /// The export carries purpose and verification, and an import keeps both.
    #[test]
    fn export_keeps_purpose_and_verification() {
        let key = PairKey::from_exchange(Zeroizing::new([7; 32]), ake::Purpose::Server, true);
        let bytes = key.export();
        assert_eq!(bytes.len(), PairKey::LEN);
        assert_eq!(bytes[..4], [0x02, 0x19, 0x02, 0x01]);
        assert_eq!(bytes[4..], [7; 32]);
        let back = PairKey::from_bytes(&bytes).unwrap();
        assert_eq!(
            (back.purpose(), back.peer_verified()),
            (ake::Purpose::Server, true)
        );
        let channel = PairKey::from_channel([5; 32]);
        assert_eq!(channel.export()[..4], [0x02, 0x19, 0x01, 0x00]);

        let changed = |at: usize, value: u8| {
            let mut b = bytes.to_vec();
            b[at] = value;
            PairKey::from_bytes(&b).map(drop)
        };
        assert_eq!(changed(0, 0x01), Err(Error::UnsupportedVersion));
        assert_eq!(changed(1, 0x18), Err(Error::Malformed));
        assert_eq!(changed(2, 0x03), Err(Error::Malformed));
        assert_eq!(changed(3, 0x02), Err(Error::Malformed));
        assert_eq!(
            PairKey::from_bytes(&bytes[..35]).map(drop),
            Err(Error::Malformed)
        );
        assert_eq!(
            PairKey::from_bytes(&[5; 32]).map(drop),
            Err(Error::UnsupportedVersion)
        );
    }
}
