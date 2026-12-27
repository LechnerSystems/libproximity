// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Identity keys and the hybrid signature: ECDSA P-384 with SHA-384 together with ML-DSA-87.
//! A signature is valid only if both component signatures are valid.

use super::kem::{PublicBundle, parse_point, random_scalar};
use super::{
    ECDSA_SIG_LEN, HEADER_LEN, KEM_LEN, MLDSA_KEY_LEN, MLDSA_SIG_LEN, POINT_LEN, SCALAR_LEN,
    random, reveal,
};
use crate::Error;
use crate::wire::{Reader, SUITE, VERSION, message};
use ml_dsa::{KeyExport, Keypair, MlDsa87};
use p384::ecdsa::signature::{Signer, Verifier};
use sha2::{Digest, Sha384, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Context of the hybrid signature over signed KEM keys.
const BUNDLE_CONTEXT: &[u8] = b"libproximity/v2/bundle";
/// Format version of `SignedBundle` and `ReleaseSignature`: version 2 changed the ECDSA input.
pub(crate) const SIGNATURE_VERSION: u8 = 0x02;
const TYPE_IDENTITY_KEY: u8 = 0x01;
const TYPE_SIGNED_BUNDLE: u8 = 0x02;
const TYPE_IDENTITY_SECRET: u8 = 0x0F;
const SAFETY_NUMBER_LABEL: &[u8] = b"libproximity/v1/safety-number";
/// Label of the safety number of two keys. Version 1 joined the two 30-digit blocks of the keys.
const SAFETY_PAIR_LABEL: &[u8] = b"libproximity/v2/safety-number";
/// Hash steps per number. They make every attempt to find a key with the same digits 5200 times more expensive.
const SAFETY_NUMBER_ROUNDS: usize = 5200;

const BUNDLE_LEN: usize = HEADER_LEN + KEM_LEN;
/// `PublicBundle`, valid from, valid until: what both signatures cover.
const SIGNED_PART: core::ops::Range<usize> = HEADER_LEN..HEADER_LEN + BUNDLE_LEN + 16;

message!(
    /// Public identity key: P-384 point and ML-DSA-87 key. It serves only the hybrid signature.
    IdentityKey,
    HEADER_LEN + POINT_LEN + MLDSA_KEY_LEN,
    Some(SUITE),
    TYPE_IDENTITY_KEY,
    |bytes| parse_point(&bytes[HEADER_LEN..HEADER_LEN + POINT_LEN]).map(drop)
);

/// Like `wire::message!` for a fixed-length type in format version [`SIGNATURE_VERSION`].
// shortcut: copy of wire::message! with another version byte, fold into wire.rs once it takes a version.
macro_rules! signed_message {
    ($(#[$doc:meta])* $name:ident, $len:expr, $msg_type:expr) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name(pub(crate) Box<[u8; $len]>);

        impl $name {
            /// Length of the encoded message in bytes.
            pub const LEN: usize = $len;

            /// Reads and checks an encoded message. Only format version 2 is accepted.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, $crate::Error> {
                $crate::wire::Reader::header_of_version(
                    bytes,
                    $crate::pairing::identity::SIGNATURE_VERSION,
                    Some($crate::wire::SUITE),
                    $msg_type,
                )?;
                let array: [u8; $len] = bytes.try_into().map_err(|_| $crate::Error::Malformed)?;
                Ok(Self(Box::new(array)))
            }

            /// The encoded message.
            pub fn as_bytes(&self) -> &[u8] {
                &self.0[..]
            }

            /// Builds the message from its fields. The caller guarantees that they fill it exactly.
            pub(crate) fn build(fields: &[&[u8]]) -> Self {
                let mut out = Box::new([0u8; $len]);
                let header: &[u8] = &[
                    $crate::pairing::identity::SIGNATURE_VERSION,
                    $crate::wire::SUITE,
                    $msg_type,
                ];
                let mut at = 0;
                for field in core::iter::once(&header).chain(fields) {
                    out[at..at + field.len()].copy_from_slice(field);
                    at += field.len();
                }
                debug_assert_eq!(at, $len);
                Self(out)
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!(stringify!($name), "({} bytes)"), $len)
            }
        }
    };
}
pub(crate) use signed_message;

signed_message!(
    /// A static KEM key with its validity period, signed by an identity key.
    SignedBundle,
    HEADER_LEN + BUNDLE_LEN + 16 + ECDSA_SIG_LEN + MLDSA_SIG_LEN,
    TYPE_SIGNED_BUNDLE
);

impl IdentityKey {
    /// SHA-384 of the identity key. The library cannot know whom a key belongs to: two people who compare
    /// this value over a channel the server does not control see whether the server swapped the key.
    pub fn fingerprint(&self) -> [u8; 48] {
        Sha384::digest(&self.0[..]).into()
    }
}

/// Safety number of two identity keys: 60 digits that are the same on both sides, whichever key is `own`.
///
/// Two people compare it at a distance, for example by reading it out, and so detect a server that swapped
/// a key. In person, scanning a QR code with [`IdentityKey::fingerprint`] is simpler. A shorter code would
/// not hold: someone could generate keys until a few digits match. The 60 digits make that cost about 2^99
/// keys.
///
/// The digits come from a hash over both fingerprints, so they hold neither key's block of [`own_digits`]:
/// copying them gives nothing to type into [`Peer::verified_by_digits`]. The number is for display only and
/// never leads to a verified status. That needs [`Peer::verified_by_qr`] or [`Peer::verified_by_digits`].
pub fn safety_number(own: &IdentityKey, peer: &IdentityKey) -> String {
    pair_digits(&own.fingerprint(), &peer.fingerprint())
}

/// 60 digits of two fingerprints in sorted order: `SAFETY_NUMBER_ROUNDS` steps of SHA-512 over the label
/// and both fingerprints, then the first 60 bytes as twelve 5-byte numbers, each modulo 100,000.
fn pair_digits(a: &[u8; 48], b: &[u8; 48]) -> String {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    stretched(SAFETY_PAIR_LABEL, &[first, second], 12)
}

/// The 30-digit block of the own key, for display on the own screen. The peer types it into
/// [`Peer::verified_by_digits`]. Pass only the own key: the library cannot stop an application from computing
/// the block of a peer's key, here or from the safety number. A verified status is worth only as much as the
/// application's rule that the person types the digits read from the peer's screen.
pub fn own_digits(own: &IdentityKey) -> String {
    digits(&own.fingerprint())
}

/// Checks a peer's identity key against the fingerprint pinned at an earlier exchange and returns the
/// fingerprint to store. Fails with `KeyChanged` if the key differs from `pinned`. The only way back is a
/// new [`Peer::verified_by_qr`] or [`Peer::verified_by_digits`]. A pin stored after a verified exchange can
/// verify the next exchange with the same peer ([`Peer::verified_by_pin`]).
pub fn check_pin(pinned: Option<[u8; 48]>, peer: &IdentityKey) -> Result<[u8; 48], Error> {
    let fingerprint = peer.fingerprint();
    match pinned {
        // Public: the application warns about a changed key.
        Some(pinned) if !reveal(pinned.ct_eq(&fingerprint)) => Err(Error::KeyChanged),
        _ => Ok(fingerprint),
    }
}

/// The identity key of the other side of a key exchange, with the way it was checked. The key exchange
/// carries the status into the [`PairKey`](super::PairKey).
#[derive(Clone, Debug)]
pub struct Peer {
    key: IdentityKey,
    verified: bool,
}

impl Peer {
    /// Verified: `scanned` is the fingerprint read from the peer's QR code. Fails with `KeyChanged` unless it
    /// equals the fingerprint of `peer`.
    pub fn verified_by_qr(peer: IdentityKey, scanned: &[u8; 48]) -> Result<Peer, Error> {
        // Public: the result is the verified status or the error.
        if reveal(peer.fingerprint().ct_eq(scanned)) {
            Ok(Peer {
                key: peer,
                verified: true,
            })
        } else {
            Err(Error::KeyChanged)
        }
    }

    /// Verified: `typed` is the 30-digit block read from the peer's screen ([`own_digits`] there). ASCII
    /// spaces are ignored. Fails with `KeyChanged` unless the rest equals the block of `peer`.
    pub fn verified_by_digits(peer: IdentityKey, typed: &str) -> Result<Peer, Error> {
        let typed: Vec<u8> = typed.bytes().filter(|&b| b != b' ').collect();
        let expected = digits(&peer.fingerprint());
        // The length is public: the block always has 30 digits.
        if typed.len() == expected.len() && bool::from(typed[..].ct_eq(expected.as_bytes())) {
            Ok(Peer {
                key: peer,
                verified: true,
            })
        } else {
            Err(Error::KeyChanged)
        }
    }

    /// Verified again: `pinned` is the fingerprint the application stored after an earlier exchange with this
    /// peer that was itself verified by QR code or digits, for the new key exchange when the chains end. Fails
    /// with `KeyChanged` unless it equals the fingerprint of `peer`. The library cannot see where a pin came
    /// from: keep pins of unverified exchanges apart and never pass them here, or a server that swapped the key
    /// once keeps the swap verified.
    pub fn verified_by_pin(peer: IdentityKey, pinned: &[u8; 48]) -> Result<Peer, Error> {
        Peer::verified_by_qr(peer, pinned)
    }

    /// Unverified: the key as the server delivered it.
    pub fn unverified(peer: IdentityKey) -> Peer {
        Peer {
            key: peer,
            verified: false,
        }
    }

    /// The identity key of the peer.
    pub fn key(&self) -> &IdentityKey {
        &self.key
    }

    /// `true` if the key was checked by QR code or typed digits.
    pub fn is_verified(&self) -> bool {
        self.verified
    }
}

/// 30 digits of one key: `SAFETY_NUMBER_ROUNDS` steps of SHA-512 over the fingerprint, then the first 30
/// bytes as six 5-byte numbers, each modulo 100,000.
fn digits(fingerprint: &[u8; 48]) -> String {
    stretched(SAFETY_NUMBER_LABEL, &[fingerprint], 6)
}

/// `5 · blocks` digits: `h_1 = SHA-512(label ‖ parts)`, `h_j = SHA-512(h_(j-1) ‖ parts)` up to
/// `SAFETY_NUMBER_ROUNDS`, then `blocks` 5-byte numbers of the last hash, each modulo 100,000.
fn stretched(label: &[u8], parts: &[&[u8; 48]], blocks: usize) -> String {
    let hash = |prefix: &[u8]| {
        parts
            .iter()
            .fold(Sha512::new_with_prefix(prefix), |h, p| h.chain_update(p))
            .finalize()
    };
    let mut h = hash(label);
    for _ in 1..SAFETY_NUMBER_ROUNDS {
        h = hash(&h);
    }
    h[..5 * blocks]
        .chunks(5)
        .map(|chunk| {
            let n = chunk.iter().fold(0u64, |acc, &b| acc << 8 | u64::from(b));
            format!("{:05}", n % 100_000)
        })
        .collect()
}

impl SignedBundle {
    /// Start of the validity period, seconds since 1970.
    pub fn not_before_unix_s(&self) -> u64 {
        u64::from_be_bytes(
            self.0[HEADER_LEN + BUNDLE_LEN..][..8]
                .try_into()
                .unwrap_or_default(),
        )
    }

    /// End of the validity period, seconds since 1970.
    pub fn not_after_unix_s(&self) -> u64 {
        u64::from_be_bytes(
            self.0[HEADER_LEN + BUNDLE_LEN + 8..][..8]
                .try_into()
                .unwrap_or_default(),
        )
    }

    /// SHA-384 of the signed key: the message without its two signatures. Identifies it, for example in a
    /// revocation list. A valid signature has more than one encoding, so the signatures stay out.
    pub fn id(&self) -> [u8; 48] {
        Sha384::digest(&self.0[..SIGNED_PART.end]).into()
    }
}

/// Secret identity key: the P-384 scalar and the ML-DSA-87 seed.
/// Erased when dropped. It leaves the library only through [`IdentitySecret::export`].
pub struct IdentitySecret {
    scalar: Zeroizing<[u8; SCALAR_LEN]>,
    seed: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for IdentitySecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IdentitySecret(..)")
    }
}

impl IdentitySecret {
    /// Length of the exported form in bytes.
    pub const LEN: usize = HEADER_LEN + SCALAR_LEN + 32;

    /// Explicit export: version, suite, type `0x0F`, P-384 scalar 48 B, ML-DSA-87 seed 32 B.
    pub fn export(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(Self::LEN));
        out.extend([VERSION, SUITE, TYPE_IDENTITY_SECRET]);
        out.extend(&self.scalar[..]);
        out.extend(&self.seed[..]);
        out
    }

    /// Reads an exported secret and checks the scalar.
    pub fn from_bytes(bytes: &[u8]) -> Result<IdentitySecret, Error> {
        let mut r = Reader::header(bytes, Some(SUITE), TYPE_IDENTITY_SECRET)?;
        let secret = IdentitySecret {
            scalar: Zeroizing::new(r.array()?),
            seed: Zeroizing::new(r.array()?),
        };
        r.end()?;
        secret.ecdsa_key()?;
        Ok(secret)
    }

    /// The public identity key that belongs to this secret.
    pub fn public_key(&self) -> Result<IdentityKey, Error> {
        let point = self.ecdsa_key()?.verifying_key().to_sec1_point(false);
        let mldsa = self.mldsa_key().verifying_key().to_bytes();
        Ok(IdentityKey::build(&[point.as_bytes(), mldsa.as_slice()]))
    }

    fn ecdsa_key(&self) -> Result<p384::ecdsa::SigningKey, Error> {
        p384::ecdsa::SigningKey::from_slice(&self.scalar[..]).map_err(|_| Error::InvalidKey)
    }

    fn mldsa_key(&self) -> ml_dsa::SigningKey<MlDsa87> {
        let seed = Zeroizing::new(ml_dsa::Seed::from(*self.seed));
        ml_dsa::SigningKey::from_seed(&seed)
    }
}

/// Generates an identity key pair.
pub fn generate() -> Result<(IdentityKey, IdentitySecret), Error> {
    let secret = IdentitySecret {
        scalar: random_scalar()?,
        seed: random()?,
    };
    Ok((secret.public_key()?, secret))
}

/// Signs a static KEM key with its validity period.
pub fn sign_bundle(
    id: &IdentitySecret,
    bundle: &PublicBundle,
    not_before_unix_s: u64,
    not_after_unix_s: u64,
) -> Result<SignedBundle, Error> {
    if not_before_unix_s > not_after_unix_s {
        return Err(Error::InvalidConfig);
    }
    let signed = [
        bundle.as_bytes(),
        &not_before_unix_s.to_be_bytes(),
        &not_after_unix_s.to_be_bytes(),
    ]
    .concat();
    let (ecdsa, mldsa) = sign(id, BUNDLE_CONTEXT, &signed)?;
    Ok(SignedBundle::build(&[&signed, &ecdsa, &mldsa[..]]))
}

/// Verifies both signatures, then the validity period, then the keys. Returns the KEM key.
pub fn verify_bundle(
    id: &IdentityKey,
    signed: &SignedBundle,
    now_unix_s: u64,
) -> Result<PublicBundle, Error> {
    let (covered, signatures) = signed.0[HEADER_LEN..].split_at(SIGNED_PART.len());
    let (ecdsa, mldsa) = signatures.split_at(ECDSA_SIG_LEN);
    verify(id, BUNDLE_CONTEXT, covered, ecdsa, mldsa)?;
    if now_unix_s < signed.not_before_unix_s() || now_unix_s > signed.not_after_unix_s() {
        return Err(Error::Expired);
    }
    PublicBundle::from_bytes(&covered[..BUNDLE_LEN])
}

/// Hybrid signature over `message` under a context. ECDSA is deterministic (FIPS 186-5, section 6.3.2)
/// and signs `len(context) u8 ‖ context ‖ message`, so no two pairs of context and message give the same
/// input. ML-DSA is hedged, without pre-hashing, with the context of FIPS 204.
pub(crate) fn sign(
    id: &IdentitySecret,
    context: &[u8],
    message: &[u8],
) -> Result<([u8; ECDSA_SIG_LEN], Box<[u8; MLDSA_SIG_LEN]>), Error> {
    let ecdsa: p384::ecdsa::Signature = id
        .ecdsa_key()?
        .try_sign(&ecdsa_input(context, message)?)
        .map_err(|_| Error::InvalidKey)?;

    // ML-DSA.Sign (FIPS 204, algorithm 2) with fresh randomness from the operating system.
    let seed = Zeroizing::new(ml_dsa::Seed::from(*id.seed));
    let mldsa = ml_dsa::ExpandedSigningKey::<MlDsa87>::from_seed(&seed)
        .sign_randomized(message, context, &mut getrandom::SysRng)
        .map_err(|_| Error::RandomFailure)?;

    let mut mldsa_bytes = Box::new([0u8; MLDSA_SIG_LEN]);
    mldsa_bytes.copy_from_slice(mldsa.encode().as_slice());
    Ok((ecdsa.to_bytes().into(), mldsa_bytes))
}

/// Fails with `SignatureInvalid` unless both component signatures are valid.
pub(crate) fn verify(
    id: &IdentityKey,
    context: &[u8],
    message: &[u8],
    ecdsa: &[u8],
    mldsa: &[u8],
) -> Result<(), Error> {
    let (point, mldsa_key) = id.0[HEADER_LEN..].split_at(POINT_LEN);

    let input = ecdsa_input(context, message)?;
    let ecdsa_ok = match (
        p384::ecdsa::VerifyingKey::from_sec1_bytes(point),
        p384::ecdsa::Signature::from_slice(ecdsa),
    ) {
        (Ok(key), Ok(signature)) => key.verify(&input, &signature).is_ok(),
        _ => false,
    };

    let mldsa_ok = match (
        ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(mldsa_key),
        ml_dsa::EncodedSignature::<MlDsa87>::try_from(mldsa),
    ) {
        (Ok(key), Ok(signature)) => {
            ml_dsa::Signature::<MlDsa87>::decode(&signature).is_some_and(|signature| {
                ml_dsa::VerifyingKey::<MlDsa87>::decode(&key)
                    .verify_with_context(message, context, &signature)
            })
        }
        _ => false,
    };

    // Both are always checked. Neither result alone is acted on.
    if ecdsa_ok & mldsa_ok {
        Ok(())
    } else {
        Err(Error::SignatureInvalid)
    }
}

/// `len(context) u8 ‖ context ‖ message`. FIPS 204 limits the context to 255 bytes, so the length fits.
fn ecdsa_input(context: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u8::try_from(context.len()).map_err(|_| Error::InvalidConfig)?;
    Ok([&[len], context, message].concat())
}

#[cfg(test)]
mod safety_number_tests {
    use super::*;

    /// Computed outside the library from the definition in the whitepaper.
    #[test]
    fn digits_have_known_answers() {
        // Computed with Python's hashlib from the formula in the doc comments.
        const PAIR_DIGITS: &str = "166117292790081042852900266560733725095492966155365693205362";
        let a: [u8; 48] = core::array::from_fn(|i| i as u8);
        assert_eq!(digits(&a), "240229452204253203710453067773");
        assert_eq!(digits(&[0xff; 48]), "483519751905531968953439548561");
        assert_eq!(pair_digits(&a, &[0xff; 48]), PAIR_DIGITS);
        assert_eq!(pair_digits(&[0xff; 48], &a), PAIR_DIGITS);
    }

    #[test]
    fn both_sides_see_the_same_number() {
        let (a, _) = generate().unwrap();
        let (b, _) = generate().unwrap();
        let number = safety_number(&a, &b);
        assert_eq!(number.len(), 60);
        assert!(number.bytes().all(|c| c.is_ascii_digit()));
        assert_eq!(number, safety_number(&b, &a));
        // Neither block that verified_by_digits accepts appears in the number.
        for key in [&a, &b] {
            assert!(!number.contains(&own_digits(key)));
        }
        let (c, _) = generate().unwrap();
        assert_ne!(number, safety_number(&a, &c));
    }

    #[test]
    fn qr_code_verifies_only_the_matching_key() {
        let (a, _) = generate().unwrap();
        let (b, _) = generate().unwrap();
        let peer = Peer::verified_by_qr(b.clone(), &b.fingerprint()).unwrap();
        assert!(peer.is_verified());
        assert_eq!(peer.key(), &b);
        assert_eq!(
            Peer::verified_by_qr(b.clone(), &a.fingerprint()).unwrap_err(),
            Error::KeyChanged
        );
        let mut scanned = b.fingerprint();
        scanned[47] ^= 1;
        assert_eq!(
            Peer::verified_by_qr(b.clone(), &scanned).unwrap_err(),
            Error::KeyChanged
        );
        assert!(!Peer::unverified(b).is_verified());
    }

    #[test]
    fn typed_digits_verify_only_the_peers_block() {
        let (own, _) = generate().unwrap();
        let (peer, _) = generate().unwrap();
        let block = own_digits(&peer);
        assert_eq!(block.len(), 30);
        assert_eq!(own_digits(&own), digits(&own.fingerprint()));

        let spaced: String = block
            .as_bytes()
            .chunks(5)
            .map(|c| core::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            Peer::verified_by_digits(peer.clone(), &format!(" {spaced} "))
                .unwrap()
                .is_verified()
        );
        assert!(Peer::verified_by_digits(peer.clone(), &block).is_ok());

        let (other, _) = generate().unwrap();
        for typed in [
            block[..29].to_string(),
            format!("{block}0"),
            own_digits(&own),
            own_digits(&other),
            safety_number(&own, &peer),
            String::new(),
        ] {
            assert_eq!(
                Peer::verified_by_digits(peer.clone(), &typed).unwrap_err(),
                Error::KeyChanged,
                "{typed}"
            );
        }
        // Other whitespace is not removed.
        assert_eq!(
            Peer::verified_by_digits(peer, &format!("{}\t{}", &block[..5], &block[5..]))
                .unwrap_err(),
            Error::KeyChanged
        );
    }

    #[test]
    fn pin_detects_a_changed_key() {
        let (a, _) = generate().unwrap();
        let (b, _) = generate().unwrap();
        let pinned = check_pin(None, &a).unwrap();
        assert_eq!(pinned, a.fingerprint());
        assert_eq!(check_pin(Some(pinned), &a), Ok(pinned));
        assert_eq!(check_pin(Some(pinned), &b), Err(Error::KeyChanged));
        // A pin from a verified exchange verifies the next one with the same key, and only that.
        assert!(Peer::verified_by_pin(a.clone(), &pinned).unwrap().verified);
        assert_eq!(
            Peer::verified_by_pin(b, &pinned).map(|p| p.verified),
            Err(Error::KeyChanged)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::{hex, kem};
    use super::*;

    #[test]
    fn message_sizes_match_the_format() {
        assert_eq!(IdentityKey::LEN, 2692);
        assert_eq!(PublicBundle::LEN, 1668);
        assert_eq!(SignedBundle::LEN, 6410);
    }

    #[test]
    fn signed_bundle_verifies_within_its_validity() {
        let (id, secret) = generate().unwrap();
        let (bundle, _) = kem::keypair().unwrap();
        let signed = sign_bundle(&secret, &bundle, 1_000, 2_000).unwrap();
        assert_eq!(&signed.as_bytes()[..3], &[0x02, 0x01, 0x02]);
        assert_eq!(
            (signed.not_before_unix_s(), signed.not_after_unix_s()),
            (1_000, 2_000)
        );

        assert_eq!(verify_bundle(&id, &signed, 1_000).unwrap(), bundle);
        assert_eq!(verify_bundle(&id, &signed, 2_000).unwrap(), bundle);
        assert_eq!(
            verify_bundle(&id, &signed, 999).unwrap_err(),
            Error::Expired
        );
        assert_eq!(
            verify_bundle(&id, &signed, 2_001).unwrap_err(),
            Error::Expired
        );
        assert_eq!(
            sign_bundle(&secret, &bundle, 2, 1).unwrap_err(),
            Error::InvalidConfig
        );

        let (other_id, _) = generate().unwrap();
        assert_eq!(
            verify_bundle(&other_id, &signed, 1_500).unwrap_err(),
            Error::SignatureInvalid
        );
        assert_ne!(
            SignedBundle::from_bytes(signed.as_bytes()).unwrap().id(),
            [0u8; 48]
        );
    }

    /// Each component signature alone must not be enough, and the signed times are covered.
    #[test]
    fn both_signatures_must_be_valid() {
        let (id, secret) = generate().unwrap();
        let (bundle, _) = kem::keypair().unwrap();
        let signed = sign_bundle(&secret, &bundle, 1_000, 2_000).unwrap();
        let ecdsa_at = HEADER_LEN + BUNDLE_LEN + 16;
        let mldsa_at = ecdsa_at + ECDSA_SIG_LEN;
        for flip in [
            ecdsa_at + 5,
            mldsa_at + 5,
            SignedBundle::LEN - 1,
            HEADER_LEN + BUNDLE_LEN + 15,
            HEADER_LEN + 200,
        ] {
            let mut bytes = signed.as_bytes().to_vec();
            bytes[flip] ^= 1;
            let tampered = SignedBundle::from_bytes(&bytes).unwrap();
            assert_eq!(
                verify_bundle(&id, &tampered, 1_500).unwrap_err(),
                Error::SignatureInvalid,
                "byte {flip}"
            );
        }
    }

    /// The crates do not document these requirements, so they are tested here: ML-DSA uses the context
    /// and is hedged, ECDSA is deterministic.
    #[test]
    fn mldsa_is_hedged_with_context_and_ecdsa_is_deterministic() {
        let (id, secret) = generate().unwrap();
        let (ecdsa_1, mldsa_1) = sign(&secret, b"context a", b"message").unwrap();
        let (ecdsa_2, mldsa_2) = sign(&secret, b"context a", b"message").unwrap();
        assert_eq!(ecdsa_1, ecdsa_2);
        assert_ne!(mldsa_1, mldsa_2);
        assert_eq!(
            verify(&id, b"context a", b"message", &ecdsa_1, &mldsa_1[..]),
            Ok(())
        );
        assert_eq!(
            verify(&id, b"context a", b"message", &ecdsa_1, &mldsa_2[..]),
            Ok(())
        );
        assert_eq!(
            verify(&id, b"context b", b"message", &ecdsa_1, &mldsa_1[..]),
            Err(Error::SignatureInvalid)
        );
        assert_eq!(
            verify(&id, b"context a", b"messagf", &ecdsa_1, &mldsa_1[..]),
            Err(Error::SignatureInvalid)
        );
    }

    /// Version 1 prefixed ECDSA input with the context alone, so ("ab", "c") and ("a", "bc") gave the
    /// same input. Version 2 puts the length first.
    #[test]
    fn ecdsa_input_is_injective() {
        let (id, secret) = generate().unwrap();
        let (ecdsa_1, mldsa) = sign(&secret, b"ab", b"c").unwrap();
        let (ecdsa_2, _) = sign(&secret, b"a", b"bc").unwrap();
        assert_ne!(ecdsa_1, ecdsa_2);
        assert_eq!(ecdsa_input(b"ab", b"c").unwrap(), b"\x02abc");
        assert_eq!(
            ecdsa_input(&[0; 256], b"").unwrap_err(),
            Error::InvalidConfig
        );
        assert_eq!(verify(&id, b"ab", b"c", &ecdsa_1, &mldsa[..]), Ok(()));
        // The ECDSA key alone, as the signature of version 1 computed it, no longer verifies.
        let v1: p384::ecdsa::Signature = secret.ecdsa_key().unwrap().sign(b"abc");
        assert_eq!(
            verify(&id, b"ab", b"c", &v1.to_bytes()[..], &mldsa[..]),
            Err(Error::SignatureInvalid)
        );
    }

    /// A receiver accepts only version 2. It could otherwise be forced back to the old ECDSA input.
    #[test]
    fn version_1_bundles_are_rejected() {
        let (_, secret) = generate().unwrap();
        let (bundle, _) = kem::keypair().unwrap();
        let mut bytes = sign_bundle(&secret, &bundle, 1_000, 2_000)
            .unwrap()
            .as_bytes()
            .to_vec();
        bytes[0] = 0x01;
        assert_eq!(
            SignedBundle::from_bytes(&bytes).unwrap_err(),
            Error::UnsupportedVersion
        );
    }

    /// RFC 6979, appendix A.2.6: P-384, SHA-384, message "sample".
    #[test]
    fn ecdsa_matches_the_deterministic_test_vector() {
        let key = p384::ecdsa::SigningKey::from_slice(&hex("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5")).unwrap();
        let signature: p384::ecdsa::Signature = key.sign(b"sample");
        let expected = hex(
            "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE4699EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
        );
        assert_eq!(signature.to_bytes().as_slice(), expected.as_slice());
    }

    /// ECDSA accepts (r, n - s) for every valid (r, s), and ML-DSA signs with fresh randomness. Neither
    /// may give the same signed key a second identifier, or a revoked key would leave the revocation list.
    #[test]
    fn id_does_not_depend_on_the_signatures() {
        // Order n of the P-384 group (NIST SP 800-186, section 3.2.1.4).
        let n = hex(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
        );
        let (id, secret) = generate().unwrap();
        let (bundle, _) = kem::keypair().unwrap();
        let signed = sign_bundle(&secret, &bundle, 1_000, 2_000).unwrap();

        let mut bytes = signed.as_bytes().to_vec();
        let s = &mut bytes[HEADER_LEN + BUNDLE_LEN + 16 + 48..][..48];
        let mut borrow = 0;
        for i in (0..48).rev() {
            let digit = i16::from(n[i]) - i16::from(s[i]) - borrow;
            borrow = i16::from(digit < 0);
            s[i] = (digit + 256 * borrow) as u8;
        }
        let mirrored = SignedBundle::from_bytes(&bytes).unwrap();
        assert_ne!(mirrored, signed);
        assert_eq!(verify_bundle(&id, &mirrored, 1_500).unwrap(), bundle);
        assert_eq!(mirrored.id(), signed.id());
        assert_eq!(
            sign_bundle(&secret, &bundle, 1_000, 2_000).unwrap().id(),
            signed.id()
        );

        // Another validity period or another key is another signed key.
        assert_ne!(
            sign_bundle(&secret, &bundle, 1_000, 2_001).unwrap().id(),
            signed.id()
        );
        let (other, _) = kem::keypair().unwrap();
        assert_ne!(
            sign_bundle(&secret, &other, 1_000, 2_000).unwrap().id(),
            signed.id()
        );
    }

    /// Two people compare the fingerprint over another channel. It is the SHA-384 value of the key as it is
    /// sent, so an application can also compute it without the library.
    #[test]
    fn fingerprint_identifies_the_identity_key() {
        let (id, _) = generate().unwrap();
        let (other, _) = generate().unwrap();
        assert_eq!(id.fingerprint()[..], Sha384::digest(id.as_bytes())[..]);
        assert_ne!(id.fingerprint(), other.fingerprint());
    }

    #[test]
    fn secret_export_round_trips() {
        let (id, secret) = generate().unwrap();
        let exported = secret.export();
        assert_eq!(exported.len(), IdentitySecret::LEN);
        assert_eq!(
            IdentitySecret::from_bytes(&exported)
                .unwrap()
                .public_key()
                .unwrap(),
            id
        );
        assert_eq!(
            IdentitySecret::from_bytes(&exported[1..]).unwrap_err(),
            Error::UnsupportedSuite
        );
    }

    /// A scalar of 0 is no key, and nothing may follow the seed.
    #[test]
    fn a_stored_secret_is_checked() {
        let exported = generate().unwrap().1.export().to_vec();
        let mut zero = exported.clone();
        zero[HEADER_LEN..HEADER_LEN + SCALAR_LEN].fill(0);
        assert_eq!(
            IdentitySecret::from_bytes(&zero).unwrap_err(),
            Error::InvalidKey
        );
        let mut long = exported;
        long.push(0);
        assert_eq!(
            IdentitySecret::from_bytes(&long).unwrap_err(),
            Error::Malformed
        );
    }

    #[test]
    fn debug_output_shows_no_secret() {
        let (_, secret) = generate().unwrap();
        assert_eq!(format!("{secret:?}"), "IdentitySecret(..)");
    }

    /// Both halves of an identity key are drawn at random: a constant one would leave only the other signature.
    #[test]
    fn both_halves_of_an_identity_are_fresh() {
        let ((a, _), (b, _)) = (generate().unwrap(), generate().unwrap());
        let mldsa_at = HEADER_LEN + POINT_LEN;
        assert_ne!(a.0[HEADER_LEN..mldsa_at], b.0[HEADER_LEN..mldsa_at]);
        assert_ne!(a.0[mldsa_at..], b.0[mldsa_at..]);
    }

    #[test]
    fn a_validity_of_one_second_is_allowed() {
        let (id, secret) = generate().unwrap();
        let (bundle, _) = kem::keypair().unwrap();
        let signed = sign_bundle(&secret, &bundle, 1_000, 1_000).unwrap();
        assert_eq!(verify_bundle(&id, &signed, 1_000), Ok(bundle));
        assert_eq!(verify_bundle(&id, &signed, 1_001), Err(Error::Expired));
    }
}
