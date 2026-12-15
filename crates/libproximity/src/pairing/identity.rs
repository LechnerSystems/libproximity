// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Identity keys and the hybrid signature: ECDSA P-384 with SHA-384 together with ML-DSA-87.
//! A signature is valid only if both component signatures are valid.

use super::kem::{PublicBundle, parse_point, random_scalar};
use super::{
    ECDSA_SIG_LEN, HEADER_LEN, KEM_LEN, MLDSA_KEY_LEN, MLDSA_SIG_LEN, POINT_LEN, SCALAR_LEN, random,
};
use crate::Error;
use crate::wire::{Reader, SUITE, VERSION, message};
use ml_dsa::{KeyExport, Keypair, MlDsa87};
use p384::ecdsa::signature::{Signer, Verifier};
use sha2::{Digest, Sha384, Sha512};
use zeroize::Zeroizing;

/// Context of the ML-DSA signature and prefix of the ECDSA message for signed KEM keys.
const BUNDLE_CONTEXT: &[u8] = b"libproximity/v1/bundle";
const TYPE_IDENTITY_KEY: u8 = 0x01;
const TYPE_SIGNED_BUNDLE: u8 = 0x02;
const TYPE_IDENTITY_SECRET: u8 = 0x0F;
const SAFETY_NUMBER_LABEL: &[u8] = b"libproximity/v1/safety-number";
/// Hash steps per key. They make every attempt to find a key with the same digits 5200 times more expensive.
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

message!(
    /// A static KEM key with its validity period, signed by an identity key.
    SignedBundle,
    HEADER_LEN + BUNDLE_LEN + 16 + ECDSA_SIG_LEN + MLDSA_SIG_LEN,
    Some(SUITE),
    TYPE_SIGNED_BUNDLE,
    |_| Ok(())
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
/// not hold: someone could generate keys until a few digits match. The 30 digits per key make that cost
/// about 2^99 keys.
pub fn safety_number(own: &IdentityKey, peer: &IdentityKey) -> String {
    let mut parts = [digits(&own.fingerprint()), digits(&peer.fingerprint())];
    parts.sort();
    parts.concat()
}

/// 30 digits of one key: `SAFETY_NUMBER_ROUNDS` steps of SHA-512 over the fingerprint, then the first 30
/// bytes as six 5-byte numbers, each modulo 100,000.
fn digits(fingerprint: &[u8; 48]) -> String {
    let mut h = Sha512::new_with_prefix(SAFETY_NUMBER_LABEL)
        .chain_update(fingerprint)
        .finalize();
    for _ in 1..SAFETY_NUMBER_ROUNDS {
        h = Sha512::new_with_prefix(h)
            .chain_update(fingerprint)
            .finalize();
    }
    h[..30]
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
        ml_dsa::SigningKey::from_seed(&ml_dsa::Seed::from(*self.seed))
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
/// and gets the context as a prefix. ML-DSA is hedged, without pre-hashing, with the context of FIPS 204.
pub(crate) fn sign(
    id: &IdentitySecret,
    context: &[u8],
    message: &[u8],
) -> Result<([u8; ECDSA_SIG_LEN], Box<[u8; MLDSA_SIG_LEN]>), Error> {
    debug_assert!(
        context.len() <= 255,
        "FIPS 204 limits the context to 255 bytes"
    );
    let ecdsa: p384::ecdsa::Signature = id
        .ecdsa_key()?
        .try_sign(&[context, message].concat())
        .map_err(|_| Error::InvalidKey)?;

    // ML-DSA.Sign (FIPS 204, algorithm 2) with fresh randomness from the operating system.
    let mldsa = id
        .mldsa_key()
        .expanded_key()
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

    let ecdsa_ok = match (
        p384::ecdsa::VerifyingKey::from_sec1_bytes(point),
        p384::ecdsa::Signature::from_slice(ecdsa),
    ) {
        (Ok(key), Ok(signature)) => key.verify(&[context, message].concat(), &signature).is_ok(),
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

#[cfg(test)]
mod safety_number_tests {
    use super::*;

    /// Computed outside the library from the definition in the whitepaper.
    #[test]
    fn digits_have_known_answers() {
        let a: [u8; 48] = core::array::from_fn(|i| i as u8);
        assert_eq!(digits(&a), "240229452204253203710453067773");
        assert_eq!(digits(&[0xff; 48]), "483519751905531968953439548561");
    }

    #[test]
    fn both_sides_see_the_same_number() {
        let (a, _) = generate().unwrap();
        let (b, _) = generate().unwrap();
        let number = safety_number(&a, &b);
        assert_eq!(number.len(), 60);
        assert!(number.bytes().all(|c| c.is_ascii_digit()));
        assert_eq!(number, safety_number(&b, &a));
        // The smaller half comes first.
        let (x, y) = (digits(&a.fingerprint()), digits(&b.fingerprint()));
        assert_eq!(number, if x < y { x + &y } else { y + &x });
        let (c, _) = generate().unwrap();
        assert_ne!(number, safety_number(&a, &c));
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
        assert_eq!(&signed.as_bytes()[..3], &[0x01, 0x01, 0x02]);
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
}
