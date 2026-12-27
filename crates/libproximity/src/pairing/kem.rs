// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Composite KEM per NIST SP 800-227, section 4.6.1: ECDH on P-384 as a KEM, combined with ML-KEM-1024.

use super::{HEADER_LEN, KEM_LEN, MLKEM_LEN, POINT_LEN, SCALAR_LEN, random};
use crate::Error;
use crate::wire::{Reader, SUITE, VERSION, message};
use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use ml_kem::MlKem1024;
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use p384::elliptic_curve::sec1::ToSec1Point;
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, Zeroizing};

type MlKemEncapsulationKey = ml_kem::EncapsulationKey<MlKem1024>;
type MlKemDecapsulationKey = ml_kem::DecapsulationKey<MlKem1024>;

const DOMAIN_SEP: &[u8] = b"libproximity/v1/P384-MLKEM1024/SHA3-256";
const TYPE_PUBLIC_BUNDLE: u8 = 0x03;
const TYPE_SECRET_BUNDLE: u8 = 0x0E;

message!(
    /// A static KEM key: P-384 point and ML-KEM-1024 encapsulation key. Both are checked when the bundle is read.
    PublicBundle,
    HEADER_LEN + KEM_LEN,
    Some(SUITE),
    TYPE_PUBLIC_BUNDLE,
    |bytes| KemKey::parse(&bytes[HEADER_LEN..]).map(drop)
);

impl PublicBundle {
    pub(crate) fn kem_key(&self) -> &[u8] {
        &self.0[HEADER_LEN..]
    }
}

/// The secret half of a KEM key: the P-384 scalar and the ML-KEM-1024 seed.
/// Erased when dropped. It leaves the library only through [`SecretBundle::export`].
#[derive(Clone)]
pub struct SecretBundle {
    scalar: Zeroizing<[u8; SCALAR_LEN]>,
    seed: Zeroizing<[u8; 64]>,
}

impl core::fmt::Debug for SecretBundle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretBundle(..)")
    }
}

impl SecretBundle {
    /// Length of the exported form in bytes.
    pub const LEN: usize = HEADER_LEN + SCALAR_LEN + 64;

    /// Explicit export: version, suite, type `0x0E`, P-384 scalar 48 B, ML-KEM-1024 seed 64 B.
    pub fn export(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(Self::LEN));
        out.extend([VERSION, SUITE, TYPE_SECRET_BUNDLE]);
        out.extend(&self.scalar[..]);
        out.extend(&self.seed[..]);
        out
    }

    /// Reads an exported secret and checks the scalar.
    pub fn from_bytes(bytes: &[u8]) -> Result<SecretBundle, Error> {
        let mut r = Reader::header(bytes, Some(SUITE), TYPE_SECRET_BUNDLE)?;
        let secret = SecretBundle {
            scalar: Zeroizing::new(r.array()?),
            seed: Zeroizing::new(r.array()?),
        };
        r.end()?;
        p384::SecretKey::from_slice(&secret.scalar[..]).map_err(|_| Error::InvalidKey)?;
        Ok(secret)
    }

    fn generate() -> Result<(SecretBundle, [u8; KEM_LEN]), Error> {
        let secret = SecretBundle {
            scalar: random_scalar()?,
            seed: random()?,
        };
        let public = secret.public_key()?;
        Ok((secret, public))
    }

    /// The composite encapsulation key that belongs to this secret.
    pub(crate) fn public_key(&self) -> Result<[u8; KEM_LEN], Error> {
        let point = self.ecdh_key()?.public_key().to_sec1_point(false);
        let mut out = [0u8; KEM_LEN];
        out[..POINT_LEN].copy_from_slice(point.as_bytes());
        out[POINT_LEN..]
            .copy_from_slice(self.mlkem_key().encapsulation_key().to_bytes().as_slice());
        Ok(out)
    }

    fn ecdh_key(&self) -> Result<p384::SecretKey, Error> {
        p384::SecretKey::from_slice(&self.scalar[..]).map_err(|_| Error::InvalidKey)
    }

    fn mlkem_key(&self) -> MlKemDecapsulationKey {
        MlKemDecapsulationKey::from_seed(Array::from(*self.seed))
    }
}

/// Generates a static KEM key pair.
pub fn keypair() -> Result<(PublicBundle, SecretBundle), Error> {
    let (secret, public) = SecretBundle::generate()?;
    Ok((PublicBundle::build(&[&public]), secret))
}

/// Generates an ephemeral KEM key pair for one exchange.
pub(crate) fn ephemeral() -> Result<(SecretBundle, [u8; KEM_LEN]), Error> {
    SecretBundle::generate()
}

/// A received composite encapsulation key after both checks.
pub(crate) struct KemKey {
    point: p384::PublicKey,
    mlkem: MlKemEncapsulationKey,
}

impl KemKey {
    /// Full validation of the P-384 point (SP 800-56A, section 5.6.2.3.3) and the check of the
    /// ML-KEM key (FIPS 203, section 7.2).
    pub(crate) fn parse(bytes: &[u8]) -> Result<KemKey, Error> {
        let (point, mlkem) = bytes.split_at_checked(POINT_LEN).ok_or(Error::Malformed)?;
        let mlkem = Array::try_from(mlkem).map_err(|_| Error::Malformed)?;
        Ok(KemKey {
            point: parse_point(point)?,
            mlkem: MlKemEncapsulationKey::new(&mlkem).map_err(|_| Error::InvalidKey)?,
        })
    }
}

/// Accepts only an uncompressed point that lies on the curve and is not the identity.
/// P-384 has cofactor 1, so such a point has the full order.
pub(crate) fn parse_point(bytes: &[u8]) -> Result<p384::PublicKey, Error> {
    if bytes.len() != POINT_LEN || bytes[0] != 0x04 {
        return Err(Error::InvalidKey);
    }
    p384::PublicKey::from_sec1_bytes(bytes).map_err(|_| Error::InvalidKey)
}

/// A uniformly random scalar from 1 to n - 1 by rejection sampling.
pub(crate) fn random_scalar() -> Result<Zeroizing<[u8; SCALAR_LEN]>, Error> {
    // A candidate is rejected with probability below 2^-190. The bound only guards against a broken generator.
    for _ in 0..8 {
        let candidate = random::<SCALAR_LEN>()?;
        if p384::SecretKey::from_slice(&candidate[..]).is_ok() {
            return Ok(candidate);
        }
    }
    Err(Error::RandomFailure)
}

/// Encapsulates to a composite key. Returns the composite ciphertext and the shared secret.
pub(crate) fn encapsulate(key_bytes: &[u8]) -> Result<([u8; KEM_LEN], Zeroizing<[u8; 32]>), Error> {
    let key = KemKey::parse(key_bytes)?;

    // ECDH as a KEM (SP 800-227, section 5.1.1): the ciphertext is a fresh public point.
    let scalar = random_scalar()?;
    let ephemeral = p384::SecretKey::from_slice(&scalar[..]).map_err(|_| Error::RandomFailure)?;
    let c_e = ephemeral.public_key().to_sec1_point(false);
    let k_e = ecdh(&ephemeral, key.point.as_affine());

    // The crate takes a generator that cannot fail, so a failure of the operating system's generator in
    // this call is a panic; the C ABI catches it and returns `Internal`. The scalar above comes from the same
    // source, with the error handled.
    let (c_m, k_m) = key.mlkem.encapsulate_with_rng(&mut UnwrapErr(SysRng));
    let k_m = Zeroizing::new(k_m);

    let mut ciphertext = [0u8; KEM_LEN];
    ciphertext[..POINT_LEN].copy_from_slice(c_e.as_bytes());
    ciphertext[POINT_LEN..].copy_from_slice(c_m.as_slice());
    let shared = combine(
        k_e.raw_secret_bytes().as_slice(),
        k_m.as_slice(),
        &ciphertext,
        key_bytes,
    );
    Ok((ciphertext, shared))
}

/// Decapsulates a composite ciphertext. A wrong ML-KEM ciphertext is not reported: the result is then
/// a different secret, which only shows in the key confirmation (FIPS 203).
pub(crate) fn decapsulate(
    secret: &SecretBundle,
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let (c_e, c_m) = ciphertext
        .split_at_checked(POINT_LEN)
        .ok_or(Error::Malformed)?;
    // The ciphertext check of FIPS 203, section 7.3 is the length check.
    let c_m = Array::<u8, _>::try_from(c_m).map_err(|_| Error::Malformed)?;
    debug_assert_eq!(c_m.len(), MLKEM_LEN);
    let point = parse_point(c_e)?;

    let k_e = ecdh(&secret.ecdh_key()?, point.as_affine());
    let k_m = Zeroizing::new(secret.mlkem_key().decapsulate(&c_m));
    Ok(combine(
        k_e.raw_secret_bytes().as_slice(),
        k_m.as_slice(),
        ciphertext,
        &secret.public_key()?,
    ))
}

/// ECDH with an erased scalar copy: `NonZeroScalar` is `Copy`, so the copy is bound here and zeroized.
fn ecdh(key: &p384::SecretKey, point: &p384::AffinePoint) -> p384::ecdh::SharedSecret {
    let mut scalar = key.to_nonzero_scalar();
    let shared = p384::ecdh::diffie_hellman(&scalar, point);
    scalar.zeroize();
    shared
}

/// One-step key derivation of SP 800-56C with SHA3-256 over both secrets, both ciphertexts and both
/// encapsulation keys (SP 800-227, equation 15). All inputs have fixed lengths.
fn combine(k_e: &[u8], k_m: &[u8], ciphertext: &[u8], key: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hash = Sha3_256::new();
    hash.update(1u32.to_be_bytes());
    hash.update(k_e);
    hash.update(k_m);
    hash.update(ciphertext); // c_E, then c_M
    hash.update(key); // ek_E, then ek_M
    hash.update(DOMAIN_SEP);
    Zeroizing::new(hash.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::super::hex;
    use super::*;

    /// Known answer for format version 1, computed outside the library from the formula in the whitepaper.
    /// If this test fails, the format changed: it needs a new version byte and a new `domain_sep`.
    #[test]
    fn combiner_has_a_known_answer() {
        let secret = combine(&[1; SCALAR_LEN], &[2; 32], &[3; KEM_LEN], &[4; KEM_LEN]);
        assert_eq!(
            secret.as_slice(),
            hex("6552923c48b2a00ce3f249792e6e071c23615acea99ceb90c2156d0253684a45")
        );
    }

    #[test]
    fn both_sides_derive_the_same_secret() {
        let (public, secret) = keypair().unwrap();
        assert_eq!(public.as_bytes().len(), 1668);
        assert_eq!(&public.as_bytes()[..3], &[0x01, 0x01, 0x03]);
        let (ciphertext, sent) = encapsulate(public.kem_key()).unwrap();
        assert_eq!(ciphertext.len(), 1665);
        assert_eq!(*decapsulate(&secret, &ciphertext).unwrap(), *sent);
        // A second encapsulation to the same key gives another ciphertext and another secret.
        let (other, other_sent) = encapsulate(public.kem_key()).unwrap();
        assert_ne!(other, ciphertext);
        assert_ne!(*other_sent, *sent);
    }

    #[test]
    fn tampered_ciphertext_gives_another_secret_without_an_error() {
        let (public, secret) = keypair().unwrap();
        let (mut ciphertext, sent) = encapsulate(public.kem_key()).unwrap();
        ciphertext[KEM_LEN - 1] ^= 1; // ML-KEM part: implicit rejection
        assert_ne!(*decapsulate(&secret, &ciphertext).unwrap(), *sent);
    }

    #[test]
    fn invalid_keys_and_points_are_rejected() {
        let (public, secret) = keypair().unwrap();
        let good = public.as_bytes().to_vec();

        // A point that is not on the curve.
        let mut off_curve = good.clone();
        off_curve[HEADER_LEN + POINT_LEN - 1] ^= 1;
        assert_eq!(
            PublicBundle::from_bytes(&off_curve).unwrap_err(),
            Error::InvalidKey
        );
        // Compressed encoding is not part of the format.
        let mut compressed = good.clone();
        compressed[HEADER_LEN] = 0x02;
        assert_eq!(
            PublicBundle::from_bytes(&compressed).unwrap_err(),
            Error::InvalidKey
        );
        // An ML-KEM coefficient of 0xFFF is not reduced modulo q = 3329 (FIPS 203, section 7.2).
        let mut unreduced = good.clone();
        unreduced[HEADER_LEN + POINT_LEN] = 0xFF;
        unreduced[HEADER_LEN + POINT_LEN + 1] |= 0x0F;
        assert_eq!(
            PublicBundle::from_bytes(&unreduced).unwrap_err(),
            Error::InvalidKey
        );

        // The same checks guard the ephemeral point inside a ciphertext.
        let (mut ciphertext, _) = encapsulate(public.kem_key()).unwrap();
        ciphertext[POINT_LEN - 1] ^= 1;
        assert_eq!(
            decapsulate(&secret, &ciphertext).unwrap_err(),
            Error::InvalidKey
        );
        assert_eq!(
            decapsulate(&secret, &ciphertext[..100]).unwrap_err(),
            Error::Malformed
        );
    }

    #[test]
    fn header_is_checked() {
        let (public, _) = keypair().unwrap();
        let good = public.as_bytes().to_vec();
        assert_eq!(PublicBundle::from_bytes(&good).unwrap(), public);
        let with = |i: usize, v: u8| {
            let mut b = good.clone();
            b[i] = v;
            PublicBundle::from_bytes(&b).unwrap_err()
        };
        assert_eq!(with(0, 2), Error::UnsupportedVersion);
        assert_eq!(with(1, 2), Error::UnsupportedSuite);
        assert_eq!(with(2, 4), Error::Malformed);
        assert_eq!(
            PublicBundle::from_bytes(&good[..good.len() - 1]).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(PublicBundle::from_bytes(&[]).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn secret_export_round_trips() {
        let (public, secret) = keypair().unwrap();
        let exported = secret.export();
        assert_eq!(exported.len(), SecretBundle::LEN);
        let restored = SecretBundle::from_bytes(&exported).unwrap();
        assert_eq!(restored.public_key().unwrap().as_slice(), public.kem_key());
        assert_eq!(format!("{secret:?}"), "SecretBundle(..)");
        let mut zero_scalar = exported.to_vec();
        zero_scalar[HEADER_LEN..HEADER_LEN + SCALAR_LEN].fill(0);
        assert_eq!(
            SecretBundle::from_bytes(&zero_scalar).unwrap_err(),
            Error::InvalidKey
        );
    }

    /// Every other encoding of a point is refused before the curve library reads it.
    #[test]
    fn only_uncompressed_points_are_read() {
        let (public, _) = keypair().unwrap();
        let point = &public.kem_key()[..POINT_LEN];
        let parsed = parse_point(point).unwrap();
        let compressed = parsed.to_sec1_point(true);
        assert_eq!(
            p384::PublicKey::from_sec1_bytes(compressed.as_bytes()),
            Ok(parsed)
        );
        for other in [compressed.as_bytes(), &[0], &[]] {
            assert_eq!(parse_point(other).unwrap_err(), Error::InvalidKey);
        }
    }

    #[test]
    fn bytes_after_a_stored_secret_are_refused() {
        let mut bytes = keypair().unwrap().1.export().to_vec();
        bytes.push(0);
        assert_eq!(
            SecretBundle::from_bytes(&bytes).unwrap_err(),
            Error::Malformed
        );
    }

    /// Each half of the composite KEM draws its own random values. A constant in one of them would not show in
    /// the other tests, because the other half still changes every result.
    #[test]
    fn both_halves_are_fresh_every_time() {
        let differ = |a: &[u8], b: &[u8]| {
            assert_ne!(a[..POINT_LEN], b[..POINT_LEN]);
            assert_ne!(a[POINT_LEN..], b[POINT_LEN..]);
        };
        let ((first, _), (second, _)) = (keypair().unwrap(), keypair().unwrap());
        differ(first.kem_key(), second.kem_key());
        let encapsulated = || encapsulate(first.kem_key()).unwrap().0;
        differ(&encapsulated(), &encapsulated());
        assert_ne!(*random_scalar().unwrap(), *random_scalar().unwrap());
    }
}
