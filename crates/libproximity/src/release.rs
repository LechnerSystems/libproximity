// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Release signature: ECDSA P-384 and ML-DSA-87 over the SHA-384 checksums of all package files.

use crate::Error;
use crate::pairing::identity::{self, IdentityKey, IdentitySecret};
use crate::pairing::{ECDSA_SIG_LEN, HEADER_LEN, MLDSA_SIG_LEN};
use crate::wire::{SUITE, message};

/// Context of the ML-DSA signature and prefix of the ECDSA message. It differs from the context of
/// signed KEM keys, so a release key and an identity key never sign the same input.
const RELEASE_CONTEXT: &[u8] = b"libproximity/v1/release";

message!(
    /// The signature file of a release.
    ReleaseSignature,
    HEADER_LEN + ECDSA_SIG_LEN + MLDSA_SIG_LEN,
    Some(SUITE),
    0x0A,
    |_| Ok(())
);

/// Verifies the signature file of a release. `checksums` is the checksum file as published.
/// Both signatures must be valid.
pub fn verify(
    checksums: &[u8],
    signature: &ReleaseSignature,
    key: &IdentityKey,
) -> Result<(), Error> {
    let (ecdsa, mldsa) = signature.0[HEADER_LEN..].split_at(ECDSA_SIG_LEN);
    identity::verify(key, RELEASE_CONTEXT, checksums, ecdsa, mldsa)
}

/// Signs the checksum file of a release with the release key.
pub fn sign(checksums: &[u8], key: &IdentitySecret) -> Result<ReleaseSignature, Error> {
    let (ecdsa, mldsa) = identity::sign(key, RELEASE_CONTEXT, checksums)?;
    Ok(ReleaseSignature::build(&[&ecdsa, &mldsa[..]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_signature_covers_the_checksums() {
        let (key, secret) = identity::generate().unwrap();
        let checksums = b"0a1b...  libproximity-0.1.0.crate\n";
        let signature = sign(checksums, &secret).unwrap();
        assert_eq!(signature.as_bytes().len(), 4726);
        assert_eq!(&signature.as_bytes()[..3], &[0x01, 0x01, 0x0A]);
        assert_eq!(
            verify(
                checksums,
                &ReleaseSignature::from_bytes(signature.as_bytes()).unwrap(),
                &key
            ),
            Ok(())
        );
        assert_eq!(
            verify(b"other", &signature, &key),
            Err(Error::SignatureInvalid)
        );
        let (other_key, _) = identity::generate().unwrap();
        assert_eq!(
            verify(checksums, &signature, &other_key),
            Err(Error::SignatureInvalid)
        );
    }
}
