// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Mutually authenticated key exchange per NIST SP 800-227, section 5.2.5, with key confirmation
//! per section 4.4. The same exchange runs between two parties and between a client and the server. The
//! [`Purpose`] in the transcript hash keeps the two apart.

use super::identity::{IdentityKey, Peer, SignedBundle, verify_bundle};
use super::kem::{self, SecretBundle};
use super::{HEADER_LEN, KEM_LEN, PairId, PairKey, hmac_sha256, reveal};
use crate::Error;
use crate::wire::{SUITE, message};
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const AKE_SEP: &[u8] = b"libproximity/v1/AKE/P384-MLKEM1024/SHA3-256";
const PAIR_SEP: &[u8] = b"libproximity/v1/pair";
/// B decapsulates the first ciphertext and sends the first confirmation.
const LABEL_RESPONDER: &[u8] = b"KC_1_D";
/// A encapsulated the first ciphertext and sends the second confirmation.
const LABEL_INITIATOR: &[u8] = b"KC_2_E";
/// `RespMsg` without its HMAC field: the ephemeral value of B.
const RESP_BODY_LEN: usize = HEADER_LEN + 2 * KEM_LEN;

message!(
    /// First message, A to B: ephemeral KEM key and the ciphertext `c_B` for B's static key.
    InitMsg,
    HEADER_LEN + 2 * KEM_LEN,
    Some(SUITE),
    0x04,
    |_| Ok(())
);

message!(
    /// Second message, B to A: ciphertext `c` for the ephemeral key, ciphertext `c_A` for A's static key, B's confirmation.
    RespMsg,
    RESP_BODY_LEN + 32,
    Some(SUITE),
    0x05,
    |_| Ok(())
);

message!(
    /// Third message, A to B: A's confirmation.
    ConfirmMsg,
    HEADER_LEN + 32,
    Some(SUITE),
    0x09,
    |_| Ok(())
);

/// What an exchange is for. The value enters the transcript hash, so a key agreed for one purpose never
/// equals a key agreed for the other, and an exchange between two sides that name different purposes fails
/// at the confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    /// Two parties agree on the pair key `k_AB`.
    Peer = 1,
    /// A client and the server agree on the server key of the equality test.
    Server = 2,
}

impl TryFrom<u8> for Purpose {
    type Error = Error;

    fn try_from(code: u8) -> Result<Purpose, Error> {
        match code {
            1 => Ok(Purpose::Peer),
            2 => Ok(Purpose::Server),
            _ => Err(Error::InvalidConfig),
        }
    }
}

/// State of A between [`start`] and [`finish`]. Contains secret values, erased when dropped.
pub struct InitState {
    purpose: Purpose,
    own: SecretBundle,
    ephemeral: SecretBundle,
    k_b: Zeroizing<[u8; 32]>,
    own_id: IdentityKey,
    peer_id: IdentityKey,
    peer_verified: bool,
    init_msg: InitMsg,
}

/// State of B between [`respond`] and [`confirm`]. Contains secret values, erased when dropped.
pub struct RespState {
    k_ab: Zeroizing<[u8; 32]>,
    expected_confirmation: Zeroizing<[u8; 32]>,
    pair_id: PairId,
    purpose: Purpose,
    peer_verified: bool,
    /// Fingerprint of the identity key whose signature `respond` checked.
    peer: [u8; 48],
}

/// A, step 2: verifies B's signed key, generates the ephemeral key and encapsulates to B's static key.
/// The pair key from [`finish`] is verified if `peer` is.
pub fn start(
    purpose: Purpose,
    own: &SecretBundle,
    own_signed: &SignedBundle,
    own_id: &IdentityKey,
    peer: &Peer,
    peer_signed: &SignedBundle,
    now_unix_s: u64,
) -> Result<(InitState, InitMsg), Error> {
    let peer_id = peer.key();
    let peer_key = verify_bundle(peer_id, peer_signed, now_unix_s)?;
    check_own(own, own_signed, own_id, now_unix_s)?;

    let (ephemeral, ek) = kem::ephemeral()?;
    let (c_b, k_b) = kem::encapsulate(peer_key.kem_key())?;
    let init_msg = InitMsg::build(&[&ek, &c_b]);
    let state = InitState {
        purpose,
        own: own.clone(),
        ephemeral,
        k_b,
        own_id: own_id.clone(),
        peer_id: peer_id.clone(),
        peer_verified: peer.is_verified(),
        init_msg: init_msg.clone(),
    };
    Ok((state, init_msg))
}

/// B, step 3: verifies A's signed key, encapsulates to the ephemeral key and to A's static key,
/// decapsulates `c_B` and sends the first key confirmation. The pair key from [`confirm`] is verified if
/// `peer` is.
// Eight values, each of a type of its own.
#[allow(clippy::too_many_arguments)]
pub fn respond(
    purpose: Purpose,
    own: &SecretBundle,
    own_signed: &SignedBundle,
    own_id: &IdentityKey,
    peer: &Peer,
    peer_signed: &SignedBundle,
    msg: &InitMsg,
    now_unix_s: u64,
) -> Result<(RespState, RespMsg), Error> {
    let peer_id = peer.key();
    let peer_key = verify_bundle(peer_id, peer_signed, now_unix_s)?;
    check_own(own, own_signed, own_id, now_unix_s)?;

    let (ek, c_b) = msg.0[HEADER_LEN..].split_at(KEM_LEN);
    let (c, k) = kem::encapsulate(ek)?;
    let (c_a, k_a) = kem::encapsulate(peer_key.kem_key())?;
    let k_b = kem::decapsulate(own, c_b)?;

    let body = RespMsg::build(&[&c, &c_a, &[0u8; 32]]);
    let body = &body.0[..RESP_BODY_LEN];
    let transcript = transcript(
        purpose,
        peer_id.as_bytes(),
        own_id.as_bytes(),
        msg.as_bytes(),
        body,
    );
    let (kc_key, k_ab) = derive(&k, &k_a, &k_b, &transcript);
    let tag = hmac_sha256(
        &kc_key[..],
        &[
            LABEL_RESPONDER,
            own_id.as_bytes(),
            peer_id.as_bytes(),
            body,
            msg.as_bytes(),
        ],
    );
    let expected_confirmation = hmac_sha256(
        &kc_key[..],
        &[
            LABEL_INITIATOR,
            peer_id.as_bytes(),
            own_id.as_bytes(),
            msg.as_bytes(),
            body,
        ],
    );
    // `kc_key` is erased here. It serves only the confirmation.
    Ok((
        RespState {
            k_ab,
            expected_confirmation,
            pair_id: pair_id(&transcript),
            purpose,
            peer_verified: peer.is_verified(),
            peer: peer_id.fingerprint(),
        },
        RespMsg::build(&[&c, &c_a, &tag[..]]),
    ))
}

/// A, steps 4 to 6: decapsulates both ciphertexts, checks B's confirmation and answers with its own.
/// A wrong ciphertext is not reported by the KEM. It shows here as `ConfirmationFailed`.
///
/// Returns the pair key, the identifier of the pair and the confirmation for B.
pub fn finish(state: InitState, msg: &RespMsg) -> Result<(PairKey, PairId, ConfirmMsg), Error> {
    let (body, received_tag) = msg.0.split_at(RESP_BODY_LEN);
    let (c, c_a) = body[HEADER_LEN..].split_at(KEM_LEN);
    let k = kem::decapsulate(&state.ephemeral, c)?;
    let k_a = kem::decapsulate(&state.own, c_a)?;
    let init = state.init_msg.as_bytes();
    let transcript = transcript(
        state.purpose,
        state.own_id.as_bytes(),
        state.peer_id.as_bytes(),
        init,
        body,
    );
    let (kc_key, k_ab) = derive(&k, &k_a, &state.k_b, &transcript);

    let expected = hmac_sha256(
        &kc_key[..],
        &[
            LABEL_RESPONDER,
            state.peer_id.as_bytes(),
            state.own_id.as_bytes(),
            body,
            init,
        ],
    );
    // Public: B sees whether A goes on with the exchange.
    if !reveal(expected[..].ct_eq(received_tag)) {
        return Err(Error::ConfirmationFailed);
    }
    let tag = hmac_sha256(
        &kc_key[..],
        &[
            LABEL_INITIATOR,
            state.own_id.as_bytes(),
            state.peer_id.as_bytes(),
            init,
            body,
        ],
    );
    // `state` is dropped here: the ephemeral key is erased after the exchange (SP 800-227, RS6).
    Ok((
        PairKey::from_exchange(
            k_ab,
            state.purpose,
            state.peer_verified,
            true,
            state.peer_id.fingerprint(),
        ),
        pair_id(&transcript),
        ConfirmMsg::build(&[&tag[..]]),
    ))
}

/// B, step 6: receives the pair key and the identifier of the pair only if A's confirmation is correct.
pub fn confirm(state: RespState, msg: &ConfirmMsg) -> Result<(PairKey, PairId), Error> {
    // Public: A sees whether B takes up the pair.
    if !reveal(state.expected_confirmation[..].ct_eq(&msg.0[HEADER_LEN..])) {
        return Err(Error::ConfirmationFailed);
    }
    Ok((
        PairKey::from_exchange(
            state.k_ab.clone(),
            state.purpose,
            state.peer_verified,
            false,
            state.peer,
        ),
        state.pair_id,
    ))
}

/// Hash of the exchange: SHA3-256 over a label, the purpose as one byte, the identity keys of A and B, the
/// `InitMsg` and the `RespMsg` without its HMAC field. All inputs have fixed lengths. It enters the key
/// derivation.
///
/// Both messages carry fresh random values of their sender, so neither side alone decides the result.
pub(crate) fn transcript(
    purpose: Purpose,
    a_id: &[u8],
    b_id: &[u8],
    init_msg: &[u8],
    resp_body: &[u8],
) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    for part in [PAIR_SEP, &[purpose as u8], a_id, b_id, init_msg, resp_body] {
        hash.update(part);
    }
    hash.finalize().into()
}

/// Identifier of the pair: the first 16 bytes of the transcript hash.
pub(crate) fn pair_id(transcript: &[u8; 32]) -> PairId {
    let mut id = PairId::default();
    id.copy_from_slice(&transcript[..16]);
    id
}

/// The own signed key must be valid, and the secret must belong to it.
fn check_own(
    own: &SecretBundle,
    own_signed: &SignedBundle,
    own_id: &IdentityKey,
    now_unix_s: u64,
) -> Result<(), Error> {
    let own_key = verify_bundle(own_id, own_signed, now_unix_s)?;
    // Public: both are public keys, although the first one is computed from the secret here.
    if !reveal(own.public_key()?.ct_eq(own_key.kem_key())) {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

/// `KC_Key || k_AB = KDF(Z = K || K_A || K_B, FixedInfo = ake_sep || transcript, L = 512)`:
/// one-step key derivation of SP 800-56C with SHA3-256, two blocks.
fn derive(
    k: &[u8; 32],
    k_a: &[u8; 32],
    k_b: &[u8; 32],
    transcript: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let block = |counter: u32| {
        let mut hash = Sha3_256::new();
        hash.update(counter.to_be_bytes());
        hash.update(k);
        hash.update(k_a);
        hash.update(k_b);
        hash.update(AKE_SEP);
        hash.update(transcript);
        Zeroizing::new(<[u8; 32]>::from(hash.finalize()))
    };
    (block(1), block(2))
}

#[cfg(test)]
mod tests {
    use super::super::hex;
    use super::super::identity::{self, IdentitySecret};
    use super::*;

    struct Party {
        id: IdentityKey,
        /// `id` as the other side sees it, unverified.
        peer: Peer,
        id_secret: IdentitySecret,
        secret: SecretBundle,
        signed: SignedBundle,
    }

    fn party() -> Party {
        let (id, id_secret) = identity::generate().unwrap();
        let (bundle, secret) = kem::keypair().unwrap();
        let signed = identity::sign_bundle(&id_secret, &bundle, 1_000, 2_000).unwrap();
        Party {
            peer: Peer::unverified(id.clone()),
            id,
            id_secret,
            secret,
            signed,
        }
    }

    const NOW: u64 = 1_500;

    fn exchange(a: &Party, b: &Party) -> (InitState, InitMsg, RespState, RespMsg) {
        let (init_state, init) = start(
            Purpose::Peer,
            &a.secret,
            &a.signed,
            &a.id,
            &b.peer,
            &b.signed,
            NOW,
        )
        .unwrap();
        let (resp_state, resp) = respond(
            Purpose::Peer,
            &b.secret,
            &b.signed,
            &b.id,
            &a.peer,
            &a.signed,
            &init,
            NOW,
        )
        .unwrap();
        (init_state, init, resp_state, resp)
    }

    #[test]
    fn both_sides_agree_on_the_pair_key() {
        let (a, b) = (party(), party());
        let (init_state, init, resp_state, resp) = exchange(&a, &b);
        assert_eq!((init.as_bytes().len(), resp.as_bytes().len()), (3333, 3365));
        assert_eq!((init.as_bytes()[2], resp.as_bytes()[2]), (0x04, 0x05));

        let (key_a, pair_a, confirmation) = finish(init_state, &resp).unwrap();
        assert_eq!(confirmation.as_bytes().len(), 35);
        assert_eq!(confirmation.as_bytes()[2], 0x09);
        let (key_b, pair_b) = confirm(resp_state, &confirmation).unwrap();
        // Same key and purpose; only the role differs.
        assert_eq!(key_a.export()[..4], key_b.export()[..4]);
        assert_eq!(key_a.export()[5..], key_b.export()[5..]);
        assert!(key_a.initiator() && !key_b.initiator());
        assert_eq!(pair_a, pair_b);

        // A second exchange between the same parties gives another key and another pair.
        let (init_state, _, _, resp) = exchange(&a, &b);
        let (key, pair, _) = finish(init_state, &resp).unwrap();
        assert_ne!(*key.export(), *key_a.export());
        assert_ne!(pair, pair_a);
        assert!(!key_a.peer_verified() && !key_b.peer_verified());
        assert_eq!(
            (key_a.purpose(), key_b.purpose()),
            (Purpose::Peer, Purpose::Peer)
        );
    }

    /// The key exchange under valgrind with the secrets of both sides, see `pairing/constant_time.rs`.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    #[ignore = "needs valgrind, see pairing/constant_time.rs"]
    fn constant_time_key_exchange() {
        use super::super::constant_time::{assert_constant_time, is_secret, make_secret, publish};
        let secret = |s: &SecretBundle| {
            let mut stored = s.export();
            make_secret(&mut stored[HEADER_LEN..]);
            assert_constant_time("SecretBundle::from_bytes", || {
                SecretBundle::from_bytes(&stored)
            })
            .unwrap()
        };
        // The messages are public: they go over the network.
        let sent = |message: &[u8]| {
            let mut bytes = message.to_vec();
            publish(&mut bytes);
            bytes
        };
        let (mut a, mut b) = (party(), party());
        (a.secret, b.secret) = (secret(&a.secret), secret(&b.secret));

        let (mut init_state, _, resp_state, resp) =
            assert_constant_time("start and respond", || exchange(&a, &b));
        // The values `start` drew itself.
        init_state.ephemeral = secret(&init_state.ephemeral);
        make_secret(&mut init_state.k_b[..]);

        let resp = RespMsg::from_bytes(&sent(resp.as_bytes())).unwrap();
        let (key, _, confirmation) =
            assert_constant_time("finish", || finish(init_state, &resp)).unwrap();
        assert!(is_secret(key.bytes()));
        let confirmation = ConfirmMsg::from_bytes(&sent(confirmation.as_bytes())).unwrap();
        let (key, _) =
            assert_constant_time("confirm", || confirm(resp_state, &confirmation)).unwrap();
        assert!(is_secret(key.bytes()));
    }

    /// The key of an exchange with the server carries the purpose `Server` on both sides.
    #[test]
    fn the_key_carries_the_purpose_of_the_exchange() {
        let (a, b) = (party(), party());
        let (init_state, init) = start(
            Purpose::Server,
            &a.secret,
            &a.signed,
            &a.id,
            &b.peer,
            &b.signed,
            NOW,
        )
        .unwrap();
        let (resp_state, resp) = respond(
            Purpose::Server,
            &b.secret,
            &b.signed,
            &b.id,
            &a.peer,
            &a.signed,
            &init,
            NOW,
        )
        .unwrap();
        let (key_a, _, confirmation) = finish(init_state, &resp).unwrap();
        let (key_b, _) = confirm(resp_state, &confirmation).unwrap();
        assert_eq!(
            (key_a.purpose(), key_b.purpose()),
            (Purpose::Server, Purpose::Server)
        );
    }

    /// Each side carries its own check of the other into its pair key. The status is local and stays out
    /// of the transcript, so both sides still agree on the key.
    #[test]
    fn pair_key_carries_the_verification_of_the_peer() {
        let (a, b) = (party(), party());
        let b_scanned = Peer::verified_by_qr(b.id.clone(), &b.id.fingerprint()).unwrap();
        let (init_state, init) = start(
            Purpose::Peer,
            &a.secret,
            &a.signed,
            &a.id,
            &b_scanned,
            &b.signed,
            NOW,
        )
        .unwrap();
        let (resp_state, resp) = respond(
            Purpose::Peer,
            &b.secret,
            &b.signed,
            &b.id,
            &a.peer,
            &a.signed,
            &init,
            NOW,
        )
        .unwrap();
        let (key_a, pair_a, confirmation) = finish(init_state, &resp).unwrap();
        let (key_b, pair_b) = confirm(resp_state, &confirmation).unwrap();
        assert!(key_a.peer_verified());
        assert!(!key_b.peer_verified());
        // The side that started is the initiator, the other the responder.
        assert!(key_a.initiator() && !key_b.initiator());
        assert_eq!(
            (&key_a.export()[5..], pair_a),
            (&key_b.export()[5..], pair_b)
        );

        // B verifies A by typed digits, A does not verify B.
        let a_typed = Peer::verified_by_digits(a.id.clone(), &identity::own_digits(&a.id)).unwrap();
        let (init_state, init) = start(
            Purpose::Peer,
            &a.secret,
            &a.signed,
            &a.id,
            &b.peer,
            &b.signed,
            NOW,
        )
        .unwrap();
        let (resp_state, resp) = respond(
            Purpose::Peer,
            &b.secret,
            &b.signed,
            &b.id,
            &a_typed,
            &a.signed,
            &init,
            NOW,
        )
        .unwrap();
        let (key_a, _, confirmation) = finish(init_state, &resp).unwrap();
        let (key_b, _) = confirm(resp_state, &confirmation).unwrap();
        assert!(!key_a.peer_verified());
        assert!(key_b.peer_verified());
    }

    /// Two pairs of one device with the same `pair_id` would use the same r in the equality test. The
    /// identifier therefore comes from the exchange, and each side adds fresh random values to it.
    #[test]
    fn no_side_can_choose_the_pair_id() {
        let (a, b) = (party(), party());
        // B answers the same first message twice: its ciphertexts differ, and so does the pair.
        let (_, init, first, _) = exchange(&a, &b);
        let (second, _) = respond(
            Purpose::Peer,
            &b.secret,
            &b.signed,
            &b.id,
            &a.peer,
            &a.signed,
            &init,
            NOW,
        )
        .unwrap();
        assert_ne!(first.pair_id, second.pair_id);

        // It covers both identity keys with their roles and both messages.
        let (init, resp) = ([1u8; InitMsg::LEN], [2u8; RESP_BODY_LEN]);
        let of = |a_id: &IdentityKey, b_id: &IdentityKey, init: &[u8], resp: &[u8]| {
            pair_id(&transcript(
                Purpose::Peer,
                a_id.as_bytes(),
                b_id.as_bytes(),
                init,
                resp,
            ))
        };
        let id = of(&a.id, &b.id, &init, &resp);
        assert_eq!(id, of(&a.id, &b.id, &init, &resp));
        assert_ne!(id, of(&b.id, &a.id, &init, &resp));
        assert_ne!(id, of(&a.id, &a.id, &init, &resp));
        assert_ne!(id, of(&a.id, &b.id, &[3u8; InitMsg::LEN], &resp));
        assert_ne!(id, of(&a.id, &b.id, &init, &[3u8; RESP_BODY_LEN]));

        // The hash of format version 1, spelled out as in the whitepaper.
        let parts: [&[u8]; 6] = [
            b"libproximity/v1/pair",
            &[1],
            a.id.as_bytes(),
            b.id.as_bytes(),
            &init,
            &resp,
        ];
        assert_eq!(
            transcript(
                Purpose::Peer,
                a.id.as_bytes(),
                b.id.as_bytes(),
                &init,
                &resp
            ),
            <[u8; 32]>::from(Sha3_256::digest(parts.concat()))
        );
    }

    /// The exchange with the server uses the same messages as the one between two parties. Without the
    /// purpose in the hash, a message of one exchange could be used in the other.
    #[test]
    fn an_exchange_for_another_purpose_fails() {
        let (a, b) = (party(), party());
        let (init_state, init) = start(
            Purpose::Peer,
            &a.secret,
            &a.signed,
            &a.id,
            &b.peer,
            &b.signed,
            NOW,
        )
        .unwrap();
        let (_, resp) = respond(
            Purpose::Server,
            &b.secret,
            &b.signed,
            &b.id,
            &a.peer,
            &a.signed,
            &init,
            NOW,
        )
        .unwrap();
        assert_eq!(
            finish(init_state, &resp).unwrap_err(),
            Error::ConfirmationFailed
        );
        assert_eq!(Purpose::try_from(2), Ok(Purpose::Server));
        assert_eq!(Purpose::try_from(0), Err(Error::InvalidConfig));
        assert_eq!(Purpose::try_from(3), Err(Error::InvalidConfig));
    }

    /// Known answer for format version 1, computed outside the library from the formula in the whitepaper.
    /// If this test fails, the format changed: it needs a new version byte and new labels.
    #[test]
    fn key_derivation_has_a_known_answer() {
        let (kc_key, k_ab) = derive(&[1; 32], &[2; 32], &[3; 32], &[4; 32]);
        assert_eq!(
            kc_key.as_slice(),
            hex("c437a3768d6cfaf6e00313c39176032b0020f7e1bd696e37ce0a8f5dda564a34")
        );
        assert_eq!(
            k_ab.as_slice(),
            hex("205e912bff553c86c31e9bcfccf98caf1eb573a2ea4a717ce4d3f5e69239d3a8")
        );
    }

    /// The pair key covers the whole transcript hash, beyond the 16 bytes that form the `pair_id`.
    #[test]
    fn pair_key_depends_on_the_whole_transcript() {
        let (k, first, mut second) = ([1u8; 32], [2u8; 32], [2u8; 32]);
        second[31] = 3;
        assert_eq!(pair_id(&first), pair_id(&second));
        assert_ne!(derive(&k, &k, &k, &first), derive(&k, &k, &k, &second));
    }

    #[test]
    fn tampered_messages_fail_the_confirmation() {
        let (a, b) = (party(), party());
        // Every part of B's answer: ciphertext c (ML-KEM part), ciphertext c_A (ML-KEM part), the tag.
        for flip in [
            HEADER_LEN + KEM_LEN - 1,
            HEADER_LEN + 2 * KEM_LEN - 1,
            RespMsg::LEN - 1,
        ] {
            let (init_state, _, _, resp) = exchange(&a, &b);
            let mut bytes = resp.as_bytes().to_vec();
            bytes[flip] ^= 1;
            assert_eq!(
                finish(init_state, &RespMsg::from_bytes(&bytes).unwrap()).unwrap_err(),
                Error::ConfirmationFailed,
                "byte {flip}"
            );
        }
        // A's confirmation.
        let (init_state, _, resp_state, resp) = exchange(&a, &b);
        let (_, _, confirmation) = finish(init_state, &resp).unwrap();
        let mut bytes = confirmation.as_bytes().to_vec();
        bytes[10] ^= 1;
        assert_eq!(
            confirm(resp_state, &ConfirmMsg::from_bytes(&bytes).unwrap()).unwrap_err(),
            Error::ConfirmationFailed
        );
    }

    /// B proves possession of its static key by decapsulating `c_B`. Changing it must break the exchange.
    #[test]
    fn tampered_init_message_is_detected() {
        let (a, b) = (party(), party());
        let (init_state, init) = start(
            Purpose::Peer,
            &a.secret,
            &a.signed,
            &a.id,
            &b.peer,
            &b.signed,
            NOW,
        )
        .unwrap();
        let mut bytes = init.as_bytes().to_vec();
        bytes[InitMsg::LEN - 1] ^= 1; // ML-KEM part of c_B
        let tampered = InitMsg::from_bytes(&bytes).unwrap();
        let (_, resp) = respond(
            Purpose::Peer,
            &b.secret,
            &b.signed,
            &b.id,
            &a.peer,
            &a.signed,
            &tampered,
            NOW,
        )
        .unwrap();
        assert_eq!(
            finish(init_state, &resp).unwrap_err(),
            Error::ConfirmationFailed
        );

        // An invalid curve point in the ephemeral key is rejected outright.
        let mut bytes = init.as_bytes().to_vec();
        bytes[HEADER_LEN + 96] ^= 1;
        let invalid = InitMsg::from_bytes(&bytes).unwrap();
        assert_eq!(
            respond(
                Purpose::Peer,
                &b.secret,
                &b.signed,
                &b.id,
                &a.peer,
                &a.signed,
                &invalid,
                NOW
            )
            .err(),
            Some(Error::InvalidKey)
        );
    }

    #[test]
    fn different_identities_do_not_agree() {
        let (a, b, mallory) = (party(), party(), party());
        // B believes it talks to Mallory, A believes it talks to B. The keys of both differ.
        let (init_state, init) = start(
            Purpose::Peer,
            &a.secret,
            &a.signed,
            &a.id,
            &b.peer,
            &b.signed,
            NOW,
        )
        .unwrap();
        let (_, resp) = respond(
            Purpose::Peer,
            &b.secret,
            &b.signed,
            &b.id,
            &mallory.peer,
            &mallory.signed,
            &init,
            NOW,
        )
        .unwrap();
        assert_eq!(
            finish(init_state, &resp).unwrap_err(),
            Error::ConfirmationFailed
        );

        // Mallory signs B's KEM key with her own identity key. A, who expects B's identity, rejects it.
        let stolen = identity::sign_bundle(
            &mallory.id_secret,
            &identity::verify_bundle(&b.id, &b.signed, NOW).unwrap(),
            1_000,
            2_000,
        )
        .unwrap();
        assert_eq!(
            start(
                Purpose::Peer,
                &a.secret,
                &a.signed,
                &a.id,
                &b.peer,
                &stolen,
                NOW
            )
            .err(),
            Some(Error::SignatureInvalid)
        );
    }

    #[test]
    fn expired_or_foreign_keys_are_rejected() {
        let (a, b) = (party(), party());
        assert_eq!(
            start(
                Purpose::Peer,
                &a.secret,
                &a.signed,
                &a.id,
                &b.peer,
                &b.signed,
                2_001
            )
            .err(),
            Some(Error::Expired)
        );
        // The own secret must belong to the own signed key.
        assert_eq!(
            start(
                Purpose::Peer,
                &b.secret,
                &a.signed,
                &a.id,
                &b.peer,
                &b.signed,
                NOW
            )
            .err(),
            Some(Error::InvalidKey)
        );
    }

    /// Both sides check both signed keys: the own one, so no side answers under a key that expired or is not its
    /// own, and the one of the peer, so no key of a third party takes its place.
    #[test]
    fn both_sides_check_both_signed_keys() {
        let (a, b, mallory) = (party(), party(), party());
        let (_, init, _, _) = exchange(&a, &b);
        let resign = |signer: &Party, key: &Party, from, until| {
            let bundle = identity::verify_bundle(&key.id, &key.signed, NOW).unwrap();
            identity::sign_bundle(&signer.id_secret, &bundle, from, until).unwrap()
        };
        let run = |own: &SecretBundle, own_signed: &SignedBundle, peer_signed: &SignedBundle| {
            let started = start(
                Purpose::Peer,
                own,
                own_signed,
                &b.id,
                &a.peer,
                peer_signed,
                NOW,
            )
            .map(drop);
            let responded = respond(
                Purpose::Peer,
                own,
                own_signed,
                &b.id,
                &a.peer,
                peer_signed,
                &init,
                NOW,
            )
            .map(drop);
            assert_eq!(started, responded);
            started
        };
        assert_eq!(run(&b.secret, &b.signed, &a.signed), Ok(()));
        for (own, own_signed, expected) in [
            (&a.secret, &b.signed, Error::InvalidKey),
            (&b.secret, &a.signed, Error::SignatureInvalid),
            (&b.secret, &resign(&b, &b, 1_000, NOW - 1), Error::Expired),
            (&b.secret, &resign(&b, &b, NOW + 1, 2_000), Error::Expired),
        ] {
            assert_eq!(run(own, own_signed, &a.signed), Err(expected));
        }
        for (peer_signed, expected) in [
            (
                resign(&mallory, &mallory, 1_000, 2_000),
                Error::SignatureInvalid,
            ),
            (resign(&mallory, &a, 1_000, 2_000), Error::SignatureInvalid),
            (resign(&a, &a, 1_000, NOW - 1), Error::Expired),
            (resign(&a, &a, NOW + 1, 2_000), Error::Expired),
        ] {
            assert_eq!(run(&b.secret, &b.signed, &peer_signed), Err(expected));
        }
    }

    /// The server names an account by the key its exchange authenticated, so the key of an exchange of purpose
    /// `Server` must carry the fingerprint of the other side, not the own one.
    #[test]
    fn a_server_key_names_the_other_side() {
        let (a, b) = (party(), party());
        let (state_a, init) = start(
            Purpose::Server,
            &a.secret,
            &a.signed,
            &a.id,
            &b.peer,
            &b.signed,
            NOW,
        )
        .unwrap();
        let (state_b, resp) = respond(
            Purpose::Server,
            &b.secret,
            &b.signed,
            &b.id,
            &a.peer,
            &a.signed,
            &init,
            NOW,
        )
        .unwrap();
        let (key_a, _, confirmation) = finish(state_a, &resp).unwrap();
        let (key_b, _) = confirm(state_b, &confirmation).unwrap();
        assert_eq!(key_a.peer(), Some(&b.id.fingerprint()));
        assert_eq!(key_b.peer(), Some(&a.id.fingerprint()));
    }
}
