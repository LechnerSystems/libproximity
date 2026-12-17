// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Binding a pair to its two identities on the server (RFC 0001, 2.7, and the existing-channel claim).
//!
//! After a key exchange of purpose `Peer` each client sends a [`PairRegistration`]: both identity keys in role
//! order, the two messages of the exchange and a tag of its day key. The server computes the `pair_id` and the
//! roles itself, so no client states them. A pair whose key came over an existing channel has no transcript
//! the server can check; each client then sends a [`PairClaim`] of the `pair_id`. Either way the pair binds
//! once both named identities sent the same content.

use super::super::ake::{self, InitMsg, Purpose, RespMsg};
use super::super::identity::IdentityKey;
use super::super::{HEADER_LEN, PairId, PairKey};
use super::server_key::tag;
use super::{FORMAT_VERSION, ServerKey, TAG_LEN};
use crate::Error;
use crate::wire::{Reader, SUITE};
use subtle::ConstantTimeEq;

const TYPE_REGISTRATION: u8 = 0x15;
const TYPE_CLAIM: u8 = 0x17;
/// `RespMsg` without its HMAC field.
const RESP_BODY_LEN: usize = RespMsg::LEN - 32;
/// Day u32 and tag at the end of both messages.
const TRAILER_LEN: usize = 4 + TAG_LEN;

/// Fixed-length message in format version 3 with a suite byte.
macro_rules! signed_request {
    ($(#[$doc:meta])* $name:ident, $len:expr, $msg_type:expr) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name(Box<[u8; $len]>);

        impl $name {
            /// Length of the encoded message in bytes.
            pub const LEN: usize = $len;

            /// Reads and checks an encoded message. The tag is checked by the server, which has the key.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                Reader::header_of_version(bytes, FORMAT_VERSION, Some(SUITE), $msg_type)?;
                let array: [u8; $len] = bytes.try_into().map_err(|_| Error::Malformed)?;
                let message = Self(Box::new(array));
                message.validate()?;
                Ok(message)
            }

            /// The encoded message.
            pub fn as_bytes(&self) -> &[u8] {
                &self.0[..]
            }

            fn build(key: &ServerKey, fields: &[&[u8]]) -> Self {
                let mut out = Box::new([0u8; $len]);
                let mut at = 0;
                let day = key.day().to_be_bytes();
                let header: &[u8] = &[FORMAT_VERSION, SUITE, $msg_type];
                for field in [header].iter().chain(fields).chain([&day[..]].iter()) {
                    out[at..at + field.len()].copy_from_slice(field);
                    at += field.len();
                }
                let t = tag(key.current(), &out[..at]);
                out[at..].copy_from_slice(&t[..]);
                Self(out)
            }

            /// UTC day of the key that tagged the message.
            pub fn day(&self) -> u32 {
                let at = $len - TRAILER_LEN;
                u32::from_be_bytes(self.0[at..at + 4].try_into().unwrap_or_default())
            }

            fn initiator(&self) -> &[u8] {
                &self.0[HEADER_LEN..HEADER_LEN + IdentityKey::LEN]
            }

            fn responder(&self) -> &[u8] {
                &self.0[HEADER_LEN + IdentityKey::LEN..HEADER_LEN + 2 * IdentityKey::LEN]
            }

            /// Everything both identities must send identically: the bytes between header and day.
            fn content(&self) -> &[u8] {
                &self.0[HEADER_LEN..$len - TRAILER_LEN]
            }

            fn check_tag(&self, key: &ServerKey, at_unix_s: u64) -> Result<(), Error> {
                let day_key = key.day_key(self.day(), at_unix_s)?;
                let (body, received) = self.0.split_at($len - TAG_LEN);
                if !bool::from(tag(&day_key, body)[..].ct_eq(received)) {
                    return Err(Error::AuthFailed);
                }
                Ok(())
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!(stringify!($name), "({} bytes)"), $len)
            }
        }
    };
}

signed_request!(
    /// A client to the server after a key exchange of purpose `Peer`: version `0x03`, suite, type `0x15`, the
    /// identity keys of initiator and responder, the `InitMsg`, the `RespMsg` without its HMAC field, the UTC
    /// day of the sender's server key and a tag of that key. 12,089 bytes.
    PairRegistration,
    HEADER_LEN + 2 * IdentityKey::LEN + InitMsg::LEN + RESP_BODY_LEN + TRAILER_LEN,
    TYPE_REGISTRATION
);

signed_request!(
    /// A client to the server for a pair key from an existing channel: version `0x03`, suite, type `0x17`, the
    /// identity keys of initiator and responder, the `pair_id`, the UTC day of the sender's server key and a
    /// tag of that key. 5,439 bytes.
    PairClaim,
    HEADER_LEN + 2 * IdentityKey::LEN + 16 + TRAILER_LEN,
    TYPE_CLAIM
);

impl PairRegistration {
    fn validate(&self) -> Result<(), Error> {
        let init_at = HEADER_LEN + 2 * IdentityKey::LEN;
        let resp_at = init_at + InitMsg::LEN;
        IdentityKey::from_bytes(self.initiator())?;
        IdentityKey::from_bytes(self.responder())?;
        InitMsg::from_bytes(&self.0[init_at..resp_at])?;
        // The body has no HMAC field, so it is checked against the header of a `RespMsg`.
        let mut resp = self.0[resp_at..resp_at + RESP_BODY_LEN].to_vec();
        resp.extend([0; 32]);
        RespMsg::from_bytes(&resp).map(drop)
    }

    /// Identifier of the pair, computed from the transcript as the clients compute it. The server looks up an
    /// earlier registration with it.
    pub fn pair_id(&self) -> PairId {
        let init_at = HEADER_LEN + 2 * IdentityKey::LEN;
        let resp_at = init_at + InitMsg::LEN;
        // The identity keys were checked when the registration was read or built.
        let id = |bytes: &[u8]| IdentityKey::from_bytes(bytes).ok();
        match (id(self.initiator()), id(self.responder())) {
            (Some(a), Some(b)) => ake::pair_id(&ake::transcript(
                Purpose::Peer,
                &a,
                &b,
                &self.0[init_at..resp_at],
                &self.0[resp_at..resp_at + RESP_BODY_LEN],
            )),
            _ => PairId::default(),
        }
    }
}

impl PairClaim {
    fn validate(&self) -> Result<(), Error> {
        IdentityKey::from_bytes(self.initiator())?;
        IdentityKey::from_bytes(self.responder()).map(drop)
    }

    /// Identifier of the pair the claim names.
    pub fn pair_id(&self) -> PairId {
        let at = HEADER_LEN + 2 * IdentityKey::LEN;
        self.0[at..at + 16].try_into().unwrap_or_default()
    }
}

/// Client: the registration after a key exchange of purpose `Peer`, with both identity keys in role order.
/// `initiator` sent `init`, `responder` sent `resp`. `key` is this client's server key of today.
pub fn registration(
    key: &ServerKey,
    initiator: &IdentityKey,
    responder: &IdentityKey,
    init: &InitMsg,
    resp: &RespMsg,
) -> PairRegistration {
    PairRegistration::build(
        key,
        &[
            initiator.as_bytes(),
            responder.as_bytes(),
            init.as_bytes(),
            &resp.as_bytes()[..RESP_BODY_LEN],
        ],
    )
}

/// Client: the claim of a pair whose key came over an existing channel. `own` is this client's identity
/// key, `peer` the other side's and `k_ab` the pair key, whose role ([`PairKey::initiator`]) puts the two in
/// order. `key` is this client's server key of today.
///
/// The server binds only two equal claims. If both sides took the same role, their claims name different
/// initiators and the pair is never bound.
pub fn claim(
    key: &ServerKey,
    own: &IdentityKey,
    peer: &IdentityKey,
    k_ab: &PairKey,
    pair_id: &PairId,
) -> PairClaim {
    let (initiator, responder) = if k_ab.initiator() {
        (own, peer)
    } else {
        (peer, own)
    };
    PairClaim::build(key, &[initiator.as_bytes(), responder.as_bytes(), pair_id])
}

/// A pair bound to two identities, given by the SHA-384 fingerprints of their identity keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairBinding {
    /// Identifier of the pair.
    pub pair_id: PairId,
    /// Fingerprint of the side that started the key exchange.
    pub initiator: [u8; 48],
    /// Fingerprint of the other side.
    pub responder: [u8; 48],
}

impl PairBinding {
    /// Fingerprint of the identity that sends the `ResponderBatch` of `direction`: in direction `0x00` the
    /// initiator of the key exchange responds. `None` for another direction.
    pub fn responder_of(&self, direction: u8) -> Option<[u8; 48]> {
        [self.initiator, self.responder]
            .get(usize::from(direction))
            .copied()
    }

    /// Fingerprint of the identity that sends the `InitiatorBatch` of `direction` and receives the answer.
    pub fn initiator_of(&self, direction: u8) -> Option<[u8; 48]> {
        [self.responder, self.initiator]
            .get(usize::from(direction))
            .copied()
    }
}

/// The checks of both message types: sender named in the message, and the binding. The senders are the
/// fingerprints their server keys keep from the exchange of purpose `Server`.
fn bind(
    pair_id: PairId,
    this: (&[u8], &[u8], &[u8]),
    sender: &[u8; 48],
    earlier: Option<(&[u8], &[u8; 48])>,
    already_bound: bool,
) -> Result<Option<PairBinding>, Error> {
    let (content, initiator, responder) = this;
    let fingerprint = |bytes: &[u8]| IdentityKey::from_bytes(bytes).map(|k| k.fingerprint());
    let (initiator, responder) = (fingerprint(initiator)?, fingerprint(responder)?);
    let named = |f: &[u8; 48]| *f == initiator || *f == responder;
    if initiator == responder || !named(sender) {
        return Err(Error::AuthFailed);
    }
    if already_bound {
        return Err(Error::AuthFailed);
    }
    let Some((earlier_content, earlier_sender)) = earlier else {
        return Ok(None);
    };
    if earlier_content != content {
        return Err(Error::Malformed);
    }
    // The stored message must also come from one of the two named identities.
    if !named(earlier_sender) {
        return Err(Error::AuthFailed);
    }
    // The same identity twice binds nothing. The earlier message stays the one to keep.
    if earlier_sender == sender {
        return Ok(None);
    }
    Ok(Some(PairBinding {
        pair_id,
        initiator,
        responder,
    }))
}

/// Server: handles a registration that arrived from the account whose server key is `key`, advanced to
/// `at_unix_s`. The sender is [`ServerKey::peer`], the identity key the account ran its exchange of purpose
/// `Server` with, not a value the account names itself.
///
/// Checks the tag and that the sender is one of the two identities the registration names. Without `earlier`
/// it returns `None`: store the registration and the sender's fingerprint under
/// [`PairRegistration::pair_id`]. With the stored registration of the same `pair_id` and that fingerprint, it
/// returns the binding once the two senders differ and both sent the same identities and messages.
/// `already_bound` tells whether this `pair_id` is bound; a bound `pair_id` is never bound again.
///
/// Fails with `Expired` if the day of the tag is not valid, with `AuthFailed` for a wrong tag, a sender that
/// the registration does not name, the same identity in both roles, or a `pair_id` that is already bound, and
/// with `Malformed` if the earlier registration has other content.
pub fn server_register(
    key: &ServerKey,
    reg: &PairRegistration,
    at_unix_s: u64,
    earlier: Option<(&PairRegistration, &[u8; 48])>,
    already_bound: bool,
) -> Result<Option<PairBinding>, Error> {
    reg.check_tag(key, at_unix_s)?;
    bind(
        reg.pair_id(),
        (reg.content(), reg.initiator(), reg.responder()),
        &key.peer(),
        earlier.map(|(r, s)| (r.content(), s)),
        already_bound,
    )
}

/// Server: [`server_register`] for a claim of a pair key from an existing channel. The pair binds once both
/// identities the claim names sent the same claim.
pub fn server_claim(
    key: &ServerKey,
    claim: &PairClaim,
    at_unix_s: u64,
    earlier: Option<(&PairClaim, &[u8; 48])>,
    already_bound: bool,
) -> Result<Option<PairBinding>, Error> {
    claim.check_tag(key, at_unix_s)?;
    bind(
        claim.pair_id(),
        (claim.content(), claim.initiator(), claim.responder()),
        &key.peer(),
        earlier.map(|(c, s)| (c.content(), s)),
        already_bound,
    )
}
