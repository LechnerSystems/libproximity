// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Daily ratchet of the key a client shares with the server (RFC 0001, 2.7).

use super::super::ake::Purpose;
use super::super::{PairKey, hmac_sha256};
use crate::Error;
use crate::wire::Reader;
use zeroize::Zeroizing;

/// Format version of an exported [`ServerKey`]: 3 since it carries the fingerprint of its peer, 4 since its
/// keys come from the labels `libproximity/v5/…`.
const SERVER_KEY_VERSION: u8 = 0x04;
const TYPE_SERVER_KEY: u8 = 0x16;
const START_LABEL: &[u8] = b"libproximity/v5/server-start";
const STEP_LABEL: &[u8] = b"libproximity/v5/server-step";
const R_LABEL: &[u8] = b"libproximity/v5/pet-r";
const AUTH_LABEL: &[u8] = b"libproximity/v5/pet-auth";
/// Largest step of the ratchet in one call. The chains and with them this key are renewed every 30 days.
pub const MAX_DAY_STEPS: u32 = 400;
/// Longest time after midnight UTC for which the server keeps the key of the previous day.
pub const MAX_GRACE_S: u32 = 3600;
const DAY_S: u64 = 86_400;
/// Time before midnight UTC from which the server takes a message tagged with the key of the next day. A
/// device whose clock runs up to this far ahead has moved its key already; without it, its batches of the
/// last minutes of a day fail with `Expired`.
const EARLY_S: u64 = 300;

/// The key of one UTC day that a client shares with the server, derived from `k_C` of the exchange of
/// purpose `Server`. Advancing erases the key of the old day. Erased when dropped.
///
/// The server keeps the key of the previous day for a grace period after midnight, so a batch made just
/// before midnight can still be answered.
pub struct ServerKey {
    day: u32,
    /// Fingerprint of the identity key the exchange of purpose `Server` authenticated on the other side.
    peer: [u8; 48],
    key: Zeroizing<[u8; 32]>,
    /// Key of the day before `day` and the server time from which it is no longer used.
    previous: Option<(Zeroizing<[u8; 32]>, u64)>,
}

impl core::fmt::Debug for ServerKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ServerKey(day {})", self.day)
    }
}

/// UTC day of a Unix time.
fn day_of(unix_s: u64) -> Result<u32, Error> {
    u32::try_from(unix_s / DAY_S).map_err(|_| Error::Expired)
}

impl ServerKey {
    /// Length of the longest [`ServerKey::export`], with the key of the previous day.
    pub const MAX_LEN: usize = 127;

    /// Starts the ratchet at `day0`, the UTC day of the exchange (`floor(unix_s / 86400)`). Client and server
    /// must use the same `day0`. `k_c` is consumed and erased; only the day key remains.
    ///
    /// The key keeps the fingerprint of the identity key that the exchange authenticated on the other side
    /// ([`ServerKey::peer`]). On the server that is the client, and [`super::server_register`] and
    /// [`super::server_claim`] take the sender from it, so an account cannot act under an identity key it did
    /// not run the exchange with.
    ///
    /// Fails with `InvalidConfig` if `k_c` is not a key of purpose `Server`: a pair key must never reach the
    /// server. The key is dropped then too.
    pub fn new(k_c: PairKey, day0: u32) -> Result<ServerKey, Error> {
        let peer = match (k_c.purpose(), k_c.peer()) {
            (Purpose::Server, Some(peer)) => *peer,
            _ => return Err(Error::InvalidConfig),
        };
        Ok(ServerKey {
            day: day0,
            peer,
            key: hmac_sha256(k_c.bytes(), &[START_LABEL, &day0.to_be_bytes()]),
            previous: None,
        })
    }

    /// UTC day of the current key.
    pub fn day(&self) -> u32 {
        self.day
    }

    /// Fingerprint of the identity key the exchange of purpose `Server` authenticated on the other side: on
    /// the server the client's, on a client the server's. The server stores an account under it.
    pub fn peer(&self) -> [u8; 48] {
        self.peer
    }

    /// Moves the key to the UTC day of `now_unix_s` and erases the keys of the days before.
    ///
    /// `grace_s` is the time after midnight UTC for which the key of the previous day stays, at most
    /// [`MAX_GRACE_S`]. A client passes 0; the server passes its setting, which has no default. A day that
    /// lies before the current one changes nothing, apart from dropping a previous key whose grace has ended.
    ///
    /// Fails with `InvalidConfig` if `grace_s` is too large and with `Expired` if the day lies more than
    /// [`MAX_DAY_STEPS`] days ahead; the parties then run a new exchange. On an error the key stays as it was.
    pub fn advance(&mut self, now_unix_s: u64, grace_s: u32) -> Result<(), Error> {
        if grace_s > MAX_GRACE_S {
            return Err(Error::InvalidConfig);
        }
        let to_day = day_of(now_unix_s)?;
        if to_day <= self.day {
            if self.previous.as_ref().is_some_and(|p| now_unix_s >= p.1) {
                self.previous = None;
            }
            return Ok(());
        }
        if to_day - self.day > MAX_DAY_STEPS {
            return Err(Error::Expired);
        }
        let mut previous = None;
        while self.day < to_day {
            let next = hmac_sha256(&self.key[..], &[STEP_LABEL]);
            previous = Some(core::mem::replace(&mut self.key, next));
            self.day += 1;
        }
        let grace_end = u64::from(to_day) * DAY_S + u64::from(grace_s);
        self.previous = previous
            .filter(|_| now_unix_s < grace_end)
            .map(|key| (key, grace_end));
        Ok(())
    }

    /// Key of `day` for a message that the server handles at `at_unix_s`: the current key on its own day, the
    /// previous key within the grace period, and the key of the next day within the last [`EARLY_S`] seconds
    /// before midnight UTC, for a device whose clock runs ahead. Anything else is `Expired`.
    ///
    /// The next day's key is derived by the step of [`ServerKey::advance`] and returned as a copy; the stored
    /// key does not move, so the server still holds no key of a day that has not begun.
    pub(crate) fn day_key(&self, day: u32, at_unix_s: u64) -> Result<Zeroizing<[u8; 32]>, Error> {
        if day_of(at_unix_s)? != self.day {
            return Err(Error::Expired);
        }
        if day == self.day {
            return Ok(self.key.clone());
        }
        let tomorrow = self.day.checked_add(1);
        if tomorrow == Some(day) && at_unix_s >= u64::from(day) * DAY_S - EARLY_S {
            return Ok(hmac_sha256(&self.key[..], &[STEP_LABEL]));
        }
        match &self.previous {
            Some((key, end)) if day.checked_add(1) == Some(self.day) && at_unix_s < *end => {
                Ok(key.clone())
            }
            _ => Err(Error::Expired),
        }
    }

    /// Key of the current day.
    pub(crate) fn current(&self) -> &[u8; 32] {
        &self.key
    }

    /// Key of the current day, for a client that makes a message at `now_unix_s`.
    pub(crate) fn own_key(&self, now_unix_s: u64) -> Result<&[u8; 32], Error> {
        if day_of(now_unix_s)? != self.day {
            return Err(Error::Expired);
        }
        Ok(&self.key)
    }

    /// Explicit export: version `0x04`, type `0x16`, day u32, the fingerprint of the peer 48 B, key 32 B,
    /// flag, and if the flag is 1 the key of the previous day 32 B and the end of its grace u64. 87 or 127
    /// bytes. Store it like a key, where only the server or the application can write: the fingerprint is not
    /// integrity-protected.
    pub fn export(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(Self::MAX_LEN));
        out.extend([SERVER_KEY_VERSION, TYPE_SERVER_KEY]);
        out.extend(self.day.to_be_bytes());
        out.extend(self.peer);
        out.extend(&self.key[..]);
        out.push(u8::from(self.previous.is_some()));
        if let Some((key, end)) = &self.previous {
            out.extend(&key[..]);
            out.extend(end.to_be_bytes());
        }
        out
    }

    /// Reads an exported key.
    pub fn from_bytes(bytes: &[u8]) -> Result<ServerKey, Error> {
        let mut r = Reader::header_of_version(bytes, SERVER_KEY_VERSION, None, TYPE_SERVER_KEY)?;
        let day = r.u32()?;
        let peer = r.array()?;
        let key = Zeroizing::new(r.array()?);
        let previous = match r.u8()? {
            0 => None,
            1 => Some((Zeroizing::new(r.array()?), r.u64()?)),
            _ => return Err(Error::Malformed),
        };
        r.end()?;
        if previous.is_some() && day == 0 {
            return Err(Error::Malformed);
        }
        Ok(ServerKey {
            day,
            peer,
            key,
            previous,
        })
    }
}

/// `k_r,day`: the key of the blinding factors r.
pub(crate) fn r_key(day_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hmac_sha256(day_key, &[R_LABEL])
}

/// HMAC-SHA-256 with `k_auth,day` over `bytes`: the tag of a batch, registration or claim.
pub(crate) fn tag(day_key: &[u8; 32], bytes: &[u8]) -> Zeroizing<[u8; 32]> {
    hmac_sha256(&hmac_sha256(day_key, &[AUTH_LABEL])[..], &[bytes])
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u32 = 19_675;
    const MIDNIGHT: u64 = (DAY as u64 + 1) * DAY_S;

    fn key() -> ServerKey {
        ServerKey::new(
            PairKey::from_exchange(
                Zeroizing::new([0x33; 32]),
                Purpose::Server,
                false,
                true,
                [0x5a; 48],
            ),
            DAY,
        )
        .unwrap()
    }

    fn copy(k: &ServerKey) -> ServerKey {
        ServerKey::from_bytes(&k.export()).unwrap()
    }

    #[test]
    fn the_ratchet_steps_once_per_day() {
        let mut k = key();
        let first = *k.key;
        k.advance(MIDNIGHT - 1, 0).unwrap();
        assert_eq!(*k.key, first);
        k.advance(MIDNIGHT, 0).unwrap();
        assert_eq!(k.day(), DAY + 1);
        assert_eq!(*k.key, *hmac_sha256(&first, &[STEP_LABEL]));
        // A clock that went back changes nothing.
        k.advance(MIDNIGHT - 10, 0).unwrap();
        assert_eq!(k.day(), DAY + 1);
        // Skipping days equals stepping through them.
        let mut skipped = key();
        skipped.advance(MIDNIGHT + 5 * DAY_S, 0).unwrap();
        for day in 2..=6 {
            k.advance(u64::from(DAY + day) * DAY_S, 0).unwrap();
        }
        assert_eq!(*k.key, *skipped.key);
    }

    #[test]
    fn a_long_step_is_refused() {
        let mut k = key();
        let before = k.export();
        let far = (u64::from(DAY) + u64::from(MAX_DAY_STEPS) + 1) * DAY_S;
        assert_eq!(k.advance(far, 0), Err(Error::Expired));
        assert_eq!(k.export(), before);
        assert_eq!(k.advance(far - DAY_S, 0), Ok(()));
        assert_eq!(k.day(), DAY + MAX_DAY_STEPS);
        assert_eq!(
            k.advance(MIDNIGHT, MAX_GRACE_S + 1),
            Err(Error::InvalidConfig)
        );
    }

    #[test]
    fn the_previous_key_lasts_the_grace_period() {
        let mut server = key();
        let client = key();
        server.advance(MIDNIGHT + 10, 600).unwrap();
        // The client still made its message with the key of yesterday.
        assert_eq!(*server.day_key(DAY, MIDNIGHT + 599).unwrap(), *client.key);
        assert_eq!(server.day_key(DAY, MIDNIGHT + 600), Err(Error::Expired));
        assert_eq!(
            *server.day_key(DAY + 1, MIDNIGHT + 600).unwrap(),
            *server.key
        );
        // Two days back, a day ahead, or a server clock on another day than its key.
        assert_eq!(server.day_key(DAY - 1, MIDNIGHT + 10), Err(Error::Expired));
        assert_eq!(server.day_key(DAY + 2, MIDNIGHT + 10), Err(Error::Expired));
        assert_eq!(server.day_key(DAY + 1, MIDNIGHT - 1), Err(Error::Expired));
        // The grace survives the export and ends with a later advance.
        let mut stored = copy(&server);
        assert_eq!(stored.export().len(), ServerKey::MAX_LEN);
        assert_eq!(*stored.day_key(DAY, MIDNIGHT + 10).unwrap(), *client.key);
        stored.advance(MIDNIGHT + 600, 600).unwrap();
        assert_eq!(stored.export().len(), 87);
        // Without grace, or past it already at the advance, no previous key is kept.
        let mut late = key();
        late.advance(MIDNIGHT + 600, 600).unwrap();
        assert_eq!(late.export().len(), 87);
        let mut client = key();
        client.advance(MIDNIGHT, 0).unwrap();
        assert_eq!(client.day_key(DAY, MIDNIGHT), Err(Error::Expired));
    }

    /// A client clock that runs ahead tags with the key of tomorrow shortly before the server's midnight.
    #[test]
    fn the_key_of_tomorrow_is_accepted_just_before_midnight() {
        let server = key();
        let mut client = key();
        client.advance(MIDNIGHT, 0).unwrap();
        for at in [MIDNIGHT - 300, MIDNIGHT - 1] {
            assert_eq!(*server.day_key(DAY + 1, at).unwrap(), *client.key);
        }
        assert_eq!(
            server.day_key(DAY + 1, MIDNIGHT - 301).map(drop),
            Err(Error::Expired)
        );
        assert_eq!(
            server.day_key(DAY + 2, MIDNIGHT - 1).map(drop),
            Err(Error::Expired)
        );
        // The server's own key stays on its day.
        assert_eq!((server.day(), *server.key), (DAY, *key().key));
    }

    #[test]
    fn a_stored_key_is_checked() {
        let k = key();
        let bytes = k.export().to_vec();
        assert_eq!(bytes.len(), 87);
        assert_eq!(&bytes[..2], &[0x04, 0x16]);
        assert_eq!(&bytes[6..54], &[0x5a; 48]);
        assert_eq!(ServerKey::from_bytes(&bytes).unwrap().peer(), [0x5a; 48]);
        let mut bad = bytes.clone();
        bad[86] = 2;
        assert_eq!(ServerKey::from_bytes(&bad).unwrap_err(), Error::Malformed);
        bad[86] = 1;
        assert_eq!(ServerKey::from_bytes(&bad).unwrap_err(), Error::Malformed);
        // The format without the peer (2) and the one under the labels of v2 (3) are no longer read.
        for version in [2, 3] {
            let mut old = bytes.clone();
            old[0] = version;
            assert_eq!(
                ServerKey::from_bytes(&old).unwrap_err(),
                Error::UnsupportedVersion
            );
        }
        assert_eq!(format!("{k:?}"), format!("ServerKey(day {DAY})"));
    }

    /// The server advances the key at every message, so a second call on a day must not cut the grace short.
    #[test]
    fn advancing_again_keeps_the_grace() {
        let mut server = key();
        server.advance(MIDNIGHT + 10, 600).unwrap();
        for at in [MIDNIGHT - 5, MIDNIGHT + 11, MIDNIGHT + 599] {
            server.advance(at, 600).unwrap();
            assert!(server.day_key(DAY, MIDNIGHT + 599).is_ok());
        }
        // The end is the one of the advance over midnight, whatever a later call passes.
        server.advance(MIDNIGHT + 600, MAX_GRACE_S).unwrap();
        assert_eq!(server.export().len(), 87);
    }

    #[test]
    fn the_longest_step_is_400_days() {
        assert_eq!(
            key().advance(u64::from(DAY + 401) * DAY_S, 0),
            Err(Error::Expired)
        );
        assert_eq!(key().advance(u64::from(DAY + 400) * DAY_S, 0), Ok(()));
    }

    #[test]
    fn the_longest_grace_is_an_hour() {
        let mut k = key();
        assert_eq!(k.advance(MIDNIGHT, 3601), Err(Error::InvalidConfig));
        assert_eq!(k.advance(MIDNIGHT, 3600), Ok(()));
        assert!(k.day_key(DAY, MIDNIGHT + 3599).is_ok());
        assert_eq!(
            k.day_key(DAY, MIDNIGHT + 3600).map(drop),
            Err(Error::Expired)
        );
    }

    /// Day 0 has no day before it, and nothing may follow the key.
    #[test]
    fn a_stored_key_holds_only_what_its_flag_says() {
        let mut bytes = key().export().to_vec();
        bytes[2..6].fill(0);
        assert!(ServerKey::from_bytes(&bytes).is_ok());
        bytes[86] = 1;
        bytes.extend([0; 40]);
        assert_eq!(ServerKey::from_bytes(&bytes).unwrap_err(), Error::Malformed);
        bytes[5] = 1;
        assert!(ServerKey::from_bytes(&bytes).is_ok());
        bytes.push(0);
        assert_eq!(ServerKey::from_bytes(&bytes).unwrap_err(), Error::Malformed);
    }
}
