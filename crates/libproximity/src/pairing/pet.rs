// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Private equality test after Narayanan et al. (NDSS 2011), protocol 2, in batches (RFC 0001).
//!
//! One run is a batch of `n = K + C` independent instances at one counter. B contributes its sticky cell in
//! every entry, A its candidate set: every cell within `d + margin` of its position. `C` entries are canaries
//! at positions only the two parties know, so a server that shifts an entry is detected with probability
//! `C / n`. A learns only whether one of its candidates equals B's cell. The pair, the direction, the counter
//! and the entry enter the PRF, the server answers each batch from B once, counters only increase, the pair
//! key is ratcheted, and every batch carries a tag of its sender's day key.

mod cells;
pub mod client;
mod register;
mod server_key;

pub use register::{
    PairBinding, PairClaim, PairRegistration, claim, registration, server_claim, server_register,
};
pub use server_key::{MAX_DAY_STEPS, MAX_GRACE_S, ServerKey};

use super::ake::Purpose;
use super::{PairId, PairKey, hmac_sha256, random, reveal};
use crate::Error;
use crate::grid::LatLng;
use crate::wire::Reader;
use cells::{candidates, cell, entries_for, within_margin};
use server_key::{r_key, tag};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
use zeroize::{Zeroize, Zeroizing};

/// The prime 2^32 + 15. Cells are 32-bit numbers, all protocol values are numbers modulo p.
const P: u64 = (1 << 32) + 15;
/// Lowest value of A's padding in unused candidate entries. Every cell lies below it.
pub(crate) const PAD_BASE: u64 = 180 << 24;
/// Lowest value B sends in the entries that are not canaries when B has no position. It lies above A's
/// padding, so an honest B without a position never matches it.
pub(crate) const NOWHERE_BASE: u64 = PAD_BASE + FILL_RANGE;
/// Number of values of the padding and of the values without a position. Each entry draws one fresh from the operating system, so
/// a peer that sends a guess instead of a cell matches it with probability 2^-29.
pub(crate) const FILL_RANGE: u64 = 1 << 29;
const _: () = assert!(NOWHERE_BASE + FILL_RANGE <= 1 << 32);
/// Value of A and B in canary entries.
pub(crate) const CANARY: u64 = (1 << 32) + 2;
/// Largest number of entries `n = K + C` of a batch.
pub const MAX_ENTRIES: usize = 32;
/// Largest number `C` of canary entries.
pub const MAX_CANARIES: u8 = 16;
/// Shortest allowed `min_interval_s`: 300 s. A peer tests K cells per batch, so a shorter interval would let
/// it find B's cell within minutes and follow every change of it.
pub const MIN_INTERVAL_S: u32 = 300;
/// Smallest allowed `margin_m`: 100 m. With no margin the sticky rule does nothing, and B's cell flips with
/// every step across a border.
pub const MIN_MARGIN_M: u32 = 100;
/// Longest time a chain may run before the parties need a new key exchange: 30 days.
pub const MAX_CHAIN_LIFETIME_S: u64 = 30 * 86_400;

/// Format version of the batches, `PairRegistration` and `PairClaim`: 3 since their masks, `r_i` and tags
/// come from the labels `libproximity/v5/…`.
pub(crate) const FORMAT_VERSION: u8 = 0x03;
/// Format version of `ChainKey`.
const CHAIN_VERSION: u8 = 0x05;
const TYPE_SERVER_STATE: u8 = 0x0D;
/// Version of `PetServerState`: from 3 on it holds the `r_i` of each batch instead of its day and salt, from 4
/// on those `r_i` come from the labels `libproximity/v5/…`.
const SERVER_STATE_VERSION: u8 = 0x04;
const TYPE_CHAIN_KEY: u8 = 0x10;
const TYPE_RESPONDER: u8 = 0x12;
const TYPE_INITIATOR: u8 = 0x13;
const TYPE_SERVER: u8 = 0x14;
const PET_LABEL: &[u8] = b"libproximity/v5/pet";
const CANARY_LABEL: &[u8] = b"libproximity/v5/canary";
const CHAIN_LABEL: &[u8] = b"libproximity/v5/chain";
const STEP_LABEL: &[u8] = b"libproximity/v5/step";
/// Largest number of chain steps in one call. A counter from the network must not buy unbounded work.
const MAX_STEPS: u64 = 1 << 20;
/// Batches from B that the server keeps unanswered. Older ones are dropped.
const MAX_PENDING: usize = 32;
/// Length of an authentication tag.
const TAG_LEN: usize = 32;

/// Flags of the exported chain.
const FLAG_SPENT: u8 = 1;
const FLAG_TAMPERED: u8 = 2;
const FLAG_VERIFIED: u8 = 4;
const FLAG_LAST_CELL: u8 = 8;
const FLAG_RESPONDS: u8 = 0x10;

/// Settings of the chains of a pair (RFC 0001, 2.3). There are no default values.
///
/// Every field enters the first chain key, so both sides must use the same values: with different ones the
/// canaries of the first run fail with `RunTampered`, and without canaries every run reads "no match".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PetConfig {
    /// Side length `s` of the hexagons, 1000 m to 20 km. Use one value for every pair of the application: peers
    /// who see the same person in hexagons of different sizes can intersect them and get an area smaller than
    /// one cell. The library sees one pair at a time and cannot check this.
    pub side_m: u32,
    /// Detection radius `d`, at least 1000 m. `(d + margin_m) · σ` must not exceed `0.9 · s`, where `σ`, the
    /// distortion of the strip planes, is about 1.08.
    pub radius_m: u32,
    /// Margin of the sticky rule: B keeps its cell until its position lies more than this outside it.
    pub margin_m: u32,
    /// Slot length of the sticky rule, at least 1 s, at most `min_interval_s` and a divisor of it. B's cell
    /// changes at most once per slot.
    pub slot_s: u32,
    /// Number `C` of canary entries, from `K` ([`PetConfig::max_candidates`]) to [`MAX_CANARIES`]. With fewer
    /// canaries a server that changes every other entry stays unnoticed too often: with `C = 1` and `K = 7` in
    /// one run of eight. [`ChainKey::entries`] shows `K + C`.
    pub canaries: u8,
    /// After this time the chains give no batch. It lies after the start and at most
    /// [`MAX_CHAIN_LIFETIME_S`] later.
    pub not_after_unix_s: u64,
    /// Shortest time between two batches of B, a whole multiple of `slot_s`, so every batch starts a new slot
    /// of the sticky rule, and at least [`MIN_INTERVAL_S`]. Otherwise two batches could fall into one slot,
    /// and the second would carry the old cell although B left it. [`client::Client`] uses it as its schedule.
    pub min_interval_s: u32,
    /// Starts chains from a pair key whose peer was not verified ([`PairKey::peer_verified`]). Without the
    /// check, a server that delivers the identity keys can swap them and read every position. A local
    /// setting: it does not enter the chain keys. It does not let a renewal replace a verified peer by an
    /// unverified one (see [`chains`]).
    pub allow_unverified: bool,
}

impl PetConfig {
    /// `K`, the largest number of candidate cells for `side_m`, `radius_m` and `margin_m`. A batch has
    /// `K + canaries` entries. Fails with `InvalidConfig` for settings out of range.
    pub fn max_candidates(&self) -> Result<u8, Error> {
        entries_for(self.side_m, self.radius_m, self.margin_m)
    }
}

/// Checks the shared and local settings and returns `K`.
fn settings_k(
    side_m: u32,
    radius_m: u32,
    margin_m: u32,
    slot_s: u32,
    canaries: u8,
    min_interval_s: u32,
) -> Result<u8, Error> {
    let k = entries_for(side_m, radius_m, margin_m)?;
    if slot_s == 0
        || min_interval_s < slot_s
        // A schedule that is not a whole number of slots puts two batches into one slot now and then.
        || !min_interval_s.is_multiple_of(slot_s)
        || min_interval_s < MIN_INTERVAL_S
        || margin_m < MIN_MARGIN_M
        || canaries == 0
        || canaries < k
        || canaries > MAX_CANARIES
        || usize::from(k) + usize::from(canaries) > MAX_ENTRIES
    {
        return Err(Error::InvalidConfig);
    }
    Ok(k)
}

/// Chain key of one direction with its counter and settings. Erased when dropped.
pub struct ChainKey {
    key: Zeroizing<[u8; 32]>,
    pair_id: PairId,
    direction: u8,
    side_m: u32,
    radius_m: u32,
    margin_m: u32,
    slot_s: u32,
    k: u8,
    c: u8,
    /// After this time the chain gives no batch.
    not_after: u64,
    /// Shortest time between two batches of B.
    min_interval_s: u32,
    /// Time of B's last batch, 0 before the first one.
    last_sent: u64,
    /// B's sticky cell and its slot. Location data.
    last_cell: Option<(u32, u64)>,
    counter: u64,
    /// The counter already gave its batch, or it is counter 0, which belongs to no run.
    spent: bool,
    /// A canary failed. The key is erased and the chain refuses every call.
    tampered: bool,
    /// The key exchange ran with a peer verified by QR code or digits.
    verified: bool,
    /// This side responds in the chain (B). Otherwise it asks (A).
    responds: bool,
}

impl Drop for ChainKey {
    fn drop(&mut self) {
        if let Some((cell, slot)) = &mut self.last_cell {
            cell.zeroize();
            slot.zeroize();
        }
    }
}

impl core::fmt::Debug for ChainKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ChainKey(direction {}, counter {})",
            self.direction, self.counter
        )
    }
}

/// Starts one chain per direction and consumes the pair key, which cannot be cloned, so no copy of it is left
/// behind. Returns the chain in which this side responds
/// and the one in which it asks. The role comes from the key ([`PairKey::initiator`]): the initiator responds
/// in direction `0x00` and asks in `0x01`, the other side the other way round. Each chain keeps its role:
/// [`responder_batch`] refuses the asking chain, [`initiator_batch`] and [`finish`] the responding one, with
/// `InvalidConfig`. A device that swapped its two chains would otherwise ask in the same direction as its peer
/// with the same masks `k1_i`, and the server would read the difference of their candidate cells from the
/// two `InitiatorBatch`es.
///
/// The chains take over whether the key exchange ran with a verified peer ([`PairKey::peer_verified`]).
/// `now_unix_s` is the clock of this device.
///
/// `previous` is the chain in which this side responded under the pair key before, after a new key
/// exchange. The new responding chain takes over its time of the last batch and its sticky cell. Pass it at
/// every renewal of a pair; the first key of a pair has none. Without it, the first batch would show the
/// cell without the margin and without the minimum interval, and a peer that forces new key exchanges could
/// see the cell flip at a border each time. A time or slot after `now_unix_s`, from a clock that jumped
/// ahead, is cut back to `now_unix_s`, so a new key exchange heals such a jump.
///
/// `previous` must come from the same pair, with the same peer. The library cannot check that: each key
/// exchange gives a new `pair_id`, and a chain keeps no identity of its peer. A chain of another pair would
/// hand that pair's sticky cell and time of the last batch to this one.
///
/// On success `previous` is used up: its end is set to 0, and every later batch or renewal from it fails with
/// `Expired`, also after the clock went back, so the peer gets one budget per pair and not one per chain.
/// Delete its stored export too; an import of an older export would bring it back. On an error `previous`
/// stays as it was. A `previous` after its end, from an earlier renewal or its own end, gives `Expired`: a
/// second schedule from it would go on with its old cell and time. Run the new key exchange before the end of
/// the chains to keep the sticky cell.
///
/// Fails with `InvalidConfig` if a setting is out of range (see [`PetConfig`]), if `k_ab` is not a key of
/// purpose `Peer` (the server knows a `Server` key, and chains from it would show it every position), if
/// its peer was not verified and `allow_unverified` is not set, or if `previous` is an asking chain, never
/// sent a batch (then it would carry nothing over; pass `None` and delete it) or has another `side_m` or
/// `slot_s` (then its cell would be dropped). A renewal keeps those two settings. A verified `previous` with an
/// unverified `k_ab` also gives `InvalidConfig`, whatever `allow_unverified` says: a server that swaps the key at
/// a renewal could otherwise turn a verified pair into one it reads. Check the peer again, by pin, QR code or
/// digits. The pair key is dropped then too.
pub fn chains(
    k_ab: PairKey,
    pair_id: PairId,
    config: &PetConfig,
    now_unix_s: u64,
    previous: Option<&mut ChainKey>,
) -> Result<(ChainKey, ChainKey), Error> {
    if k_ab.purpose() != Purpose::Peer
        || !(k_ab.peer_verified() || config.allow_unverified)
        // The cell and the slot mean something only under the same side length and slot length.
        || previous.as_ref().is_some_and(|p| {
            !p.responds
                || p.last_sent == 0
                || (p.side_m, p.slot_s) != (config.side_m, config.slot_s)
                // `allow_unverified` admits a new pair, it does not take the check away from a verified one.
                || (p.verified && !k_ab.peer_verified())
        })
    {
        return Err(Error::InvalidConfig);
    }
    // A chain that is used up, by an earlier renewal or its own end, must not start a second schedule with its
    // old cell and time of the last batch.
    if previous.as_ref().is_some_and(|p| p.ended(now_unix_s)) {
        return Err(Error::Expired);
    }
    let k = settings_k(
        config.side_m,
        config.radius_m,
        config.margin_m,
        config.slot_s,
        config.canaries,
        config.min_interval_s,
    )?;
    if config.not_after_unix_s <= now_unix_s
        || config.not_after_unix_s - now_unix_s > MAX_CHAIN_LIFETIME_S
    {
        return Err(Error::InvalidConfig);
    }
    let chain = |direction: u8, responds: bool| ChainKey {
        key: hmac_sha256(
            k_ab.bytes(),
            &[
                CHAIN_LABEL,
                &pair_id,
                &[direction],
                &config.side_m.to_be_bytes(),
                &config.radius_m.to_be_bytes(),
                &config.margin_m.to_be_bytes(),
                &[k, config.canaries],
                &config.not_after_unix_s.to_be_bytes(),
                &config.slot_s.to_be_bytes(),
                &config.min_interval_s.to_be_bytes(),
            ],
        ),
        pair_id,
        direction,
        side_m: config.side_m,
        radius_m: config.radius_m,
        margin_m: config.margin_m,
        slot_s: config.slot_s,
        k,
        c: config.canaries,
        not_after: config.not_after_unix_s,
        min_interval_s: config.min_interval_s,
        last_sent: 0,
        last_cell: None,
        counter: 0,
        spent: true,
        tampered: false,
        verified: k_ab.peer_verified(),
        responds,
    };
    let (mut respond, ask) = if k_ab.initiator() {
        (chain(0, true), chain(1, false))
    } else {
        (chain(1, true), chain(0, false))
    };
    if let Some(previous) = previous {
        // 0 stands for a chain that never sent a batch.
        respond.last_sent = previous.last_sent.min(now_unix_s.max(1));
        let now_slot = now_unix_s / u64::from(config.slot_s);
        respond.last_cell = previous
            .last_cell
            .map(|(cell, slot)| (cell, slot.min(now_slot)));
        // Not the time of the renewal: a clock that steps back behind it would bring the old chain back.
        previous.not_after = 0;
    }
    Ok((respond, ask))
}

impl ChainKey {
    /// Length of the exported form in bytes.
    pub const LEN: usize = 110;

    /// Counter value this chain key belongs to. 0 before the first run.
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// `0x00` or `0x01`.
    pub fn direction(&self) -> u8 {
        self.direction
    }

    /// After this time the chain gives no batch. 0 for a chain that a renewal used up (see [`chains`]).
    pub fn not_after_unix_s(&self) -> u64 {
        self.not_after
    }

    /// `true` if the key exchange ran with a peer whose identity key was checked by QR code or digits. The
    /// chain takes the flag from its pair key; [`PairKey::from_bytes`] and [`ChainKey::from_bytes`] keep it as
    /// it was exported, and a key of [`PairKey::from_channel`] is unverified.
    pub fn peer_verified(&self) -> bool {
        self.verified
    }

    /// `true` once a canary failed. The chain then refuses every call with `RunTampered`.
    pub fn tampered(&self) -> bool {
        self.tampered
    }

    /// Number of entries `n = K + C` of a batch of this chain.
    pub fn entries(&self) -> usize {
        usize::from(self.k) + usize::from(self.c)
    }

    /// Advances the chain to a larger counter and erases the old chain keys.
    ///
    /// A run leaves the chain at the next counter, so a step to the current counter does nothing as long as
    /// that counter has not given its batch.
    ///
    /// Fails with `RunTampered` on a tampered chain, with `StaleCounter` if `to_ctr` is smaller than the
    /// current counter or equal to it once it gave its batch, and with `Malformed` if `to_ctr` is more than
    /// 2^20 steps ahead or the largest value of a counter, which is not used. On an error the chain stays as
    /// it was.
    ///
    /// A step cannot be undone. Check a counter the server reports against the slot the chain expects before
    /// passing it here, or a server can use up the chain. [`client::Client`] derives its counters from the
    /// clock and needs no such check.
    pub fn advance(&mut self, to_ctr: u64) -> Result<(), Error> {
        if self.tampered {
            return Err(Error::RunTampered);
        }
        if to_ctr == self.counter && !self.spent {
            return Ok(());
        }
        if to_ctr <= self.counter {
            return Err(Error::StaleCounter);
        }
        if to_ctr - self.counter > MAX_STEPS || to_ctr == u64::MAX {
            return Err(Error::Malformed);
        }
        while self.counter < to_ctr {
            self.step();
        }
        Ok(())
    }

    /// One step: the next chain key replaces the current one, which is erased.
    fn step(&mut self) {
        self.key = hmac_sha256(&self.key[..], &[STEP_LABEL]);
        // The largest counter value is never reached, see `advance` and `from_bytes`.
        self.counter += 1;
        self.spent = false;
    }

    /// Explicit export, so a device can keep its chain across restarts: version `0x05`, type `0x10`, pair
    /// 16 B, direction, `side_m`, `radius_m`, `margin_m` and `slot_s` u32 each, `K`, `C`, end u64, minimum
    /// interval u32, time of the last batch u64, last cell u32 and its slot u64, counter u64, flags (1 spent,
    /// 2 tampered, 4 verified, 8 has a last cell, 16 this side responds), chain key 32 B.
    ///
    /// It holds the last cell of B, which is location data. Store it like a key, on the device only and
    /// excluded from backups, where only the application can write: the flags are not integrity-protected,
    /// so whoever can change the export can mark the chain verified, clear the tamper flag or change its
    /// role. An all-zero key without the tamper flag is refused on import.
    pub fn export(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(Self::LEN));
        out.extend([CHAIN_VERSION, TYPE_CHAIN_KEY]);
        out.extend(self.pair_id);
        out.push(self.direction);
        for value in [self.side_m, self.radius_m, self.margin_m, self.slot_s] {
            out.extend(value.to_be_bytes());
        }
        out.extend([self.k, self.c]);
        out.extend(self.not_after.to_be_bytes());
        out.extend(self.min_interval_s.to_be_bytes());
        out.extend(self.last_sent.to_be_bytes());
        let (cell, slot) = self.last_cell.unwrap_or_default();
        out.extend(cell.to_be_bytes());
        out.extend(slot.to_be_bytes());
        out.extend(self.counter.to_be_bytes());
        let flag = |on: bool, bit: u8| if on { bit } else { 0 };
        out.push(
            flag(self.spent, FLAG_SPENT)
                | flag(self.tampered, FLAG_TAMPERED)
                | flag(self.verified, FLAG_VERIFIED)
                | flag(self.last_cell.is_some(), FLAG_LAST_CELL)
                | flag(self.responds, FLAG_RESPONDS),
        );
        out.extend(&self.key[..]);
        out
    }

    /// Reads an exported chain key. Only format version 5 is accepted.
    pub fn from_bytes(bytes: &[u8]) -> Result<ChainKey, Error> {
        let mut r = Reader::header_of_version(bytes, CHAIN_VERSION, None, TYPE_CHAIN_KEY)?;
        let (pair_id, direction) = (r.array()?, r.u8()?);
        let (side_m, radius_m, margin_m, slot_s) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        let (k, c) = (r.u8()?, r.u8()?);
        let (not_after, min_interval_s, last_sent) = (r.u64()?, r.u32()?, r.u64()?);
        let (cell, slot) = (r.u32()?, r.u64()?);
        let (counter, flags) = (r.u64()?, r.u8()?);
        let key = Zeroizing::new(r.array()?);
        r.end()?;
        let valid = direction <= 1
            && flags & !0x1F == 0
            // The largest counter value is not used, so a step after a run always exists.
            && counter != u64::MAX
            // Counter 0 belongs to no run: its key is c_0, which must never mask a run.
            && (counter != 0 || flags & FLAG_SPENT != 0)
            && settings_k(side_m, radius_m, margin_m, slot_s, c, min_interval_s) == Ok(k)
            && (flags & FLAG_LAST_CELL != 0 || (cell, slot) == (0, 0));
        if !valid {
            return Err(Error::Malformed);
        }
        let tampered = flags & FLAG_TAMPERED != 0;
        // A tampered chain is exported with its key erased. An all-zero key without the flag is a tampered
        // chain whose flag got lost: the server could compute every mask under that key. The result is public:
        // it is an error of the import, and no key of a running chain is zero.
        if !tampered && reveal(key.ct_eq(&[0; 32])) {
            return Err(Error::Malformed);
        }
        Ok(ChainKey {
            key: if tampered {
                Zeroizing::new([0; 32])
            } else {
                key
            },
            pair_id,
            direction,
            side_m,
            radius_m,
            margin_m,
            slot_s,
            k,
            c,
            not_after,
            min_interval_s,
            last_sent,
            last_cell: (flags & FLAG_LAST_CELL != 0).then_some((cell, slot)),
            counter,
            spent: flags & FLAG_SPENT != 0,
            tampered,
            verified: flags & FLAG_VERIFIED != 0,
            responds: flags & FLAG_RESPONDS != 0,
        })
    }

    /// Refuses a chain of the other role with `InvalidConfig`. See [`chains`] for why a role never changes.
    fn role(&self, responds: bool) -> Result<(), Error> {
        if self.responds != responds {
            return Err(Error::InvalidConfig);
        }
        Ok(())
    }

    /// The checks every call runs first: not tampered, not past its end.
    fn check(&self, now_unix_s: u64) -> Result<(), Error> {
        if self.tampered {
            return Err(Error::RunTampered);
        }
        if self.ended(now_unix_s) {
            return Err(Error::Expired);
        }
        Ok(())
    }

    /// The chain is past its end, or a renewal used it up. The end is 0 then, which ends it at the time 0 too.
    fn ended(&self, now_unix_s: u64) -> bool {
        self.not_after == 0 || now_unix_s > self.not_after
    }

    /// Uses up the current counter for one batch.
    ///
    /// Two batches at one counter would show the server the difference of the two cells, so the second one
    /// fails with `StaleCounter`.
    fn spend(&mut self) -> Result<(), Error> {
        if self.spent {
            return Err(Error::StaleCounter);
        }
        self.spent = true;
        Ok(())
    }

    fn header(&self) -> Header {
        Header {
            pair_id: self.pair_id,
            direction: self.direction,
            counter: self.counter,
        }
    }

    /// `(k1_i, k2_i)` of entry `i` of the current run.
    fn masks(&self, i: usize) -> (u64, u64) {
        let x = self.header().prf(&self.key[..], i, &[]);
        (reduce(half(&x, 0), 15), reduce(half(&x, 1), 15))
    }

    /// Which entries of the current run are canaries: the first `C` indices in the order of
    /// `HMAC(c_n, "libproximity/v5/canary" ‖ pair_id ‖ direction ‖ counter ‖ i)`, ties by index. Computed without
    /// a branch on the order, so the positions do not show in the timing.
    fn canaries(&self) -> [Choice; MAX_ENTRIES] {
        let n = self.entries();
        let order: Zeroizing<Vec<[u64; 4]>> = Zeroizing::new(
            (0..n)
                .map(|i| {
                    let h = hmac_sha256(
                        &self.key[..],
                        &[
                            CANARY_LABEL,
                            &self.pair_id,
                            &[self.direction],
                            &self.counter.to_be_bytes(),
                            &[i as u8],
                        ],
                    );
                    core::array::from_fn(|limb| {
                        u64::from_be_bytes(h[8 * limb..8 * limb + 8].try_into().unwrap_or_default())
                    })
                })
                .collect(),
        );
        let mut out = [Choice::from(0); MAX_ENTRIES];
        for i in 0..n {
            let mut rank = 0u8;
            for j in 0..n {
                let (mut less, mut equal) = (Choice::from(0), Choice::from(1));
                for limb in 0..4 {
                    less |= equal & order[j][limb].ct_lt(&order[i][limb]);
                    equal &= order[j][limb].ct_eq(&order[i][limb]);
                }
                rank += (less | (equal & Choice::from(u8::from(j < i)))).unwrap_u8();
            }
            out[i] = rank.ct_lt(&self.c);
        }
        out
    }

    /// B's cell under the sticky rule (2.6) and its slot: the previous cell until the position lies more than
    /// `margin_m` outside it and a new slot has started.
    fn sticky(&self, p: LatLng, now_unix_s: u64) -> Result<(u32, u64), Error> {
        let now = cell(self.side_m, p)?;
        let slot = now_unix_s / u64::from(self.slot_s);
        Ok(match self.last_cell {
            None => (now, slot),
            Some((prev, prev_slot)) if slot <= prev_slot => (prev, prev_slot),
            Some((prev, _))
                if prev == now || within_margin(self.side_m, prev, p, self.margin_m) =>
            {
                (prev, slot)
            }
            Some(_) => (now, slot),
        })
    }
}

/// The fields that name a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Header {
    pair_id: PairId,
    direction: u8,
    counter: u64,
}

impl Header {
    /// HMAC-SHA-256 over the PET label, pair, direction, counter, entry and `salt`.
    fn prf(&self, key: &[u8], i: usize, salt: &[u8]) -> Zeroizing<[u8; 32]> {
        hmac_sha256(
            key,
            &[
                PET_LABEL,
                &self.pair_id,
                &[self.direction],
                &self.counter.to_be_bytes(),
                &[i as u8],
                salt,
            ],
        )
    }
}

/// One of the two 128-bit halves of a PRF output.
fn half(x: &[u8; 32], which: usize) -> u128 {
    u128::from_be_bytes(
        x[16 * which..16 * which + 16]
            .try_into()
            .unwrap_or_default(),
    )
}

/// `r_i = (Y_i mod (p - 1)) + 1`, never 0 (FIPS 186-5, appendix A.4.1).
fn blinding(k_r: &[u8; 32], run: &Header, i: usize, salt: &[u8; 16]) -> u64 {
    reduce(half(&run.prf(k_r, i, salt), 0), 14) + 1
}

/// The fields of a batch after parsing.
#[derive(Clone, PartialEq, Eq)]
struct Batch {
    bytes: Vec<u8>,
    header: Header,
    day: u32,
    /// Only B's batches carry a salt.
    salt: Option<[u8; 16]>,
    values: Vec<u64>,
}

/// Which fields a type of batch has besides the header and the values.
struct Layout {
    msg_type: u8,
    day: bool,
    salt: bool,
    tag: bool,
}

const RESPONDER: Layout = Layout {
    msg_type: TYPE_RESPONDER,
    day: true,
    salt: true,
    tag: true,
};
const INITIATOR: Layout = Layout {
    msg_type: TYPE_INITIATOR,
    day: true,
    salt: false,
    tag: true,
};
const SERVER: Layout = Layout {
    msg_type: TYPE_SERVER,
    day: false,
    salt: false,
    tag: false,
};

impl Batch {
    /// Version, type, pair, direction, counter u64, day u32 if any, `n` u8, salt 16 B if any, `n` values of
    /// 5 B, tag 32 B if any. `n` lies between 1 and [`MAX_ENTRIES`], every value is smaller than p.
    fn parse(bytes: &[u8], layout: &Layout) -> Result<Batch, Error> {
        let mut r = Reader::header_of_version(bytes, FORMAT_VERSION, None, layout.msg_type)?;
        let header = Header {
            pair_id: r.array()?,
            direction: r.u8()?,
            counter: r.u64()?,
        };
        let day = if layout.day { r.u32()? } else { 0 };
        let n = usize::from(r.u8()?);
        let salt = if layout.salt { Some(r.array()?) } else { None };
        let mut values = Vec::with_capacity(n);
        for _ in 0..n {
            values.push(
                r.array::<5>()?
                    .iter()
                    .fold(0, |acc, &b| acc << 8 | u64::from(b)),
            );
        }
        if layout.tag {
            r.array::<TAG_LEN>()?;
        }
        r.end()?;
        if header.direction > 1 || !(1..=MAX_ENTRIES).contains(&n) || values.iter().any(|&v| v >= P)
        {
            return Err(Error::Malformed);
        }
        Ok(Batch {
            bytes: bytes.to_vec(),
            header,
            day,
            salt,
            values,
        })
    }

    /// Encodes a batch. `salt` is given for the layout with a salt only, `tag_key` is the sender's day key for
    /// the layouts with a tag.
    fn build(
        layout: &Layout,
        header: Header,
        day: u32,
        salt: Option<[u8; 16]>,
        values: Vec<u64>,
        tag_key: Option<&[u8; 32]>,
    ) -> Batch {
        let mut bytes = vec![FORMAT_VERSION, layout.msg_type];
        bytes.extend(header.pair_id);
        bytes.push(header.direction);
        bytes.extend(header.counter.to_be_bytes());
        if layout.day {
            bytes.extend(day.to_be_bytes());
        }
        // A chain has at most MAX_ENTRIES entries.
        bytes.push(values.len() as u8);
        if let Some(salt) = salt {
            bytes.extend(salt);
        }
        for v in &values {
            bytes.extend(&v.to_be_bytes()[3..]);
        }
        if let Some(key) = tag_key {
            let t = tag(key, &bytes);
            bytes.extend(&t[..]);
        }
        Batch {
            bytes,
            header,
            day,
            salt,
            values,
        }
    }

    /// Checks the tag with the sender's day key in constant time.
    fn check_tag(&self, key: &[u8; 32]) -> Result<(), Error> {
        let (body, received) = self.bytes.split_at(self.bytes.len() - TAG_LEN);
        // Public: the sender sees whether its batch was accepted.
        if !reveal(tag(key, body)[..].ct_eq(received)) {
            return Err(Error::AuthFailed);
        }
        Ok(())
    }
}

macro_rules! batch_type {
    ($(#[$doc:meta])* $name:ident, $layout:expr) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name(Batch);

        impl $name {
            /// Reads and checks an encoded batch. The tag is checked by the server, which has the key.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                Batch::parse(bytes, &$layout).map(Self)
            }

            /// The encoded batch.
            pub fn as_bytes(&self) -> &[u8] {
                &self.0.bytes
            }

            /// Identifier of the pair.
            pub fn pair_id(&self) -> PairId {
                self.0.header.pair_id
            }

            /// `0x00` if the responding side started the key exchange, otherwise `0x01`.
            pub fn direction(&self) -> u8 {
                self.0.header.direction
            }

            /// Counter value of the run.
            pub fn counter(&self) -> u64 {
                self.0.header.counter
            }

            /// Number of entries `n`.
            pub fn entries(&self) -> usize {
                self.0.values.len()
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!(stringify!($name), "({} bytes)"), self.0.bytes.len())
            }
        }
    };
}

batch_type!(
    /// B to the server: `m_B,i = r_i · (v_i + k1_i) + k2_i` for every entry, the salt of the batch, the UTC day
    /// of B's server key and its tag. Valid for one answer. 80 + 5n bytes.
    ResponderBatch,
    RESPONDER
);
batch_type!(
    /// A to the server: `m_A,i = a_i + k1_i` for every entry, the UTC day of A's server key and its tag.
    /// 64 + 5n bytes.
    InitiatorBatch,
    INITIATOR
);
batch_type!(
    /// The server to A: `m_i = r_i · m_A,i - m_B,i` for every entry. 28 + 5n bytes.
    ServerBatch,
    SERVER
);

impl ResponderBatch {
    /// UTC day of the key that tagged the batch.
    pub fn day(&self) -> u32 {
        self.0.day
    }
}

impl InitiatorBatch {
    /// UTC day of the key that tagged the batch.
    pub fn day(&self) -> u32 {
        self.0.day
    }
}

/// B: masks the own sticky cell in every entry of the run at the chain's current counter. Advance the chain
/// first. `key` is B's server key of today, `p` the own position or `None` without one: B then sends a fresh
/// random value per entry that matches neither a cell nor A's padding. A position outside the range of layer 3 counts as `None`. `now_unix_s` is the clock of this device.
///
/// B keeps its last cell until the position lies more than `margin_m` outside it and a new slot of `slot_s`
/// seconds has started. The chain stores that cell; a call without a position leaves it as it is.
///
/// A counter gives one batch. The call then moves the chain to the next counter and erases the chain key of
/// this run, so the batch cannot be created again: keep it until it is sent. A device that keeps the chain
/// across restarts stores its export before it sends.
///
/// Fails with `RunTampered` on a tampered chain, with `InvalidConfig` for the chain in which this side asks,
/// with `Expired` after the end of the chain or if `key` is not the key of today, and with `TooSoon` if the
/// chain gave a batch less than its minimum interval ago. Upload on a fixed schedule, never because the
/// position changed. On an error the chain stays as it was.
pub fn responder_batch(
    chain: &mut ChainKey,
    key: &ServerKey,
    p: Option<LatLng>,
    now_unix_s: u64,
) -> Result<ResponderBatch, Error> {
    chain.check(now_unix_s)?;
    chain.role(true)?;
    let day_key = key.own_key(now_unix_s)?;
    // A clock that went back also waits, so a wrong clock cannot speed up the batches.
    if now_unix_s
        < chain
            .last_sent
            .saturating_add(u64::from(chain.min_interval_s))
    {
        return Err(Error::TooSoon);
    }
    let sticky = within_range(p)
        .map(|p| chain.sticky(p, now_unix_s))
        .transpose()?;
    let nowhere = fill(NOWHERE_BASE)?;
    let own = Zeroizing::new(core::array::from_fn(|i| {
        sticky.map_or(nowhere[i], |(c, _)| u64::from(c))
    }));
    let batch = respond(chain, day_key, key.day(), &own, CANARY, *random()?)?;
    if sticky.is_some() {
        chain.last_cell = sticky;
    }
    chain.last_sent = now_unix_s;
    Ok(batch)
}

/// A valid position outside the range of layer 3 (south of 80° S, from 84° N on) counts as no position. The
/// batch then looks like every other one, so the server cannot see that the device is in a polar region. An
/// invalid position, such as `NaN`, stays an error.
fn within_range(p: Option<LatLng>) -> Option<LatLng> {
    p.filter(|p| {
        let valid = p.lat.abs() <= 90.0 && p.lng.abs() <= 180.0;
        !(valid && (p.lat < -80.0 || p.lat >= 84.0))
    })
}

/// Fresh values from the operating system, uniform in `[base, base + FILL_RANGE)`, one per entry.
fn fill(base: u64) -> Result<Zeroizing<[u64; MAX_ENTRIES]>, Error> {
    let bytes = random::<{ 4 * MAX_ENTRIES }>()?;
    Ok(Zeroizing::new(core::array::from_fn(|i| {
        let x = u32::from_be_bytes([
            bytes[4 * i],
            bytes[4 * i + 1],
            bytes[4 * i + 2],
            bytes[4 * i + 3],
        ]);
        base + (u64::from(x) & (FILL_RANGE - 1))
    })))
}

/// B's batch with the value `own[i]` in entry `i`, `canary` in the canary entries and the random `salt`,
/// without the checks of time and position.
fn respond(
    chain: &mut ChainKey,
    day_key: &[u8; 32],
    day: u32,
    own: &[u64; MAX_ENTRIES],
    canary: u64,
    salt: [u8; 16],
) -> Result<ResponderBatch, Error> {
    chain.spend()?;
    let k_r = r_key(day_key);
    let run = chain.header();
    let canaries = chain.canaries();
    let values = (0..chain.entries())
        .map(|i| {
            let (k1, k2) = chain.masks(i);
            let v = u64::conditional_select(&own[i], &canary, canaries[i]);
            add(mul(blinding(&k_r, &run, i, &salt), add(v, k1)), k2)
        })
        .collect();
    let batch = Batch::build(&RESPONDER, run, day, Some(salt), values, Some(day_key));
    chain.step();
    Ok(ResponderBatch(batch))
}

/// A: masks every cell within `radius_m + margin_m` of the own position for the run at the chain's current
/// counter. Advance the chain to B's counter first. `key` is A's server key of today, `p` the own position or
/// `None` without one: the batch then holds padding only and has the same size. The padding is fresh and
/// random per entry, so a peer cannot send a value that matches it. A position outside the range of
/// layer 3 counts as `None`. `now_unix_s` is the clock of this device.
///
/// A position with more candidate cells than `K`, which the tests have never found, also gives a batch of
/// padding only, so the slot looks like every other one to the server. [`client::Client::tick`] reports it
/// in [`client::Outgoing::candidates_dropped`].
///
/// A counter gives one batch: a second call at the same counter fails with `StaleCounter`. The chain stays at
/// this counter until [`finish`] has read the answer. Fails with `RunTampered` on a tampered chain, with
/// `InvalidConfig` for the chain in which this side responds, and with `Expired` after the end of the chain or
/// if `key` is not the key of today. On an error the chain stays as it was.
pub fn initiator_batch(
    chain: &mut ChainKey,
    key: &ServerKey,
    p: Option<LatLng>,
    now_unix_s: u64,
) -> Result<InitiatorBatch, Error> {
    initiator_batch_with_overflow(chain, key, p, now_unix_s).map(|(batch, _)| batch)
}

/// [`initiator_batch`], and whether the position had more candidates than `K` and the batch holds padding
/// only.
pub(crate) fn initiator_batch_with_overflow(
    chain: &mut ChainKey,
    key: &ServerKey,
    p: Option<LatLng>,
    now_unix_s: u64,
) -> Result<(InitiatorBatch, bool), Error> {
    chain.check(now_unix_s)?;
    chain.role(false)?;
    let day_key = key.own_key(now_unix_s)?;
    let rho = f64::from(chain.radius_m) + f64::from(chain.margin_m);
    let set = match within_range(p) {
        Some(p) => candidates(chain.side_m, p, rho)?,
        None => Vec::new(),
    };
    let (set, overflow) = at_most_k(set, chain.k);
    let set = Zeroizing::new(set);
    Ok((
        ask(chain, day_key, key.day(), &set, &*fill(PAD_BASE)?)?,
        overflow,
    ))
}

/// The candidates, or none if there are more than `k`. An error there would leave the slot without a batch,
/// and the server would see that the position lies where the candidate set is unusually large.
fn at_most_k(mut set: Vec<u32>, k: u8) -> (Vec<u32>, bool) {
    if set.len() > usize::from(k) {
        set.zeroize();
        set.clear();
        return (set, true);
    }
    (set, false)
}

/// A's batch for the candidate cells `set`, padded with `pads`, without the checks of time and position.
fn ask(
    chain: &mut ChainKey,
    day_key: &[u8; 32],
    day: u32,
    set: &[u32],
    pads: &[u64; MAX_ENTRIES],
) -> Result<InitiatorBatch, Error> {
    // The tests show that no allowed setting gives more than K candidates.
    if set.len() > usize::from(chain.k) {
        return Err(Error::Internal);
    }
    chain.spend()?;
    let mut padded = Zeroizing::new(*pads);
    for (slot, &c) in padded.iter_mut().zip(set) {
        *slot = u64::from(c);
    }
    let canaries = chain.canaries();
    // The k-th entry that is not a canary takes the k-th candidate. Selected by masks, not branches, so the
    // timing does not show the canary positions. The number of candidates does show: the loop above and the
    // search for them depend on it.
    let mut next = 0u8;
    let values = (0..chain.entries())
        .map(|i| {
            let mut a = pads[i];
            for (j, &c) in padded.iter().enumerate().take(usize::from(chain.k)) {
                a = u64::conditional_select(&a, &c, next.ct_eq(&(j as u8)));
            }
            a = u64::conditional_select(&a, &CANARY, canaries[i]);
            next += (!canaries[i]).unwrap_u8();
            add(a, chain.masks(i).0)
        })
        .collect();
    let batch = Batch::build(&INITIATOR, chain.header(), day, None, values, Some(day_key));
    Ok(InitiatorBatch(batch))
}

/// What the server keeps per pair and direction: the highest counter and the unanswered batches from B.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PetServerState {
    run: Option<(PairId, u8)>,
    last_counter: u64,
    revision: u64,
    pending: Vec<Pending>,
}

/// A batch from B that waits for its one answer.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pending {
    counter: u64,
    /// Server time at which the batch arrived.
    received_unix_s: u64,
    m_b: Vec<u64>,
    /// The `r_i` of the batch, computed when it arrived. The answer then needs no day key of B, so the
    /// maximum age does not depend on how long the server keeps day keys.
    r: Blinding,
}

/// The `r_i` of one batch of B. Erased when dropped and never printed.
#[derive(Clone)]
struct Blinding(Zeroizing<Vec<u64>>);

impl PartialEq for Blinding {
    fn eq(&self, other: &Self) -> bool {
        // The length is not secret; the values are compared in constant time.
        self.0.len() == other.0.len() && bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

impl Eq for Blinding {}

impl core::fmt::Debug for Blinding {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Blinding(..)")
    }
}

impl PetServerState {
    /// Highest counter seen from B.
    pub fn last_counter(&self) -> u64 {
        self.last_counter
    }

    /// Number of changes so far. [`server_store`] and [`server_eval`] return a state with the next revision.
    ///
    /// Store a new state only if the stored one still has the revision the call started from, for example
    /// with `UPDATE ... WHERE revision = ?`. Two calls that start from the same state then cannot both
    /// save, and only the one that saved may send its answer.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Counter of each batch from B that A can still test against. The server tells A these.
    pub fn pending(&self) -> Vec<u64> {
        self.pending.iter().map(|m| m.counter).collect()
    }

    /// Format v4: version `0x04`, type `0x0D`, bound flag, pair 16 B, direction, highest counter u64, revision
    /// u64, count u8, each pending batch as counter u64, time of arrival u64, `n` u8, `n` × `m_B` 5 B and
    /// `n` × `r` 5 B. The `r_i` are secret: store the state like a key.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let (pair_id, direction) = self.run.unwrap_or_default();
        // Exact length up front: a Vec that grows leaves unerased copies of the r_i on the heap.
        let len = 3
            + 16
            + 1
            + 8
            + 8
            + 1
            + self
                .pending
                .iter()
                .map(|m| 8 + 8 + 1 + 10 * m.m_b.len())
                .sum::<usize>();
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.extend([
            SERVER_STATE_VERSION,
            TYPE_SERVER_STATE,
            u8::from(self.run.is_some()),
        ]);
        out.extend(pair_id);
        out.push(direction);
        out.extend(self.last_counter.to_be_bytes());
        out.extend(self.revision.to_be_bytes());
        out.push(self.pending.len() as u8);
        for m in &self.pending {
            out.extend(m.counter.to_be_bytes());
            out.extend(m.received_unix_s.to_be_bytes());
            out.push(m.m_b.len() as u8);
            for v in m.m_b.iter().chain(m.r.0.iter()) {
                out.extend(&v.to_be_bytes()[3..]);
            }
        }
        debug_assert_eq!(out.len(), len, "the length above must match the format");
        out
    }

    /// Empty input is the state before the first batch. Only format version 4 is accepted.
    pub fn from_bytes(bytes: &[u8]) -> Result<PetServerState, Error> {
        if bytes.is_empty() {
            return Ok(PetServerState::default());
        }
        let mut r =
            Reader::header_of_version(bytes, SERVER_STATE_VERSION, None, TYPE_SERVER_STATE)?;
        let bound = r.u8()?;
        let run = (r.array()?, r.u8()?);
        let (last_counter, revision) = (r.u64()?, r.u64()?);
        let mut pending = Vec::new();
        for _ in 0..r.u8()? {
            let (counter, received_unix_s, n) = (r.u64()?, r.u64()?, r.u8()?);
            let mut value = || -> Result<u64, Error> {
                Ok(r.array::<5>()?
                    .iter()
                    .fold(0, |acc, &b| acc << 8 | u64::from(b)))
            };
            let m_b = (0..n).map(|_| value()).collect::<Result<Vec<_>, _>>()?;
            // Exact capacity, wrapped before the first push: collecting into a Result grows the Vec step by
            // step and an early error would drop it without erasing it.
            let mut r_i = Zeroizing::new(Vec::with_capacity(usize::from(n)));
            for _ in 0..n {
                r_i.push(value()?);
            }
            let r = Blinding(r_i);
            pending.push(Pending {
                counter,
                received_unix_s,
                m_b,
                r,
            });
        }
        r.end()?;
        let valid = bound <= 1
            && run.1 <= 1
            // Only a bound state can hold batches or a counter; server_eval relies on the pair check.
            && (bound == 1 || (pending.is_empty() && last_counter == 0))
            && pending.len() <= MAX_PENDING
            && pending.windows(2).all(|w| w[0].counter < w[1].counter)
            && pending.iter().all(|m| {
                m.counter <= last_counter
                    && (1..=MAX_ENTRIES).contains(&m.m_b.len())
                    && m.m_b.iter().all(|&v| v < P)
                    && m.r.0.iter().all(|&v| (1..P).contains(&v))
            });
        if !valid {
            return Err(Error::Malformed);
        }
        Ok(PetServerState {
            run: (bound == 1).then_some(run),
            last_counter,
            revision,
            pending,
        })
    }
}

/// Server: accepts a batch from B if its tag is right and its counter is larger than every counter before.
///
/// `b_key` is the server key of the account that holds B's role for this pair and direction (see
/// [`PairBinding`]); advance it to `at_unix_s`, the server's clock, first. [`server_eval`] answers the batch
/// only while it is young enough.
///
/// Fails with `Expired` if the batch's day is neither today, nor yesterday within the grace period, nor
/// tomorrow within the last 300 s before midnight UTC (a device clock that runs ahead), with
/// `AuthFailed` if the tag does not match, with `Malformed` for another pair or direction than the state's and
/// with `StaleCounter` for a counter that is not larger. The state is never changed in place.
pub fn server_store(
    b_key: &ServerKey,
    s: &PetServerState,
    b: &ResponderBatch,
    at_unix_s: u64,
) -> Result<PetServerState, Error> {
    let b = &b.0;
    let day_key = b_key.day_key(b.day, at_unix_s)?;
    b.check_tag(&day_key)?;
    let run = (b.header.pair_id, b.header.direction);
    if s.run.is_some_and(|r| r != run) {
        return Err(Error::Malformed);
    }
    if b.header.counter <= s.last_counter {
        return Err(Error::StaleCounter);
    }
    let mut s = s.clone();
    s.run = Some(run);
    s.last_counter = b.header.counter;
    s.revision = s.revision.wrapping_add(1);
    // A ResponderBatch always has a salt: its layout reads one.
    let salt = b.salt.ok_or(Error::Malformed)?;
    let k_r = r_key(&day_key);
    let r = (0..b.values.len())
        .map(|i| blinding(&k_r, &b.header, i, &salt))
        .collect();
    s.pending.push(Pending {
        counter: b.header.counter,
        received_unix_s: at_unix_s,
        m_b: b.values.clone(),
        r: Blinding(Zeroizing::new(r)),
    });
    let excess = s.pending.len().saturating_sub(MAX_PENDING);
    s.pending.drain(..excess);
    Ok(s)
}

/// Server: answers A's batch with `m_i = r_i · m_A,i - m_B,i` and removes B's batch from the state, together
/// with every other batch of B that arrived more than `max_age_s` seconds ago.
///
/// `a_key` is the server key of the account that asks; advance it to `at_unix_s`, the server's clock, first.
/// The `r_i` were computed from B's key of the day when B's batch arrived ([`server_store`]).
///
/// Fails with `AuthFailed` if A's tag does not match, with `Expired` if A's day is not valid or if B's batch
/// arrived more than `max_age_s` seconds ago, with `StaleCounter` if no batch of B has
/// this counter, and with `Malformed` for another pair, direction or number of entries.
///
/// The application must store the returned state before it sends the answer, and only if the stored state
/// still has the revision this call started from ([`PetServerState::revision`]). Otherwise two answers to
/// the same batch of B can be forced.
pub fn server_eval(
    a_key: &ServerKey,
    s: &PetServerState,
    a: &InitiatorBatch,
    at_unix_s: u64,
    max_age_s: u32,
) -> Result<(ServerBatch, PetServerState), Error> {
    let a = &a.0;
    a.check_tag(&*a_key.day_key(a.day, at_unix_s)?)?;
    if s.run
        .is_some_and(|r| r != (a.header.pair_id, a.header.direction))
    {
        return Err(Error::Malformed);
    }
    let at = s
        .pending
        .iter()
        .position(|m| m.counter == a.header.counter)
        .ok_or(Error::StaleCounter)?;
    let from_b = &s.pending[at];
    if from_b.m_b.len() != a.values.len() {
        return Err(Error::Malformed);
    }
    if at_unix_s.saturating_sub(from_b.received_unix_s) > u64::from(max_age_s) {
        return Err(Error::Expired);
    }
    let values = a
        .values
        .iter()
        .zip(&from_b.m_b)
        .zip(from_b.r.0.iter())
        .map(|((&m_a, &m_b), &r)| sub(mul(r, m_a), m_b))
        .collect();
    let mut s = s.clone();
    s.revision = s.revision.wrapping_add(1);
    // B's batch is used up, and every batch too old to be answered goes with it, so its r_i leave the state.
    let (counter, max_age) = (a.header.counter, u64::from(max_age_s));
    s.pending
        .retain(|m| m.counter != counter && at_unix_s.saturating_sub(m.received_unix_s) <= max_age);
    let answer = Batch::build(&SERVER, a.header, 0, None, values, None);
    Ok((ServerBatch(answer), s))
}

/// A: `true` if one of A's candidate cells equals B's cell. The API never tells which one.
///
/// A result moves the chain to the next counter and erases the chain key of this run. If a canary entry
/// fails, the server or B changed the run: the call fails with `RunTampered`, erases the chain key and marks
/// the chain, so every later call fails the same way. Store the export then too. The parties need a new key
/// exchange. The error names no culprit; A cannot tell a cheating server from a cheating B.
///
/// Fails with `InvalidConfig` for the chain in which this side responds, with `Malformed` for another pair,
/// direction or number of entries and with `StaleCounter` for another counter or a counter at which this chain
/// sent no batch; the chain then stays as it was. If no answer arrives, the chain key stays until the next
/// [`ChainKey::advance`].
pub fn finish(chain: &mut ChainKey, m: &ServerBatch) -> Result<bool, Error> {
    if chain.tampered {
        return Err(Error::RunTampered);
    }
    chain.role(false)?;
    let m = &m.0;
    if (m.header.pair_id, m.header.direction) != (chain.pair_id, chain.direction)
        || m.values.len() != chain.entries()
    {
        return Err(Error::Malformed);
    }
    // An answer at a counter without an own batch is not an answer to A, and must not end the chain. Counter 0
    // counts as spent, but it belongs to no run.
    if chain.counter == 0 || m.header.counter != chain.counter || !chain.spent {
        return Err(Error::StaleCounter);
    }
    let canaries = chain.canaries();
    // Every entry is evaluated, without an early exit and without a branch on its result.
    let (mut intact, mut hit) = (Choice::from(1), Choice::from(0));
    for (i, &value) in m.values.iter().enumerate() {
        let zero = add(value, chain.masks(i).1).ct_eq(&0);
        intact &= !canaries[i] | zero;
        hit |= !canaries[i] & zero;
    }
    // Public: the call fails here. Which canary failed does not show.
    if !reveal(intact) {
        chain.tampered = true;
        chain.key.zeroize();
        return Err(Error::RunTampered);
    }
    chain.step();
    Ok(bool::from(hit))
}

/// `x mod (2^32 + c)` for a small `c`, without a division that depends on secret values.
fn reduce(x: u128, c: u64) -> u64 {
    let m = (1u64 << 32) + c;
    let limb = |i: u32| (x >> (32 * i)) as u64 & 0xFFFF_FFFF;
    // 2^32 = -c, 2^64 = c^2 and 2^96 = -c^3 modulo m. A multiple of m keeps the sum positive.
    let t = limb(0) + c * c * limb(2) + (c + c * c * c) * m - c * limb(1) - c * c * c * limb(3);
    // t is below 2^45. Fold once more: the result lies between 0 and 2m.
    let t = (t & 0xFFFF_FFFF) + m - c * (t >> 32);
    // Subtract m if t >= m. The Choice keeps the compiler from making a branch of the selection.
    let reduced = t.wrapping_sub(m);
    let below = Choice::from((reduced >> 63) as u8);
    u64::conditional_select(&reduced, &t, below)
}

fn add(a: u64, b: u64) -> u64 {
    reduce(u128::from(a) + u128::from(b), 15)
}

fn sub(a: u64, b: u64) -> u64 {
    reduce(u128::from(a) + u128::from(P - b), 15)
}

fn mul(a: u64, b: u64) -> u64 {
    reduce(u128::from(a) * u128::from(b), 15)
}

#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod constant_time;
#[cfg(test)]
mod tests;
