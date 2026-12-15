// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Private equality test after Narayanan et al. (NDSS 2011), protocol 2, with the deviations of the whitepaper:
//! the pair, the direction and the grid enter the PRF, the server answers each message from B once,
//! counters only increase, and the pair key is ratcheted. The side length enters the chain, and a chain has an
//! end and a minimum interval between two messages of B in the same grid.

use super::{PairId, PairKey, hmac_sha256, random};
use crate::Error;
use crate::grid::{EARTH_RADIUS_M, LatLng, validate};
use crate::wire::{Reader, VERSION, message};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The prime 2^32 + 15. Locations are 32-bit numbers, all protocol values are numbers modulo p.
const P: u64 = (1 << 32) + 15;
const PET_LABEL: &[u8] = b"libproximity/v1/pet";
const CHAIN_LABEL: &[u8] = b"libproximity/v2/chain";
const STEP_LABEL: &[u8] = b"libproximity/v2/step";
const TYPE_SERVER_STATE: u8 = 0x0D;
const TYPE_CHAIN_KEY: u8 = 0x10;
/// `ChainKey` is the only format in version 2. Every other format stays in version 1.
const CHAIN_VERSION: u8 = 0x02;
/// Longest time a chain may run before the parties need a new key exchange: 30 days.
pub const MAX_CHAIN_LIFETIME_S: u64 = 30 * 86_400;
/// Largest number of chain steps in one call. A counter from the network must not buy unbounded work.
const MAX_STEPS: u64 = 1 << 20;
/// Messages from B that the server keeps unanswered. Older ones are dropped.
const MAX_PENDING: usize = 32;
/// Version, type, pair 16 B, direction, counter u64, grid, value 5 B.
const MSG_LEN: usize = 33;
/// The message from B also carries its salt, before the value.
const SALTED_MSG_LEN: usize = MSG_LEN + 16;

/// Random value B draws for each of its messages. It enters r, so two pairs of one device never share an r,
/// whatever their `pair_id` is. It is not secret: the server reads it.
type Salt = [u8; 16];

/// Number of the hexagonal cell of `p` in grid 0, 1 or 2 with side length `side_m` (at least 1000 m).
///
/// Two points of one latitude strip that are closer than `sqrt(3)/2 * side_m` share a cell in at least one grid.
/// A hexagon that the edge of the strip or the 180th meridian cuts is not a cell of its own: its points count
/// toward a complete hexagon next to it.
pub(crate) fn cell(grid: u8, side_m: u32, p: LatLng) -> Result<u32, Error> {
    if grid > 2 || side_m < 1000 {
        return Err(Error::InvalidConfig);
    }
    let (lat, lng) = validate(p)?;
    let a = f64::from(side_m);

    // Strip of one degree of latitude, laid out flat. It reaches from -half_width to half_width and is `height` high.
    let south = lat.floor();
    let t = south as i64 + 90;
    let half_width = EARTH_RADIUS_M * (south + 0.5).to_radians().cos() * core::f64::consts::PI;
    let height = EARTH_RADIUS_M.to_radians();
    let x = EARTH_RADIUS_M * (south + 0.5).to_radians().cos() * lng.to_radians();
    // The second grid is shifted by (0, a), the third by (0, -a).
    let shift = [0.0, a, -a][usize::from(grid)];
    let y = EARTH_RADIUS_M * (lat - south).to_radians() - shift;

    // Nearest centre among the rounded axial coordinate and its neighbours. Centres are at
    // (sqrt(3) * a * (q + r/2), 1.5 * a * r). On a tie the smaller r wins, then the smaller q.
    let sqrt3 = 3f64.sqrt();
    let r0 = (y / (1.5 * a)).round() as i64;
    let q0 = (x / (sqrt3 * a) - r0 as f64 / 2.0).round() as i64;
    let mut best: Option<(f64, i64, i64)> = None;
    for r in r0 - 1..=r0 + 1 {
        for q in q0 - 1..=q0 + 1 {
            let (dx, dy) = (
                x - sqrt3 * a * (q as f64 + r as f64 / 2.0),
                y - 1.5 * a * r as f64,
            );
            let candidate = (dx * dx + dy * dy, r, q);
            if best.is_none_or(|b| candidate < b) {
                best = Some(candidate);
            }
        }
    }
    let (_, nearest_r, nearest_q) = best.ok_or(Error::InvalidCoordinate)?;

    // A hexagon reaches from a below its centre to a above it. In the rows from `first_row` to `last_row` no
    // hexagon is cut by the south or north edge of the strip. A point of another row counts toward the nearest
    // of these rows, and there toward the hexagon with the nearest centre. On a tie the smaller q wins.
    let first_row = ((a - shift) / (1.5 * a)).ceil() as i64;
    let last_row = ((height - shift - a) / (1.5 * a)).floor() as i64;
    // A strip lower than a hexagon has no such row. Then the lowest row counts whose hexagons start in the strip.
    let r = nearest_r.clamp(first_row, last_row.max(first_row));
    let q = if r == nearest_r {
        nearest_q
    } else {
        (x / (sqrt3 * a) - r as f64 / 2.0 - 0.5).ceil() as i64
    };
    // A hexagon is sqrt(3) * a wide. In a row, the 180th meridian cuts the hexagons outside `first_q..=last_q`.
    // Their points count toward the nearest hexagon inside.
    let columns = half_width / (sqrt3 * a) - 0.5;
    let first_q = (-columns - r as f64 / 2.0).ceil() as i64;
    let last_q = (columns - r as f64 / 2.0).floor() as i64;
    let q = q.clamp(first_q, last_q.max(first_q));

    // For side lengths from 1000 m both fields fit. The check guards the encoding.
    let (r, q) = (r + 2, q + 32_768);
    if !(0..256).contains(&r) || !(0..65_536).contains(&q) {
        return Err(Error::InvalidCoordinate);
    }
    Ok((t << 24 | r << 16 | q) as u32)
}

/// Chain key of one direction with its counter and settings. Erased when dropped.
pub struct ChainKey {
    key: Zeroizing<[u8; 32]>,
    pair_id: PairId,
    direction: u8,
    counter: u64,
    /// The counter already gave its message, or it is counter 0, which belongs to no run.
    spent: bool,
    /// Side length of the hexagons. It enters the first chain key, so both sides must use the same.
    side_m: u32,
    /// After this time the chain gives no message.
    not_after: u64,
    /// Shortest time between two messages of B in the same grid.
    min_interval_s: u32,
    /// Time of B's last message per grid, 0 before the first one.
    last_sent: [u64; 3],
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

/// Starts one chain per direction and consumes the pair key. The first chain (direction `0x00`) is for runs
/// in which the side that started the key exchange responds, the second (`0x01`) for the other runs.
///
/// `side_m` is the side length of the hexagons, at least 1000 m. Both sides must use the same value: with
/// different values every run reads "not in the same cell". After `not_after_unix_s` the chains give no
/// message, and the parties run a new key exchange. It lies after `now_unix_s` and at most
/// [`MAX_CHAIN_LIFETIME_S`] later. `min_interval_s` is the shortest time between two messages of B in the
/// same grid and must not be 0. `now_unix_s` is the clock of this device.
///
/// Fails with `InvalidConfig` if a value is out of range. The pair key is dropped then too.
pub fn chains(
    k_ab: PairKey,
    pair_id: PairId,
    side_m: u32,
    not_after_unix_s: u64,
    min_interval_s: u32,
    now_unix_s: u64,
) -> Result<(ChainKey, ChainKey), Error> {
    if side_m < 1000
        || min_interval_s == 0
        || not_after_unix_s <= now_unix_s
        || not_after_unix_s - now_unix_s > MAX_CHAIN_LIFETIME_S
    {
        return Err(Error::InvalidConfig);
    }
    let chain = |direction: u8| ChainKey {
        key: hmac_sha256(
            k_ab.bytes(),
            &[CHAIN_LABEL, &pair_id, &[direction], &side_m.to_be_bytes()],
        ),
        pair_id,
        direction,
        counter: 0,
        spent: true,
        side_m,
        not_after: not_after_unix_s,
        min_interval_s,
        last_sent: [0; 3],
    };
    Ok((chain(0), chain(1)))
}

impl ChainKey {
    /// Length of the exported form in bytes.
    pub const LEN: usize = 2 + 16 + 1 + 8 + 1 + 4 + 8 + 4 + 3 * 8 + 32;

    /// Counter value this chain key belongs to. 0 before the first run.
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// `0x00` or `0x01`.
    pub fn direction(&self) -> u8 {
        self.direction
    }

    /// After this time the chain gives no message.
    pub fn not_after_unix_s(&self) -> u64 {
        self.not_after
    }

    /// Advances the chain to a larger counter and erases the old chain keys.
    ///
    /// A run leaves the chain at the next counter, so a step to the current counter does nothing as long as
    /// that counter has not given its message.
    ///
    /// Fails with `StaleCounter` if `to_ctr` is smaller than the current counter, or equal to it once it gave
    /// its message. Fails with `Malformed` if `to_ctr` is more than 2^20 steps ahead or the largest value of
    /// a counter, which is not used. On an error the chain stays as it was.
    pub fn advance(&mut self, to_ctr: u64) -> Result<(), Error> {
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

    /// Explicit export, so a device can keep its chain across restarts: version `0x02`, type `0x10`, pair
    /// 16 B, direction, `side_m` u32, end u64, minimum interval u32, time of the last message per grid
    /// 3 × u64, counter u64, one byte that is 1 once the counter gave its message, chain key 32 B.
    /// Store it like a key, on the device only.
    pub fn export(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(Self::LEN));
        out.extend([CHAIN_VERSION, TYPE_CHAIN_KEY]);
        out.extend(self.pair_id);
        out.push(self.direction);
        out.extend(self.side_m.to_be_bytes());
        out.extend(self.not_after.to_be_bytes());
        out.extend(self.min_interval_s.to_be_bytes());
        for time in self.last_sent {
            out.extend(time.to_be_bytes());
        }
        out.extend(self.counter.to_be_bytes());
        out.push(u8::from(self.spent));
        out.extend(&self.key[..]);
        out
    }

    /// Reads an exported chain key.
    pub fn from_bytes(bytes: &[u8]) -> Result<ChainKey, Error> {
        let mut r = Reader::header_of_version(bytes, CHAIN_VERSION, None, TYPE_CHAIN_KEY)?;
        let (pair_id, direction) = (r.array()?, r.u8()?);
        let (side_m, not_after, min_interval_s) = (r.u32()?, r.u64()?, r.u32()?);
        let last_sent = [r.u64()?, r.u64()?, r.u64()?];
        let (counter, spent) = (r.u64()?, r.u8()?);
        let chain = ChainKey {
            pair_id,
            direction,
            counter,
            spent: spent == 1,
            side_m,
            not_after,
            min_interval_s,
            last_sent,
            key: Zeroizing::new(r.array()?),
        };
        r.end()?;
        // The largest counter value is not used, so a step after a run always exists.
        if direction > 1 || spent > 1 || counter == u64::MAX || side_m < 1000 || min_interval_s == 0
        {
            return Err(Error::Malformed);
        }
        Ok(chain)
    }

    /// The checks a message runs before it uses up the counter, so that an error leaves the chain as it was.
    /// Returns the number of the cell of `p` in `grid`.
    fn check(&self, grid: u8, p: LatLng, now_unix_s: u64) -> Result<u32, Error> {
        if grid > 2 {
            return Err(Error::InvalidConfig);
        }
        if now_unix_s > self.not_after {
            return Err(Error::Expired);
        }
        cell(grid, self.side_m, p)
    }

    /// Uses up the current counter for one message in `grid`.
    ///
    /// Two messages at one counter would show the server the difference of the two cells, so the second one
    /// fails with `StaleCounter`.
    fn spend(&mut self, grid: u8) -> Result<(), Error> {
        if grid > 2 {
            return Err(Error::InvalidConfig);
        }
        if self.spent {
            return Err(Error::StaleCounter);
        }
        self.spent = true;
        Ok(())
    }

    /// `(k1, k2)` of the current run.
    fn masks(&self, grid: u8) -> (u64, u64) {
        let (x1, x2) = prf(
            &self.key[..],
            &self.pair_id,
            self.direction,
            self.counter,
            grid,
            &[],
        );
        (reduce(x1, 15), reduce(x2, 15))
    }

    fn header(&self, grid: u8) -> Fields {
        Fields {
            pair_id: self.pair_id,
            direction: self.direction,
            counter: self.counter,
            grid,
            salt: None,
            value: 0,
        }
    }
}

/// The fields every message of the equality test carries.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Fields {
    pair_id: PairId,
    direction: u8,
    counter: u64,
    grid: u8,
    /// Only in the message from B.
    salt: Option<Salt>,
    value: u64,
}

impl Fields {
    /// `bytes` is a whole message of one of the two lengths.
    fn parse(bytes: &[u8]) -> Result<Fields, Error> {
        let mut r = Reader {
            rest: bytes.get(2..).ok_or(Error::Malformed)?,
        };
        let mut fields = Fields {
            pair_id: r.array()?,
            direction: r.u8()?,
            counter: r.u64()?,
            grid: r.u8()?,
            salt: None,
            value: 0,
        };
        if bytes.len() == SALTED_MSG_LEN {
            fields.salt = Some(r.array()?);
        }
        let value: [u8; 5] = r.array()?;
        r.end()?;
        fields.value = value.iter().fold(0, |acc, &b| acc << 8 | u64::from(b));
        // The receiver rejects values that are not smaller than p.
        if fields.value >= P || fields.direction > 1 || fields.grid > 2 {
            return Err(Error::Malformed);
        }
        Ok(fields)
    }

    fn encode(&self, value: u64) -> [Vec<u8>; 1] {
        let mut out = Vec::with_capacity(SALTED_MSG_LEN - 2);
        out.extend(self.pair_id);
        out.push(self.direction);
        out.extend(self.counter.to_be_bytes());
        out.push(self.grid);
        out.extend(self.salt.iter().flatten());
        out.extend(&value.to_be_bytes()[3..]);
        [out]
    }

    /// Same pair, direction and grid.
    fn same_run(&self, other: &Fields) -> bool {
        (self.pair_id, self.direction, self.grid) == (other.pair_id, other.direction, other.grid)
    }
}

macro_rules! pet_message {
    ($(#[$doc:meta])* $name:ident, $len:expr, $msg_type:expr) => {
        message!($(#[$doc])* $name, $len, None, $msg_type, |bytes| Fields::parse(bytes).map(drop));

        impl $name {
            /// Identifier of the pair.
            pub fn pair_id(&self) -> PairId {
                self.fields().pair_id
            }

            /// `0x00` if the responding side started the key exchange, otherwise `0x01`.
            pub fn direction(&self) -> u8 {
                self.fields().direction
            }

            /// Counter value of the run.
            pub fn counter(&self) -> u64 {
                self.fields().counter
            }

            /// Number of the grid, 0 to 2.
            pub fn grid(&self) -> u8 {
                self.fields().grid
            }

            fn fields(&self) -> Fields {
                // The message was checked when it was created or read.
                Fields::parse(&self.0[..]).unwrap_or(Fields { pair_id: [0; 16], direction: 0, counter: 0, grid: 0, salt: None, value: 0 })
            }

            fn new(fields: &Fields, value: u64) -> Self {
                let [body] = fields.encode(value);
                Self::build(&[&body])
            }
        }
    };
}

pet_message!(
    /// Step 1, B to the server: `m_B = r * (b + k1) + k2` and the salt of this message. Valid for one answer.
    ResponderMsg,
    SALTED_MSG_LEN,
    0x06
);
pet_message!(
    /// Step 3, A to the server: `m_A = a + k1`.
    InitiatorMsg,
    MSG_LEN,
    0x07
);
pet_message!(
    /// Step 4, the server to A: `m = r * m_A - m_B`.
    ServerMsg,
    MSG_LEN,
    0x08
);

/// B: masks the own cell for the run at the chain's current counter. Advance the chain first.
/// `k_srv` is the key B shares with the server. `p` is the own position, the chain computes its cell.
/// `now_unix_s` is the clock of this device.
///
/// A counter gives one message. The call then moves the chain to the next counter and erases the chain key
/// of this run, so the message cannot be created again: keep it until it is sent. A device that keeps the
/// chain across restarts stores its export before it sends.
///
/// Fails with `Expired` after the end of the chain and with `TooSoon` if the chain gave a message in the same
/// grid less than its minimum interval ago. Upload on a fixed schedule, never because the position changed:
/// the counters would show A that B moved. On an error the chain stays as it was.
///
/// Every message gets a fresh random salt, and the salt enters r. A copy of the chain, for example from a
/// backup, can give a second message at the same counter. The two then have different r, and the server
/// cannot compute how far B moved. From three messages at one counter it can test guesses for the cells.
pub fn responder_msg(
    chain: &mut ChainKey,
    k_srv: &PairKey,
    grid: u8,
    p: LatLng,
    now_unix_s: u64,
) -> Result<ResponderMsg, Error> {
    let own = chain.check(grid, p, now_unix_s)?;
    let last = chain.last_sent[usize::from(grid)];
    // A clock that went back also waits, so a wrong clock cannot speed up the messages.
    if now_unix_s < last.saturating_add(u64::from(chain.min_interval_s)) {
        return Err(Error::TooSoon);
    }
    let msg = respond(chain, k_srv, grid, own)?;
    chain.last_sent[usize::from(grid)] = now_unix_s;
    Ok(msg)
}

/// B's message for the cell number `own`, without the checks of time and position.
fn respond(
    chain: &mut ChainKey,
    k_srv: &PairKey,
    grid: u8,
    own: u32,
) -> Result<ResponderMsg, Error> {
    chain.spend(grid)?;
    let (k1, k2) = chain.masks(grid);
    let salt = *random()?;
    let run = Fields {
        salt: Some(salt),
        ..chain.header(grid)
    };
    let r = blinding(k_srv, &run, &salt);
    let msg = ResponderMsg::new(&run, add(mul(r, add(u64::from(own), k1)), k2));
    chain.step();
    Ok(msg)
}

/// A: masks the own cell for the run at the chain's current counter. Advance the chain to B's counter first.
/// `p` is the own position, the chain computes its cell. `now_unix_s` is the clock of this device.
///
/// A counter gives one message: a second call at the same counter fails with `StaleCounter`. The chain
/// stays at this counter until [`finish`] has read the answer. Fails with `Expired` after the end of the
/// chain. On an error the chain stays as it was.
pub fn initiator_msg(
    chain: &mut ChainKey,
    grid: u8,
    p: LatLng,
    now_unix_s: u64,
) -> Result<InitiatorMsg, Error> {
    let own = chain.check(grid, p, now_unix_s)?;
    ask(chain, grid, own)
}

/// A's message for the cell number `own`, without the checks of time and position.
fn ask(chain: &mut ChainKey, grid: u8, own: u32) -> Result<InitiatorMsg, Error> {
    chain.spend(grid)?;
    let (k1, _) = chain.masks(grid);
    Ok(InitiatorMsg::new(
        &chain.header(grid),
        add(u64::from(own), k1),
    ))
}

/// What the server keeps per pair and direction: the highest counter and the unanswered messages from B.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PetServerState {
    run: Option<(PairId, u8)>,
    last_counter: u64,
    revision: u64,
    pending: Vec<Pending>,
}

/// A message from B that waits for its one answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pending {
    counter: u64,
    grid: u8,
    /// Server time at which the message arrived.
    received_unix_s: u64,
    salt: Salt,
    m_b: u64,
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

    /// Counter and grid of each message from B that A can still test against. Step 2: the server tells A these.
    pub fn pending(&self) -> Vec<(u64, u8)> {
        self.pending.iter().map(|m| (m.counter, m.grid)).collect()
    }

    /// Format v1: version, type `0x0D`, bound flag, pair 16 B, direction, highest counter u64, revision u64,
    /// count u8, each pending message as counter u64, grid, time of arrival u64, salt 16 B and `m_B` 5 B.
    pub fn to_bytes(&self) -> Vec<u8> {
        let (pair_id, direction) = self.run.unwrap_or_default();
        let mut out = vec![VERSION, TYPE_SERVER_STATE, u8::from(self.run.is_some())];
        out.extend(pair_id);
        out.push(direction);
        out.extend(self.last_counter.to_be_bytes());
        out.extend(self.revision.to_be_bytes());
        out.push(self.pending.len() as u8);
        for m in &self.pending {
            out.extend(m.counter.to_be_bytes());
            out.push(m.grid);
            out.extend(m.received_unix_s.to_be_bytes());
            out.extend(m.salt);
            out.extend(&m.m_b.to_be_bytes()[3..]);
        }
        out
    }

    /// Empty input is the state before the first message.
    pub fn from_bytes(bytes: &[u8]) -> Result<PetServerState, Error> {
        if bytes.is_empty() {
            return Ok(PetServerState::default());
        }
        let mut r = Reader::header(bytes, None, TYPE_SERVER_STATE)?;
        let bound = r.u8()?;
        let run = (r.array()?, r.u8()?);
        let (last_counter, revision) = (r.u64()?, r.u64()?);
        let mut pending = Vec::new();
        for _ in 0..r.u8()? {
            pending.push(Pending {
                counter: r.u64()?,
                grid: r.u8()?,
                received_unix_s: r.u64()?,
                salt: r.array()?,
                m_b: r
                    .array::<5>()?
                    .iter()
                    .fold(0, |acc, &b| acc << 8 | u64::from(b)),
            });
        }
        r.end()?;
        let valid = bound <= 1
            && run.1 <= 1
            && pending.len() <= MAX_PENDING
            && pending
                .iter()
                .all(|m| m.counter <= last_counter && m.grid <= 2 && m.m_b < P);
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

/// Server, step 1: accepts a message from B if its counter is larger than every counter before.
///
/// `at_unix_s` is the server's clock. [`server_eval`] answers the message only while it is young enough.
pub fn server_store(
    s: &PetServerState,
    b: &ResponderMsg,
    at_unix_s: u64,
) -> Result<PetServerState, Error> {
    let b = b.fields();
    if s.run.is_some_and(|run| run != (b.pair_id, b.direction)) {
        return Err(Error::Malformed);
    }
    if b.counter <= s.last_counter {
        return Err(Error::StaleCounter);
    }
    let mut s = s.clone();
    s.run = Some((b.pair_id, b.direction));
    s.last_counter = b.counter;
    s.revision = s.revision.wrapping_add(1);
    s.pending.push(Pending {
        counter: b.counter,
        grid: b.grid,
        received_unix_s: at_unix_s,
        salt: b.salt.ok_or(Error::Malformed)?,
        m_b: b.value,
    });
    let excess = s.pending.len().saturating_sub(MAX_PENDING);
    s.pending.drain(..excess);
    Ok(s)
}

/// Server, step 4: answers with `m = r * m_A - m_B` and removes `m_B` from the state.
///
/// Fails with `Expired` if `m_B` arrived more than `max_age_s` seconds before `at_unix_s`, the server's
/// clock. A peer then cannot test against an old position or save up messages for later.
///
/// The application must store the returned state before it sends the answer, and only if the stored state
/// still has the revision this call started from ([`PetServerState::revision`]). Otherwise two answers to
/// the same `m_B` can be forced. `k_srv` is the key the server shares with B.
pub fn server_eval(
    k_srv: &PairKey,
    s: &PetServerState,
    a: &InitiatorMsg,
    at_unix_s: u64,
    max_age_s: u32,
) -> Result<(ServerMsg, PetServerState), Error> {
    let a = a.fields();
    if s.run != Some((a.pair_id, a.direction)) && s.run.is_some() {
        return Err(Error::Malformed);
    }
    let at = s
        .pending
        .iter()
        .position(|m| m.counter == a.counter)
        .ok_or(Error::StaleCounter)?;
    let from_b = s.pending[at];
    if from_b.grid != a.grid {
        return Err(Error::Malformed);
    }
    if at_unix_s.saturating_sub(from_b.received_unix_s) > u64::from(max_age_s) {
        return Err(Error::Expired);
    }
    let mut s = s.clone();
    s.revision = s.revision.wrapping_add(1);
    s.pending.remove(at);
    let m = sub(mul(blinding(k_srv, &a, &from_b.salt), a.value), from_b.m_b);
    Ok((ServerMsg::new(&a, m), s))
}

/// A, step 5: `true` if both parties are in the same cell of this grid.
///
/// A result moves the chain to the next counter and erases the chain key of this run. On an error the chain
/// stays as it was. If no answer arrives, the chain key stays until the next [`ChainKey::advance`].
pub fn finish(chain: &mut ChainKey, grid: u8, m: &ServerMsg) -> Result<bool, Error> {
    let m = m.fields();
    if !m.same_run(&chain.header(grid)) {
        return Err(Error::Malformed);
    }
    if m.counter != chain.counter {
        return Err(Error::StaleCounter);
    }
    let (_, k2) = chain.masks(grid);
    let same = bool::from(add(m.value, k2).ct_eq(&0));
    chain.step();
    Ok(same)
}

/// F: HMAC-SHA-256 over label, pair, direction, counter, grid and `salt`, split into two 128-bit numbers.
/// `salt` is empty for k1 and k2 and has 16 bytes for r. The two uses have different keys.
fn prf(
    key: &[u8],
    pair_id: &PairId,
    direction: u8,
    counter: u64,
    grid: u8,
    salt: &[u8],
) -> (u128, u128) {
    let out = hmac_sha256(
        key,
        &[
            PET_LABEL,
            pair_id,
            &[direction],
            &counter.to_be_bytes(),
            &[grid],
            salt,
        ],
    );
    let half = |i: usize| u128::from_be_bytes(out[i..i + 16].try_into().unwrap_or_default());
    (half(0), half(16))
}

/// `r = (X1 mod (p - 1)) + 1`, never 0 (FIPS 186-5, appendix A.4.1). `salt` is the one B sent with `m_B`.
fn blinding(k_srv: &PairKey, run: &Fields, salt: &Salt) -> u64 {
    let (x1, _) = prf(
        k_srv.bytes(),
        &run.pair_id,
        run.direction,
        run.counter,
        run.grid,
        salt,
    );
    reduce(x1, 14) + 1
}

/// `x mod (2^32 + c)` for a small `c`, without a division that depends on secret values.
fn reduce(x: u128, c: u64) -> u64 {
    let m = (1u64 << 32) + c;
    let limb = |i: u32| (x >> (32 * i)) as u64 & 0xFFFF_FFFF;
    // 2^32 = -c, 2^64 = c^2 and 2^96 = -c^3 modulo m. A multiple of m keeps the sum positive.
    let t = limb(0) + c * c * limb(2) + (c + c * c * c) * m - c * limb(1) - c * c * c * limb(3);
    // t is below 2^45. Fold once more: the result lies between 0 and 2m.
    let t = (t & 0xFFFF_FFFF) + m - c * (t >> 32);
    // Subtract m if t >= m, selected by a mask instead of a branch.
    let below = t.wrapping_sub(m) >> 63;
    t - m * (below ^ 1)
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

#[cfg(test)]
mod tests {
    use super::super::hex;
    use super::*;

    const PAIR: PairId = [3; 16];
    /// Server clock of the tests and the age up to which the server answers.
    const AT: u64 = 1_700_000_000;
    const MAX_AGE: u32 = 600;
    /// Settings of the chains in the tests: side length, end and minimum interval.
    const SIDE: u32 = 1000;
    const END: u64 = AT + 86_400;
    const INTERVAL: u32 = 60;

    // Most tests work with cell numbers and leave out the checks of time and position. These helpers shadow
    // the public functions inside this module.
    fn chains(k_ab: PairKey, pair_id: PairId) -> (ChainKey, ChainKey) {
        super::chains(k_ab, pair_id, SIDE, END, INTERVAL, AT).unwrap()
    }

    fn responder_msg(
        chain: &mut ChainKey,
        k_srv: &PairKey,
        grid: u8,
        own: u32,
    ) -> Result<ResponderMsg, Error> {
        respond(chain, k_srv, grid, own)
    }

    fn initiator_msg(chain: &mut ChainKey, grid: u8, own: u32) -> Result<InitiatorMsg, Error> {
        ask(chain, grid, own)
    }

    const VIENNA: LatLng = LatLng {
        lat: 48.2082,
        lng: 16.3738,
    };
    const GRAZ: LatLng = LatLng {
        lat: 47.0707,
        lng: 15.4395,
    };

    /// One run in direction 0 through the public functions, with the positions of B and A.
    fn run_at(b_chain: &mut ChainKey, a_chain: &mut ChainKey, b: LatLng, a: LatLng) -> bool {
        let (_, k_srv) = keys();
        let from_b = super::responder_msg(b_chain, &k_srv, 0, b, AT).unwrap();
        let state = server_store(&PetServerState::default(), &from_b, AT).unwrap();
        a_chain.advance(from_b.counter()).unwrap();
        let ask = super::initiator_msg(a_chain, 0, a, AT).unwrap();
        let (answer, _) = server_eval(&k_srv, &state, &ask, AT, MAX_AGE).unwrap();
        finish(a_chain, 0, &answer).unwrap()
    }

    #[test]
    fn chains_need_a_valid_config() {
        let start = |side, end, interval| {
            super::chains(keys().0, PAIR, side, end, interval, AT).map(|_| ())
        };
        assert_eq!(start(SIDE, END, INTERVAL), Ok(()));
        assert_eq!(start(SIDE, AT + MAX_CHAIN_LIFETIME_S, INTERVAL), Ok(()));
        for (side, end, interval) in [
            (999, END, INTERVAL),
            (SIDE, END, 0),
            (SIDE, AT, INTERVAL),
            (SIDE, AT - 1, INTERVAL),
            (SIDE, AT + MAX_CHAIN_LIFETIME_S + 1, INTERVAL),
        ] {
            assert_eq!(start(side, end, interval), Err(Error::InvalidConfig));
        }
    }

    #[test]
    fn the_chain_computes_the_cell_from_the_position() {
        let (mut b_chain, _) = chains(keys().0, PAIR);
        let (mut a_chain, _) = chains(keys().0, PAIR);
        b_chain.advance(1).unwrap();
        assert!(run_at(&mut b_chain, &mut a_chain, VIENNA, VIENNA));
        let (mut b_chain, _) = chains(keys().0, PAIR);
        let (mut a_chain, _) = chains(keys().0, PAIR);
        b_chain.advance(1).unwrap();
        assert!(!run_at(&mut b_chain, &mut a_chain, VIENNA, GRAZ));
    }

    /// Two sides with different side lengths compare numbers of different grids. Near the prime meridian and
    /// the south edge of a strip both lengths give the same number, which would read as a match without the
    /// side length in the chain.
    #[test]
    fn different_side_lengths_never_match() {
        let here = LatLng {
            lat: 48.000_5,
            lng: 0.000_1,
        };
        assert_eq!(cell(0, 1000, here), cell(0, 2000, here));
        let start = |side| {
            super::chains(keys().0, PAIR, side, END, INTERVAL, AT)
                .unwrap()
                .0
        };
        let (mut b_chain, mut a_chain) = (start(1000), start(2000));
        b_chain.advance(1).unwrap();
        assert!(!run_at(&mut b_chain, &mut a_chain, here, here));
        let (mut b_chain, mut a_chain) = (start(1000), start(1000));
        b_chain.advance(1).unwrap();
        assert!(run_at(&mut b_chain, &mut a_chain, here, here));
    }

    #[test]
    fn a_chain_gives_no_message_after_its_end() {
        let (_, k_srv) = keys();
        let mut chain = chain_at(1);
        let before = chain.export();
        assert_eq!(
            super::responder_msg(&mut chain, &k_srv, 0, VIENNA, END + 1).unwrap_err(),
            Error::Expired
        );
        assert_eq!(
            super::initiator_msg(&mut chain, 0, VIENNA, END + 1).unwrap_err(),
            Error::Expired
        );
        assert_eq!(chain.export(), before);
        assert_eq!(chain.not_after_unix_s(), END);
        assert!(super::initiator_msg(&mut chain, 0, VIENNA, END).is_ok());
    }

    #[test]
    fn b_waits_the_minimum_interval_per_grid() {
        let (_, k_srv) = keys();
        let mut chain = chain_at(1);
        let send = |chain: &mut ChainKey, grid, at| {
            super::responder_msg(chain, &k_srv, grid, VIENNA, at).map(|_| ())
        };
        assert_eq!(send(&mut chain, 0, AT), Ok(()));
        // The other grids have intervals of their own.
        assert_eq!(send(&mut chain, 1, AT), Ok(()));
        assert_eq!(send(&mut chain, 2, AT), Ok(()));
        let before = chain.export();
        let soon = AT + u64::from(INTERVAL) - 1;
        assert_eq!(send(&mut chain, 0, soon), Err(Error::TooSoon));
        // A clock that went back waits too.
        assert_eq!(send(&mut chain, 0, AT - 1000), Err(Error::TooSoon));
        assert_eq!(chain.export(), before);
        assert_eq!(send(&mut chain, 0, soon + 1), Ok(()));
        // The time of the last message survives an export.
        let mut restored = ChainKey::from_bytes(&chain.export()).unwrap();
        assert_eq!(send(&mut restored, 0, soon + 2), Err(Error::TooSoon));
    }

    #[test]
    fn a_wrong_position_or_grid_keeps_the_chain() {
        let (_, k_srv) = keys();
        let mut chain = chain_at(1);
        let before = chain.export();
        let nowhere = LatLng {
            lat: 91.0,
            lng: 0.0,
        };
        assert_eq!(
            super::responder_msg(&mut chain, &k_srv, 0, nowhere, AT).unwrap_err(),
            Error::InvalidCoordinate
        );
        assert_eq!(
            super::initiator_msg(&mut chain, 0, nowhere, AT).unwrap_err(),
            Error::InvalidCoordinate
        );
        assert_eq!(
            super::responder_msg(&mut chain, &k_srv, 3, VIENNA, AT).unwrap_err(),
            Error::InvalidConfig
        );
        assert_eq!(chain.export(), before);
    }

    #[test]
    fn a_stored_chain_keeps_its_settings() {
        let mut bytes = chain_at(1).export().to_vec();
        assert_eq!(bytes.len(), ChainKey::LEN);
        assert_eq!(
            ChainKey::from_bytes(&bytes).unwrap().export().to_vec(),
            bytes
        );
        // Version 1 of the format is no longer read.
        bytes[0] = 1;
        assert_eq!(
            ChainKey::from_bytes(&bytes).unwrap_err(),
            Error::UnsupportedVersion
        );
        bytes[0] = 2;
        // A side length below 1000 m or no minimum interval is not a chain the library starts.
        let side = bytes[19..23].to_vec();
        bytes[19..23].copy_from_slice(&999u32.to_be_bytes());
        assert_eq!(ChainKey::from_bytes(&bytes).unwrap_err(), Error::Malformed);
        bytes[19..23].copy_from_slice(&side);
        bytes[31..35].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(ChainKey::from_bytes(&bytes).unwrap_err(), Error::Malformed);
    }

    fn keys() -> (PairKey, PairKey) {
        (
            PairKey::from_bytes([0x11; 32]),
            PairKey::from_bytes([0x22; 32]),
        )
    }

    /// The chain of direction 0 at `counter`, as each of the two devices holds it.
    fn chain_at(counter: u64) -> ChainKey {
        at(chains(keys().0, PAIR).0, counter)
    }

    /// The chain after a step to `counter`.
    fn at(mut chain: ChainKey, counter: u64) -> ChainKey {
        chain.advance(counter).unwrap();
        chain
    }

    /// One run in direction 0: B responds, A asks. Returns what A learns.
    fn run(a_cell: u32, b_cell: u32, grid: u8, counter: u64) -> bool {
        let (_, k_srv) = keys();
        let state = server_store(
            &PetServerState::default(),
            &responder_msg(&mut chain_at(counter), &k_srv, grid, b_cell).unwrap(),
            AT,
        )
        .unwrap();
        let mut a_chain = chain_at(state.pending()[0].0);
        let ask = initiator_msg(&mut a_chain, grid, a_cell).unwrap();
        let (answer, state) = server_eval(&k_srv, &state, &ask, AT, MAX_AGE).unwrap();
        assert!(state.pending().is_empty());
        finish(&mut a_chain, grid, &answer).unwrap()
    }

    /// Two peers of B whose pairs carry the same `pair_id` must not meet the same r: from `r * (a - b)` and
    /// `r * (c - b)` they could compute r and b. B draws a salt of its own per message, and the salt enters r.
    #[test]
    fn two_pairs_with_one_pair_id_do_not_share_r() {
        let (_, k_srv) = keys();
        let b = 0x30ab_cdef;
        // `r * (peer - b)`, as a peer with a pair key of its own obtains it.
        let leak = |key: [u8; 32], peer: u32| {
            let chain = || at(chains(PairKey::from_bytes(key), PAIR).0, 1);
            let state = server_store(
                &PetServerState::default(),
                &responder_msg(&mut chain(), &k_srv, 0, b).unwrap(),
                AT,
            )
            .unwrap();
            let mut own = chain();
            let ask = initiator_msg(&mut own, 0, peer).unwrap();
            let (answer, _) = server_eval(&k_srv, &state, &ask, AT, MAX_AGE).unwrap();
            add(answer.fields().value, own.masks(0).1)
        };
        // With one r for both pairs, the second value would be twice the first.
        assert_ne!(leak([2; 32], b + 2), mul(2, leak([1; 32], b + 1)));
    }

    /// A chain loaded from a backup does not know that its counter already gave a message. With one r for
    /// both messages the server would get `r * (b' - b)` and know how far B moved.
    #[test]
    fn a_copied_chain_does_not_show_the_move() {
        let (_, k_srv) = keys();
        let saved = chain_at(1).export();
        let msg = |cell| {
            let mut copy = ChainKey::from_bytes(&saved).unwrap();
            responder_msg(&mut copy, &k_srv, 0, cell).unwrap().fields()
        };
        let (first, second) = (msg(100), msg(107));
        let r = blinding(&k_srv, &first, &first.salt.unwrap());
        assert_ne!(sub(second.value, first.value), mul(r, 7));
    }

    /// Two messages at one counter would show the server the difference of the two cells: `m_A - m_A'` is
    /// `a - a'`, and `m_B - m_B'` is `r * (b - b')` with an r the server knows.
    #[test]
    fn a_counter_gives_one_message() {
        let (k_ab, k_srv) = keys();
        // Counter 0 belongs to no run.
        let (mut chain, _) = chains(k_ab, PAIR);
        assert_eq!(
            responder_msg(&mut chain, &k_srv, 0, 42).unwrap_err(),
            Error::StaleCounter
        );
        assert_eq!(
            initiator_msg(&mut chain, 0, 42).unwrap_err(),
            Error::StaleCounter
        );

        let mut chain = at(chain, 1);
        // A grid that does not exist does not use up the counter.
        assert_eq!(
            initiator_msg(&mut chain, 3, 42).unwrap_err(),
            Error::InvalidConfig
        );
        let first = initiator_msg(&mut chain, 0, 42).unwrap();
        for grid in 0..3 {
            assert_eq!(
                initiator_msg(&mut chain, grid, 43).unwrap_err(),
                Error::StaleCounter
            );
            assert_eq!(
                responder_msg(&mut chain, &k_srv, grid, 43).unwrap_err(),
                Error::StaleCounter
            );
        }
        // A stored chain remembers it.
        let mut restored = ChainKey::from_bytes(&chain.export()).unwrap();
        assert_eq!(
            initiator_msg(&mut restored, 0, 43).unwrap_err(),
            Error::StaleCounter
        );
        let mut exported = chain.export().to_vec();
        assert_eq!(exported[67], 1);
        exported[67] = 2;
        assert_eq!(
            ChainKey::from_bytes(&exported).unwrap_err(),
            Error::Malformed
        );

        // A reads the answer for the message it sent, and the next counter gives a message again.
        let state = server_store(
            &PetServerState::default(),
            &responder_msg(&mut chain_at(1), &k_srv, 0, 42).unwrap(),
            AT,
        )
        .unwrap();
        let (answer, _) = server_eval(&k_srv, &state, &first, AT, MAX_AGE).unwrap();
        assert_eq!(finish(&mut restored, 0, &answer), Ok(true));
        let mut chain = at(chain, 2);
        assert!(responder_msg(&mut chain, &k_srv, 0, 43).is_ok());
    }

    #[test]
    fn reduction_matches_the_remainder() {
        let mut x: u128 = 0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835;
        for _ in 0..20_000 {
            x = x
                .wrapping_mul(0xDA94_2042_E4DD_58B5)
                .wrapping_add(0x1234_5678_9ABC_DEF1)
                ^ (x >> 61);
            assert_eq!(u128::from(reduce(x, 15)), x % u128::from(P));
            assert_eq!(u128::from(reduce(x, 14)), x % u128::from(P - 1));
        }
        for x in [
            0,
            1,
            u128::from(P) - 1,
            u128::from(P),
            u128::from(P) + 1,
            u128::MAX,
            u128::MAX - 1,
            1 << 64,
            1 << 96,
        ] {
            assert_eq!(u128::from(reduce(x, 15)), x % u128::from(P));
            assert_eq!(u128::from(reduce(x, 14)), x % u128::from(P - 1));
        }
        assert_eq!(sub(3, 5), P - 2);
        assert_eq!(mul(P - 1, P - 1), 1);
    }

    #[test]
    fn a_learns_only_whether_the_cells_are_equal() {
        for grid in 0..3 {
            assert!(run(0xDEAD_BEEF, 0xDEAD_BEEF, grid, 1));
            assert!(run(u32::MAX, u32::MAX, grid, 9));
            assert!(run(0, 0, grid, 2));
            assert!(!run(0xDEAD_BEEF, 0xDEAD_BEEE, grid, 1));
            assert!(!run(0, u32::MAX, grid, 5));
        }
    }

    #[test]
    fn each_message_from_b_is_answered_once() {
        let (_, k_srv) = keys();
        let from_b = responder_msg(&mut chain_at(1), &k_srv, 0, 42).unwrap();
        let state = server_store(&PetServerState::default(), &from_b, AT).unwrap();
        let ask = initiator_msg(&mut chain_at(1), 0, 42).unwrap();
        let (_, state) = server_eval(&k_srv, &state, &ask, AT, MAX_AGE).unwrap();
        assert_eq!(
            server_eval(&k_srv, &state, &ask, AT, MAX_AGE).unwrap_err(),
            Error::StaleCounter
        );
        // The old message cannot be stored again either, nor any counter that is not larger.
        assert_eq!(
            server_store(&state, &from_b, AT).unwrap_err(),
            Error::StaleCounter
        );
        assert_eq!(state.last_counter(), 1);
    }

    #[test]
    fn every_change_raises_the_revision() {
        let (_, k_srv) = keys();
        let fresh = PetServerState::default();
        assert_eq!(fresh.revision(), 0);
        let stored = server_store(
            &fresh,
            &responder_msg(&mut chain_at(1), &k_srv, 0, 42).unwrap(),
            AT,
        )
        .unwrap();
        assert_eq!(stored.revision(), 1);
        let ask = initiator_msg(&mut chain_at(1), 0, 42).unwrap();
        let (_, answered) = server_eval(&k_srv, &stored, &ask, AT, MAX_AGE).unwrap();
        assert_eq!(answered.revision(), 2);
        assert_eq!(
            PetServerState::from_bytes(&answered.to_bytes())
                .unwrap()
                .revision(),
            2
        );
    }

    #[test]
    fn an_old_message_from_b_is_not_answered() {
        let (_, k_srv) = keys();
        let from_b = responder_msg(&mut chain_at(1), &k_srv, 0, 42).unwrap();
        let state = server_store(&PetServerState::default(), &from_b, AT).unwrap();
        let ask = initiator_msg(&mut chain_at(1), 0, 42).unwrap();
        let eval = |at| server_eval(&k_srv, &state, &ask, at, MAX_AGE).map(drop);
        assert_eq!(eval(AT + u64::from(MAX_AGE) + 1), Err(Error::Expired));
        assert_eq!(eval(u64::MAX), Err(Error::Expired));
        assert_eq!(eval(AT + u64::from(MAX_AGE)), Ok(()));
        // A server clock that went back does not make the message older.
        assert_eq!(eval(AT - 1), Ok(()));
        // The arrival time survives storage.
        let restored = PetServerState::from_bytes(&state.to_bytes()).unwrap();
        assert_eq!(
            server_eval(&k_srv, &restored, &ask, AT + 601, MAX_AGE).map(drop),
            Err(Error::Expired)
        );
    }

    #[test]
    fn three_grids_take_three_counters() {
        let (k_ab, k_srv) = keys();
        let (a_chain, _) = chains(PairKey::from_bytes(*k_ab.export()), PAIR);
        let (mut b_chain, _) = chains(k_ab, PAIR);
        let cells = [10, 20, 30];
        let mut state = PetServerState::default();
        for grid in 0..3u8 {
            b_chain = at(b_chain, u64::from(grid) + 1);
            state = server_store(
                &state,
                &responder_msg(&mut b_chain, &k_srv, grid, cells[usize::from(grid)]).unwrap(),
                AT,
            )
            .unwrap();
        }
        assert_eq!(state.pending(), vec![(1, 0), (2, 1), (3, 2)]);
        assert_eq!(
            PetServerState::from_bytes(&state.to_bytes()),
            Ok(state.clone())
        );

        let mut a_chain = a_chain;
        // A is in the same cell only in the second grid.
        for (grid, own, expected) in [(0u8, 11, false), (1, 20, true), (2, 31, false)] {
            a_chain = at(a_chain, u64::from(grid) + 1);
            let ask = initiator_msg(&mut a_chain, grid, own).unwrap();
            let (answer, next) = server_eval(&k_srv, &state, &ask, AT, MAX_AGE).unwrap();
            state = next;
            assert_eq!(finish(&mut a_chain, grid, &answer), Ok(expected));
        }
        assert!(state.pending().is_empty());
    }

    #[test]
    fn mismatched_runs_are_rejected() {
        let (k_ab, k_srv) = keys();
        let other_direction = || at(chains(keys().0, PAIR).1, 1);
        let state = server_store(
            &PetServerState::default(),
            &responder_msg(&mut chain_at(1), &k_srv, 0, 42).unwrap(),
            AT,
        )
        .unwrap();
        let eval = |chain: &mut ChainKey, grid| {
            server_eval(
                &k_srv,
                &state,
                &initiator_msg(chain, grid, 42).unwrap(),
                AT,
                MAX_AGE,
            )
            .map(|m| m.0)
        };

        // Other grid, other direction, other pair, other counter.
        assert_eq!(eval(&mut chain_at(1), 1).unwrap_err(), Error::Malformed);
        assert_eq!(
            eval(&mut other_direction(), 0).unwrap_err(),
            Error::Malformed
        );
        let (foreign, _) = chains(k_ab, [4; 16]);
        assert_eq!(eval(&mut at(foreign, 1), 0).unwrap_err(), Error::Malformed);
        assert_eq!(
            server_store(
                &state,
                &responder_msg(&mut other_direction(), &k_srv, 0, 42).unwrap(),
                AT
            )
            .unwrap_err(),
            Error::Malformed
        );
        assert_eq!(eval(&mut chain_at(2), 0).unwrap_err(), Error::StaleCounter);

        // A checks the answer against its own run.
        let mut chain = chain_at(1);
        let answer = eval(&mut chain, 0).unwrap();
        assert_eq!(
            finish(&mut chain, 1, &answer).unwrap_err(),
            Error::Malformed
        );
        let mut chain = at(chain, 2);
        assert_eq!(
            finish(&mut chain, 0, &answer).unwrap_err(),
            Error::StaleCounter
        );
    }

    /// The same counter gives different masks per pair, direction and grid, so the equations of the
    /// whitepaper's deviations cannot be set up.
    #[test]
    fn masks_depend_on_pair_direction_and_grid() {
        let (dir0, dir1) = chains(PairKey::from_bytes([0x11; 32]), PAIR);
        let (other, _) = chains(PairKey::from_bytes([0x11; 32]), [4; 16]);
        let (dir0, dir1, other) = (at(dir0, 1), at(dir1, 1), at(other, 1));
        assert_ne!(dir0.masks(0), dir1.masks(0));
        assert_ne!(dir0.masks(0), dir0.masks(1));
        assert_ne!(dir0.masks(0), other.masks(0));
        let k_srv = PairKey::from_bytes([0x22; 32]);
        // r depends on the pair and, within one pair, on the salt. The salts come from the generator,
        // as in responder_msg. Two different salts give the same r with a probability of about 2^-32.
        let (salt, other_salt) = (*random().unwrap(), *random().unwrap());
        let r = |chain: &ChainKey, salt: &Salt| blinding(&k_srv, &chain.header(0), salt);
        assert_ne!(r(&dir0, &salt), r(&other, &salt));
        assert_ne!(r(&dir0, &salt), r(&dir0, &other_salt));
        assert_ne!(r(&dir0, &salt), 0);
    }

    #[test]
    fn chain_only_moves_forward() {
        let (chain, _) = chains(PairKey::from_bytes([0x11; 32]), PAIR);
        assert_eq!((chain.counter(), chain.direction()), (0, 0));
        // Skipping counters equals stepping through them.
        let (again, _) = chains(PairKey::from_bytes([0x11; 32]), PAIR);
        let mut stepped = at(at(at(again, 1), 2), 5);
        let mut skipped = at(chain, 5);
        assert_eq!(*stepped.key, *skipped.key);

        let mut restored = ChainKey::from_bytes(&skipped.export()).unwrap();
        assert_eq!(skipped.export().len(), ChainKey::LEN);
        assert_eq!((restored.counter(), *restored.key), (5, *skipped.key));
        assert_eq!(restored.advance(4).unwrap_err(), Error::StaleCounter);
        assert_eq!(stepped.advance(4).unwrap_err(), Error::StaleCounter);
        assert_eq!(
            skipped.advance(5 + MAX_STEPS + 1).unwrap_err(),
            Error::Malformed
        );
    }

    #[test]
    fn a_failed_step_keeps_the_chain() {
        let mut chain = chain_at(5);
        let before = chain.export();
        assert_eq!(chain.advance(4), Err(Error::StaleCounter));
        assert_eq!(chain.advance(5 + MAX_STEPS + 1), Err(Error::Malformed));
        assert_eq!(chain.export(), before);
        chain.advance(6).unwrap();
        assert_eq!(chain.counter(), 6);
    }

    /// Someone who gets hold of a device after a run must not find the chain key of that run on it. With that
    /// key and the recorded `m_A`, the cell of A is `m_A - k1`.
    #[test]
    fn a_finished_run_leaves_no_chain_key() {
        let (_, k_srv) = keys();
        let next = chain_at(2).export();
        let mut b_chain = chain_at(1);
        let from_b = responder_msg(&mut b_chain, &k_srv, 0, 42).unwrap();
        assert_eq!(from_b.counter(), 1);
        assert_eq!(b_chain.export(), next);

        let state = server_store(&PetServerState::default(), &from_b, AT).unwrap();
        let mut a_chain = chain_at(1);
        let ask = initiator_msg(&mut a_chain, 0, 42).unwrap();
        let (answer, _) = server_eval(&k_srv, &state, &ask, AT, MAX_AGE).unwrap();
        // An answer that does not fit keeps the chain, so the right answer can still be read.
        let before = a_chain.export();
        assert_eq!(
            finish(&mut a_chain, 1, &answer).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(a_chain.export(), before);
        assert_eq!(finish(&mut a_chain, 0, &answer), Ok(true));
        assert_eq!(a_chain.export(), next);
    }

    /// After a run the chain already stands at the next counter. A step to it must not fail.
    #[test]
    fn a_step_to_the_current_counter_changes_nothing() {
        let mut chain = chain_at(5);
        let before = chain.export();
        assert_eq!(chain.advance(5), Ok(()));
        assert_eq!(chain.export(), before);
        // Not once the counter gave its message.
        initiator_msg(&mut chain, 0, 42).unwrap();
        assert_eq!(chain.advance(5), Err(Error::StaleCounter));
        // Counter 0 belongs to no run.
        let (mut fresh, _) = chains(keys().0, PAIR);
        assert_eq!(fresh.advance(0), Err(Error::StaleCounter));

        // The largest counter is not used: no step could follow its run.
        let mut last = chain.export().to_vec();
        last[59..67].copy_from_slice(&(u64::MAX - 1).to_be_bytes());
        let mut chain = ChainKey::from_bytes(&last).unwrap();
        assert_eq!(chain.advance(u64::MAX), Err(Error::Malformed));
        last[59..67].copy_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(ChainKey::from_bytes(&last).unwrap_err(), Error::Malformed);
    }

    /// Known answers for the chain in format version 2 and the messages in format version 1, computed outside
    /// the library from the formulas in the whitepaper. If this test fails, a format changed: it needs a new
    /// version byte and new labels.
    #[test]
    fn formats_have_known_answers() {
        let (k_ab, k_srv) = keys();
        let (dir0, dir1) = chains(k_ab, PAIR);
        assert_eq!(
            dir0.key.as_slice(),
            hex("4bfcd121ee2ee366eb4a7b405df7de979539e2e886a1329818086d160c790588")
        );
        assert_eq!(
            dir1.key.as_slice(),
            hex("c60bbd16c3a9f3b8b8723822c906f2944a3c6b162690c74f8ad63aa1714fc6ef")
        );
        let mut chain = at(dir0, 2);
        assert_eq!(
            chain.export().as_slice(),
            hex("02100303030303030303030303030303030300\
                 000003e800000000655542800000003c\
                 000000000000000000000000000000000000000000000000\
                 000000000000000200\
                 4c7ceaa45a37ac4e4e4feb21e422c6a7c7ecc7b2a90f35404dc0d6239f1453e0")
        );
        assert_eq!(chain.masks(1), (1_787_440_888, 1_215_929_076));

        // B is in cell 7 and sends the salt 05 ... 05.
        let from_b = ResponderMsg::from_bytes(&hex(
            "010603030303030303030303030303030303000000000000000002\
             0105050505050505050505050505050505004e0f9748",
        ))
        .unwrap();
        // The server takes the salt from the message, so the test does too.
        let b_fields = from_b.fields();
        assert_eq!(b_fields.salt, Some([5; 16]));
        assert_eq!(
            blinding(&k_srv, &b_fields, &b_fields.salt.unwrap()),
            2_321_036_703
        );
        let state = server_store(&PetServerState::default(), &from_b, AT).unwrap();
        assert_eq!(
            state.to_bytes(),
            hex("010d0103030303030303030303030303030303000000000000000002\
                 000000000000000101000000000000000201000000006553f100\
                 05050505050505050505050505050505004e0f9748")
        );
        let ask = initiator_msg(&mut chain, 1, 7).unwrap();
        assert_eq!(
            ask.as_bytes(),
            hex("01070303030303030303030303030303030300000000000000000201006a8a2eff")
        );
        let (answer, _) = server_eval(&k_srv, &state, &ask, AT, MAX_AGE).unwrap();
        assert_eq!(
            answer.as_bytes(),
            hex("0108030303030303030303030303030303030000000000000000020100b786651b")
        );
        assert!(finish(&mut chain, 1, &answer).unwrap());
    }

    #[test]
    fn messages_have_the_documented_layout() {
        let (chain, _) = chains(PairKey::from_bytes([0x11; 32]), PAIR);
        let mut chain = at(chain, 0x0102);
        let msg = initiator_msg(&mut chain, 2, 7).unwrap();
        let bytes = msg.as_bytes();
        assert_eq!(bytes.len(), 33);
        assert_eq!(&bytes[..2], &[0x01, 0x07]);
        assert_eq!(&bytes[2..18], &PAIR);
        assert_eq!(bytes[18], 0);
        assert_eq!(&bytes[19..27], &0x0102u64.to_be_bytes());
        assert_eq!(bytes[27], 2);
        assert_eq!(
            (msg.pair_id(), msg.direction(), msg.counter(), msg.grid()),
            (PAIR, 0, 0x0102, 2)
        );
        assert_eq!(InitiatorMsg::from_bytes(bytes).unwrap(), msg);

        // The message from B carries its salt before the value.
        let mut chain = at(chain, 0x0103);
        let from_b = responder_msg(&mut chain, &PairKey::from_bytes([0x22; 32]), 2, 7).unwrap();
        assert_eq!(from_b.as_bytes().len(), 49);
        assert_eq!(&from_b.as_bytes()[..2], &[0x01, 0x06]);
        assert_eq!(from_b.as_bytes()[28..44], from_b.fields().salt.unwrap());
        assert_eq!(ResponderMsg::from_bytes(from_b.as_bytes()).unwrap(), from_b);
        let state = server_store(&PetServerState::default(), &from_b, AT).unwrap();
        assert_eq!(state.to_bytes().len(), 37 + 38);

        // A value that is not smaller than p is rejected, as is an unknown version.
        let mut too_large = bytes.to_vec();
        too_large[28..].copy_from_slice(&P.to_be_bytes()[3..]);
        assert_eq!(
            InitiatorMsg::from_bytes(&too_large).unwrap_err(),
            Error::Malformed
        );
        let mut version = bytes.to_vec();
        version[0] = 2;
        assert_eq!(
            InitiatorMsg::from_bytes(&version).unwrap_err(),
            Error::UnsupportedVersion
        );
        assert_eq!(
            ResponderMsg::from_bytes(bytes).unwrap_err(),
            Error::Malformed
        );
    }

    #[test]
    fn cell_number_follows_the_definition() {
        let n = |grid, lat, lng| cell(grid, 1000, LatLng { lat, lng }).unwrap();
        // South-west corner of strip 48 on the prime meridian: x = 0 and y = 0. The edge of the strip cuts row 0
        // of the first grid, so the point counts toward row 1. There x = 0 lies exactly between the centres of
        // q = -1 and q = 0. On a tie the smaller q wins.
        assert_eq!(n(0, 48.0, 0.0), 138 << 24 | 3 << 16 | 32_767);
        // 1500 m further north lies the centre of row 1 at x = sqrt(3) * 500 m: about 0.01165 degrees east in this strip.
        assert_eq!(
            n(0, 48.0 + (1500.0f64 / EARTH_RADIUS_M).to_degrees(), 0.01165),
            138 << 24 | 3 << 16 | 32_768
        );
        // The second grid is shifted north by a: its centre (0, 0) lies 1000 m north of the corner.
        assert_eq!(
            n(1, 48.0 + (1000.0f64 / EARTH_RADIUS_M).to_degrees(), 0.0),
            138 << 24 | 2 << 16 | 32_768
        );
        // The third grid is shifted south by a: its row 1 has its centre 500 m north of the corner and is cut by
        // the edge of the strip. Row 2 is complete and has a centre at x = 0 for q = -1.
        assert_eq!(
            n(2, 48.0 + (500.0f64 / EARTH_RADIUS_M).to_degrees(), 0.0),
            138 << 24 | 4 << 16 | 32_767
        );
        // West of the 180th meridian the last hexagon of a row is cut. Its points count toward the one before it.
        assert_eq!(n(0, 48.5, 180.0), n(0, 48.5, -179.999));
        assert_eq!(n(0, 48.5, 179.999), n(0, 48.5, 179.98));
        // Strip numbers at the limits of the range, and negative q west of Greenwich.
        assert_eq!(n(0, -80.0, 0.0) >> 24, 10);
        assert_eq!(n(0, 83.999, 0.0) >> 24, 173);
        assert!(n(0, 48.0, -0.1) & 0xFFFF < 32_768);

        assert_eq!(
            cell(
                3,
                1000,
                LatLng {
                    lat: 48.0,
                    lng: 0.0
                }
            ),
            Err(Error::InvalidConfig)
        );
        assert_eq!(
            cell(
                0,
                999,
                LatLng {
                    lat: 48.0,
                    lng: 0.0
                }
            ),
            Err(Error::InvalidConfig)
        );
        assert_eq!(
            cell(
                0,
                1000,
                LatLng {
                    lat: 84.0,
                    lng: 0.0
                }
            ),
            Err(Error::InvalidCoordinate)
        );
        assert_eq!(
            cell(
                0,
                1000,
                LatLng {
                    lat: f64::NAN,
                    lng: 0.0
                }
            ),
            Err(Error::InvalidCoordinate)
        );
        // Every longitude and a very large side length still fit the encoding.
        for lng in [-180.0, -179.999, 179.999, 180.0] {
            for side in [1000, 5_000_000] {
                for grid in 0..3 {
                    assert!(cell(grid, side, LatLng { lat: 0.5, lng }).is_ok());
                }
            }
        }
    }

    /// Numbers between 0 and 1, the same in every run.
    fn random_numbers() -> impl FnMut() -> f64 {
        let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
        move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) as f64 / (1u64 << 53) as f64
        }
    }

    /// Smallest area, in units of a^2, in which a point keeps its cell number in all three grids. Looks at a
    /// window of 8 a around `center` and leaves out the areas that reach the edge of the window. The area is
    /// measured in the plane of the strip, which has the east-west scale of the middle of the strip.
    fn smallest_area(side: u32, center: LatLng) -> f64 {
        let (steps, step) = (160i32, f64::from(side) / 40.0);
        let north_per_deg = EARTH_RADIUS_M.to_radians();
        let east_per_deg = north_per_deg * center.lat.to_radians().cos();
        let mut areas = std::collections::HashMap::<[u32; 3], (f64, bool)>::new();
        for i in -steps..steps {
            for j in -steps..steps {
                let lng = center.lng + (f64::from(j) + 0.5) * step / east_per_deg;
                let p = LatLng {
                    lat: center.lat + (f64::from(i) + 0.5) * step / north_per_deg,
                    lng: if lng > 180.0 { lng - 360.0 } else { lng },
                };
                let area = areas
                    .entry([0, 1, 2].map(|grid| cell(grid, side, p).unwrap()))
                    .or_default();
                area.0 += (p.lat.floor() + 0.5).to_radians().cos() / center.lat.to_radians().cos();
                area.1 |= i == -steps || i == steps - 1 || j == -steps || j == steps - 1;
            }
        }
        let inside = areas.values().filter(|a| !a.1).map(|a| a.0);
        inside.fold(f64::INFINITY, f64::min) / 1600.0
    }

    /// A peer with spoofed positions narrows a party down to the area in which all three cell numbers stay the
    /// same. Away from the edges that is one sixth of a hexagon, sqrt(3)/4 * a^2. The edges of a strip and the
    /// 180th meridian cut hexagons, and no cut piece may give a smaller area.
    #[test]
    fn no_area_is_smaller_than_a_sixth_of_a_hexagon() {
        let sixth = 3f64.sqrt() / 4.0;
        for side in [1000, 1300] {
            for (lat, lng) in [
                (48.5, 16.0),  // inside a strip
                (48.0, 16.0),  // edge between two strips
                (0.0, -78.5),  // equator
                (83.0, 16.0),  // far north, where the strips are narrow
                (48.5, 180.0), // 180th meridian
                (48.0, 180.0), // both
            ] {
                let smallest = smallest_area(side, LatLng { lat, lng });
                assert!(
                    smallest > 0.93 * sixth,
                    "side {side} at {lat} {lng}: {smallest}"
                );
            }
        }
    }

    /// The guarantee of the next test also holds for points next to the edge of their strip.
    #[test]
    fn close_points_share_a_cell_at_the_edges_of_a_strip() {
        let mut random = random_numbers();
        let north_per_deg = EARTH_RADIUS_M.to_radians();
        let east_per_deg = north_per_deg * 48.5f64.to_radians().cos();
        let height = north_per_deg;
        for side in [1000u32, 1300] {
            let a = f64::from(side);
            for round in 0..30_000 {
                // A point within 4 a of the south edge, the north edge or the 180th meridian of strip 48.
                let (edge, along) = (random() * 4.0 * a, random() * 50_000.0);
                let (x, y) = match round % 3 {
                    0 => (along, edge),
                    1 => (along, height - edge),
                    _ => (-edge, 5_000.0 + along),
                };
                let (distance, angle) = (
                    random() * 0.999 * 3f64.sqrt() / 2.0 * a,
                    random() * core::f64::consts::TAU,
                );
                let (x2, y2) = (x + distance * angle.cos(), y + distance * angle.sin());
                // The second point must lie in the same strip and on the same side of the meridian.
                if !(0.0..height * 0.999_999).contains(&y2) || (round % 3 == 2 && x2 > 0.0) {
                    continue;
                }
                let origin = if round % 3 == 2 { 180.0 } else { 16.0 };
                let at = |x: f64, y: f64| LatLng {
                    lat: 48.0 + y / north_per_deg,
                    lng: origin + x / east_per_deg,
                };
                let (first, second) = (at(x, y), at(x2, y2));
                let shared = (0..3).any(|grid| {
                    cell(grid, side, first).unwrap() == cell(grid, side, second).unwrap()
                });
                assert!(shared, "side {side}: {first:?} {second:?}");
            }
        }
    }

    /// Within a strip, two points closer than sqrt(3)/2 * a share a cell in at least one of the three grids.
    #[test]
    fn close_points_share_a_cell_in_some_grid() {
        let a = 1000.0;
        let mut random = random_numbers();
        let east_per_deg = (EARTH_RADIUS_M * 48.5f64.to_radians().cos()).to_radians();
        let north_per_deg = EARTH_RADIUS_M.to_radians();
        for _ in 0..20_000 {
            // A point well inside strip 48, and a second one just below the guaranteed distance.
            let (x, y) = (random() * 50_000.0, 5_000.0 + random() * 100_000.0);
            let (distance, angle) = (
                random() * 0.999 * 3f64.sqrt() / 2.0 * a,
                random() * core::f64::consts::TAU,
            );
            let first = LatLng {
                lat: 48.0 + y / north_per_deg,
                lng: 16.0 + x / east_per_deg,
            };
            let second = LatLng {
                lat: 48.0 + (y + distance * angle.sin()) / north_per_deg,
                lng: 16.0 + (x + distance * angle.cos()) / east_per_deg,
            };
            let shared = (0..3)
                .any(|grid| cell(grid, 1000, first).unwrap() == cell(grid, 1000, second).unwrap());
            assert!(shared, "{first:?} {second:?}");
        }
    }
}
