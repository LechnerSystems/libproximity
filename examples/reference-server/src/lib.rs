// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reference server for layer 3: the request handlers of the private proximity test over SQLite.
//!
//! The crate has no network code. The application authenticates the connection, maps it to an account id
//! and passes that id with the bytes of the message and the server's clock (`now_unix_s`, never a time
//! from the client) to a handler of [`Server`]. The handler advances the server keys it uses to that clock
//! first. The answer of
//! [`Server::answer_initiator`] goes back to the same account.
//!
//! Every handler reads, computes with libproximity and then writes in one transaction. It writes nothing
//! when it fails, so a rejected message leaves the database as it was. A new [`PetServerState`] is stored
//! only if its row still has the revision the request started from; the answer of
//! [`Server::answer_initiator`] is returned only after that write committed. A request that lost the race
//! fails with [`ServerError::Retry`] and gives no answer.
//!
//! The crate logs nothing. An application that logs requests must leave out keys, positions and the bytes
//! of every message. The `server_key` column holds secret keys: encrypt the database at rest. A new database
//! file is created readable by its owner only (mode 0600 on Unix); the crate does not change the mode of an
//! existing file, and the directory of the file must not be writable by others.
//!
//! # Operation
//!
//! - Call [`Server::advance_keys`] once a day, so every stored key follows the clock and the key of the
//!   previous day leaves the database after its grace.
//! - Every handler takes the server's clock. A clock earlier than the newest time written by more than five
//!   minutes fails with [`ServerError::ClockBehind`]: a clock that jumped back must not ratchet a key or
//!   reopen a batch. Fix the clock; do not reset the database. A request from a node whose clock ran far
//!   ahead leaves a time in the future behind and fails every correct request after it; after the clock is
//!   fixed, [`Server::reset_clock`] recovers. Keys that were ratcheted forward stay forward (see there).
//! - The schema has no migration, because no release has changed a table so far. The first one that does
//!   brings its own.
//! - When the chains of a pair are renewed, the devices run a new key exchange and bind a new `pair_id`.
//!   The application calls [`Server::retire_pair`] for the old one and [`Server::renew_account_key`] for the
//!   new server key. [`Server::remove_account`] deletes an account's key and retires its pairs.
//! - After a restore from a backup the operator calls [`Server::raise_epoch`] before the server takes
//!   requests again. Every pair bound before is then retired: a restored [`PetServerState`] could answer a
//!   batch a second time. A restore also loses everything written since the backup, including registrations
//!   and accounts. A client that gets [`ServerError::NotBound`] for a pair it had bound must run a new key
//!   exchange and register the new pair. It must never send its old registration again: the old `pair_id`
//!   may be unknown to a restored server, and a replayed registration would bind the old pair under the
//!   new epoch, with a state the server no longer knows.
//! - The application decides who may call [`Server::retire_pair`], [`Server::renew_account_key`] and
//!   [`Server::remove_account`]; they check the account's role in the pair or the identity, not who asks.

use libproximity::Error;
use libproximity::pairing::PairId;
use libproximity::pairing::pet::{
    self, InitiatorBatch, MAX_GRACE_S, PairBinding, PairClaim, PairRegistration, PetServerState,
    ResponderBatch, ServerKey,
};
use rusqlite::types::FromSqlError;
use rusqlite::{Connection, ErrorCode, Transaction, TransactionBehavior, params};
use std::path::Path;
use std::time::Duration;

const SCHEMA: &str = include_str!("../sql/sqlite.sql");
/// How long a request waits for the write lock of another one before it fails with `Retry`.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const KIND_REGISTRATION: i64 = 0;
const KIND_CLAIM: i64 = 1;
/// Most waiting registrations and claims one account holds. A further one fails with `TooManyPending`.
pub const MAX_PENDING_PER_SENDER: u32 = 16;
/// Most pairs of the current epoch one identity belongs to. A binding past it fails with `TooManyPairs`.
/// Retire pairs that are no longer used.
pub const MAX_PAIRS_PER_ACCOUNT: u32 = 64;
/// How far a request's clock may lie before the newest time the server wrote under, in seconds. It absorbs
/// the skew between servers that share a database.
const CLOCK_TOLERANCE_S: i64 = 300;

/// Settings of the server. There are no default values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Time after midnight UTC for which the key of the previous day stays valid, at most [`MAX_GRACE_S`]. It
    /// covers batches that were made just before midnight and arrive after it. The answer to a batch of B
    /// needs no day key, because the server computes its `r_i` when the batch arrives.
    pub grace_s: u32,
    /// Longest time a batch of B waits for its answer, not 0. At least twice the slot length of the clients
    /// (see [`pet::client`]).
    pub max_age_s: u32,
    /// Longest time the first `PairRegistration` or `PairClaim` of a pair waits for the other identity, not 0.
    /// An older one is deleted, so a registration that is never answered does not stay in the database.
    pub pending_ttl_s: u32,
}

/// Why a handler refused a request. On every error the database is unchanged.
#[derive(Debug)]
#[non_exhaustive]
pub enum ServerError {
    /// libproximity refused the message: `Malformed`, `AuthFailed`, `Expired`, `StaleCounter` and others.
    Proximity(Error),
    /// Another request changed the same row first, the key of the account was renewed meanwhile, or the
    /// database stayed locked. Send the request again; there is no answer for this one.
    Retry,
    /// No account with this id, or the account was removed.
    UnknownAccount,
    /// The pair is not bound, or the account is not one of its two identities. The two cases look the same,
    /// so nobody learns which `pair_id` exist.
    NotBound,
    /// The pair was bound under an older epoch, before a restore, or its members retired it. Its devices need
    /// a new key exchange.
    Retired,
    /// The account does not hold the role of this batch for its pair and direction.
    Forbidden,
    /// A setting of [`Config`] is out of range.
    InvalidConfig,
    /// The account already holds [`MAX_PENDING_PER_SENDER`] waiting registrations and claims.
    TooManyPending,
    /// One of the two identities already belongs to [`MAX_PAIRS_PER_ACCOUNT`] pairs.
    TooManyPairs,
    /// The key of [`Server::renew_account_key`] belongs to another identity than the account.
    IdentityMismatch,
    /// The server's clock lies earlier than the newest time the database was written under. See
    /// [`Server::reset_clock`].
    ClockBehind,
    /// The key of [`Server::renew_account_key`] is of an earlier day than the stored key.
    StaleKey,
    /// Data the server stored does not parse. The database is damaged or was written by something else;
    /// this is not a refused message.
    Corrupt,
    /// The database file could not be created.
    Io(std::io::Error),
    /// The database failed.
    Storage(rusqlite::Error),
}

impl core::fmt::Display for ServerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ServerError::Proximity(e) => write!(f, "message refused: {e}"),
            ServerError::Retry => f.write_str("conflicting request, retry"),
            ServerError::UnknownAccount => f.write_str("unknown account"),
            ServerError::NotBound => f.write_str("pair not bound"),
            ServerError::Retired => f.write_str("pair retired"),
            ServerError::Forbidden => f.write_str("account does not hold this role"),
            ServerError::InvalidConfig => f.write_str("invalid configuration"),
            ServerError::TooManyPending => f.write_str("too many waiting registrations"),
            ServerError::TooManyPairs => f.write_str("too many pairs for one identity"),
            ServerError::IdentityMismatch => f.write_str("key belongs to another identity"),
            ServerError::ClockBehind => f.write_str("server clock is behind the database"),
            ServerError::StaleKey => f.write_str("key is older than the stored key"),
            ServerError::Corrupt => f.write_str("stored data does not parse"),
            ServerError::Io(e) => write!(f, "database file: {e}"),
            ServerError::Storage(e) => write!(f, "storage error: {e}"),
        }
    }
}

impl std::error::Error for ServerError {}

impl From<Error> for ServerError {
    fn from(e: Error) -> Self {
        ServerError::Proximity(e)
    }
}

impl From<rusqlite::Error> for ServerError {
    fn from(e: rusqlite::Error) -> Self {
        match e.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => ServerError::Retry,
            _ => ServerError::Storage(e),
        }
    }
}

impl From<FromSqlError> for ServerError {
    fn from(e: FromSqlError) -> Self {
        ServerError::Storage(e.into())
    }
}

/// `Ok(None)` for a query that found no row.
fn optional<T>(r: Result<T, ServerError>) -> Result<Option<T>, ServerError> {
    match r {
        Err(ServerError::Storage(rusqlite::Error::QueryReturnedNoRows)) => Ok(None),
        r => r.map(Some),
    }
}

/// An error from parsing data the server stored is damage, not a refused message.
fn stored<T>(r: Result<T, Error>) -> Result<T, ServerError> {
    r.map_err(|_| ServerError::Corrupt)
}

fn to_i64(now_unix_s: u64) -> Result<i64, ServerError> {
    i64::try_from(now_unix_s).map_err(|_| Error::Internal.into())
}

/// What [`Server::advance_keys`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceReport {
    /// Keys written.
    pub advanced: usize,
    /// Accounts left as they are, because their key lies too many days behind.
    pub expired: usize,
    /// Accounts left as they are, because their stored key does not parse.
    pub corrupt: usize,
}

/// An account with its server key advanced to the server's clock.
struct Account {
    id: i64,
    fingerprint: [u8; 48],
    key: ServerKey,
    /// Day and export length of the key as stored, to write it back only when the advance changed it.
    stored: (u32, usize),
    /// `key_generation` the key was read under.
    generation: i64,
}

impl Account {
    fn changed(&self) -> bool {
        (self.key.day(), self.key.export().len()) != self.stored
    }
}

/// The conditional write of a batch request.
struct Write {
    pair_id: PairId,
    direction: u8,
    /// Revision of the row the request started from.
    revision: i64,
    state: PetServerState,
    accounts: Vec<Account>,
    /// The server time of the request.
    now: i64,
}

/// [`pet::server_register`] or [`pet::server_claim`].
type ServerCheck<M> =
    fn(&ServerKey, &M, u64, Option<(&M, &[u8; 48])>, bool) -> Result<Option<PairBinding>, Error>;

/// A bound pair and whether it was bound under the current epoch.
struct Bound {
    binding: PairBinding,
    live: bool,
}

/// The request handlers over one SQLite connection. Open one per thread; all of them may share a file.
#[derive(Debug)]
pub struct Server {
    conn: Connection,
    config: Config,
}

impl Server {
    /// Opens or creates the database at `path` and creates the tables of `sql/sqlite.sql` if they are
    /// missing. A new file is created with mode 0600 on Unix. Fails with `InvalidConfig` if `grace_s` exceeds
    /// [`MAX_GRACE_S`] or if `max_age_s` or `pending_ttl_s` is 0.
    pub fn open(path: impl AsRef<Path>, config: Config) -> Result<Server, ServerError> {
        if config.grace_s > MAX_GRACE_S || config.max_age_s == 0 || config.pending_ttl_s == 0 {
            return Err(ServerError::InvalidConfig);
        }
        create_private(path.as_ref())?;
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        // FULL: a commit reached the disk before the answer leaves. secure_delete: a deleted key or state is
        // overwritten, not left in a free page.
        conn.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;",
        )?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.commit()?;
        Ok(Server { conn, config })
    }

    /// Adds an account with the [`ServerKey`] the server holds for it from the key exchange of purpose
    /// `Server`. The account's identity is the one that exchange authenticated ([`ServerKey::peer`]), not a key
    /// the account names, so nobody can register under someone else's public identity key. The application
    /// calls it after it authenticated the account.
    pub fn add_account(
        &mut self,
        account_id: i64,
        server_key: &ServerKey,
    ) -> Result<(), ServerError> {
        self.conn.execute(
            "INSERT INTO accounts (account_id, fingerprint, server_key, key_day) VALUES (?1, ?2, ?3, ?4)",
            params![
                account_id,
                &server_key.peer()[..],
                &server_key.export()[..],
                server_key.day()
            ],
        )?;
        Ok(())
    }

    /// Replaces the server key of an account after a new key exchange of purpose `Server` with the same
    /// identity. Requests that started with the old key fail with `Retry`. Fails with `UnknownAccount` for an
    /// unknown or removed account, with `IdentityMismatch` if `server_key` belongs to another identity and with
    /// `StaleKey` if its day lies before the day of the stored key: like the ratchet, a stored key never moves back.
    pub fn renew_account_key(
        &mut self,
        account_id: i64,
        server_key: &ServerKey,
    ) -> Result<(), ServerError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (fingerprint, key_day): (Vec<u8>, i64) = optional(tx.query_row_and_then(
            "SELECT fingerprint, key_day FROM accounts WHERE account_id = ?1 AND server_key IS NOT NULL",
            params![account_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ))?
        .ok_or(ServerError::UnknownAccount)?;
        if fingerprint[..] != server_key.peer()[..] {
            return Err(ServerError::IdentityMismatch);
        }
        if i64::from(server_key.day()) < key_day {
            return Err(ServerError::StaleKey);
        }
        tx.execute(
            "UPDATE accounts SET server_key = ?1, key_day = ?2, key_generation = key_generation + 1 \
             WHERE account_id = ?3",
            params![&server_key.export()[..], server_key.day(), account_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Deletes the server key of an account and keeps its fingerprint, so the identity cannot come back under
    /// another account. Retires every pair of the identity, deletes the states of those pairs and the
    /// registrations the account left waiting. Requests that started with the key fail with `Retry`.
    pub fn remove_account(&mut self, account_id: i64) -> Result<(), ServerError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let fingerprint: Vec<u8> = optional(tx.query_row_and_then(
            "SELECT fingerprint FROM accounts WHERE account_id = ?1",
            params![account_id],
            |row| row.get(0).map_err(ServerError::from),
        ))?
        .ok_or(ServerError::UnknownAccount)?;
        tx.execute(
            "UPDATE accounts SET server_key = NULL, key_generation = key_generation + 1 \
             WHERE account_id = ?1",
            params![account_id],
        )?;
        tx.execute(
            "DELETE FROM pending_bindings WHERE sender = ?1",
            params![account_id],
        )?;
        tx.execute(
            "DELETE FROM pet_states WHERE pair_id IN \
             (SELECT pair_id FROM bindings WHERE initiator = ?1 OR responder = ?1)",
            params![fingerprint],
        )?;
        tx.execute(
            "UPDATE bindings SET epoch = 0 WHERE initiator = ?1 OR responder = ?1",
            params![fingerprint],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Retires a pair of `account_id`: sets its epoch to 0, deletes its states and waiting registrations and
    /// keeps the binding as a tombstone, so the `pair_id` is never bound again. Call it for the old pair when
    /// the devices renewed their chains. Retiring a retired pair does nothing. Fails with `NotBound` if the
    /// pair is unknown or the account is not one of its identities.
    pub fn retire_pair(&mut self, account_id: i64, pair_id: &PairId) -> Result<(), ServerError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let retired = tx.execute(
            "UPDATE bindings SET epoch = 0 WHERE pair_id = ?1 AND \
             (initiator = (SELECT fingerprint FROM accounts WHERE account_id = ?2) \
              OR responder = (SELECT fingerprint FROM accounts WHERE account_id = ?2))",
            params![&pair_id[..], account_id],
        )?;
        if retired != 1 {
            return Err(ServerError::NotBound);
        }
        tx.execute(
            "DELETE FROM pet_states WHERE pair_id = ?1",
            params![&pair_id[..]],
        )?;
        tx.execute(
            "DELETE FROM pending_bindings WHERE pair_id = ?1",
            params![&pair_id[..]],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Raises the epoch and returns the new one. Call it after every restore from a backup, before the
    /// server takes requests again: every pair bound until then is retired. It also deletes every waiting
    /// registration and claim. The pair of a restored one may have been bound after the backup, and a repeat from
    /// one device would bind it again. A device whose pair was still waiting sends its message again.
    pub fn raise_epoch(&mut self) -> Result<i64, ServerError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM pending_bindings", [])?;
        let epoch = tx.query_row(
            "UPDATE server_epoch SET epoch = epoch + 1 WHERE id = 1 RETURNING epoch",
            [],
            |row| row.get(0),
        )?;
        tx.commit()?;
        Ok(epoch)
    }

    /// Moves every stored server key to the UTC day of `now_unix_s` and drops the keys of the previous day
    /// whose grace has ended. Call it once a day: an account that sends no request would otherwise keep an
    /// old key for good. An account whose key lies more than `MAX_DAY_STEPS` days behind, or whose stored key
    /// does not parse, is skipped and counted in the report, so one bad row does not stop the others. The
    /// time of the database moves only if a key was written.
    pub fn advance_keys(&mut self, now_unix_s: u64) -> Result<AdvanceReport, ServerError> {
        let now = to_i64(now_unix_s)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_clock(&tx, now)?;
        let ids = tx
            .prepare("SELECT account_id FROM accounts WHERE server_key IS NOT NULL")?
            .query_map([], |row| row.get::<_, i64>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut report = AdvanceReport::default();
        for id in ids {
            match load_account(&tx, id, now_unix_s, self.config.grace_s) {
                Ok(account) if account.changed() => {
                    save_key(&tx, &account)?;
                    report.advanced += 1;
                }
                Ok(_) => {}
                Err(ServerError::Proximity(Error::Expired)) => report.expired += 1,
                Err(ServerError::Corrupt) => report.corrupt += 1,
                Err(e) => return Err(e),
            }
        }
        if report.advanced > 0 {
            touch_clock(&tx, now)?;
        }
        tx.commit()?;
        Ok(report)
    }

    /// Sets the time of the database to `now_unix_s`, for the operator after a request or a node with a
    /// clock far ahead wrote a time that is still in the future, so that every correct request fails with
    /// [`ServerError::ClockBehind`]. Fix the clock first. Keys that were ratcheted forward stay forward: their
    /// devices, whose clocks are right, fail with `Expired` until the day of the key comes, or until the
    /// application runs a new key exchange and calls [`Server::renew_account_key`], which refuses an earlier
    /// day too. Never call it from request handling.
    pub fn reset_clock(&mut self, now_unix_s: u64) -> Result<(), ServerError> {
        self.conn.execute(
            "UPDATE server_clock SET last_seen_unix_s = ?1 WHERE id = 1",
            params![to_i64(now_unix_s)?],
        )?;
        Ok(())
    }

    /// Handles a [`PairRegistration`] from `account_id` at the server time `now_unix_s`. Returns the
    /// `pair_id` once the pair is bound, `None` while it waits for the other identity. It first deletes every
    /// waiting registration and claim older than `pending_ttl_s`. A repeat of the registration of an
    /// identity of a pair that is already bound returns the `pair_id` again and changes nothing, so a device
    /// that lost the answer can ask again. Fails with `TooManyPending` and `TooManyPairs` at the limits.
    pub fn register(
        &mut self,
        account_id: i64,
        message: &[u8],
        now_unix_s: u64,
    ) -> Result<Option<PairId>, ServerError> {
        self.bind(
            KIND_REGISTRATION,
            account_id,
            message,
            now_unix_s,
            PairRegistration::from_bytes,
            PairRegistration::pair_id,
            pet::server_register,
        )
    }

    /// Handles a [`PairClaim`] from `account_id`, like [`Server::register`].
    pub fn claim(
        &mut self,
        account_id: i64,
        message: &[u8],
        now_unix_s: u64,
    ) -> Result<Option<PairId>, ServerError> {
        self.bind(
            KIND_CLAIM,
            account_id,
            message,
            now_unix_s,
            PairClaim::from_bytes,
            PairClaim::pair_id,
            pet::server_claim,
        )
    }

    /// Stores a [`ResponderBatch`] from `account_id`, which must hold the responder role of the batch's pair
    /// and direction. There is no answer.
    pub fn store_responder(
        &mut self,
        account_id: i64,
        message: &[u8],
        now_unix_s: u64,
    ) -> Result<(), ServerError> {
        let write = self.prepare_store(account_id, message, now_unix_s)?;
        self.commit(write)
    }

    /// Answers an [`InitiatorBatch`] from `account_id`, which must hold the initiator role of the batch's pair
    /// and direction. Returns the `ServerBatch` for that account, only after the new state was stored.
    pub fn answer_initiator(
        &mut self,
        account_id: i64,
        message: &[u8],
        now_unix_s: u64,
    ) -> Result<Vec<u8>, ServerError> {
        let (answer, write) = self.prepare_answer(account_id, message, now_unix_s)?;
        self.commit(write)?;
        Ok(answer)
    }

    fn prepare_store(
        &self,
        account_id: i64,
        message: &[u8],
        now_unix_s: u64,
    ) -> Result<Write, ServerError> {
        let batch = ResponderBatch::from_bytes(message)?;
        let (pair_id, direction) = (batch.pair_id(), batch.direction());
        let b = self.account(account_id, now_unix_s)?;
        let binding = self.member_binding(&pair_id, &b.fingerprint)?;
        if binding.responder_of(direction) != Some(b.fingerprint) {
            return Err(ServerError::Forbidden);
        }
        let (revision, state) = self.state(&pair_id, direction)?;
        let state = pet::server_store(&b.key, &state, &batch, now_unix_s)?;
        Ok(Write {
            pair_id,
            direction,
            revision,
            state,
            accounts: vec![b],
            now: to_i64(now_unix_s)?,
        })
    }

    fn prepare_answer(
        &self,
        account_id: i64,
        message: &[u8],
        now_unix_s: u64,
    ) -> Result<(Vec<u8>, Write), ServerError> {
        let batch = InitiatorBatch::from_bytes(message)?;
        let (pair_id, direction) = (batch.pair_id(), batch.direction());
        let a = self.account(account_id, now_unix_s)?;
        let binding = self.member_binding(&pair_id, &a.fingerprint)?;
        if binding.initiator_of(direction) != Some(a.fingerprint) {
            return Err(ServerError::Forbidden);
        }
        let (revision, state) = self.state(&pair_id, direction)?;
        let (answer, state) =
            pet::server_eval(&a.key, &state, &batch, now_unix_s, self.config.max_age_s)?;
        let write = Write {
            pair_id,
            direction,
            revision,
            state,
            accounts: vec![a],
            now: to_i64(now_unix_s)?,
        };
        Ok((answer.as_bytes().to_vec(), write))
    }

    /// Stores the new state if its row still has the revision the request started from, and the advanced
    /// server keys, in one transaction.
    fn commit(&mut self, w: Write) -> Result<(), ServerError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Checked again here: the clock of the first read may be out of date.
        check_clock(&tx, w.now)?;
        // The epoch may have risen since the request read the binding.
        if !optional(binding(&tx, &w.pair_id))?.is_some_and(|b| b.live) {
            return Err(ServerError::Retired);
        }
        let revision = i64::try_from(w.state.revision()).map_err(|_| Error::Internal)?;
        let changed = tx.execute(
            "UPDATE pet_states SET revision = ?1, state = ?2 \
             WHERE pair_id = ?3 AND direction = ?4 AND revision = ?5",
            params![
                revision,
                &w.state.to_bytes()[..],
                &w.pair_id[..],
                w.direction,
                w.revision
            ],
        )?;
        if changed != 1 {
            return Err(ServerError::Retry);
        }
        for account in &w.accounts {
            save_key(&tx, account)?;
        }
        touch_clock(&tx, w.now)?;
        tx.commit()?;
        Ok(())
    }

    /// Registration and claim: checks the message against the stored first one and binds the pair once both
    /// identities sent the same content.
    #[allow(clippy::too_many_arguments)]
    fn bind<M>(
        &mut self,
        kind: i64,
        account_id: i64,
        message: &[u8],
        now_unix_s: u64,
        parse: fn(&[u8]) -> Result<M, Error>,
        pair_id_of: fn(&M) -> PairId,
        check: ServerCheck<M>,
    ) -> Result<Option<PairId>, ServerError> {
        let request = parse(message)?;
        let pair_id = pair_id_of(&request);
        let sender = self.account(account_id, now_unix_s)?;
        let now = to_i64(now_unix_s)?;
        // Purge, read and write in one transaction: a refused request rolls the purge back with the rest.
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_clock(&tx, now)?;
        tx.execute(
            "DELETE FROM pending_bindings WHERE received_unix_s < ?1",
            params![now - i64::from(self.config.pending_ttl_s)],
        )?;
        // A retired pair keeps its row, so its pair_id is never bound again.
        let existing = optional(binding(&tx, &pair_id))?;
        if let Some(Bound {
            binding: b,
            live: true,
        }) = &existing
        {
            // The same registration again from one of its two identities: answer as the first time. The
            // library checks the tag and the content against the stored binding, with the other identity as
            // the earlier sender, so only an exact repeat passes.
            let other = if b.initiator == sender.fingerprint {
                Some(b.responder)
            } else if b.responder == sender.fingerprint {
                Some(b.initiator)
            } else {
                None
            };
            if let Some(other) = other
                && check(
                    &sender.key,
                    &request,
                    now_unix_s,
                    Some((&request, &other)),
                    false,
                )? == Some(*b)
            {
                save_key(&tx, &sender)?;
                touch_clock(&tx, now)?;
                tx.commit()?;
                return Ok(Some(pair_id));
            }
        }
        let already_bound = existing.is_some();
        // The request on its own first: a message the library refuses is never stored.
        check(&sender.key, &request, now_unix_s, None, already_bound)?;
        // One waiting message per pair, kind and sender. A message from someone outside the pair waits in a row
        // of its own, so it cannot block the honest partner until pending_ttl_s ends.
        let earlier: Vec<(M, [u8; 48])> = {
            let mut query = tx.prepare(
                "SELECT p.message, a.fingerprint FROM pending_bindings p \
                 JOIN accounts a ON a.account_id = p.sender \
                 WHERE p.pair_id = ?1 AND p.kind = ?2 AND p.sender <> ?3",
            )?;
            query
                .query_and_then(params![&pair_id[..], kind, sender.id], |row| {
                    Ok::<_, ServerError>((
                        stored(parse(row.get_ref(0)?.as_blob()?))?,
                        row.get_ref(1)?
                            .as_blob()?
                            .try_into()
                            .map_err(|_| ServerError::Corrupt)?,
                    ))
                })?
                .collect::<Result<_, _>>()?
        };
        // The first waiting message from the other named identity with the same content binds the pair. The
        // others do not match this request and keep waiting.
        let bound = earlier.iter().find_map(|(m, fingerprint)| {
            check(
                &sender.key,
                &request,
                now_unix_s,
                Some((m, fingerprint)),
                already_bound,
            )
            .ok()
            .flatten()
        });
        match &bound {
            None => {
                // The same sender again: its first message stays.
                tx.execute(
                    "INSERT INTO pending_bindings (pair_id, kind, message, sender, received_unix_s) \
                     VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (pair_id, kind, sender) DO NOTHING",
                    params![&pair_id[..], kind, message, sender.id, now],
                )?;
                // Counted after the insert, so a repeat at the limit still passes; an error rolls the insert back.
                let waiting: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM pending_bindings WHERE sender = ?1",
                    params![sender.id],
                    |row| row.get(0),
                )?;
                if waiting > i64::from(MAX_PENDING_PER_SENDER) {
                    return Err(ServerError::TooManyPending);
                }
            }
            Some(b) => {
                for identity in [&b.initiator, &b.responder] {
                    if live_pairs(&tx, identity)? >= i64::from(MAX_PAIRS_PER_ACCOUNT) {
                        return Err(ServerError::TooManyPairs);
                    }
                }
                let added = tx.execute(
                    "INSERT INTO bindings (pair_id, initiator, responder, epoch) \
                     SELECT ?1, ?2, ?3, epoch FROM server_epoch WHERE id = 1 \
                     ON CONFLICT (pair_id) DO NOTHING",
                    params![&b.pair_id[..], &b.initiator[..], &b.responder[..]],
                )?;
                if added != 1 {
                    return Err(ServerError::Retry);
                }
                let empty = PetServerState::default().to_bytes();
                for direction in [0u8, 1] {
                    tx.execute(
                        "INSERT INTO pet_states (pair_id, direction, revision, state) \
                         VALUES (?1, ?2, 0, ?3)",
                        params![&b.pair_id[..], direction, &empty[..]],
                    )?;
                }
                tx.execute(
                    "DELETE FROM pending_bindings WHERE pair_id = ?1",
                    params![&b.pair_id[..]],
                )?;
            }
        }
        save_key(&tx, &sender)?;
        touch_clock(&tx, now)?;
        tx.commit()?;
        Ok(bound.map(|b| b.pair_id))
    }

    /// The account `account_id` with its server key advanced to `now_unix_s`. First checks the clock.
    fn account(&self, account_id: i64, now_unix_s: u64) -> Result<Account, ServerError> {
        check_clock(&self.conn, to_i64(now_unix_s)?)?;
        load_account(&self.conn, account_id, now_unix_s, self.config.grace_s)
    }

    /// The binding of a pair bound under the current epoch, for the identity `member`. Another identity gets
    /// `NotBound`, like an unknown pair, so it learns nothing about the pair.
    fn member_binding(
        &self,
        pair_id: &PairId,
        member: &[u8; 48],
    ) -> Result<PairBinding, ServerError> {
        match optional(binding(&self.conn, pair_id))? {
            Some(Bound { binding, live })
                if binding.initiator == *member || binding.responder == *member =>
            {
                if live {
                    Ok(binding)
                } else {
                    Err(ServerError::Retired)
                }
            }
            _ => Err(ServerError::NotBound),
        }
    }

    /// The stored state of a pair and direction and its revision.
    fn state(&self, pair_id: &PairId, direction: u8) -> Result<(i64, PetServerState), ServerError> {
        optional(self.conn.query_row_and_then(
            "SELECT revision, state FROM pet_states WHERE pair_id = ?1 AND direction = ?2",
            params![&pair_id[..], direction],
            |row| {
                Ok::<_, ServerError>((
                    row.get(0)?,
                    stored(PetServerState::from_bytes(row.get_ref(1)?.as_blob()?))?,
                ))
            },
        ))?
        // Binding a pair inserts both rows.
        .ok_or(ServerError::NotBound)
    }
}

/// Creates the file of a new database readable by its owner only. An existing file stays as it is. A
/// symlink at the path is refused, so a planted link cannot redirect the database. The check and the creation
/// are two steps: the directory of the file must be writable by the server only. `:memory:` and `file:` URIs
/// name no plain file and are left to SQLite.
#[cfg(unix)]
fn create_private(path: &Path) -> Result<(), ServerError> {
    use std::os::unix::fs::OpenOptionsExt;
    if path
        .to_str()
        .is_some_and(|p| p == ":memory:" || p.starts_with("file:"))
    {
        return Ok(());
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(ServerError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the database path is a symlink",
            )));
        }
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(ServerError::Io(e)),
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map(drop)
        .map_err(ServerError::Io)
}

/// The file permissions of other platforms are the application's to set.
#[cfg(not(unix))]
fn create_private(_path: &Path) -> Result<(), ServerError> {
    Ok(())
}

/// Reads the account `id` and advances its key to `now_unix_s`. A removed account is unknown.
fn load_account(
    conn: &Connection,
    id: i64,
    now_unix_s: u64,
    grace_s: u32,
) -> Result<Account, ServerError> {
    let account = optional(conn.query_row_and_then(
        "SELECT account_id, server_key, key_generation FROM accounts \
         WHERE account_id = ?1 AND server_key IS NOT NULL",
        params![id],
        |row| {
            // Parsed in place from SQLite's buffer, so no copy of the key is left behind.
            let key = stored(ServerKey::from_bytes(row.get_ref(1)?.as_blob()?))?;
            Ok::<_, ServerError>(Account {
                id: row.get(0)?,
                fingerprint: key.peer(),
                stored: (key.day(), key.export().len()),
                generation: row.get(2)?,
                key,
            })
        },
    ))?;
    let mut account = account.ok_or(ServerError::UnknownAccount)?;
    account.key.advance(now_unix_s, grace_s)?;
    Ok(account)
}

/// Refuses a clock that lies earlier than the newest time written by more than the tolerance.
fn check_clock(conn: &Connection, now: i64) -> Result<(), ServerError> {
    let last: i64 = optional(conn.query_row_and_then(
        "SELECT last_seen_unix_s FROM server_clock WHERE id = 1",
        [],
        |row| row.get(0).map_err(ServerError::from),
    ))?
    .ok_or(ServerError::Corrupt)?;
    if now.saturating_add(CLOCK_TOLERANCE_S) < last {
        return Err(ServerError::ClockBehind);
    }
    Ok(())
}

/// Records the time of a request that wrote, unless a later one is recorded.
fn touch_clock(tx: &Transaction<'_>, now: i64) -> Result<(), ServerError> {
    tx.execute(
        "UPDATE server_clock SET last_seen_unix_s = ?1 WHERE id = 1 AND last_seen_unix_s < ?1",
        params![now],
    )?;
    Ok(())
}

/// Pairs of the current epoch the identity `fingerprint` belongs to.
fn live_pairs(conn: &Connection, fingerprint: &[u8; 48]) -> Result<i64, ServerError> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM bindings b JOIN server_epoch e ON e.id = 1 \
         WHERE b.epoch = e.epoch AND (b.initiator = ?1 OR b.responder = ?1)",
        params![&fingerprint[..]],
        |row| row.get(0),
    )?)
}

/// The binding of `pair_id` and whether its epoch is the current one.
fn binding(conn: &Connection, pair_id: &PairId) -> Result<Bound, ServerError> {
    conn.query_row_and_then(
        "SELECT b.initiator, b.responder, b.epoch = e.epoch FROM bindings b \
         JOIN server_epoch e ON e.id = 1 WHERE b.pair_id = ?1",
        params![&pair_id[..]],
        |row| {
            let fingerprint = |i| -> Result<[u8; 48], ServerError> {
                row.get_ref(i)?
                    .as_blob()?
                    .try_into()
                    .map_err(|_| ServerError::Corrupt)
            };
            Ok(Bound {
                binding: PairBinding {
                    pair_id: *pair_id,
                    initiator: fingerprint(0)?,
                    responder: fingerprint(1)?,
                },
                live: row.get(2)?,
            })
        },
    )
}

/// Writes an advanced server key back. The account must still hold the key generation the request read: a
/// renewed or removed key fails with `Retry`. A later day, or the same day with a shorter export (the key of
/// the previous day dropped), replaces the stored key; anything else is a request that lost against a newer
/// one and leaves it.
fn save_key(tx: &Transaction<'_>, account: &Account) -> Result<(), ServerError> {
    let generation: Option<i64> = optional(tx.query_row_and_then(
        "SELECT key_generation FROM accounts WHERE account_id = ?1 AND server_key IS NOT NULL",
        params![account.id],
        |row| row.get(0).map_err(ServerError::from),
    ))?;
    if generation != Some(account.generation) {
        return Err(ServerError::Retry);
    }
    if account.changed() {
        let export = account.key.export();
        tx.execute(
            "UPDATE accounts SET server_key = ?1, key_day = ?2 \
             WHERE account_id = ?3 AND key_generation = ?4 \
             AND (key_day < ?2 OR (key_day = ?2 AND length(server_key) > ?5))",
            params![
                &export[..],
                account.key.day(),
                account.id,
                account.generation,
                i64::try_from(export.len()).map_err(|_| Error::Internal)?
            ],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
