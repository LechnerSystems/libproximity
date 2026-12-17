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
//! of every message. The `server_key` column holds secret keys: encrypt the database at rest.
//!
//! After a restore from a backup the operator calls [`Server::raise_epoch`] before the server takes
//! requests again. Every pair bound before is then retired: a restored [`PetServerState`] could answer a
//! batch a second time. Its devices run a new key exchange and register the new pair.

use libproximity::Error;
use libproximity::pairing::PairId;
use libproximity::pairing::identity::IdentityKey;
use libproximity::pairing::pet::{
    self, InitiatorBatch, MAX_GRACE_S, PairBinding, PairClaim, PairRegistration, PetServerState,
    ResponderBatch, ServerKey,
};
use rusqlite::types::FromSqlError;
use rusqlite::{Connection, ErrorCode, ToSql, Transaction, TransactionBehavior, params};
use std::path::Path;
use std::time::Duration;

const SCHEMA: &str = include_str!("../sql/sqlite.sql");
/// How long a request waits for the write lock of another one before it fails with `Retry`.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const KIND_REGISTRATION: i64 = 0;
const KIND_CLAIM: i64 = 1;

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
    /// Another request changed the same row first, or the database stayed locked. Send the request again;
    /// there is no answer for this one.
    Retry,
    /// No account with this id or fingerprint.
    UnknownAccount,
    /// The pair of the batch is not bound.
    NotBound,
    /// The pair was bound under an older epoch, before a restore. Its devices need a new key exchange.
    Retired,
    /// The account does not hold the role of this batch for its pair and direction.
    Forbidden,
    /// A setting of [`Config`] is out of range.
    InvalidConfig,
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
            ServerError::Retired => f.write_str("pair retired by a restore"),
            ServerError::Forbidden => f.write_str("account does not hold this role"),
            ServerError::InvalidConfig => f.write_str("invalid configuration"),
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

/// An account with its server key advanced to the server's clock.
struct Account {
    id: i64,
    identity: IdentityKey,
    fingerprint: [u8; 48],
    key: ServerKey,
    /// Day and export length of the key as stored, to write it back only when the advance changed it.
    stored: (u32, usize),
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
}

/// [`pet::server_register`] or [`pet::server_claim`].
type ServerCheck<M> = fn(
    &ServerKey,
    &IdentityKey,
    &M,
    u64,
    Option<(&M, &IdentityKey)>,
    bool,
) -> Result<Option<PairBinding>, Error>;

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
    /// missing. Fails with `InvalidConfig` if `grace_s` exceeds [`MAX_GRACE_S`] or if `max_age_s` or
    /// `pending_ttl_s` is 0.
    pub fn open(path: impl AsRef<Path>, config: Config) -> Result<Server, ServerError> {
        if config.grace_s > MAX_GRACE_S || config.max_age_s == 0 || config.pending_ttl_s == 0 {
            return Err(ServerError::InvalidConfig);
        }
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.commit()?;
        Ok(Server { conn, config })
    }

    /// Adds an account with its public identity key and the [`ServerKey`] the server holds for it from the
    /// key exchange of purpose `Server`. The application calls it after it authenticated the account.
    pub fn add_account(
        &mut self,
        account_id: i64,
        identity_key: &[u8],
        server_key: &ServerKey,
    ) -> Result<(), ServerError> {
        let identity = IdentityKey::from_bytes(identity_key)?;
        self.conn.execute(
            "INSERT INTO accounts (account_id, identity_key, fingerprint, server_key, key_day) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                account_id,
                identity.as_bytes(),
                &identity.fingerprint()[..],
                &server_key.export()[..],
                server_key.day()
            ],
        )?;
        Ok(())
    }

    /// Raises the epoch and returns the new one. Call it after every restore from a backup, before the
    /// server takes requests again: every pair bound until then is retired.
    pub fn raise_epoch(&mut self) -> Result<i64, ServerError> {
        Ok(self.conn.query_row(
            "UPDATE server_epoch SET epoch = epoch + 1 WHERE id = 1 RETURNING epoch",
            [],
            |row| row.get(0),
        )?)
    }

    /// Handles a [`PairRegistration`] from `account_id` at the server time `now_unix_s`. Returns the
    /// `pair_id` once the pair is bound, `None` while it waits for the other identity. It first deletes every
    /// waiting registration and claim older than `pending_ttl_s`.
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
        let binding = self.live_binding(&pair_id)?;
        let b = self.account("account_id", &account_id, now_unix_s)?;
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
        let binding = self.live_binding(&pair_id)?;
        let a = self.account("account_id", &account_id, now_unix_s)?;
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
        };
        Ok((answer.as_bytes().to_vec(), write))
    }

    /// Stores the new state if its row still has the revision the request started from, and the advanced
    /// server keys, in one transaction.
    fn commit(&mut self, w: Write) -> Result<(), ServerError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        let sender = self.account("account_id", &account_id, now_unix_s)?;
        let now = i64::try_from(now_unix_s).map_err(|_| Error::Internal)?;
        // Purge, read and write in one transaction: a refused request rolls the purge back with the rest.
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM pending_bindings WHERE received_unix_s < ?1",
            params![now - i64::from(self.config.pending_ttl_s)],
        )?;
        // A retired pair keeps its row, so its pair_id is never bound again.
        let already_bound = optional(binding(&tx, &pair_id))?.is_some();
        // The request on its own first: a message the library refuses is never stored.
        check(
            &sender.key,
            &sender.identity,
            &request,
            now_unix_s,
            None,
            already_bound,
        )?;
        // One waiting message per pair, kind and sender. A message from someone outside the pair waits in a row
        // of its own, so it cannot block the honest partner until pending_ttl_s ends.
        let earlier: Vec<(M, IdentityKey)> = {
            let mut query = tx.prepare(
                "SELECT p.message, a.identity_key FROM pending_bindings p \
                 JOIN accounts a ON a.account_id = p.sender \
                 WHERE p.pair_id = ?1 AND p.kind = ?2 AND p.sender <> ?3",
            )?;
            query
                .query_and_then(params![&pair_id[..], kind, sender.id], |row| {
                    Ok::<_, ServerError>((
                        parse(row.get_ref(0)?.as_blob()?)?,
                        IdentityKey::from_bytes(row.get_ref(1)?.as_blob()?)?,
                    ))
                })?
                .collect::<Result<_, _>>()?
        };
        // The first waiting message from the other named identity with the same content binds the pair. The
        // others do not match this request and keep waiting.
        let bound = earlier.iter().find_map(|(m, id)| {
            check(
                &sender.key,
                &sender.identity,
                &request,
                now_unix_s,
                Some((m, id)),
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
            }
            Some(b) => {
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
        tx.commit()?;
        Ok(bound.map(|b| b.pair_id))
    }

    /// The account whose `column` (`account_id` or `fingerprint`) equals `value`, with its server key
    /// advanced to `now_unix_s`.
    fn account(
        &self,
        column: &'static str,
        value: &dyn ToSql,
        now_unix_s: u64,
    ) -> Result<Account, ServerError> {
        let sql = format!(
            "SELECT account_id, identity_key, server_key FROM accounts WHERE {column} = ?1"
        );
        let account = optional(self.conn.query_row_and_then(&sql, [value], |row| {
            // Parsed in place from SQLite's buffer, so no copy of the key is left behind.
            let key = ServerKey::from_bytes(row.get_ref(2)?.as_blob()?)?;
            let identity = IdentityKey::from_bytes(row.get_ref(1)?.as_blob()?)?;
            Ok::<_, ServerError>(Account {
                id: row.get(0)?,
                fingerprint: identity.fingerprint(),
                identity,
                stored: (key.day(), key.export().len()),
                key,
            })
        }))?;
        let mut account = account.ok_or(ServerError::UnknownAccount)?;
        account.key.advance(now_unix_s, self.config.grace_s)?;
        Ok(account)
    }

    /// The binding of a pair bound under the current epoch.
    fn live_binding(&self, pair_id: &PairId) -> Result<PairBinding, ServerError> {
        match optional(binding(&self.conn, pair_id))? {
            None => Err(ServerError::NotBound),
            Some(Bound { live: false, .. }) => Err(ServerError::Retired),
            Some(Bound { binding, .. }) => Ok(binding),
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
                    PetServerState::from_bytes(row.get_ref(1)?.as_blob()?)?,
                ))
            },
        ))?
        // Binding a pair inserts both rows.
        .ok_or(ServerError::NotBound)
    }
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
                    .map_err(|_| Error::Malformed.into())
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

/// Writes an advanced server key back, unless another request already stored a later day.
fn save_key(tx: &Transaction<'_>, account: &Account) -> Result<(), ServerError> {
    if account.changed() {
        tx.execute(
            "UPDATE accounts SET server_key = ?1, key_day = ?2 WHERE account_id = ?3 AND key_day <= ?2",
            params![&account.key.export()[..], account.key.day(), account.id],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
