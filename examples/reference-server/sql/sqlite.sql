-- Copyright (c) 2026 Julian Lechner
-- This Source Code Form is subject to the terms of the Mozilla Public
-- License, v. 2.0. If a copy of the MPL was not distributed with this
-- file, You can obtain one at https://mozilla.org/MPL/2.0/.

-- Schema of the reference server for SQLite. sql/postgres.sql holds the same tables and statements with the
-- column types of PostgreSQL. Columns that hold keys are secret: encrypt the database at rest and keep it out
-- of logs and unencrypted backups.

-- The epoch the operator raises after every restore from a backup. Pairs bound under an older epoch are
-- retired: they refuse every message and their pair_id is never bound again.
-- The same transaction deletes every row of pending_bindings: a restored one could bind an old pair again.
CREATE TABLE IF NOT EXISTS server_epoch (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    epoch INTEGER NOT NULL CHECK (epoch >= 1)
);
INSERT INTO server_epoch (id, epoch) VALUES (1, 1) ON CONFLICT (id) DO NOTHING;

-- The newest server time a request wrote under. A request whose clock lies earlier by more than a small
-- tolerance is refused, so a clock that jumped back cannot ratchet a key or replay a batch.
CREATE TABLE IF NOT EXISTS server_clock (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_seen_unix_s INTEGER NOT NULL
);
INSERT INTO server_clock (id, last_seen_unix_s) VALUES (1, 0) ON CONFLICT (id) DO NOTHING;

-- One row per authenticated account: the SHA-384 fingerprint of the identity key its key exchange of purpose
-- Server authenticated, which the exported ServerKey (secret) also holds, and the UTC day of the key for the
-- conditional write. key_generation rises whenever the key is renewed or removed, so a request that started
-- with the old key cannot write. server_key is NULL for a removed account; its fingerprint stays, so the
-- identity cannot be registered again by another account.
CREATE TABLE IF NOT EXISTS accounts (
    account_id INTEGER PRIMARY KEY,
    fingerprint BLOB NOT NULL UNIQUE,
    server_key BLOB,
    key_day INTEGER NOT NULL,
    key_generation INTEGER NOT NULL DEFAULT 0
);

-- The first PairRegistration (kind 0) or PairClaim (kind 1) of each account for a pair, until the other identity
-- sends the same content. One row per sender, so a message from outside the pair cannot block the honest one. A
-- row older than pending_ttl_s of the server's Config is deleted at the next registration or claim. An account
-- holds at most MAX_PENDING_PER_SENDER rows.
CREATE TABLE IF NOT EXISTS pending_bindings (
    pair_id BLOB NOT NULL,
    kind INTEGER NOT NULL CHECK (kind IN (0, 1)),
    message BLOB NOT NULL,
    sender INTEGER NOT NULL REFERENCES accounts (account_id),
    received_unix_s INTEGER NOT NULL,
    PRIMARY KEY (pair_id, kind, sender)
);
CREATE INDEX IF NOT EXISTS pending_bindings_sender ON pending_bindings (sender);
CREATE INDEX IF NOT EXISTS pending_bindings_received ON pending_bindings (received_unix_s);

-- A bound pair: the fingerprints of the side that started the key exchange and of the other side, and the
-- epoch it was bound under. The role of each account in a direction follows from these two
-- (PairBinding::responder_of and initiator_of). A row is never deleted. A pair retired by its members has
-- epoch 0, which is never the current one: the row stays as a tombstone, so the pair_id is never bound again.
CREATE TABLE IF NOT EXISTS bindings (
    pair_id BLOB PRIMARY KEY,
    initiator BLOB NOT NULL REFERENCES accounts (fingerprint),
    responder BLOB NOT NULL REFERENCES accounts (fingerprint),
    epoch INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS bindings_initiator ON bindings (initiator);
CREATE INDEX IF NOT EXISTS bindings_responder ON bindings (responder);

-- The PetServerState of each pair and direction. A new state is stored only if the revision is still the one
-- the request started from. The rows of a retired pair are deleted.
CREATE TABLE IF NOT EXISTS pet_states (
    pair_id BLOB NOT NULL REFERENCES bindings (pair_id),
    direction INTEGER NOT NULL CHECK (direction IN (0, 1)),
    revision INTEGER NOT NULL,
    state BLOB NOT NULL,
    PRIMARY KEY (pair_id, direction)
);
