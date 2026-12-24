-- Stockage actif d'un nœud : les index ne font pas autorité.
-- Le BLOB canonique complet est conservé dans meta sous "block:<height>".

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS headers (
    height INTEGER PRIMARY KEY,
    block_hash BLOB NOT NULL,
    header BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS transactions (
    tx_id TEXT PRIMARY KEY,
    block_height INTEGER NOT NULL,
    payload BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS votes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    block_height INTEGER NOT NULL,
    round TEXT NOT NULL,
    voter_id TEXT NOT NULL,
    target_hash BLOB NOT NULL,
    payload BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS checkpoints (
    height INTEGER PRIMARY KEY,
    block_hash BLOB NOT NULL,
    state_root BLOB NOT NULL,
    payload BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    payload BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS tranches (
    tranche_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    amount INTEGER NOT NULL,
    minted_at_ms INTEGER NOT NULL,
    unlock_at_ms INTEGER NOT NULL,
    origin_tx_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS treasury_entries (
    entry_id TEXT PRIMARY KEY,
    block_height INTEGER NOT NULL,
    month_index INTEGER NOT NULL,
    kind TEXT NOT NULL,
    amount INTEGER NOT NULL,
    related_tx_id TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    payload BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS prune_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    checkpoint_height INTEGER NOT NULL,
    purged_through_height INTEGER NOT NULL,
    removed_transactions INTEGER NOT NULL,
    removed_votes INTEGER NOT NULL,
    removed_bytes INTEGER NOT NULL,
    disk_bytes_before INTEGER,
    disk_bytes_after INTEGER
);

CREATE TABLE IF NOT EXISTS committees (
    height INTEGER PRIMARY KEY,
    member_ids TEXT NOT NULL,
    quorum INTEGER NOT NULL,
    seed INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_transactions_block_height
    ON transactions (block_height);

CREATE INDEX IF NOT EXISTS idx_votes_block_height_round
    ON votes (block_height, round);
