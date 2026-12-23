CREATE TABLE vault_tokens (
    id TEXT PRIMARY KEY NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    token_key_version TEXT NOT NULL,
    schema_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT
) STRICT;

CREATE TABLE address_vault (
    vault_id TEXT PRIMARY KEY NOT NULL REFERENCES vault_tokens (id),
    payload BLOB NOT NULL,
    key_version TEXT NOT NULL,
    format_version INTEGER NOT NULL
) STRICT;

CREATE TABLE vault_encryption_usage (
    key_version TEXT PRIMARY KEY NOT NULL,
    attempts INTEGER NOT NULL CHECK (attempts > 0)
) STRICT;
