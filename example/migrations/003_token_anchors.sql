CREATE TABLE vault_token_anchors (
    id TEXT PRIMARY KEY NOT NULL,
    anchor_hash TEXT NOT NULL UNIQUE,
    token_key_version TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT
) STRICT;

ALTER TABLE vault_tokens ADD COLUMN anchor_id TEXT REFERENCES vault_token_anchors (id);
CREATE INDEX vault_tokens_by_anchor ON vault_tokens (anchor_id);
