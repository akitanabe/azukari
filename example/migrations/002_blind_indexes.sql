CREATE TABLE vault_blind_indexes (
    tag TEXT NOT NULL,
    vault_id TEXT NOT NULL REFERENCES vault_tokens (id),
    PRIMARY KEY (tag, vault_id)
) STRICT;

CREATE INDEX vault_blind_indexes_by_record ON vault_blind_indexes (vault_id);

-- Erasure must also work on connections with SQLite foreign key enforcement disabled.
CREATE TRIGGER erase_blind_indexes BEFORE DELETE ON vault_tokens
BEGIN
    DELETE FROM vault_blind_indexes WHERE vault_id = OLD.id;
END;
