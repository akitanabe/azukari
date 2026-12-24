CREATE TABLE vault_blind_indexes (
    tag CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    vault_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (tag, vault_id),
    FOREIGN KEY (vault_id) REFERENCES vault_tokens (id) ON DELETE CASCADE
) ENGINE = InnoDB;
