CREATE TABLE vault_token_anchors (
    id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    anchor_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
    token_key_version VARBINARY(255) NOT NULL,
    created_at CHAR(20) CHARACTER SET ascii NOT NULL,
    revoked_at CHAR(20) CHARACTER SET ascii
) ENGINE = InnoDB;

ALTER TABLE vault_tokens
    ADD COLUMN anchor_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin,
    ADD FOREIGN KEY (anchor_id) REFERENCES vault_token_anchors (id);
