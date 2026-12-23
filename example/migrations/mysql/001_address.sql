CREATE TABLE vault_tokens (
    id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
    token_key_version VARBINARY(255) NOT NULL,
    schema_name VARBINARY(58) NOT NULL,
    created_at CHAR(20) CHARACTER SET ascii NOT NULL,
    revoked_at CHAR(20) CHARACTER SET ascii
) ENGINE = InnoDB;

CREATE TABLE address_vault (
    vault_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    payload LONGBLOB NOT NULL,
    key_version VARBINARY(255) NOT NULL,
    format_version BIGINT NOT NULL,
    FOREIGN KEY (vault_id) REFERENCES vault_tokens (id)
) ENGINE = InnoDB;

CREATE TABLE vault_encryption_usage (
    key_version VARBINARY(255) PRIMARY KEY,
    attempts BIGINT UNSIGNED NOT NULL
) ENGINE = InnoDB;
