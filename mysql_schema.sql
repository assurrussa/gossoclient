-- Apply to the application's MySQL database before building the client.
-- MySQL 8.0.16 or newer is required for enforced CHECK constraints.
-- All deadlines are exact signed BIGINT Unix nanoseconds.
CREATE TABLE IF NOT EXISTS sso_example_sessions (
 cookie_digest CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 generation BIGINT NOT NULL DEFAULT 0 CHECK (generation >= 0),
 status VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL CHECK (status IN ('pending','active','ended')),
 csrf VARBINARY(128) NOT NULL,
 proof JSON,
 fresh_until BIGINT,
 absolute_until BIGINT NOT NULL,
 refresh_cipher BLOB,
 refresh_state VARCHAR(9) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'none'
  CHECK (refresh_state IN ('none','ready','claimed','uncertain')),
 refresh_owner VARBINARY(128) NOT NULL DEFAULT '',
 INDEX sso_example_sessions_expiry (absolute_until)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS sso_example_logins (
 state_digest CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 cookie_digest CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 generation BIGINT NOT NULL CHECK (generation >= 0),
 nonce VARBINARY(128) NOT NULL,
 verifier_cipher BLOB NOT NULL,
 return_path VARBINARY(2048) NOT NULL,
 expires_at BIGINT NOT NULL,
 consumed BOOLEAN NOT NULL DEFAULT false CHECK (consumed IN (0,1)),
 INDEX sso_example_logins_expiry (expires_at),
 FOREIGN KEY (cookie_digest) REFERENCES sso_example_sessions(cookie_digest)
) ENGINE=InnoDB;
