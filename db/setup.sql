-- Run this once with a MySQL/MariaDB administrator account:  mysql -u root -p < db/setup.sql
-- 1) Replace REPLACE_WITH_A_LONG_RANDOM_PASSWORD below with your own strong password.
-- 2) If you created the OLD users table earlier, run this one line first:
--      ALTER TABLE shadownetx.users ADD COLUMN created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP;

CREATE DATABASE IF NOT EXISTS shadownetx
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'shadownetx_app'@'localhost'
  IDENTIFIED BY 'REPLACE_WITH_A_LONG_RANDOM_PASSWORD';

ALTER USER 'shadownetx_app'@'localhost'
  IDENTIFIED BY 'REPLACE_WITH_A_LONG_RANDOM_PASSWORD';

GRANT SELECT, INSERT, UPDATE, DELETE
  ON shadownetx.* TO 'shadownetx_app'@'localhost';

USE shadownetx;

-- Accounts: only an ID and a salted password hash.
CREATE TABLE IF NOT EXISTS users (
  user_id       INT NOT NULL AUTO_INCREMENT,
  password_hash VARCHAR(255) NOT NULL,
  created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Audit log: what happened and when. Never contains chat messages or passwords.
CREATE TABLE IF NOT EXISTS audit_log (
  log_id     INT NOT NULL AUTO_INCREMENT,
  user_id    INT NULL,
  action     VARCHAR(40) NOT NULL,
  detail     VARCHAR(200) NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (log_id),
  INDEX idx_audit_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
