-- Migration: make refresh tokens safer by storing only a hash + adding session/jti
-- This migration is written to be idempotent when run after the updated 001 migration.

SET @has_token_hash := (
  SELECT COUNT(*)
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'refresh_tokens'
    AND COLUMN_NAME = 'token_hash'
);

-- If token_hash already exists, assume schema is already upgraded.
SET @needs_upgrade := IF(@has_token_hash = 0, 1, 0);

SET @sql_add_cols := IF(
  @needs_upgrade = 1,
  'ALTER TABLE `refresh_tokens` ADD COLUMN `session_id` CHAR(36) NULL, ADD COLUMN `jti` CHAR(36) NULL, ADD COLUMN `token_hash` CHAR(64) NULL, ADD COLUMN `revoked_at` DATETIME NULL, ADD COLUMN `replaced_by_jti` CHAR(36) NULL',
  'SELECT 1'
);
PREPARE stmt FROM @sql_add_cols;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- Backfill token_hash from legacy token column (if present)
SET @has_token := (
  SELECT COUNT(*)
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'refresh_tokens'
    AND COLUMN_NAME = 'token'
);

SET @sql_backfill := IF(
  @needs_upgrade = 1 AND @has_token = 1,
  'UPDATE `refresh_tokens` SET `token_hash` = IF(`token_hash` IS NULL, SHA2(`token`, 256), `token_hash`), `jti` = IF(`jti` IS NULL, UUID(), `jti`), `session_id` = IF(`session_id` IS NULL, UUID(), `session_id`) WHERE `token_hash` IS NULL OR `jti` IS NULL OR `session_id` IS NULL',
  'SELECT 1'
);
PREPARE stmt FROM @sql_backfill;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- Enforce NOT NULL for new columns (after backfill)
SET @sql_enforce := IF(
  @needs_upgrade = 1,
  'ALTER TABLE `refresh_tokens` MODIFY COLUMN `session_id` CHAR(36) NOT NULL, MODIFY COLUMN `jti` CHAR(36) NOT NULL, MODIFY COLUMN `token_hash` CHAR(64) NOT NULL',
  'SELECT 1'
);
PREPARE stmt FROM @sql_enforce;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- Drop legacy raw token column (we no longer store refresh token in DB)
SET @sql_drop_token := IF(
  @needs_upgrade = 1 AND @has_token = 1,
  'ALTER TABLE `refresh_tokens` DROP COLUMN `token`',
  'SELECT 1'
);
PREPARE stmt FROM @sql_drop_token;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- Add indexes/constraints if missing
SET @has_uq_token_hash := (
  SELECT COUNT(*)
  FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'refresh_tokens'
    AND INDEX_NAME = 'uq_refresh_tokens_token_hash'
);
SET @sql_uq_token_hash := IF(
  @needs_upgrade = 1 AND @has_uq_token_hash = 0,
  'ALTER TABLE `refresh_tokens` ADD UNIQUE KEY `uq_refresh_tokens_token_hash` (`token_hash`)',
  'SELECT 1'
);
PREPARE stmt FROM @sql_uq_token_hash;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @has_uq_jti := (
  SELECT COUNT(*)
  FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'refresh_tokens'
    AND INDEX_NAME = 'uq_refresh_tokens_jti'
);
SET @sql_uq_jti := IF(
  @needs_upgrade = 1 AND @has_uq_jti = 0,
  'ALTER TABLE `refresh_tokens` ADD UNIQUE KEY `uq_refresh_tokens_jti` (`jti`)',
  'SELECT 1'
);
PREPARE stmt FROM @sql_uq_jti;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @has_idx_user_session := (
  SELECT COUNT(*)
  FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'refresh_tokens'
    AND INDEX_NAME = 'idx_refresh_tokens_user_session'
);
SET @sql_idx_user_session := IF(
  @needs_upgrade = 1 AND @has_idx_user_session = 0,
  'ALTER TABLE `refresh_tokens` ADD KEY `idx_refresh_tokens_user_session` (`user_id`, `session_id`)',
  'SELECT 1'
);
PREPARE stmt FROM @sql_idx_user_session;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
