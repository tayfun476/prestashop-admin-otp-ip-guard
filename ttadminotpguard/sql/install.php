<?php
if (!defined('_PS_VERSION_')) {
    exit;
}

$sql = [];

$sql[] = 'CREATE TABLE IF NOT EXISTS `' . _DB_PREFIX_ . 'tt_admin_otp_users` (
    `id_otp_user` INT(11) UNSIGNED NOT NULL AUTO_INCREMENT,
    `id_employee` INT(11) UNSIGNED NOT NULL,
    `totp_secret` VARCHAR(64) NOT NULL,
    `otp_enabled` TINYINT(1) UNSIGNED NOT NULL DEFAULT 0,
    `otp_method` VARCHAR(16) NOT NULL DEFAULT "totp",
    `recovery_codes_json` TEXT NULL,
    `email_otp_hash` VARCHAR(255) NULL,
    `email_otp_exp` INT(11) UNSIGNED NULL,
    `failed_attempts` INT(11) UNSIGNED NOT NULL DEFAULT 0,
    `locked_until` DATETIME NULL,
    `last_verified_at` DATETIME NULL,
    `created_at` DATETIME NOT NULL,
    `updated_at` DATETIME NOT NULL,
    PRIMARY KEY (`id_otp_user`),
    UNIQUE KEY `uniq_employee` (`id_employee`)
) ENGINE=' . _MYSQL_ENGINE_ . ' DEFAULT CHARSET=utf8mb4;';

$sql[] = 'CREATE TABLE IF NOT EXISTS `' . _DB_PREFIX_ . 'tt_admin_otp_logs` (
    `id_log` INT(11) UNSIGNED NOT NULL AUTO_INCREMENT,
    `id_employee` INT(11) UNSIGNED NOT NULL DEFAULT 0,
    `email` VARCHAR(160) NULL,
    `event_type` VARCHAR(32) NOT NULL,
    `ip_address` VARCHAR(64) NOT NULL,
    `user_agent` VARCHAR(255) NULL,
    `details` VARCHAR(255) NULL,
    `created_at` DATETIME NOT NULL,
    PRIMARY KEY (`id_log`),
    KEY `idx_created` (`created_at`),
    KEY `idx_event` (`event_type`)
) ENGINE=' . _MYSQL_ENGINE_ . ' DEFAULT CHARSET=utf8mb4;';

foreach ($sql as $query) {
    if (!Db::getInstance()->execute($query)) {
        return false;
    }
}

return true;