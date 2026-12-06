<?php
if (!defined('_PS_VERSION_')) {
    exit;
}

$sql = [
    'DROP TABLE IF EXISTS `' . _DB_PREFIX_ . 'tt_admin_otp_users`',
    'DROP TABLE IF EXISTS `' . _DB_PREFIX_ . 'tt_admin_otp_logs`',
];

foreach ($sql as $query) {
    if (!Db::getInstance()->execute($query)) {
        return false;
    }
}

return true;