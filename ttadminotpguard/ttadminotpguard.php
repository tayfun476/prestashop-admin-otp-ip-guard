<?php
/**
 * TT Admin OTP & IP Guard — PrestaShop 1.7 / 8.x / 9.x Back Office Security Module
 *
 * Adds 2FA (RFC 6238 TOTP Authenticator + Email OTP) and optional Static IP / CIDR Allowlist
 * protection to PrestaShop Back Office logins with audit logging and anti-lockout safeguards.
 * - Zero native session_start() calls (100% compatible with Symfony NativeSessionStorage)
 * - Dedicated Legacy Back Office POST gate + HTTP 303 PRG redirect (zero MethodNotAllowedHttpException on Symfony GET routes)
 *
 * @author    Tayfun Taşkın <iletisim@tayfuntaskin.com.tr>
 * @copyright 2026 Tayfun Taşkın (https://tayfuntaskin.com.tr)
 * @license   MIT
 */

if (!defined('_PS_VERSION_')) {
    exit;
}

require_once __DIR__ . '/classes/TotpHelper.php';
require_once __DIR__ . '/classes/IpGuardHelper.php';

class TtAdminOtpGuard extends Module
{
    public const CFG_OTP_GLOBAL   = 'TT_OTP_GLOBAL_ENABLED';
    public const CFG_OTP_METHOD   = 'TT_OTP_DEFAULT_METHOD';
    public const CFG_IP_ENABLED   = 'TT_OTP_IP_ENABLED';
    public const CFG_IP_ALLOWLIST = 'TT_OTP_IP_ALLOWLIST';
    public const CFG_TRUST_PROXY  = 'TT_OTP_TRUST_PROXY';
    public const CFG_MAX_ATTEMPTS = 'TT_OTP_MAX_ATTEMPTS';
    public const CFG_OTP_TIMEOUT  = 'TT_OTP_TIMEOUT_SECONDS';

    public function __construct()
    {
        $this->name = 'ttadminotpguard';
        $this->tab = 'administration';
        $this->version = '1.3.0';
        $this->author = 'Tayfun Taşkın';
        $this->need_instance = 0;
        $this->bootstrap = true;
        $this->ps_versions_compliancy = [
            'min' => '1.7.0.0',
            'max' => '9.99.99',
        ];

        parent::__construct();

        $this->displayName = $this->l('TT Admin OTP & IP Guard');
        $this->description = $this->l('PrestaShop yönetim paneli (Back Office) girişleri için 2FA OTP (Google Authenticator / E-posta) doğrulaması ve isteğe bağlı sabit IP / CIDR erişim listesi güvenliği. Geliştirici: Tayfun Taşkın.');
        $this->confirmUninstall = $this->l('TT Admin OTP & IP Guard modülünü kaldırmak istediğinize emin misiniz? Tüm OTP ve güvenlik log tabloları silinecektir.');
    }

    public function install()
    {
        if (!parent::install()) {
            return false;
        }

        if (!(include __DIR__ . '/sql/install.php')) {
            return false;
        }

        Configuration::updateValue(self::CFG_OTP_GLOBAL, 0);
        Configuration::updateValue(self::CFG_OTP_METHOD, 'totp');
        Configuration::updateValue(self::CFG_IP_ENABLED, 0);
        Configuration::updateValue(self::CFG_IP_ALLOWLIST, '');
        Configuration::updateValue(self::CFG_TRUST_PROXY, 0);
        Configuration::updateValue(self::CFG_MAX_ATTEMPTS, 5);
        Configuration::updateValue(self::CFG_OTP_TIMEOUT, 300);

        return $this->registerHook('actionDispatcherBefore')
            && $this->registerHook('actionAdminControllerSetMedia');
    }

    public function uninstall()
    {
        Configuration::deleteByName(self::CFG_OTP_GLOBAL);
        Configuration::deleteByName(self::CFG_OTP_METHOD);
        Configuration::deleteByName(self::CFG_IP_ENABLED);
        Configuration::deleteByName(self::CFG_IP_ALLOWLIST);
        Configuration::deleteByName(self::CFG_TRUST_PROXY);
        Configuration::deleteByName(self::CFG_MAX_ATTEMPTS);
        Configuration::deleteByName(self::CFG_OTP_TIMEOUT);

        include __DIR__ . '/sql/uninstall.php';

        return parent::uninstall();
    }

    public function getOtpTimeoutSeconds()
    {
        $val = (int) Configuration::get(self::CFG_OTP_TIMEOUT);
        if ($val <= 0) {
            return 300;
        }
        return max(30, min(3600, $val));
    }

    public function formatTimeoutLabel($seconds)
    {
        $seconds = (int) $seconds;
        if ($seconds % 60 === 0) {
            return ((int) ($seconds / 60)) . ' dakika';
        }
        return $seconds . ' saniye';
    }

    private function isEmergencyBypassActive()
    {
        return file_exists(__DIR__ . '/_EMERGENCY_DISABLE_TT_OTP');
    }

    public function hookActionDispatcherBefore($params)
    {
        $this->enforceBackOfficeSecurity();
    }

    public function hookActionAdminControllerSetMedia($params)
    {
        $this->enforceBackOfficeSecurity();
    }

    private function getAdminEntryUrl()
    {
        $baseUri = defined('__PS_BASE_URI__') ? rtrim((string) __PS_BASE_URI__, '/') : '';
        $adminDir = defined('_PS_ADMIN_DIR_') ? basename((string) _PS_ADMIN_DIR_) : 'admin';
        return $baseUri . '/' . $adminDir . '/index.php';
    }

    private function sanitizeReturnUrl($url)
    {
        $url = trim((string) $url);
        if ($url === '' || $url[0] !== '/' || strpos($url, '//') === 0 || strpos($url, "\r") !== false || strpos($url, "\n") !== false) {
            return $this->getAdminEntryUrl();
        }
        // Avoid redirecting back to the gate endpoint itself
        if (strpos($url, 'tt_otp_gate=1') !== false) {
            return $this->getAdminEntryUrl();
        }
        return $url;
    }

    private function enforceBackOfficeSecurity()
    {
        static $alreadyChecked = false;
        if ($alreadyChecked) {
            return;
        }
        $alreadyChecked = true;

        // Only run in Back Office, never in Front Office or CLI
        if (PHP_SAPI === 'cli' || !defined('_PS_ADMIN_DIR_')) {
            return;
        }

        if ($this->isEmergencyBypassActive()) {
            return;
        }

        $trustProxy = (bool) Configuration::get(self::CFG_TRUST_PROXY);
        $clientIp = TtOtpIpGuardHelper::getClientIp($trustProxy);

        // 1. Optional Static IP / CIDR Allowlist Enforcement
        if ((bool) Configuration::get(self::CFG_IP_ENABLED)) {
            $allowlist = TtOtpIpGuardHelper::parseAllowlist((string) Configuration::get(self::CFG_IP_ALLOWLIST));
            if (!empty($allowlist) && !TtOtpIpGuardHelper::isIpAllowed($clientIp, $allowlist)) {
                $this->logEvent(0, '', 'ip_blocked', $clientIp, 'Back Office access denied by IP Allowlist');
                $this->renderIpBlockedPage($clientIp);
                exit;
            }
        }

        // 2. Admin OTP Enforcement
        if (!(bool) Configuration::get(self::CFG_OTP_GLOBAL)) {
            return;
        }

        $context = Context::getContext();
        $controllerName = strtolower((string) Tools::getValue('controller'));
        $requestUri = (string) ($_SERVER['REQUEST_URI'] ?? '');

        // Allow login & logout cleanly and wipe OTP cookie state
        if (
            Tools::getIsset('logout')
            || strpos($requestUri, '/logout') !== false
            || $controllerName === 'adminlogin'
            || strpos($requestUri, '/login') !== false
        ) {
            $this->clearOtpCookie($context);
            return;
        }

        if (!isset($context->employee) || !$context->employee || !(int) $context->employee->id || !$context->employee->isLoggedBack()) {
            return;
        }

        $employee = $context->employee;
        $empId = (int) $employee->id;
        $this->ensureEmailOtpColumns();
        $otpRow = $this->getOrCreateEmployeeOtpRow($empId);

        $defaultMethod = (string) Configuration::get(self::CFG_OTP_METHOD) ?: 'totp';
        $effectiveMethod = (int) $otpRow['otp_enabled'] ? 'totp' : $defaultMethod;

        if (!(int) $otpRow['otp_enabled'] && $effectiveMethod !== 'email') {
            return;
        }

        // Already verified in PrestaShop's native encrypted cookie?
        if ($this->isOtpVerifiedInCookie($context, $empId, $clientIp)) {
            // If someone hits the gate URL directly after already being verified, redirect cleanly
            if (Tools::getValue('tt_otp_gate') === '1') {
                $target = $this->sanitizeReturnUrl(Tools::getValue('tt_otp_return'));
                header('Location: ' . $target, true, 303);
                exit;
            }
            return;
        }

        $returnUrl = $this->sanitizeReturnUrl(
            Tools::getValue('tt_otp_return') !== false && Tools::getValue('tt_otp_return') !== ''
                ? Tools::getValue('tt_otp_return')
                : $requestUri
        );

        $errorMsg = '';
        $infoMsg = '';
        $csrf = $this->buildStatelessCsrf($empId, $clientIp);

        // Handle Email OTP resend POST
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && Tools::getValue('tt_otp_action') === 'send_email_otp') {
            if (!$this->verifyStatelessCsrf((string) Tools::getValue('tt_otp_csrf'), $empId, $clientIp)) {
                $errorMsg = $this->l('Güvenlik doğrulaması geçersiz. Sayfayı yenileyip tekrar deneyin.');
            } else {
                if ($this->sendEmailOtpCode($employee, $empId, $clientIp)) {
                    $otpRow = $this->getOrCreateEmployeeOtpRow($empId);
                    $infoMsg = sprintf(
                        $this->l('6 haneli tek kullanımlık doğrulama kodu e-posta adresinize gönderildi (%s geçerlidir).'),
                        $this->formatTimeoutLabel($this->getOtpTimeoutSeconds())
                    );
                } else {
                    $errorMsg = $this->l('E-posta gönderilemedi. Sunucu SMTP ayarlarını kontrol edin veya Authenticator / Kurtarma Kodu kullanın.');
                }
            }
        }

        // Auto-send Email OTP on first GET challenge if method is email
        if (
            $effectiveMethod === 'email'
            && $errorMsg === ''
            && $_SERVER['REQUEST_METHOD'] !== 'POST'
            && (empty($otpRow['email_otp_hash']) || (int) $otpRow['email_otp_exp'] < time())
        ) {
            if ($this->sendEmailOtpCode($employee, $empId, $clientIp)) {
                $otpRow = $this->getOrCreateEmployeeOtpRow($empId);
                $infoMsg = $this->l('6 haneli doğrulama kodu e-posta adresinize gönderildi.');
            }
        }

        // Handle OTP Verification POST (always posted to Legacy index.php?tt_otp_gate=1)
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && Tools::getValue('tt_otp_action') === 'verify_otp') {
            if (!$this->verifyStatelessCsrf((string) Tools::getValue('tt_otp_csrf'), $empId, $clientIp)) {
                $errorMsg = $this->l('Güvenlik anahtarı geçersiz. Lütfen sayfayı yenileyip tekrar deneyin.');
            } elseif ($this->isEmployeeLocked($otpRow)) {
                $errorMsg = $this->l('Çok fazla hatalı deneme yapıldı. Lütfen 15 dakika sonra tekrar deneyin.');
            } else {
                $submitted = trim((string) Tools::getValue('tt_otp_code'));
                $verified = false;
                $eventType = 'otp_success';

                if ((int) $otpRow['otp_enabled'] && TtOtpTotpHelper::verifyCode((string) $otpRow['totp_secret'], $submitted, 1)) {
                    $verified = true;
                } elseif ($this->verifyEmailOtpCode($otpRow, $submitted)) {
                    $verified = true;
                    $eventType = 'email_otp_success';
                } elseif ($this->consumeRecoveryCode($empId, $otpRow, $submitted)) {
                    $verified = true;
                    $eventType = 'recovery_used';
                }

                if ($verified) {
                    $this->markOtpVerifiedInCookie($context, $empId, $clientIp);

                    Db::getInstance()->update('tt_admin_otp_users', [
                        'failed_attempts' => 0,
                        'locked_until' => null,
                        'email_otp_hash' => null,
                        'email_otp_exp' => null,
                        'last_verified_at' => date('Y-m-d H:i:s'),
                        'updated_at' => date('Y-m-d H:i:s'),
                    ], 'id_employee = ' . (int) $empId);

                    $this->logEvent($empId, (string) $employee->email, $eventType, $clientIp, 'Admin OTP verified');

                    // PRG (HTTP 303 See Other): converts POST into clean GET so Symfony GET-only routes never throw MethodNotAllowedHttpException!
                    header('Location: ' . $returnUrl, true, 303);
                    exit;
                }

                $this->recordFailedAttempt($empId, $otpRow, (string) $employee->email, $clientIp);
                if (!empty($otpRow['email_otp_hash']) && !empty($otpRow['email_otp_exp']) && time() > (int) $otpRow['email_otp_exp']) {
                    $errorMsg = $this->l('Doğrulama kodunun süresi doldu. Lütfen yeni kod gönder butonuna tıklayın.');
                } else {
                    $errorMsg = $this->l('Doğrulama kodu geçersiz veya süresi dolmuş.');
                }
            }
        }

        $remainingSeconds = (!empty($otpRow['email_otp_exp']) && (int) $otpRow['email_otp_exp'] > time())
            ? ((int) $otpRow['email_otp_exp'] - time())
            : 0;
        $this->renderOtpChallengePage($employee, $effectiveMethod, $clientIp, $csrf, $returnUrl, $errorMsg, $infoMsg, $remainingSeconds);
        exit;
    }

    public function getContent()
    {
        $output = '';
        $context = Context::getContext();
        $employee = $context->employee;
        $empId = (int) $employee->id;
        $trustProxy = (bool) Configuration::get(self::CFG_TRUST_PROXY);
        $currentIp = TtOtpIpGuardHelper::getClientIp($trustProxy);
        $this->ensureEmailOtpColumns();
        $otpRow = $this->getOrCreateEmployeeOtpRow($empId);

        if (Tools::isSubmit('submitTtOtpSettings')) {
            $otpGlobal = (int) Tools::getValue(self::CFG_OTP_GLOBAL);
            $otpMethod = Tools::getValue(self::CFG_OTP_METHOD) === 'email' ? 'email' : 'totp';
            $ipEnabled = (int) Tools::getValue(self::CFG_IP_ENABLED);
            $newTrustProxy = (int) Tools::getValue(self::CFG_TRUST_PROXY);
            $maxAttempts = max(3, min(15, (int) Tools::getValue(self::CFG_MAX_ATTEMPTS, 5)));
            $otpTimeout = max(30, min(3600, (int) Tools::getValue(self::CFG_OTP_TIMEOUT, 300)));
            $rawAllowlist = (string) Tools::getValue(self::CFG_IP_ALLOWLIST);
            $parsedAllowlist = TtOtpIpGuardHelper::parseAllowlist($rawAllowlist);
            $checkIp = TtOtpIpGuardHelper::getClientIp((bool) $newTrustProxy);

            if ($ipEnabled && (empty($parsedAllowlist) || !TtOtpIpGuardHelper::isIpAllowed($checkIp, $parsedAllowlist))) {
                $output .= $this->displayError(sprintf(
                    $this->l('Kilitlenme koruması: Sabit IP kısıtlamasını açabilmek için mevcut IP adresiniz (%s) izinli listede yer almalıdır.'),
                    htmlspecialchars($checkIp, ENT_QUOTES, 'UTF-8')
                ));
            } else {
                Configuration::updateValue(self::CFG_OTP_GLOBAL, $otpGlobal);
                Configuration::updateValue(self::CFG_OTP_METHOD, $otpMethod);
                Configuration::updateValue(self::CFG_IP_ENABLED, $ipEnabled);
                Configuration::updateValue(self::CFG_TRUST_PROXY, $newTrustProxy);
                Configuration::updateValue(self::CFG_MAX_ATTEMPTS, $maxAttempts);
                Configuration::updateValue(self::CFG_OTP_TIMEOUT, $otpTimeout);
                Configuration::updateValue(self::CFG_IP_ALLOWLIST, implode("\n", $parsedAllowlist));

                if ($otpGlobal) {
                    $this->markOtpVerifiedInCookie($context, $empId, $checkIp);
                }

                $this->logEvent($empId, (string) $employee->email, 'config_updated', $checkIp, 'Security settings updated');
                $output .= $this->displayConfirmation($this->l('Güvenlik ayarları başarıyla kaydedildi.'));
                $currentIp = $checkIp;
            }
        }

        if (Tools::isSubmit('submitTtActivateTotp')) {
            $verifyCode = trim((string) Tools::getValue('tt_setup_totp_code'));
            if (TtOtpTotpHelper::verifyCode((string) $otpRow['totp_secret'], $verifyCode, 1)) {
                $recoveryCodes = TtOtpTotpHelper::generateRecoveryCodes(8);
                $hashedCodes = array_map(function ($c) {
                    return password_hash($c, PASSWORD_DEFAULT);
                }, $recoveryCodes);

                Db::getInstance()->update('tt_admin_otp_users', [
                    'otp_enabled' => 1,
                    'otp_method' => 'totp',
                    'recovery_codes_json' => pSQL(json_encode($hashedCodes)),
                    'updated_at' => date('Y-m-d H:i:s'),
                ], 'id_employee = ' . $empId);

                $this->markOtpVerifiedInCookie($context, $empId, $currentIp);

                $otpRow = $this->getOrCreateEmployeeOtpRow($empId);
                $this->logEvent($empId, (string) $employee->email, 'totp_activated', $currentIp, 'Employee activated TOTP 2FA');

                $codesHtml = '<br><br><strong>' . $this->l('Tek Kullanımlık Kurtarma Kodlarınız (Güvenli bir yere kaydedin):') . '</strong><br><code>' . implode(' &nbsp;|&nbsp; ', $recoveryCodes) . '</code>';
                $output .= $this->displayConfirmation($this->l('2FA Authenticator doğrulaması hesabınız için başarıyla etkinleştirildi!') . $codesHtml);
            } else {
                $output .= $this->displayError($this->l('Girilen 6 haneli Authenticator kodu eşleşmedi. Telefonunuzun saat senkronizasyonunu kontrol edip tekrar deneyin.'));
            }
        }

        if (Tools::isSubmit('submitTtDisableTotp')) {
            $newSecret = TtOtpTotpHelper::generateSecret(32);
            Db::getInstance()->update('tt_admin_otp_users', [
                'otp_enabled' => 0,
                'totp_secret' => pSQL($newSecret),
                'recovery_codes_json' => null,
                'updated_at' => date('Y-m-d H:i:s'),
            ], 'id_employee = ' . $empId);
            $otpRow = $this->getOrCreateEmployeeOtpRow($empId);
            $this->logEvent($empId, (string) $employee->email, 'totp_disabled', $currentIp, 'Employee disabled personal TOTP');
            $output .= $this->displayConfirmation($this->l('Hesabınız için TOTP Authenticator devre dışı bırakıldı ve yeni gizli anahtar üretildi.'));
        }

        $shopName = (string) Configuration::get('PS_SHOP_NAME') ?: 'PrestaShop';
        $otpAuthUri = TtOtpTotpHelper::buildOtpAuthUri($shopName, (string) $employee->email, (string) $otpRow['totp_secret']);
        $logs = Db::getInstance()->executeS('SELECT * FROM `' . _DB_PREFIX_ . 'tt_admin_otp_logs` ORDER BY `id_log` DESC LIMIT 25') ?: [];

        $this->context->smarty->assign([
            'tt_module_version' => $this->version,
            'tt_current_ip' => $currentIp,
            'tt_otp_global' => (int) Configuration::get(self::CFG_OTP_GLOBAL),
            'tt_otp_method' => (string) Configuration::get(self::CFG_OTP_METHOD) ?: 'totp',
            'tt_ip_enabled' => (int) Configuration::get(self::CFG_IP_ENABLED),
            'tt_ip_allowlist' => (string) Configuration::get(self::CFG_IP_ALLOWLIST),
            'tt_trust_proxy' => (int) Configuration::get(self::CFG_TRUST_PROXY),
            'tt_max_attempts' => (int) Configuration::get(self::CFG_MAX_ATTEMPTS) ?: 5,
            'tt_otp_timeout' => $this->getOtpTimeoutSeconds(),
            'tt_emp_otp_enabled' => (int) $otpRow['otp_enabled'],
            'tt_emp_secret' => (string) $otpRow['totp_secret'],
            'tt_otpauth_uri' => $otpAuthUri,
            'tt_logs' => $logs,
            'tt_form_action' => AdminController::$currentIndex . '&configure=' . $this->name . '&token=' . Tools::getAdminTokenLite('AdminModules'),
        ]);

        return $output . $this->display(__FILE__, 'views/templates/admin/configure.tpl');
    }

    private function ensureEmailOtpColumns()
    {
        static $done = false;
        if ($done) {
            return;
        }
        $done = true;
        $cols = Db::getInstance()->executeS('SHOW COLUMNS FROM `' . _DB_PREFIX_ . 'tt_admin_otp_users` LIKE "email_otp_hash"');
        if (empty($cols)) {
            Db::getInstance()->execute('ALTER TABLE `' . _DB_PREFIX_ . 'tt_admin_otp_users` ADD COLUMN `email_otp_hash` VARCHAR(255) NULL AFTER `recovery_codes_json`, ADD COLUMN `email_otp_exp` INT(11) UNSIGNED NULL AFTER `email_otp_hash`');
        }
    }

    private function isOtpVerifiedInCookie($context, $empId, $clientIp)
    {
        if (!isset($context->cookie)) {
            return false;
        }
        $stored = isset($context->cookie->tt_otp_sig) ? (string) $context->cookie->tt_otp_sig : '';
        if ($stored === '') {
            return false;
        }
        $expected = $this->computeCookieSignature($empId, $clientIp, (string) ($context->cookie->passwd ?? ''));
        return hash_equals($expected, $stored);
    }

    private function markOtpVerifiedInCookie($context, $empId, $clientIp)
    {
        if (!isset($context->cookie)) {
            return;
        }
        $context->cookie->tt_otp_sig = $this->computeCookieSignature($empId, $clientIp, (string) ($context->cookie->passwd ?? ''));
        $context->cookie->write();
    }

    private function clearOtpCookie($context)
    {
        if (!isset($context->cookie)) {
            return;
        }
        if (isset($context->cookie->tt_otp_sig)) {
            unset($context->cookie->tt_otp_sig);
            $context->cookie->write();
        }
    }

    private function computeCookieSignature($empId, $clientIp, $cookiePasswd)
    {
        $key = defined('_COOKIE_KEY_') ? _COOKIE_KEY_ : 'tt_otp_fallback_key';
        return hash_hmac('sha256', (int) $empId . '|' . $clientIp . '|' . substr((string) $cookiePasswd, 0, 16), $key);
    }

    private function buildStatelessCsrf($empId, $clientIp, $hourOffset = 0)
    {
        $key = defined('_COOKIE_KEY_') ? _COOKIE_KEY_ : 'tt_otp_fallback_key';
        $bucket = gmdate('YmdH', time() + ($hourOffset * 3600));
        return hash_hmac('sha256', 'tt_otp_csrf|' . (int) $empId . '|' . $clientIp . '|' . $bucket, $key);
    }

    private function verifyStatelessCsrf($submitted, $empId, $clientIp)
    {
        if ($submitted === '') {
            return false;
        }
        return hash_equals($this->buildStatelessCsrf($empId, $clientIp, 0), $submitted)
            || hash_equals($this->buildStatelessCsrf($empId, $clientIp, -1), $submitted);
    }

    private function getOrCreateEmployeeOtpRow($empId)
    {
        $row = Db::getInstance()->getRow('SELECT * FROM `' . _DB_PREFIX_ . 'tt_admin_otp_users` WHERE `id_employee` = ' . (int) $empId);
        if ($row) {
            return $row;
        }
        $now = date('Y-m-d H:i:s');
        $secret = TtOtpTotpHelper::generateSecret(32);
        Db::getInstance()->insert('tt_admin_otp_users', [
            'id_employee' => (int) $empId,
            'totp_secret' => pSQL($secret),
            'otp_enabled' => 0,
            'otp_method' => 'totp',
            'failed_attempts' => 0,
            'created_at' => $now,
            'updated_at' => $now,
        ]);
        return Db::getInstance()->getRow('SELECT * FROM `' . _DB_PREFIX_ . 'tt_admin_otp_users` WHERE `id_employee` = ' . (int) $empId);
    }

    private function isEmployeeLocked(array $otpRow)
    {
        if (empty($otpRow['locked_until'])) {
            return false;
        }
        return strtotime((string) $otpRow['locked_until']) > time();
    }

    private function recordFailedAttempt($empId, array $otpRow, $email, $ip)
    {
        $maxAttempts = max(3, (int) Configuration::get(self::CFG_MAX_ATTEMPTS) ?: 5);
        $attempts = (int) $otpRow['failed_attempts'] + 1;
        $lockedUntil = $attempts >= $maxAttempts ? date('Y-m-d H:i:s', time() + 900) : null;

        Db::getInstance()->update('tt_admin_otp_users', [
            'failed_attempts' => $attempts,
            'locked_until' => $lockedUntil,
            'updated_at' => date('Y-m-d H:i:s'),
        ], 'id_employee = ' . (int) $empId);

        $this->logEvent($empId, $email, 'otp_fail', $ip, 'Failed OTP attempt #' . $attempts);
    }

    private function consumeRecoveryCode($empId, array $otpRow, $submitted)
    {
        if (empty($otpRow['recovery_codes_json'])) {
            return false;
        }
        $hashes = json_decode((string) $otpRow['recovery_codes_json'], true);
        if (!is_array($hashes)) {
            return false;
        }
        $normalized = strtoupper(trim((string) $submitted));
        foreach ($hashes as $idx => $hash) {
            if (is_string($hash) && password_verify($normalized, $hash)) {
                unset($hashes[$idx]);
                Db::getInstance()->update('tt_admin_otp_users', [
                    'recovery_codes_json' => pSQL(json_encode(array_values($hashes))),
                    'updated_at' => date('Y-m-d H:i:s'),
                ], 'id_employee = ' . (int) $empId);
                return true;
            }
        }
        return false;
    }

    private function sendEmailOtpCode($employee, $empId, $ip)
    {
        $code = TtOtpTotpHelper::generateEmailOtp();
        $hash = password_hash($code, PASSWORD_DEFAULT);
        $timeoutSecs = $this->getOtpTimeoutSeconds();
        $exp = time() + $timeoutSecs;

        Db::getInstance()->update('tt_admin_otp_users', [
            'email_otp_hash' => pSQL($hash),
            'email_otp_exp' => (int) $exp,
            'updated_at' => date('Y-m-d H:i:s'),
        ], 'id_employee = ' . (int) $empId);

        $context = Context::getContext();
        $idLang = (int) ($employee->id_lang ?: Configuration::get('PS_LANG_DEFAULT'));
        $iso = Language::getIsoById($idLang);
        $mailDir = __DIR__ . '/mails/';
        if (!$iso || !is_file($mailDir . $iso . '/admin_otp.html')) {
            // Fallback to Turkish or English template
            $trId = (int) Language::getIdByIso('tr');
            $enId = (int) Language::getIdByIso('en');
            if ($trId && is_file($mailDir . 'tr/admin_otp.html')) {
                $idLang = $trId;
            } elseif ($enId && is_file($mailDir . 'en/admin_otp.html')) {
                $idLang = $enId;
            }
        }

        $shopName = (string) Configuration::get('PS_SHOP_NAME') ?: 'PrestaShop';
        $subject = 'Admin Giriş Doğrulama Kodu: ' . $code;
        $vars = [
            '{firstname}' => (string) $employee->firstname,
            '{otp_code}' => $code,
            '{ip_address}' => (string) $ip,
            '{shop_name}' => $shopName,
            '{timeout_label}' => $this->formatTimeoutLabel($timeoutSecs),
        ];

        $sent = (bool) Mail::Send(
            $idLang,
            'admin_otp',
            $subject,
            $vars,
            (string) $employee->email,
            trim((string) $employee->firstname . ' ' . (string) $employee->lastname),
            null,
            null,
            null,
            null,
            $mailDir,
            false,
            isset($context->shop->id) ? (int) $context->shop->id : null
        );

        $this->logEvent($empId, (string) $employee->email, $sent ? 'email_otp_sent' : 'email_otp_fail', $ip, $sent ? 'Email OTP sent via Mail::Send' : 'Mail::Send returned false');
        return $sent;
    }

    private function verifyEmailOtpCode(array $otpRow, $submitted)
    {
        if (empty($otpRow['email_otp_hash']) || empty($otpRow['email_otp_exp'])) {
            return false;
        }
        if (time() > (int) $otpRow['email_otp_exp']) {
            return false;
        }
        return password_verify(trim((string) $submitted), (string) $otpRow['email_otp_hash']);
    }

    private function logEvent($empId, $email, $eventType, $ip, $details = '')
    {
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? substr((string) $_SERVER['HTTP_USER_AGENT'], 0, 250) : '';
        Db::getInstance()->insert('tt_admin_otp_logs', [
            'id_employee' => (int) $empId,
            'email' => pSQL((string) $email),
            'event_type' => pSQL((string) $eventType),
            'ip_address' => pSQL((string) $ip),
            'user_agent' => pSQL($ua),
            'details' => pSQL(substr((string) $details, 0, 250)),
            'created_at' => date('Y-m-d H:i:s'),
        ]);
    }

    private function renderIpBlockedPage($clientIp)
    {
        http_response_code(403);
        header('Content-Type: text/html; charset=UTF-8');
        $safeIp = htmlspecialchars($clientIp, ENT_QUOTES, 'UTF-8');
        echo '<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<title>403 — Yönetim Paneli Erişimi Kısıtlandı</title>'
            . '<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#191420;color:#f5f2f7;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;padding:24px}'
            . '.box{max-width:460px;width:100%;background:#231c2c;border:1px solid rgba(248,156,129,.32);border-radius:18px;padding:34px;box-shadow:0 24px 60px rgba(0,0,0,.45);text-align:center}'
            . 'h1{margin:0 0 10px;font-size:1.35rem;color:#F89C81}p{margin:0 0 14px;color:#cfc7d8;line-height:1.6;font-size:.94rem}'
            . 'code{display:inline-block;padding:6px 12px;border-radius:8px;background:rgba(255,255,255,.07);color:#fff;font-size:.9rem}</style></head>'
            . '<body><div class="box"><h1>403 · IP Erişim Kısıtlaması</h1>'
            . '<p>Bu yönetim paneli yalnızca yetkili sabit IP listesi üzerinden erişime açıktır.</p>'
            . '<p>Mevcut IP Adresiniz:<br><br><code>' . $safeIp . '</code></p>'
            . '<p style="font-size:.78rem;opacity:.65;margin-top:20px">TT Admin OTP &amp; IP Guard · Tayfun Taşkın</p></div></body></html>';
    }

    private function renderOtpChallengePage($employee, $method, $clientIp, $csrf, $returnUrl, $errorMsg, $infoMsg, $remainingSeconds = 0)
    {
        http_response_code(200);
        header('Content-Type: text/html; charset=UTF-8');
        $gateAction = htmlspecialchars($this->getAdminEntryUrl() . '?tt_otp_gate=1', ENT_QUOTES, 'UTF-8');
        $logoutUrl  = htmlspecialchars($this->getAdminEntryUrl() . '?logout', ENT_QUOTES, 'UTF-8');
        $safeReturn = htmlspecialchars($returnUrl, ENT_QUOTES, 'UTF-8');
        $safeEmail  = htmlspecialchars((string) $employee->email, ENT_QUOTES, 'UTF-8');
        $safeIp     = htmlspecialchars($clientIp, ENT_QUOTES, 'UTF-8');
        $safeCsrf   = htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8');
        $remInt     = max(0, (int) $remainingSeconds);
        $alertHtml  = '';
        if ($errorMsg !== '') {
            $alertHtml .= '<div class="alert err">' . htmlspecialchars($errorMsg, ENT_QUOTES, 'UTF-8') . '</div>';
        }
        if ($infoMsg !== '') {
            $alertHtml .= '<div class="alert ok">' . htmlspecialchars($infoMsg, ENT_QUOTES, 'UTF-8') . '</div>';
        }
        $timerHtml = '';
        if ($remInt > 0) {
            $mm = str_pad((string) floor($remInt / 60), 2, '0', STR_PAD_LEFT);
            $ss = str_pad((string) ($remInt % 60), 2, '0', STR_PAD_LEFT);
            $timerHtml = '<div id="tt-otp-timer" class="timer-pill" data-rem="' . $remInt . '">Kalan geçerlilik süresi: <strong id="tt-otp-clock">' . $mm . ':' . $ss . '</strong></div>';
        }

        echo '<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<title>2FA OTP Doğrulama — Yönetim Paneli</title>'
            . '<style>'
            . '*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(circle at top right,#332740,#16111c 65%);color:#f6f3f8;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;padding:20px}'
            . '.card{max-width:430px;width:100%;background:rgba(32,25,41,.92);border:1px solid rgba(248,156,129,.30);border-radius:20px;padding:34px;box-shadow:0 28px 70px rgba(0,0,0,.5)}'
            . '.eyebrow{font-size:.7rem;letter-spacing:.14em;text-transform:uppercase;color:#F89C81;font-weight:700;margin-bottom:8px;display:block}'
            . 'h1{margin:0 0 8px;font-size:1.4rem;font-weight:800}.sub{margin:0 0 22px;font-size:.88rem;color:#c9bfd4;line-height:1.55}'
            . '.alert{padding:11px 14px;border-radius:10px;font-size:.84rem;margin-bottom:16px}'
            . '.alert.err{background:rgba(239,68,68,.16);border:1px solid rgba(239,68,68,.4);color:#fecaca}'
            . '.alert.ok{background:rgba(52,211,153,.14);border:1px solid rgba(52,211,153,.35);color:#a7f3d0}'
            . 'label{display:block;font-size:.8rem;color:#d6cde0;margin-bottom:6px;font-weight:600}'
            . 'input[type=text]{width:100%;padding:14px 16px;border-radius:12px;border:1px solid rgba(255,255,255,.16);background:rgba(15,12,20,.75);color:#fff;font-size:1.25rem;letter-spacing:.28em;text-align:center;font-weight:700;outline:none}'
            . 'input[type=text]:focus{border-color:#F89C81;box-shadow:0 0 0 3px rgba(248,156,129,.2)}'
            . '.btn{width:100%;margin-top:16px;padding:13px 18px;border:0;border-radius:999px;background:#F89C81;color:#18121e;font-weight:700;font-size:.94rem;cursor:pointer}'
            . '.btn:hover{filter:brightness(1.06)}.btn-ghost{background:transparent;border:1px solid rgba(255,255,255,.18);color:#e5def0;margin-top:10px;font-size:.82rem;padding:10px}'
            . '.logout-link{display:block;text-align:center;margin-top:14px;font-size:.8rem;color:#c9bfd4;text-decoration:none}.logout-link:hover{color:#F89C81}'
            . '.meta{margin-top:18px;padding-top:14px;border-top:1px solid rgba(255,255,255,.08);display:flex;justify-content:space-between;font-size:.74rem;color:#9f93ad}'
            . '.timer-pill{margin:0 0 16px;padding:9px 14px;border-radius:10px;background:rgba(248,156,129,.12);border:1px solid rgba(248,156,129,.35);color:#fde6dc;font-size:.82rem;text-align:center}'
            . '.timer-pill.expired{background:rgba(239,68,68,.18);border-color:rgba(239,68,68,.45);color:#fecaca}'
            . '</style></head><body><div class="card">'
            . '<span class="eyebrow">TT ADMIN OTP &amp; IP GUARD</span>'
            . '<h1>İki Aşamalı Doğrulama</h1>'
            . '<p class="sub"><strong>' . $safeEmail . '</strong> hesabı için Authenticator uygulamanızdaki 6 haneli kodu veya kurtarma kodunuzu girin.</p>'
            . $alertHtml
            . $timerHtml
            . '<form method="post" action="' . $gateAction . '" autocomplete="off">'
            . '<input type="hidden" name="tt_otp_action" value="verify_otp">'
            . '<input type="hidden" name="tt_otp_csrf" value="' . $safeCsrf . '">'
            . '<input type="hidden" name="tt_otp_return" value="' . $safeReturn . '">'
            . '<label for="tt_otp_code">6 Haneli OTP veya Kurtarma Kodu</label>'
            . '<input id="tt_otp_code" name="tt_otp_code" type="text" inputmode="numeric" maxlength="16" placeholder="000000" autofocus required>'
            . '<button type="submit" class="btn">Doğrula ve Panele Gir →</button>'
            . '</form>'
            . '<form method="post" action="' . $gateAction . '">'
            . '<input type="hidden" name="tt_otp_action" value="send_email_otp">'
            . '<input type="hidden" name="tt_otp_csrf" value="' . $safeCsrf . '">'
            . '<input type="hidden" name="tt_otp_return" value="' . $safeReturn . '">'
            . '<button type="submit" class="btn btn-ghost">E-posta ile Tek Kullanımlık Kod Gönder</button>'
            . '</form>'
            . '<a class="logout-link" href="' . $logoutUrl . '">← Çıkış Yap / Farklı Hesapla Giriş</a>'
            . '<div class="meta"><span>IP: ' . $safeIp . '</span><span>Geliştirici: <a href="https://tayfuntaskin.com.tr" target="_blank" rel="noopener" style="color:#F89C81;text-decoration:none">Tayfun Taşkın</a></span></div>'
            . '</div>'
            . '<script>(function(){var box=document.getElementById("tt-otp-timer"),clk=document.getElementById("tt-otp-clock");if(!box||!clk)return;var s=parseInt(box.getAttribute("data-rem")||"0",10);var iv=setInterval(function(){s--;if(s<=0){clearInterval(iv);box.className="timer-pill expired";box.innerHTML="Doğrulama kodunun süresi doldu. Lütfen yeni kod gönderin.";return;}var m=Math.floor(s/60),r=s%60;clk.textContent=(m<10?"0":"")+m+":"+(r<10?"0":"")+r;if(s<=30){box.className="timer-pill expired";}},1000);})();</script>'
            . '</body></html>';
    }
}