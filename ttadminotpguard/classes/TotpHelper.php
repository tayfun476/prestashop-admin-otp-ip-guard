<?php
/**
 * TT Admin OTP & IP Guard — RFC 6238 TOTP & Recovery Code Helper
 *
 * @author    Tayfun Taşkın <iletisim@tayfuntaskin.com.tr>
 * @copyright 2026 Tayfun Taşkın (https://tayfuntaskin.com.tr)
 * @license   MIT
 */

if (!defined('_PS_VERSION_')) {
    exit;
}

class TtOtpTotpHelper
{
    private const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    /**
     * Generate a cryptographically secure Base32 TOTP secret (160-bit / 32 chars).
     */
    public static function generateSecret($length = 32)
    {
        $alphabet = self::BASE32_ALPHABET;
        $max = strlen($alphabet) - 1;
        $secret = '';
        for ($i = 0; $i < $length; $i++) {
            $secret .= $alphabet[random_int(0, $max)];
        }
        return $secret;
    }

    /**
     * Decode a Base32 string into raw binary bytes.
     */
    public static function base32Decode($secret)
    {
        $secret = strtoupper(preg_replace('/[^A-Z2-7]/', '', (string) $secret));
        if ($secret === '') {
            return '';
        }

        $buffer = 0;
        $bitsLeft = 0;
        $output = '';
        $len = strlen($secret);

        for ($i = 0; $i < $len; $i++) {
            $val = strpos(self::BASE32_ALPHABET, $secret[$i]);
            if ($val === false) {
                continue;
            }
            $buffer = ($buffer << 5) | $val;
            $bitsLeft += 5;
            if ($bitsLeft >= 8) {
                $bitsLeft -= 8;
                $output .= chr(($buffer >> $bitsLeft) & 0xFF);
            }
        }

        return $output;
    }

    /**
     * Compute a 6-digit TOTP code for a given Base32 secret and time slice.
     */
    public static function getCode($secret, $timeSlice = null, $period = 30, $digits = 6)
    {
        if ($timeSlice === null) {
            $timeSlice = (int) floor(time() / $period);
        }

        $secretKey = self::base32Decode($secret);
        if ($secretKey === '') {
            return '';
        }

        $time = pack('N*', 0) . pack('N*', $timeSlice);
        $hash = hash_hmac('sha1', $time, $secretKey, true);
        $offset = ord(substr($hash, -1)) & 0x0F;
        $binary = (
            ((ord($hash[$offset]) & 0x7F) << 24) |
            ((ord($hash[$offset + 1]) & 0xFF) << 16) |
            ((ord($hash[$offset + 2]) & 0xFF) << 8) |
            (ord($hash[$offset + 3]) & 0xFF)
        );
        $otp = $binary % (int) pow(10, $digits);

        return str_pad((string) $otp, $digits, '0', STR_PAD_LEFT);
    }

    /**
     * Verify a 6-digit TOTP code with +/- $discrepancy time steps (default +/- 30s).
     */
    public static function verifyCode($secret, $code, $discrepancy = 1, $period = 30)
    {
        $code = preg_replace('/\s+/', '', (string) $code);
        if (!preg_match('/^\d{6}$/', $code)) {
            return false;
        }

        $currentSlice = (int) floor(time() / $period);
        for ($i = -$discrepancy; $i <= $discrepancy; $i++) {
            $calculated = self::getCode($secret, $currentSlice + $i, $period);
            if ($calculated !== '' && hash_equals($calculated, $code)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Build standard otpauth:// URI for Google Authenticator, Authy, 1Password, Microsoft Authenticator.
     */
    public static function buildOtpAuthUri($issuer, $accountEmail, $secret)
    {
        $label = rawurlencode($issuer . ':' . $accountEmail);
        return sprintf(
            'otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30',
            $label,
            rawurlencode($secret),
            rawurlencode($issuer)
        );
    }

    /**
     * Generate 8 single-use backup recovery codes (XXXX-XXXX).
     */
    public static function generateRecoveryCodes($count = 8)
    {
        $codes = [];
        for ($i = 0; $i < $count; $i++) {
            $hex = strtoupper(bin2hex(random_bytes(4)));
            $codes[] = substr($hex, 0, 4) . '-' . substr($hex, 4, 4);
        }
        return $codes;
    }

    /**
     * Generate a 6-digit numeric Email OTP code.
     */
    public static function generateEmailOtp()
    {
        return str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    }
}