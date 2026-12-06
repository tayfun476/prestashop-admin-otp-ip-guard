<?php
/**
 * TT Admin OTP & IP Guard — IPv4/IPv6 & CIDR Allowlist Matcher
 *
 * @author    Tayfun Taşkın <iletisim@tayfuntaskin.com.tr>
 * @copyright 2026 Tayfun Taşkın (https://tayfuntaskin.com.tr)
 * @license   MIT
 */

if (!defined('_PS_VERSION_')) {
    exit;
}

class TtOtpIpGuardHelper
{
    /**
     * Resolve client IP safely. Only trusts proxy headers if explicitly enabled by admin.
     */
    public static function getClientIp($trustProxyHeaders = false)
    {
        if ($trustProxyHeaders) {
            if (!empty($_SERVER['HTTP_CF_CONNECTING_IP']) && filter_var($_SERVER['HTTP_CF_CONNECTING_IP'], FILTER_VALIDATE_IP)) {
                return trim((string) $_SERVER['HTTP_CF_CONNECTING_IP']);
            }
            if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
                $parts = explode(',', (string) $_SERVER['HTTP_X_FORWARDED_FOR']);
                $candidate = trim($parts[0]);
                if (filter_var($candidate, FILTER_VALIDATE_IP)) {
                    return $candidate;
                }
            }
        }

        $remote = isset($_SERVER['REMOTE_ADDR']) ? trim((string) $_SERVER['REMOTE_ADDR']) : '0.0.0.0';
        return filter_var($remote, FILTER_VALIDATE_IP) ? $remote : '0.0.0.0';
    }

    /**
     * Parse newline- or comma-separated IP/CIDR allowlist into clean entries.
     */
    public static function parseAllowlist($raw)
    {
        $lines = preg_split('/[\r\n,]+/', (string) $raw);
        $valid = [];
        if (!is_array($lines)) {
            return $valid;
        }
        foreach ($lines as $line) {
            // Strip inline comments starting with #
            $line = preg_replace('/#.*$/', '', $line);
            $entry = trim((string) $line);
            if ($entry === '') {
                continue;
            }
            if (self::isValidEntry($entry)) {
                $valid[] = $entry;
            }
        }
        return array_values(array_unique($valid));
    }

    /**
     * Validate a single IPv4, IPv6, or CIDR entry.
     */
    public static function isValidEntry($entry)
    {
        if (strpos($entry, '/') === false) {
            return filter_var($entry, FILTER_VALIDATE_IP) !== false;
        }

        $parts = explode('/', $entry, 2);
        if (count($parts) !== 2 || !ctype_digit($parts[1])) {
            return false;
        }

        $ip = $parts[0];
        $prefix = (int) $parts[1];
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return $prefix >= 0 && $prefix <= 32;
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return $prefix >= 0 && $prefix <= 128;
        }

        return false;
    }

    /**
     * Check whether $clientIp matches any IP or CIDR in $allowlist.
     */
    public static function isIpAllowed($clientIp, array $allowlist)
    {
        if (empty($allowlist)) {
            return true;
        }
        foreach ($allowlist as $rule) {
            if (self::ipMatchesRule($clientIp, $rule)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Match IPv4/IPv6 address against exact IP or CIDR range using binary comparison.
     */
    public static function ipMatchesRule($ip, $rule)
    {
        if (strpos($rule, '/') === false) {
            $binIp = @inet_pton($ip);
            $binRule = @inet_pton($rule);
            return $binIp !== false && $binRule !== false && $binIp === $binRule;
        }

        list($subnet, $maskBits) = explode('/', $rule, 2);
        $binIp = @inet_pton($ip);
        $binSubnet = @inet_pton($subnet);
        if ($binIp === false || $binSubnet === false || strlen($binIp) !== strlen($binSubnet)) {
            return false;
        }

        $maxBits = strlen($binIp) * 8;
        $maskBits = max(0, min($maxBits, (int) $maskBits));
        $fullBytes = (int) floor($maskBits / 8);
        $remBits = $maskBits % 8;

        if ($fullBytes > 0 && substr($binIp, 0, $fullBytes) !== substr($binSubnet, 0, $fullBytes)) {
            return false;
        }
        if ($remBits > 0) {
            $mask = (0xFF << (8 - $remBits)) & 0xFF;
            if ((ord($binIp[$fullBytes]) & $mask) !== (ord($binSubnet[$fullBytes]) & $mask)) {
                return false;
            }
        }

        return true;
    }
}