<p align="right"><strong>Language / Dil:</strong> <strong>🇬🇧 English</strong> · <a href="README.tr.md">🇹🇷 Türkçe</a></p>

# TT Admin OTP & IP Guard v1.2.0 — PrestaShop 1.7 / 8.x / 9.x Back Office 2FA & Static IP Security Module

![PrestaShop Admin OTP & IP Guard v1.2.0 Cover](docs/images/cover-prestashop-otp-ip-guard.jpg)

A zero-dependency, production-verified open-source security module for **PrestaShop 1.7, 8.x, and 9.x** Back Office logins, adding **2FA OTP (Google Authenticator / Authy / 1Password TOTP + Email OTP)** and an optional **Static IP / CIDR Allowlist**.

- **Developer:** [Tayfun Taşkın](https://tayfuntaskin.com.tr)
- **Official Project Page:** [tayfuntaskin.com.tr/yazilim/prestashop-admin-otp-ip-guard](https://tayfuntaskin.com.tr/yazilim/prestashop-admin-otp-ip-guard)
- **Compatibility:** PrestaShop `1.7.0.0` – `9.x` (Legacy & Symfony Back Office), PHP `7.2` – `8.4`
- **License:** Free Open-Source (**Mandatory Attribution: `Tayfun Taşkın` signature must remain intact**)

---

## Screenshots

### 1. Back Office Two-Factor (2FA OTP) Verification Screen
Clean frosted-glass verification challenge shown right after password authentication (supports 6-digit Authenticator TOTP, one-click Email OTP, and single-use Recovery Codes):

![TT Admin OTP & IP Guard — 2FA Verification Screen](docs/images/ui-otp-challenge-screen.jpg)

### 2. PrestaShop Back Office Configuration & Audit Center
Manage 2FA OTP settings, Static IP/CIDR allowlist with one-click current IP insertion, personal QR Authenticator pairing, and the latest 25 security audit logs from a single screen:

![TT Admin OTP & IP Guard — PrestaShop Back Office Configuration](docs/images/ui-backoffice-config.jpg)

---

## Key Features (`v1.2.0`)

- **RFC 6238 TOTP 2FA (Authenticator Apps):** Pure PHP implementation (zero Composer dependencies) with per-employee secrets, QR pairing, timing-safe `hash_equals` verification, and 8 `password_hash()`-protected single-use recovery codes.
- **Native PrestaShop `Mail::Send()` Email OTP:** Uses your store's configured SMTP transport (SMTP2GO, corporate SMTP, etc.) with built-in Turkish & English HTML/TXT templates (5-minute expiry).
- **Optional Static IP / CIDR Allowlist:** Supports exact IPv4, IPv6, and CIDR ranges (`203.0.113.10`, `198.51.100.0/24`) using binary prefix matching; unauthorized IPs receive `HTTP 403`.
- **Anti-Lockout Safeguard:** Refuses to enable IP restriction unless your currently detected IP is included in the allowlist.
- **100% Symfony & Legacy Compatible:** Zero native `session_start()` calls (HMAC-SHA256 signed state stored in PrestaShop's encrypted Back Office cookie, automatically cleared on logout) + dedicated Legacy POST gate with `HTTP 303` PRG redirect so Symfony `GET`-only routes (`/improve/modules/manage`, etc.) never throw `MethodNotAllowedHttpException`.

---

## Installation

1. Download **`ttadminotpguard.zip`** from the [Latest Release](https://github.com/tayfun476/prestashop-admin-otp-ip-guard/releases/latest).
2. In PrestaShop Back Office, go to **Modules → Module Manager → Upload a module** and upload `ttadminotpguard.zip`.
3. Open **Configure**:
   - First, pair your personal admin account in **Section 2** by scanning the QR code and verifying the 6-digit code (save your 8 recovery codes).
   - Then enable **Admin OTP (2FA)** and/or **Static IP Allowlist** in **Section 1** and save.

---

## Cloudflare / CDN & Reverse Proxy Note (Real IP Restoration)

This module intentionally does **not** rely on PrestaShop's `Tools::getRemoteAddr()`. By default, it safely reads `REMOTE_ADDR`, and offers an optional Back Office toggle to read `CF-Connecting-IP` / `X-Forwarded-For` when running behind Cloudflare or a reverse proxy.

For the cleanest and most secure production setup behind a CDN, restoring the real client IP at the **web server layer** is strongly recommended:
- **Apache:** `mod_remoteip` (`RemoteIPHeader CF-Connecting-IP` + `RemoteIPTrustedProxy` restricted to CDN IP ranges)
- **Nginx:** `ngx_http_realip_module` (`set_real_ip_from` + `real_ip_header CF-Connecting-IP;`)
- **OpenLiteSpeed / CyberPanel:** *Server Configuration → General → Use Client IP in Header = Trusted IP Only* with Cloudflare IP ranges added to the trusted list.

When real IP restoration is configured at the web server level, `REMOTE_ADDR` already contains the real merchant IP and the module's proxy header toggle can stay disabled.

---

## Emergency Lockout Recovery

If you lose your authenticator device or your dynamic IP changes, create an empty bypass file via FTP/SSH to regain access immediately:

```bash
touch modules/ttadminotpguard/_EMERGENCY_DISABLE_TT_OTP
```

Delete the file once you have updated your settings in the Back Office.

---

## License & Mandatory Attribution

Free to use in personal and commercial PrestaShop stores, provided that the developer attribution signature (**`Tayfun Taşkın` / `tayfuntaskin.com.tr`**) in the module UI, verification screens, and source file headers remains intact and is not removed or obscured. See [LICENSE](LICENSE) for full details.