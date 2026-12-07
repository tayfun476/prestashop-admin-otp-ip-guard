<p align="right"><strong>Dil / Language:</strong> <a href="README.md">🇬🇧 English</a> · <strong>🇹🇷 Türkçe</strong></p>

# TT Admin OTP & IP Guard v1.2.0 — PrestaShop 1.7 / 8.x / 9.x 2FA & Sabit IP Güvenlik Modülü

![PrestaShop Admin OTP & IP Guard v1.2.0 Kapak](docs/images/cover-prestashop-otp-ip-guard.jpg)

PrestaShop **1.7, 8.x ve 9.x** yönetim paneli (**Back Office**) girişlerini **2FA OTP (Google Authenticator / Authy / 1Password / E-posta OTP)** ve isteğe bağlı **Sabit IP / CIDR Erişim Listesi** ile koruyan, sıfır harici bağımlılıklı, üretimde test edilmiş açık kaynaklı PrestaShop güvenlik modülü.

- **Geliştirici:** [Tayfun Taşkın](https://tayfuntaskin.com.tr)
- **Resmi Proje & İndirme Sayfası:** [tayfuntaskin.com.tr/yazilim/prestashop-admin-otp-ip-guard](https://tayfuntaskin.com.tr/yazilim/prestashop-admin-otp-ip-guard)
- **Detaylı Kurulum & Sürüm Rehberi:** [tayfuntaskin.com.tr/blog/prestashop-admin-otp-2fa-ve-sabit-ip-guvenlik-modulu-v1-2-ucretsiz-indir](https://tayfuntaskin.com.tr/blog/prestashop-admin-otp-2fa-ve-sabit-ip-guvenlik-modulu-v1-2-ucretsiz-indir)
- **Uyumluluk:** PrestaShop `1.7.0.0` – `9.x` (Legacy & Symfony Back Office), PHP `7.2` – `8.4`
- **Lisans:** Ücretsiz Açık Kaynak (**Tayfun Taşkın imzası silinmemek şartı ile**)

---

## Ekran Görüntüleri

### 1. İki Aşamalı Doğrulama (2FA OTP) Giriş Ekranı
Yönetici şifresi doğrulandıktan sonra açılan modern cam efektli doğrulama ekranı (Authenticator 6 haneli TOTP kodu, E-posta OTP gönderimi ve kurtarma kodu desteği):

![TT Admin OTP & IP Guard — 2FA Doğrulama Ekranı](docs/images/ui-otp-challenge-screen.jpg)

### 2. PrestaShop Yönetim Paneli Yapılandırma & Denetim Merkezi
Tek ekrandan 2FA OTP aktivasyonu, sabit IP/CIDR listesi, tek tıkla mevcut IP ekleme, QR kod eşleştirme ve son 25 güvenlik olayının canlı denetim kaydı:

![TT Admin OTP & IP Guard — PrestaShop Yönetim Paneli Yapılandırma](docs/images/ui-backoffice-config.jpg)

---

## Öne Çıkan Özellikler (`v1.2.0`)

- **RFC 6238 TOTP 2FA (Authenticator):** Google Authenticator, Authy, 1Password ve Microsoft Authenticator ile tam uyumlu 6 haneli 30 sn kod + her yönetici için ayrı QR kurulumu + 8 adet `password_hash()` ile korunan tek kullanımlık kurtarma kodu.
- **PrestaShop Yerleşik `Mail::Send()` ile E-posta OTP:** PrestaShop'ta yapılandırılmış SMTP (SMTP2GO, Gmail, kurumsal SMTP vb.) ayarlarınızı doğrudan kullanarak Türkçe/İngilizce HTML & TXT şablonlarla 5 dakika geçerli 6 haneli kod gönderir.
- **İsteğe Bağlı Sabit IP / CIDR Erişim Listesi:** Tekil IPv4, IPv6 ve CIDR bloklarını (`203.0.113.10`, `192.168.1.0/24`) destekler; yetkisiz IP adreslerine doğrudan `HTTP 403` döndürür.
- **Anti-Lockout (Kilitlenme Koruması):** Mevcut IP adresiniz izinli listede değilse sabit IP kilidini açmanıza izin vermez.
- **Symfony & Legacy Tam Uyum (v1.2.0):** Native `session_start()` kullanmaz (PrestaShop şifreli çerezine HMAC-SHA256 imzalı kayıt), özel Legacy POST kapısı + `HTTP 303` PRG yönlendirmesiyle `/improve/modules/manage` gibi Symfony `GET` rotalarında sıfır hata ile çalışır.
- **Acil Durum Kurtarma:** FTP/SSH üzerinden `modules/ttadminotpguard/_EMERGENCY_DISABLE_TT_OTP` adında boş bir dosya oluşturarak korumayı anında devre dışı bırakabilirsiniz.

---

## Kurulum

1. [Releases](https://github.com/tayfun476/prestashop-admin-otp-ip-guard/releases/latest) sayfasından **`ttadminotpguard.zip`** dosyasını indirin.
2. PrestaShop Yönetim Paneli → **Modüller → Modül Yöneticisi → Modül Yükle** ekranına ZIP dosyasını yükleyin.
3. **Yapılandır** ekranında önce **2. Bölüm**den QR kodla Authenticator'ı etkinleştirip kurtarma kodlarınızı saklayın; ardından **1. Bölüm**den **Admin OTP (2FA) Koruması** ve/veya **Sabit IP Listesi** seçeneklerini açıp kaydedin.

---

---

## Cloudflare / CDN & Reverse Proxy Notu (Gerçek IP Yapılandırması)

Modül, PrestaShop'un `Tools::getRemoteAddr()` davranışına bağlı kalmaz; varsayılan olarak güvenli biçimde `REMOTE_ADDR` kullanır ve Cloudflare / Reverse Proxy kullanan mağazalar için yönetim panelinde opsiyonel **`CF-Connecting-IP` / `X-Forwarded-For`** anahtarı sunar.

Bununla birlikte, **en güvenli üretim mimarisi** gerçek ziyaretçi IP adresini doğrudan web sunucusu katmanında geri yüklemektir:
- **Apache:** `mod_remoteip` (`RemoteIPHeader CF-Connecting-IP` + yalnızca CDN IP aralıkları için `RemoteIPTrustedProxy`)
- **Nginx:** `ngx_http_realip_module` (`set_real_ip_from` + `real_ip_header CF-Connecting-IP;`)
- **OpenLiteSpeed / CyberPanel:** *Server Configuration → General → Use Client IP in Header = Trusted IP Only* + Cloudflare IP aralıklarını *Allowed List* olarak tanımlama.

Web sunucusu katmanında gerçek IP geri yüklendiğinde `REMOTE_ADDR` zaten gerçek yönetici IP'sini taşır ve modüldeki proxy başlığı anahtarını açmanıza gerek kalmaz.

## Lisans & Kullanım Şartı

Bu modül ticari ve kişisel tüm PrestaShop mağazalarında **tamamen ücretsiz** olarak kullanılabilir. **Tek zorunlu şart:** Modül arayüzünde, doğrulama ekranlarında ve kaynak kod başlıklarında yer alan **`Geliştirici: Tayfun Taşkın (tayfuntaskin.com.tr)`** imzasının silinmemesi ve gizlenmemesidir. Ayrıntılar için [LICENSE](LICENSE) dosyasına bakınız.