<div class="panel">
  <div class="panel-heading">
    <i class="icon-shield"></i>
    {l s='TT Admin OTP & IP Guard — Yönetim Paneli Güvenlik Merkezi' mod='ttadminotpguard'}
    <span class="badge" style="margin-left:8px">v{$tt_module_version|escape:'html':'UTF-8'}</span>
    <span class="pull-right" style="font-weight:normal;font-size:12px">
      Geliştirici: <a href="https://tayfuntaskin.com.tr" target="_blank" rel="noopener"><strong>Tayfun Taşkın</strong></a>
    </span>
  </div>

  <div class="alert alert-info">
    <strong>Mevcut IP Adresiniz:</strong>
    <code id="tt-current-ip" style="font-size:13px;padding:3px 8px">{$tt_current_ip|escape:'html':'UTF-8'}</code>
    &nbsp;—&nbsp;
    Acil durumda erişim kurtarma için FTP/SSH üzerinden <code>/modules/ttadminotpguard/_EMERGENCY_DISABLE_TT_OTP</code> adında boş bir dosya oluşturmanız yeterlidir.
  </div>

  <form method="post" action="{$tt_form_action|escape:'html':'UTF-8'}" class="form-horizontal">
    <h4 style="margin-top:10px;border-bottom:1px solid #eee;padding-bottom:8px">1. Genel OTP (2FA) &amp; Sabit IP Kısıtlama Ayarları</h4>

    <div class="form-group">
      <label class="control-label col-lg-3">{l s='Admin OTP (2FA) Koruması' mod='ttadminotpguard'}</label>
      <div class="col-lg-9">
        <span class="switch prestashop-switch fixed-width-lg">
          <input type="radio" name="TT_OTP_GLOBAL_ENABLED" id="TT_OTP_GLOBAL_ENABLED_on" value="1" {if $tt_otp_global}checked="checked"{/if}>
          <label for="TT_OTP_GLOBAL_ENABLED_on">Aktif</label>
          <input type="radio" name="TT_OTP_GLOBAL_ENABLED" id="TT_OTP_GLOBAL_ENABLED_off" value="0" {if !$tt_otp_global}checked="checked"{/if}>
          <label for="TT_OTP_GLOBAL_ENABLED_off">Pasif</label>
          <a class="slide-button btn"></a>
        </span>
        <p class="help-block">Açık olduğunda, aşağıdan TOTP etkinleştiren yöneticiler (veya E-posta OTP modunda tüm yöneticiler) girişte 6 haneli tek kullanımlık kod ile doğrulanır.</p>
      </div>
    </div>

    <div class="form-group">
      <label class="control-label col-lg-3">{l s='Varsayılan OTP Yöntemi' mod='ttadminotpguard'}</label>
      <div class="col-lg-5">
        <select name="TT_OTP_DEFAULT_METHOD" class="form-control">
          <option value="totp" {if $tt_otp_method == 'totp'}selected="selected"{/if}>Google Authenticator / Authy / 1Password (TOTP)</option>
          <option value="email" {if $tt_otp_method == 'email'}selected="selected"{/if}>E-posta ile 6 Haneli Tek Kullanımlık Kod (Email OTP)</option>
        </select>
      </div>
    </div>

    <div class="form-group">
      <label class="control-label col-lg-3">{l s='Sabit IP Listesi ile Giriş (İsteğe Bağlı)' mod='ttadminotpguard'}</label>
      <div class="col-lg-9">
        <span class="switch prestashop-switch fixed-width-lg">
          <input type="radio" name="TT_OTP_IP_ENABLED" id="TT_OTP_IP_ENABLED_on" value="1" {if $tt_ip_enabled}checked="checked"{/if}>
          <label for="TT_OTP_IP_ENABLED_on">Aktif</label>
          <input type="radio" name="TT_OTP_IP_ENABLED" id="TT_OTP_IP_ENABLED_off" value="0" {if !$tt_ip_enabled}checked="checked"{/if}>
          <label for="TT_OTP_IP_ENABLED_off">Pasif</label>
          <a class="slide-button btn"></a>
        </span>
        <p class="help-block">Aktif edildiğinde yalnızca aşağıdaki izinli IP / CIDR listesindeki adresler Back Office paneline erişebilir; diğer tüm IP adresleri HTTP 403 alır.</p>
      </div>
    </div>

    <div class="form-group">
      <label class="control-label col-lg-3">{l s='İzinli IP / CIDR Listesi' mod='ttadminotpguard'}</label>
      <div class="col-lg-6">
        <textarea name="TT_OTP_IP_ALLOWLIST" id="tt_ip_allowlist" rows="5" class="form-control" placeholder="Her satıra bir IPv4, IPv6 veya CIDR yazın (ör. 85.105.12.34 veya 192.168.1.0/24)">{$tt_ip_allowlist|escape:'html':'UTF-8'}</textarea>
        <p class="help-block">
          <button type="button" id="tt-add-my-ip-btn" class="btn btn-default btn-xs">
            + Mevcut IP Adresimi Listeye Ekle ({$tt_current_ip|escape:'html':'UTF-8'})
          </button>
        </p>
      </div>
    </div>

    <div class="form-group">
      <label class="control-label col-lg-3">{l s='Cloudflare / Reverse Proxy IP Başlığı' mod='ttadminotpguard'}</label>
      <div class="col-lg-9">
        <span class="switch prestashop-switch fixed-width-lg">
          <input type="radio" name="TT_OTP_TRUST_PROXY" id="TT_OTP_TRUST_PROXY_on" value="1" {if $tt_trust_proxy}checked="checked"{/if}>
          <label for="TT_OTP_TRUST_PROXY_on">Aktif</label>
          <input type="radio" name="TT_OTP_TRUST_PROXY" id="TT_OTP_TRUST_PROXY_off" value="0" {if !$tt_trust_proxy}checked="checked"{/if}>
          <label for="TT_OTP_TRUST_PROXY_off">Pasif</label>
          <a class="slide-button btn"></a>
        </span>
        <p class="help-block">Siteniz Cloudflare veya reverse proxy arkasındaysa <code>CF-Connecting-IP</code> / <code>X-Forwarded-For</code> başlığından gerçek istemci IP adresini okur.</p>
      </div>
    </div>

    <div class="form-group">
      <label class="control-label col-lg-3">{l s='Maksimum Hatalı OTP Denemesi' mod='ttadminotpguard'}</label>
      <div class="col-lg-2">
        <input type="number" name="TT_OTP_MAX_ATTEMPTS" min="3" max="15" value="{$tt_max_attempts|intval}" class="form-control">
      </div>
    </div>

    <div class="form-group">
      <label class="control-label col-lg-3">{l s='OTP Kod Zaman Aşımı Süresi (Saniye)' mod='ttadminotpguard'}</label>
      <div class="col-lg-3">
        <input type="number" name="TT_OTP_TIMEOUT_SECONDS" min="30" max="3600" step="30" value="{$tt_otp_timeout|intval}" class="form-control">
        <p class="help-block">E-posta OTP kodunun geçerlilik süresi (30 – 3600 sn). Örn: <code>120</code> = 2 dk, <code>300</code> = 5 dk (varsayılan), <code>600</code> = 10 dk. Doğrulama ekranında canlı geri sayım gösterilir.</p>
      </div>
    </div>

    <div class="panel-footer">
      <button type="submit" name="submitTtOtpSettings" class="btn btn-default pull-right">
        <i class="process-icon-save"></i> Ayarları Kaydet
      </button>
    </div>
  </form>
</div>

<div class="panel">
  <div class="panel-heading">
    <i class="icon-key"></i>
    {l s='2. Kendi Yönetici Hesabınız İçin Authenticator (TOTP) Kurulumu' mod='ttadminotpguard'}
  </div>

  {if $tt_emp_otp_enabled}
    <div class="alert alert-success">
      <strong>Aktif:</strong> Hesabınız için 2FA TOTP (Google Authenticator / Authy) koruması etkin.
    </div>
    <form method="post" action="{$tt_form_action|escape:'html':'UTF-8'}">
      <button type="submit" name="submitTtDisableTotp" class="btn btn-danger" onclick="return confirm('Kendi hesabınız için TOTP 2FA korumasını kapatmak istediğinize emin misiniz?');">
        <i class="icon-remove"></i> Kendi Hesabımda TOTP Korumasını Kapat
      </button>
    </form>
  {else}
    <p>Google Authenticator, Authy, 1Password veya Microsoft Authenticator uygulamanızı açın ve aşağıdaki gizli anahtarı manuel girin ya da QR bağlantısını tarayın:</p>
    <div style="display:flex;flex-wrap:wrap;gap:20px;align-items:center;margin:15px 0">
      <div style="padding:12px;border:1px solid #ddd;border-radius:8px;background:#fff">
        <img src="https://api.qrserver.com/v1/create-qr-code/?size=160x160&data={$tt_otpauth_uri|urlencode}" alt="TOTP QR" width="160" height="160">
      </div>
      <div>
        <p><strong>Manuel Kurulum Anahtarı (Base32):</strong><br><code style="font-size:15px;letter-spacing:1.5px;padding:6px 10px;display:inline-block;margin-top:4px">{$tt_emp_secret|escape:'html':'UTF-8'}</code></p>
        <form method="post" action="{$tt_form_action|escape:'html':'UTF-8'}" class="form-inline" style="margin-top:12px">
          <input type="text" name="tt_setup_totp_code" class="form-control" maxlength="6" placeholder="6 haneli kod" required style="width:160px;text-align:center;letter-spacing:3px;font-weight:bold">
          <button type="submit" name="submitTtActivateTotp" class="btn btn-primary" style="margin-left:8px">
            <i class="icon-check"></i> Doğrula ve Etkinleştir
          </button>
        </form>
      </div>
    </div>
  {/if}
</div>

<div class="panel">
  <div class="panel-heading">
    <i class="icon-list"></i>
    {l s='3. Son Güvenlik & Giriş Denetim Kayıtları (Son 25 Olay)' mod='ttadminotpguard'}
  </div>
  <div class="table-responsive">
    <table class="table table-striped">
      <thead>
        <tr>
          <th>Tarih</th>
          <th>Olay</th>
          <th>Yönetici</th>
          <th>IP Adresi</th>
          <th>Detay</th>
        </tr>
      </thead>
      <tbody>
        {if empty($tt_logs)}
          <tr><td colspan="5" class="text-center text-muted">Henüz güvenlik kaydı oluşmadı.</td></tr>
        {else}
          {foreach from=$tt_logs item=log}
            <tr>
              <td>{$log.created_at|escape:'html':'UTF-8'}</td>
              <td><span class="label {if $log.event_type == 'ip_blocked' || $log.event_type == 'otp_fail'}label-danger{else}label-success{/if}">{$log.event_type|escape:'html':'UTF-8'}</span></td>
              <td>{$log.email|escape:'html':'UTF-8'}</td>
              <td><code>{$log.ip_address|escape:'html':'UTF-8'}</code></td>
              <td>{$log.details|escape:'html':'UTF-8'}</td>
            </tr>
          {/foreach}
        {/if}
      </tbody>
    </table>
  </div>
</div>

<div class="text-right text-muted" style="font-size:12px;margin:8px 0 18px">TT Admin OTP &amp; IP Guard v{$tt_module_version|escape:'html':'UTF-8'} · Geliştirici: <a href="https://tayfuntaskin.com.tr" target="_blank" rel="noopener"><strong>Tayfun Taşkın</strong></a> · Ücretsiz açık kaynak kullanım (Tayfun Taşkın imzası silinmemek şartı ile).</div>
{literal}
<script>
(function () {
  var btn = document.getElementById('tt-add-my-ip-btn');
  if (!btn) return;
  btn.addEventListener('click', function () {
    var ta = document.getElementById('tt_ip_allowlist');
    var ipEl = document.getElementById('tt-current-ip');
    if (!ta || !ipEl) return;
    var ip = ipEl.textContent.trim();
    if (!ip) return;
    var lines = ta.value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
    if (lines.indexOf(ip) === -1) {
      lines.push(ip);
      ta.value = lines.join('\n');
    }
  });
})();
</script>
{/literal}