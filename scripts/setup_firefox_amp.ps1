<#
.SYNOPSIS
  Cau hinh Firefox tren may Windows de MOI file tai ve deu di qua gateway AMP.

.DESCRIPTION
  Script tao mot PROFILE FIREFOX RIENG ten "AMP-Demo". Firefox binh thuong cua
  ban khong bi dong vao - mo profile nao thi dung cau hinh cua profile do, nen
  go bo chi la xoa profile.

  Lam ba viec:
    1. Lay chung chi CA cua mitmproxy tu may CAPE ve, cai vao kho chung chi
       CUA NGUOI DUNG HIEN TAI (khong can quyen quan tri).
    2. Tao profile "AMP-Demo" tro proxy HTTP va HTTPS vao gateway.
    3. Mo Firefox bang profile do.

  Khong cai chung chi thi chi xem duoc HTTP. Moi trang that tren Internet deu
  la HTTPS, nen buoc do la bat buoc.

.PARAMETER Gateway
  Dia chi gateway AMP. Mac dinh 100.104.117.21 (dia chi Tailscale cua may CAPE).

.PARAMETER Undo
  Go bo: xoa profile va go chung chi khoi kho cua nguoi dung.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File setup_firefox_amp.ps1
  powershell -ExecutionPolicy Bypass -File setup_firefox_amp.ps1 -Undo
#>
[CmdletBinding()]
param(
  [string]$Gateway   = "100.104.117.21",
  [int]   $Port      = 8080,
  [string]$CapeUser  = "cape",
  [string]$CertPath  = "/opt/amp/data/mitm/mitmproxy-ca-cert.pem",
  [string]$ProfileName = "AMP-Demo",
  [switch]$Undo
)

$ErrorActionPreference = "Stop"
function Ok   ($m) { Write-Host "  [ok]   $m"   -ForegroundColor Green }
function Warn ($m) { Write-Host "  [canh] $m"   -ForegroundColor Yellow }
function Bad  ($m) { Write-Host "  [loi]  $m"   -ForegroundColor Red }
function Step ($m) { Write-Host ""; Write-Host "== $m ==" -ForegroundColor Cyan }

# ---------------------------------------------------------------- tim Firefox
function Get-FirefoxPath {
  $app = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\firefox.exe' -ErrorAction SilentlyContinue
  if ($app -and (Test-Path $app.'(default)')) { return $app.'(default)' }
  foreach ($d in @("$env:ProgramFiles\Mozilla Firefox", "${env:ProgramFiles(x86)}\Mozilla Firefox",
                   "$env:ProgramFiles\Firefox Nightly", "$env:LOCALAPPDATA\Mozilla Firefox")) {
    if (Test-Path "$d\firefox.exe") { return "$d\firefox.exe" }
  }
  $c = Get-Command firefox -ErrorAction SilentlyContinue
  if ($c) { return $c.Source }
  return $null
}

$ff = Get-FirefoxPath
if (-not $ff) { Bad "Khong tim thay firefox.exe. Cai Firefox roi chay lai."; exit 1 }

$profileRoot = Join-Path $env:APPDATA "Mozilla\Firefox\Profiles"
$profileDir  = Join-Path $profileRoot "amp-demo"
$certLocal   = Join-Path $env:TEMP "mitmproxy-ca-cert.cer"

# ------------------------------------------------------------------- go bo
if ($Undo) {
  Step "Go bo cau hinh demo"
  Get-ChildItem Cert:\CurrentUser\Root -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -like "*mitmproxy*" } | ForEach-Object {
      Remove-Item $_.PSPath -Force -ErrorAction SilentlyContinue
      Ok "da go chung chi: $($_.Subject)"
    }
  if (Test-Path $profileDir) {
    Remove-Item $profileDir -Recurse -Force -ErrorAction SilentlyContinue
    Ok "da xoa profile $ProfileName"
  } else { Warn "khong thay profile $ProfileName - co the da xoa roi" }
  Write-Host ""
  Write-Host "  Firefox binh thuong cua ban khong bi dong vao luc nao ca." -ForegroundColor Gray
  exit 0
}

# ------------------------------------------------------- 1. kiem ket noi
Step "1. Kiem ket noi toi gateway"
$t = Test-NetConnection -ComputerName $Gateway -Port $Port -WarningAction SilentlyContinue
if (-not $t.TcpTestSucceeded) {
  Bad "Khong goi duoc $Gateway`:$Port"
  Warn "Kiem: may Windows da vao cung mang Tailscale voi may CAPE chua?"
  Warn "Kiem tren may CAPE: systemctl is-active amp-gateway"
  exit 1
}
Ok "$Gateway`:$Port mo"

# ------------------------------------------------- 2. lay va cai chung chi
Step "2. Lay chung chi CA tu may CAPE"
if (-not (Get-Command scp -ErrorAction SilentlyContinue)) {
  Bad "Khong co scp. Windows 10/11 co san OpenSSH - bat trong Settings > Optional features."
  exit 1
}
& scp -q "${CapeUser}@${Gateway}:${CertPath}" $certLocal
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $certLocal)) {
  Bad "Khong lay duoc chung chi. Thu chay tay: scp ${CapeUser}@${Gateway}:${CertPath} ."
  exit 1
}
Ok "da lay ve $certLocal ($((Get-Item $certLocal).Length) byte)"

$da = Get-ChildItem Cert:\CurrentUser\Root -ErrorAction SilentlyContinue |
      Where-Object { $_.Subject -like "*mitmproxy*" }
if ($da) {
  Ok "chung chi mitmproxy da co trong kho - bo qua buoc cai"
} else {
  Import-Certificate -FilePath $certLocal -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
  Ok "da cai chung chi vao kho CUA NGUOI DUNG (khong cham vao kho he thong)"
}

# -------------------------------------------------------- 3. tao profile
Step "3. Tao profile Firefox rieng: $ProfileName"
if (-not (Test-Path $profileDir)) {
  & $ff -CreateProfile "$ProfileName $profileDir" | Out-Null
  Start-Sleep -Seconds 2
}
if (-not (Test-Path $profileDir)) { New-Item -ItemType Directory -Path $profileDir -Force | Out-Null }
Ok "profile tai $profileDir"

$userJs = @"
// Cau hinh demo AMP - sinh tu setup_firefox_amp.ps1
// Moi dong deu co ly do; dung sua neu chua hieu tac dung.

// --- Tat ca luu luong di qua gateway AMP ---
user_pref("network.proxy.type", 1);                       // 1 = cau hinh tay
user_pref("network.proxy.http", "$Gateway");
user_pref("network.proxy.http_port", $Port);
user_pref("network.proxy.ssl", "$Gateway");               // HTTPS cung qua proxy
user_pref("network.proxy.ssl_port", $Port);
user_pref("network.proxy.share_proxy_settings", true);
user_pref("network.proxy.no_proxies_on", "");             // KHONG tru mot dia chi nao

// --- Tin chung chi tu kho cua Windows (de thay CA cua mitmproxy) ---
user_pref("security.enterprise_roots.enabled", true);

// --- De nhin ro tung lan tai ---
user_pref("browser.download.useDownloadDir", false);      // luon hoi luu o dau
user_pref("browser.download.always_ask_before_handling_new_types", true);

// --- Tat bo loc rieng cua Firefox ---
// Khong phai de "de chan hon", ma de thay DUNG quyet dinh cua gateway.
// Neu de bat, Firefox co the tu chan file truoc khi gateway kip xu ly, va
// video demo se khong the hien dung he thong cua do an.
user_pref("browser.safebrowsing.downloads.enabled", false);
user_pref("browser.safebrowsing.malware.enabled", false);
user_pref("browser.safebrowsing.phishing.enabled", false);

// --- Bot nhieu khi quay video ---
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("browser.aboutConfig.showWarning", false);
user_pref("browser.newtabpage.enabled", false);
user_pref("browser.startup.homepage", "http://$Gateway`:9000/");
"@
Set-Content -Path (Join-Path $profileDir "user.js") -Value $userJs -Encoding UTF8
Ok "da ghi user.js (proxy + tin CA + tat Safe Browsing)"

# ------------------------------------------------------------- 4. tom tat
Step "Xong"
Write-Host "  Gateway   : $Gateway`:$Port"
Write-Host "  Profile   : $ProfileName  ($profileDir)"
Write-Host "  Kho file  : http://$Gateway`:9000/   (trang chu khi mo Firefox)"
Write-Host ""
Write-Host "  Mo Firefox demo:" -ForegroundColor Cyan
Write-Host "    `"$ff`" -no-remote -P $ProfileName"
Write-Host ""
Write-Host "  Go bo khi quay xong:" -ForegroundColor Cyan
Write-Host "    powershell -ExecutionPolicy Bypass -File setup_firefox_amp.ps1 -Undo"
Write-Host ""
Warn "Firefox mac dinh cua ban KHONG bi doi. Chi profile $ProfileName di qua gateway."
