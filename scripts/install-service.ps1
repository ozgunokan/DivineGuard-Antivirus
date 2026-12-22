#Requires -RunAsAdministrator
<#
.SYNOPSIS
  DivineGuard'ı kurar: koruma servisini, arayüzü ve komut satırı aracını
  C:\Program Files\DivineGuard klasörüne kopyalar; servisi otomatik başlayacak şekilde kaydeder,
  arayüzü Windows açılışında sistem tepsisinde başlatır, Başlat menüsü ve masaüstü kısayolu ekler.
  Hazır (imzalı) sürüm paketinden çalıştırılırsa paketteki programları kurar; kaynak koddan
  çalıştırılırsa önce derler (.NET 10 SDK gerekir).
  Kaldırmak için: scripts\uninstall-service.ps1
  Yönetici PowerShell'de çalıştırın.
#>
param(
    [string]$InstallDir = "$env:ProgramFiles\DivineGuard",
    # Derin tarama motoru (libclamav): resmi Windows paketi clamav.net'ten indirilir, imzası doğrulanır,
    # yalnızca kütüphaneleri ve imza güncelleyicisi DivineGuard'ın içine kopyalanır.
    [string]$EngineVersion = '1.5.5',
    # İnternetsiz kurulum için önceden indirilmiş clamav-<sürüm>.win.x64.zip yolu.
    [string]$EnginePackage,
    [switch]$SkipEngine,
    # Kurulumdan sonra arayüzü açma (kurulum programı yeniden başlatma istediği için; arayüz açılışta tepsiden başlar).
    [switch]$NoLaunch,
    # Otomatik güncellemede (servis, SYSTEM olarak): arayüzü oturum açmış her kullanıcıda yeniden başlat.
    [switch]$RelaunchTray,
    # Değişiklik listesini onaylamadan kur (otomatik kurulum için).
    [switch]$Yes
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$name = 'DivineGuard'
$data = "$env:ProgramData\DivineGuard"
# Sürüm paketinde programlar hazırdır (service\, app\, cli\); kaynak kodda derlenir.
$prebuilt = Test-Path "$root\service\DivineGuardService.exe"

Write-Host @"
DivineGuard kurulumu bu bilgisayarda şu değişiklikleri yapacak:
  - Programları $InstallDir klasörüne kopyalar.
  - 'DivineGuard' Windows servisini kurar ve başlatır (SYSTEM yetkisiyle, otomatik başlar, çökerse yeniden başlar).
  - $data klasörünü oluşturur; yazma iznini yalnızca SYSTEM ve Yöneticilere verir.
  - Arayüzü Windows açılışında sistem tepsisinde başlatır (HKLM ...\Run) ve Başlat menüsü/masaüstü kısayolu ekler.
  - Derin tarama motorunu (ClamAV kütüphanesi, ~215 MB) clamav.net'ten indirir ve imzasını doğrular (-SkipEngine ile atlanır).
  - Hazır YARA kurallarını $InstallDir\engine\rules klasörüne kopyalar; kendi kurallarınız için $data\rules klasörünü açar.
Ağ bağlantıları: virüs veritabanı yalnızca DivineGuard imza sunucusundan (divineguard-sign.go.altare.global) iner.
Kaldırmak için: scripts\uninstall-service.ps1
"@
if (-not $Yes) {
    $answer = Read-Host "Devam edilsin mi? (E/H)"
    if ($answer -notmatch '^(e|evet|y|yes)$') { Write-Host "Kurulum iptal edildi; hiçbir şey değiştirilmedi."; return }
}

function Invoke-Icacls {
    & icacls @args | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls başarısız ($LASTEXITCODE): icacls $args" }
}

<#
  İzinleri yalnızca klasörlere açıkça koyar, içindeki her şeyi "üst klasörden devral" durumuna getirir.
  (Dosyalara klasör bayraklarıyla izin yazmak boş izin listesi bırakır; 0.1.0 kurulumundaki hata buydu.
  /reset bu bozuk dosyaları da onarır.)
#>
function Set-DataFolderAcl([string]$dir, [switch]$SkipOwner, [string]$admins = '*S-1-5-32-544') {
    $sys = '*S-1-5-18'; $users = '*S-1-5-32-545'
    if (-not $SkipOwner) { Invoke-Icacls $dir /setowner $admins /T /C /Q }
    # 1. Kök klasör: SYSTEM ve Yöneticiler tam, Kullanıcılar okuma.
    Invoke-Icacls $dir /inheritance:r /grant:r "${sys}:(OI)(CI)F" "${admins}:(OI)(CI)F" "${users}:(OI)(CI)RX" /C /Q
    # 2. İçindeki her şey: açık izinleri sil, kökten devralsın.
    Invoke-Icacls "$dir\*" /reset /T /C /Q
    # 3. Karantina: yalnızca SYSTEM ve Yöneticiler (kullanıcılar okuyamaz bile). İçindekiler bunu devralır.
    Invoke-Icacls "$dir\quarantine" /inheritance:r /grant:r "${sys}:(OI)(CI)F" "${admins}:(OI)(CI)F" /C /Q
    Invoke-Icacls "$dir\quarantine" /remove:g $users /C /Q
}

# Bilinen ClamAV paketlerinin SHA-256 özetleri. Her biri clamav.net'teki GPG imzası (Talos anahtarı) ile doğrulanıp eklendi.
$EngineKnownSha256 = @{
    '1.5.5' = '90169F5E551010BFBD0208B50D9B2FA8988EF396CCCBD46B0CC8CAE03E22A4A4'
}
# ClamAV paketlerini imzalayan Talos (Cisco) anahtarı; anahtar dosyası bu klasörde.
$TalosFingerprint = '5BADCA2665EF59DCF8A23D8B707F0DB480836771'

<#
  ClamAV paketinin gerçekten Cisco Talos'tan geldiğini doğrular. (Paketteki .exe/.dll dosyaları Authenticode ile
  imzalı değil; bu yüzden paketin kendisi doğrulanır.)
  1. Sürüm biliniyorsa: SHA-256 özeti sabit değerle karşılaştırılır (gpg gerekmez).
  2. Değilse: clamav.net'teki .sig dosyası, bu klasördeki sabit Talos anahtarıyla gpg ile doğrulanır ve imzayı
     atan anahtarın parmak izi ayrıca kontrol edilir.
#>
function Test-EngineAuthentic([string]$zip, [string]$version, [string]$sigUrl) {
    $known = $EngineKnownSha256[$version]
    if ($known) {
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash
        if ($hash -eq $known) { Write-Host "  SHA-256 özeti doğrulandı (GPG ile doğrulanmış sabit değer)."; return $true }
        Write-Warning "  SHA-256 uyuşmuyor: beklenen $known, bulunan $hash"
        return $false
    }
    $gpg = (Get-Command gpg.exe -ErrorAction SilentlyContinue).Source
    if (-not $gpg -and (Test-Path "$env:ProgramFiles\Git\usr\bin\gpg.exe")) { $gpg = "$env:ProgramFiles\Git\usr\bin\gpg.exe" }
    if (-not $gpg) { Write-Warning "  ClamAV $version için sabit özet yok ve gpg bulunamadı; doğrulanamıyor."; return $false }
    # gpg bilgi mesajlarını stderr'e yazar; PowerShell 5.1 'Stop' modunda bunları hata sayıp durur. Sonucu çıkış koduyla değerlendiriyoruz.
    $ErrorActionPreference = 'Continue'
    # Git'in gpg'si Windows yollarını anlamaz: /c/... biçimine çevir.
    $msys = $gpg -like '*\Git\usr\bin\*'
    function P([string]$p) { if ($msys) { '/' + $p.Substring(0, 1).ToLower() + ($p.Substring(2) -replace '\\', '/') } else { $p } }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("dg-gpg-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory "$tmp\home" | Out-Null
    try {
        curl.exe -fsSL -o "$tmp\zip.sig" $sigUrl
        if ($LASTEXITCODE -ne 0) { Write-Warning "  İmza dosyası indirilemedi: $sigUrl"; return $false }
        & $gpg --homedir (P "$tmp\home") --batch --quiet --import (P "$PSScriptRoot\clamav-talos-signing-key.asc") 2>$null
        $status = & $gpg --homedir (P "$tmp\home") --batch --status-fd 1 --verify (P "$tmp\zip.sig") (P $zip) 2>$null
        $valid = $status | Where-Object { $_ -match '^\[GNUPG:\] VALIDSIG ' } | ForEach-Object { ($_ -split ' ')[-1] }
        if ($LASTEXITCODE -eq 0 -and $valid -contains $TalosFingerprint) { Write-Host "  GPG imzası geçerli (Talos, Cisco)."; return $true }
        Write-Warning "  GPG imzası doğrulanamadı."
        return $false
    } finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
}

function Install-Engine {
    $dest = "$InstallDir\engine"
    $marker = "$dest\divineguard-version.txt"
    if ((Test-Path "$dest\libclamav.dll") -and (Test-Path "$dest\dgupdate.exe") -and (Test-Path $marker) -and (Get-Content $marker) -eq $EngineVersion) {
        Write-Host "Derin tarama motoru $EngineVersion zaten kurulu."
        return
    }
    $file = "clamav-$EngineVersion.win.x64.zip"
    $url = "https://www.clamav.net/downloads/production/$file"
    $work = Join-Path ([IO.Path]::GetTempPath()) ("dg-engine-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory $work | Out-Null
    try {
        $zip = $EnginePackage
        if (-not $zip) {
            Write-Host "Derin tarama motoru indiriliyor (~215 MB): $url"
            $zip = "$work\$file"
            curl.exe -fL --retry 3 --progress-bar -o $zip $url
            if ($LASTEXITCODE -ne 0) { throw "Motor paketi indirilemedi (curl $LASTEXITCODE)." }
        }
        # Doğrulanmamış paketi açma bile.
        if (-not (Test-EngineAuthentic $zip $EngineVersion "$url.sig")) {
            throw "Motor paketinin imzası doğrulanamadı; güvenlik için kurulmadı."
        }
        Write-Host "Motor paketi açılıyor..."
        Expand-Archive -LiteralPath $zip -DestinationPath "$work\x" -Force
        $lib = Get-ChildItem "$work\x" -Recurse -Filter libclamav.dll | Select-Object -First 1
        if (-not $lib) { throw "Pakette libclamav.dll bulunamadı." }
        $src = $lib.DirectoryName
        if (-not (Test-Path "$src\freshclam.exe")) { throw "Pakette imza güncelleyicisi bulunamadı." }
        if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
        # Yalnızca gerekenler: kütüphaneler (.dll), imza güncelleyicisi, imza doğrulama sertifikaları, lisans.
        # Ayrı tarama programları (clamd, clamscan...) kopyalanmaz: tarama DivineGuard servisinin içinde yapılır.
        New-Item -ItemType Directory $dest | Out-Null
        Get-ChildItem $src -File -Filter *.dll | Copy-Item -Destination $dest
        Copy-Item "$src\freshclam.exe" "$dest\dgupdate.exe"
        Copy-Item -Recurse "$src\certs" "$dest\certs"
        if (Test-Path "$src\COPYING.txt") { Copy-Item "$src\COPYING.txt" $dest }
        if (Test-Path "$src\COPYING" -PathType Container) { Copy-Item -Recurse "$src\COPYING" "$dest\licenses" }
        Set-Content -Path $marker -Value $EngineVersion -Encoding ascii
        Write-Host "Derin tarama motoru kuruldu: $dest"
        Write-Host "  İlk açılışta imzalar indirilir (~110 MB) ve belleğe yüklenir; birkaç dakika sürebilir."
    } finally { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
}

if (Get-Service $name -ErrorAction SilentlyContinue) {
    Write-Host "Mevcut servis durduruluyor..."
    Stop-Service $name -Force -ErrorAction SilentlyContinue
}
# Arayüz (her oturumda) ve servisin başlattığı yardımcılar (güncelleyici; eski sürümlerden kalan clamd) kapatılır.
# Stop-Process beklemez: dosyalar ancak süreç gerçekten kapanınca silinebilir, bu yüzden kapanmaları beklenir.
$running = @(Get-Process DivineGuard, DivineGuardService -ErrorAction SilentlyContinue) +
           @(Get-Process clamd, freshclam, dgupdate -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$InstallDir\*" })
if ($running) {
    $running | Stop-Process -Force -ErrorAction SilentlyContinue
    $running | Wait-Process -Timeout 15 -ErrorAction SilentlyContinue
}

function Remove-OldProgramFiles {
    # Eski program dosyalarını siler: dotnet publish var olan klasöre yalnızca "daha yeni" dosyaları kopyalar; eski sürümden kalan bir kitaplık
    # (ör. farklı sürümlü bir .NET paketi) yerinde kalıp servisi çökertebilir.
    # (engine\ klasörüne ve verilere dokunulmaz.)
    # Kapanan bir sürecin dosyası birkaç saniye kilitli kalabilir: 10 kez dene.
    for ($i = 1; ; $i++) {
        try {
            foreach ($sub in 'service', 'app') { if (Test-Path "$InstallDir\$sub") { Remove-Item -Recurse -Force "$InstallDir\$sub" } }
            if (Test-Path $InstallDir) { Get-ChildItem $InstallDir -File | Remove-Item -Force }
            return
        }
        catch {
            if ($i -ge 10) { throw "Eski program dosyaları silinemedi (bir DivineGuard penceresi açık olabilir): $($_.Exception.Message)" }
            Get-Process DivineGuard -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Start-Sleep 1
        }
    }
}

if ($prebuilt) {
    # Hazır paket: .NET 10 masaüstü çalışma zamanı gerekir (SDK gerekmez).
    $runtimes = & dotnet --list-runtimes 2>$null
    if (-not ($runtimes -match '^Microsoft\.WindowsDesktop\.App 10\.')) {
        throw ".NET 10 Masaüstü Çalışma Zamanı bulunamadı. https://dotnet.microsoft.com/download/dotnet/10.0 adresinden '.NET Desktop Runtime 10' (x64) kurup tekrar deneyin."
    }
    Remove-OldProgramFiles
    Write-Host "Programlar kopyalanıyor..."
    New-Item -ItemType Directory -Force "$InstallDir\service", "$InstallDir\app" | Out-Null
    Copy-Item "$root\service\*" "$InstallDir\service" -Recurse -Force
    Copy-Item "$root\app\*" "$InstallDir\app" -Recurse -Force
    Copy-Item "$root\cli\*" $InstallDir -Recurse -Force
    foreach ($f in 'LICENSE', 'README.md') { if (Test-Path "$root\$f") { Copy-Item "$root\$f" $InstallDir -Force } }
} else {
    Write-Host "Derleniyor..."
    Remove-OldProgramFiles
    dotnet publish "$root\src\DivineGuard.Service" -c Release -r win-x64 --self-contained false -o "$InstallDir\service" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Servis derlenemedi." }
    dotnet publish "$root\src\DivineGuard.App" -c Release -r win-x64 --self-contained false -o "$InstallDir\app" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Arayüz derlenemedi." }
    dotnet publish "$root\src\DivineGuard.Cli" -c Release -r win-x64 --self-contained false -o "$InstallDir" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Komut satırı aracı derlenemedi." }
}

# --- Derin tarama motoru ------------------------------------------------------------------
if (-not $SkipEngine) {
    try { Install-Engine }
    catch {
        Write-Warning "Derin tarama motoru kurulamadı: $($_.Exception.Message)"
        Write-Warning "DivineGuard derin tarama olmadan kuruluyor; betiği daha sonra tekrar çalıştırabilirsiniz."
    }
}
# Eski sürümün ayrı ClamAV kurulumu: programlar kaldırılır, indirilmiş imzalar yeni yere taşınır (yeniden inmesin).
if (Test-Path "$InstallDir\clamav") { Remove-Item -Recurse -Force "$InstallDir\clamav" }
if ((Test-Path "$data\clamav\db") -and -not (Test-Path "$data\engine\db")) {
    New-Item -ItemType Directory -Force "$data\engine" | Out-Null
    Move-Item "$data\clamav\db" "$data\engine\db"
}
if (Test-Path "$data\clamav") { Remove-Item -Recurse -Force "$data\clamav" }

# --- YARA kuralları -----------------------------------------------------------------------
# Hazır kurallar her kurulumda baştan kopyalanır (pakette çıkarılan kural kalmasın). Kullanıcının kendi
# kuralları ($data\rules) hiç değiştirilmez.
if (Test-Path "$root\rules") {
    $rulesDest = "$InstallDir\engine\rules"
    if (Test-Path $rulesDest) { Remove-Item -Recurse -Force $rulesDest }
    New-Item -ItemType Directory -Force $rulesDest | Out-Null
    Copy-Item "$root\rules\*" $rulesDest -Recurse -Force
    $n = (Get-ChildItem $rulesDest -Recurse -Include *.yar, *.yara).Count
    Write-Host "YARA kuralları kopyalandı: $n dosya"
}
if (-not (Test-Path "$data\rules")) {
    New-Item -ItemType Directory -Force "$data\rules" | Out-Null
    Set-Content "$data\rules\BENIOKU.txt" -Encoding utf8 -Value @"
Kendi YARA kurallarınızı (.yar veya .yara) bu klasöre koyun. DivineGuard en geç 5 dakika içinde yükler.
Bu klasöre yalnızca yöneticiler yazabilir. Desteklenmeyen (ör. 'import "pe"' kullanan) ya da hatalı
kural dosyaları atlanır; nedeni olay günlüğüne yazılır. Yakalanan dosyalar "YARA.<kural adı>" olarak görünür.
Dikkat: Çok genel bir kural, zararsız dosyaları da karantinaya aldırabilir.
"@
}

# --- Veri klasörü izinleri ---------------------------------------------------------------
# Yazma izni yalnızca SYSTEM ve Yöneticilerde; kullanıcılar okuyabilir (imzalar, geçmiş, durum).
# Böylece kullanıcı hesabında çalışan bir zararlı ayarları değiştirip korumayı kapatamaz.
New-Item -ItemType Directory -Force "$data\signatures", "$data\logs", "$data\quarantine" | Out-Null
Set-DataFolderAcl $data

# --- Servis -------------------------------------------------------------------------------
$exe = "$InstallDir\service\DivineGuardService.exe"
if (-not (Get-Service $name -ErrorAction SilentlyContinue)) {
    Write-Host "Servis kuruluyor..."
    New-Service -Name $name -BinaryPathName "`"$exe`"" -DisplayName 'DivineGuard Koruma' `
        -Description 'DivineGuard antivirüs: gerçek zamanlı dosya ve süreç koruması, otomatik imza güncellemesi.' `
        -StartupType Automatic | Out-Null
}
# Çökerse veya hata koduyla kapanırsa 5 sn, 10 sn, 30 sn sonra yeniden başlat.
sc.exe failure $name reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
sc.exe failureflag $name 1 | Out-Null
Start-Service $name

# Servisin gerçekten ayakta kaldığını doğrula (açılıp hemen kapanma hatasını yakalamak için).
Start-Sleep -Seconds 5
if ((Get-Service $name).Status -ne 'Running') {
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'DivineGuard'; StartTime = (Get-Date).AddMinutes(-2) } -ErrorAction SilentlyContinue |
        Select-Object -First 5 | ForEach-Object { Write-Warning $_.Message }
    throw "Servis başlatıldı ama çalışmaya devam etmedi. Yukarıdaki olay kayıtlarına bakın."
}

# --- Arayüz: açılışta tepside başlat, kısayollar -------------------------------------------
$app = "$InstallDir\app\DivineGuard.exe"
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'DivineGuard' -Value "`"$app`" --tray"

$shell = New-Object -ComObject WScript.Shell
foreach ($lnk in "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\DivineGuard.lnk", "$env:PUBLIC\Desktop\DivineGuard.lnk") {
    $s = $shell.CreateShortcut($lnk)
    $s.TargetPath = $app
    $s.WorkingDirectory = "$InstallDir\app"
    $s.Description = 'DivineGuard Antivirüs'
    $s.IconLocation = "$app,0"
    $s.Save()
}
# Windows simge önbelleği aynı yoldaki exe için eski simgeyi göstermeye devam eder: yenile.
& "$env:SystemRoot\System32\ie4uinit.exe" -show 2>$null
Add-Type -Namespace DgInstall -Name Shell -MemberDefinition '[DllImport("shell32.dll")] public static extern void SHChangeNotify(int e, uint f, IntPtr a, IntPtr b);' -ErrorAction SilentlyContinue
[DgInstall.Shell]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)  # SHCNE_ASSOCCHANGED

Get-Service $name | Format-Table Name, Status, StartType -AutoSize
Write-Host "Kuruldu."
Write-Host "  Arayüz           : $app (Başlat menüsü ve masaüstünde 'DivineGuard')"
Write-Host "  Komut satırı     : $InstallDir\divineguard.exe"

# --- Yönetim betikleri ve "Uygulamalar"daki kaldırma kaydı ---------------------------------
# Kaldırma, App Control ve Defender betikleri program klasörüne kopyalanır; böylece kurulum dosyası silinse de kullanılabilir.
New-Item -ItemType Directory -Force "$InstallDir\scripts" | Out-Null
foreach ($f in 'uninstall-service.ps1', 'appcontrol.ps1', 'defender.ps1') {
    if (Test-Path "$PSScriptRoot\$f") { Copy-Item "$PSScriptRoot\$f" "$InstallDir\scripts\$f" -Force }
}
$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DivineGuard'
$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$version = (Get-Item "$InstallDir\service\DivineGuardService.exe").VersionInfo.ProductVersion
New-Item -Force $uninstallKey | Out-Null
$uninstallValues = @{
    DisplayName     = 'DivineGuard Antivirüs'
    DisplayVersion  = "$version"
    Publisher       = 'DivineGuard project'
    DisplayIcon     = "$app,0"
    InstallLocation = $InstallDir
    # Kaldırma betiği yönetici ister: yükseltilmiş bir PowerShell penceresinde açılır.
    UninstallString = "`"$ps`" -NoProfile -WindowStyle Hidden -Command `"Start-Process '$ps' -Verb RunAs -ArgumentList '-NoExit -NoProfile -ExecutionPolicy Bypass -File \`"$InstallDir\scripts\uninstall-service.ps1\`"'`""
}
foreach ($k in $uninstallValues.Keys) { Set-ItemProperty $uninstallKey -Name $k -Value $uninstallValues[$k] }
Set-ItemProperty $uninstallKey -Name NoModify -Value 1 -Type DWord
Set-ItemProperty $uninstallKey -Name NoRepair -Value 1 -Type DWord

# Arayüzü yönetici olmadan, normal kullanıcı olarak aç (explorer üzerinden).
if (-not $NoLaunch) { Start-Process explorer.exe "`"$app`"" }
if ($RelaunchTray) {
    # SYSTEM kullanıcı oturumunda doğrudan program açamaz: "Kullanıcılar" grubu için tek seferlik bir görev, arayüzü
    # oturum açmış her kullanıcının kendi oturumunda (yönetici yetkisi olmadan) başlatır.
    $task = 'DivineGuard-Arayuz-Yeniden'
    try {
        $principal = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
        Register-ScheduledTask -TaskName $task -Action (New-ScheduledTaskAction -Execute $app -Argument '--tray') -Principal $principal `
            -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0) -Force | Out-Null
        Start-ScheduledTask -TaskName $task
        Start-Sleep 5
        Write-Host "Arayüz açık oturumlarda yeniden başlatıldı."
    }
    catch { Write-Warning "Arayüz yeniden başlatılamadı (bir sonraki oturum açılışında başlar): $($_.Exception.Message)" }
    finally { Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue }
}
