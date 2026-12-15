#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Windows App Control ile "bilinmeyen program çalışamaz" korumasını kurar, modunu değiştirir veya kaldırır.

.DESCRIPTION
  Temel politika: Microsoft imzalı her şey serbest. DivineGuard taradığı ve temiz bulduğu programları
  kendi ek politikalarına ekler; onaylanmamış bir program çalıştırılmak istenince kararı Windows çekirdeği verir.

    -Mode Audit    Denetim modu: hiçbir şey engellenmez, Windows "engellerdim" diye kaydeder. DivineGuard bu
                   kayıtları görüp dosyaları tarar ve onaylar. İlk kurulumda birkaç gün bu modda kalın.
    -Mode Enforce  Engelleme modu: onaylanmamış programlar çalışamaz. Geçmeden önce denetim kayıtları kontrol edilir.
    -Mode Remove   Politikaları kaldırır (onay listesi saklanır).

  Script (PowerShell, VBScript) denetimi kapalıdır: açılırsa PowerShell kısıtlı dil moduna geçer ve yönetim
  betikleri bozulur. Betikleri DivineGuard'ın gerçek zamanlı koruması tarar.
  Ücretsizdir; sürücü, sertifika veya ek lisans gerekmez. Windows 10 1903 ve üstü gerekir.
  Windows 11 22H2+ politikaları CiTool ile yükler/kaldırır. Daha eski sürümlerde (Windows 10) politika dosyası
  etkin politikalar klasörüne yazılıp WMI ile yeniletilir; kaldırma ise yeniden başlatınca tamamlanır.
#>
param(
    [Parameter(Mandatory)][ValidateSet('Audit', 'Enforce', 'Remove')][string]$Mode,
    [switch]$Yes
)
$ErrorActionPreference = 'Stop'
$data = "$env:ProgramData\DivineGuard"
$dir = "$data\appcontrol"
$baseInfo = "$dir\base.json"
$ciTool = "$env:SystemRoot\System32\CiTool.exe"

$hasCiTool = Test-Path $ciTool
$activeDir = "$env:SystemRoot\System32\CodeIntegrity\CiPolicies\Active"
$script:restartNeeded = $false
if ([Environment]::OSVersion.Version.Build -lt 18362) { throw "App Control için Windows 10 1903 (derleme 18362) veya üstü gerekir." }
if (-not (Get-Command ConvertFrom-CIPolicy -ErrorAction SilentlyContinue)) { throw "ConfigCI PowerShell modülü bulunamadı." }
if (-not (Get-Service DivineGuard -ErrorAction SilentlyContinue)) { throw "Önce DivineGuard'ı kurun (scripts\install-service.ps1)." }

function Confirm-Step([string]$text) {
    Write-Host $text
    if ($Yes) { return $true }
    return (Read-Host "Devam edilsin mi? (E/H)") -match '^(e|evet|y|yes)$'
}

# CiTool -json çıktısı: {"OperationResult":0} başarı. PowerShell 5.1'de yerel programın stderr'i 'Stop' modunda
# betiği durdurur; bu yüzden çıktı ve çıkış kodu kendimiz değerlendiriyoruz.
function Invoke-CiTool([string[]]$CiArgs, [switch]$AllowMissing) {
    $ErrorActionPreference = 'Continue'
    $out = & $ciTool @CiArgs -json 2>&1 | Out-String
    $code = $LASTEXITCODE
    $json = $out.Substring([Math]::Max(0, $out.IndexOf('{')))
    try { $r = ($json | ConvertFrom-Json).OperationResult } catch { $r = $code }
    if ($r -eq 0) { return }
    if ($AllowMissing -and $r -eq -2147024894) { return } # 0x80070002: politika zaten yok
    throw ("CiTool {0} başarısız: 0x{1:X8} {2}" -f ($CiArgs -join ' '), [uint32]($r -band 0xFFFFFFFF), $out.Trim())
}

# Politikayı yükler: CiTool varsa onunla, yoksa (Windows 10) etkin klasöre yazıp WMI ile yeniletir.
function Install-CIPolicyFile([string]$Cip, [string]$Id) {
    if ($hasCiTool) { Invoke-CiTool @('--update-policy', $Cip); return }
    New-Item -ItemType Directory -Force $activeDir | Out-Null
    Copy-Item $Cip "$activeDir\$Id.cip" -Force
    try {
        $r = Invoke-CimMethod -Namespace root\Microsoft\Windows\CI -ClassName PS_UpdateAndCompareCIPolicy -MethodName Update -Arguments @{ FilePath = "$activeDir\$Id.cip" }
        $code = [uint32]$r.ReturnValue
    } catch { $code = 0xFFFFFFFF; Write-Warning $_.Exception.Message }
    if ($code -ne 0) {
        Write-Warning ("Windows politikayı hemen yenileyemedi (0x{0:X8}); bilgisayar yeniden başlatılınca etkin olur." -f $code)
        $script:restartNeeded = $true
    }
}

# Politikayı kaldırır. Windows 10'da dosya silinir; politika yeniden başlatınca tamamen kalkar.
function Remove-CIPolicyFile([string]$Id) {
    if ($hasCiTool) { Invoke-CiTool @('--remove-policy', $Id) -AllowMissing; return }
    if (Test-Path "$activeDir\$Id.cip") { Remove-Item "$activeDir\$Id.cip" -Force; $script:restartNeeded = $true }
}

function Get-Info {
    if (Test-Path $baseInfo) { return Get-Content $baseInfo -Raw | ConvertFrom-Json }
    return $null
}

function Restart-Protection {
    Write-Host "DivineGuard servisi yeniden başlatılıyor..."
    Restart-Service DivineGuard
}

if ($Mode -eq 'Remove') {
    $info = Get-Info
    if (-not $info) { Write-Host "App Control kurulu değil; yapılacak bir şey yok."; return }
    if (-not (Confirm-Step @"
App Control kaldırılacak:
  - DivineGuard'ın temel ve ek politikaları Windows'tan kaldırılır$(if ($hasCiTool) { ' (yeniden başlatma gerekmez)' } else { ' (Windows 10: yeniden başlatınca tamamen kalkar)' }).
  - Onaylı programlar listesi ($dir\approved.jsonl) saklanır; yeniden kurulunca kullanılır.
"@)) { Write-Host "İptal edildi; hiçbir şey değiştirilmedi."; return }
    $state = if (Test-Path "$dir\state.json") { Get-Content "$dir\state.json" -Raw | ConvertFrom-Json }
    foreach ($id in @($state.supplementalPolicyId, $state.recentPolicyId, $info.basePolicyId)) {
        if ($id) { Remove-CIPolicyFile $id; Write-Host "  Kaldırıldı: $id" }
    }
    Remove-Item $baseInfo
    Restart-Protection
    Write-Host "App Control kaldırıldı."
    if ($script:restartNeeded) { Write-Host "Politikalar bilgisayar yeniden başlatılınca tamamen kalkar." -ForegroundColor Yellow }
    return
}

$info = Get-Info
if ($Mode -eq 'Enforce') {
    if (-not $info) { throw "Önce denetim modunda kurun: scripts\appcontrol.ps1 -Mode Audit (birkaç gün kullanın)." }
    $approved = @(Get-Content "$dir\approved.jsonl" -ErrorAction SilentlyContinue | Where-Object { $_ } | ForEach-Object { ($_ | ConvertFrom-Json).path })
    $approvedSet = [System.Collections.Generic.HashSet[string]]::new([string[]]$approved, [StringComparer]::OrdinalIgnoreCase)
    # Son 7 günde denetim modunda "engellenirdi" denen ve hâlâ onaylanmamış görünen dosyalar.
    $map = @{}
    foreach ($d in (Get-PSDrive -PSProvider FileSystem)) {
        $sig = '[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern int QueryDosDeviceW(string d, System.Text.StringBuilder t, int m);'
        if (-not ('Dg.Qdd' -as [type])) { Add-Type -Namespace Dg -Name Qdd -MemberDefinition $sig }
        $sb = New-Object System.Text.StringBuilder 1024
        if ([Dg.Qdd]::QueryDosDeviceW("$($d.Name):", $sb, 1024) -gt 0) { $map[$sb.ToString()] = "$($d.Name):" }
    }
    $pending = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3076; StartTime = (Get-Date).AddDays(-7) } -ErrorAction SilentlyContinue |
        ForEach-Object {
            $p = [string]$_.Properties[1].Value
            foreach ($k in $map.Keys) { if ($p.StartsWith("$k\", 'OrdinalIgnoreCase')) { $p = $map[$k] + $p.Substring($k.Length); break } }
            $p
        } | Sort-Object -Unique | Where-Object { (Test-Path -LiteralPath $_) -and -not $approvedSet.Contains($_) }
    Write-Host "Onaylı dosya: $($approved.Count)."
    if ($pending) {
        Write-Host "Son 7 günde denetim modunda kaydedilen ve hâlâ onaylı görünmeyen $(@($pending).Count) dosya var; engelleme modunda bunlar çalışmaz:" -ForegroundColor Yellow
        $pending | Select-Object -First 30 | ForEach-Object { Write-Host "  $_" }
        if (@($pending).Count -gt 30) { Write-Host "  ... ve $(@($pending).Count - 30) dosya daha" }
        Write-Host "Bunlar bir sonraki çalıştırılmalarında taranıp onaylanır; isterseniz önce: divineguard appcontrol inventory <klasör>"
    }
    if (-not (Confirm-Step @"
App Control ENGELLEME moduna geçecek:
  - Microsoft imzalı olmayan ve DivineGuard'ın onaylamadığı programlar artık çalışamaz.
  - Engellenen bir program DivineGuard tarafından hemen taranır; temizse onaylanır ve birkaç saniye sonra tekrar açılabilir.
  - Geri almak için: scripts\appcontrol.ps1 -Mode Audit
"@)) { Write-Host "İptal edildi; hiçbir şey değiştirilmedi."; return }
}
elseif (-not $info) {
    if (-not (Confirm-Step @"
App Control DENETİM modunda kurulacak:
  - Windows'a "DivineGuard Temel" politikası yüklenir (Microsoft imzalı her şey serbest).
  - Hiçbir program engellenmez; Windows yalnızca onaylanmamış programları kaydeder, DivineGuard onları tarayıp onaylar.
  - Birkaç gün sonra: scripts\appcontrol.ps1 -Mode Enforce   Kaldırmak için: -Mode Remove
"@)) { Write-Host "İptal edildi; hiçbir şey değiştirilmedi."; return }
}

# Temel politikayı (yeniden) üret. Kimlik korunur: ek politikalar ona bağlı.
New-Item -ItemType Directory -Force $dir | Out-Null
$xml = "$dir\base.xml"
Copy-Item "$env:SystemRoot\schemas\CodeIntegrity\ExamplePolicies\AllowMicrosoft.xml" $xml -Force
Set-CIPolicyIdInfo -FilePath $xml -PolicyName 'DivineGuard Temel' -ResetPolicyID | Out-Null
if ($info) {
    # Var olan kimliği geri yaz; sürümü büyüt (aynı kimlikle güncelleme için gerekli).
    [xml]$doc = Get-Content $xml
    $doc.SiPolicy.PolicyID = $info.basePolicyId
    $doc.SiPolicy.BasePolicyID = $info.basePolicyId
    $doc.Save($xml)
}
$u = (Get-Date).ToUniversalTime()
Set-CIPolicyVersion -FilePath $xml -Version ("10.{0}.{1}.{2}" -f ($u.Year % 100), $u.DayOfYear, [int]($u.TimeOfDay.TotalSeconds / 2))
# DivineGuard'ın kendi klasörü yol kuralıyla serbest: güncellemeden sonra yeni dosyalar onay beklemeden çalışır
# (servis kendini engelleyemez). Windows yol kuralını yalnızca klasöre sadece yöneticiler yazabiliyorsa uygular.
$own = New-CIPolicyRule -FilePathRule "$env:ProgramFiles\DivineGuard\*"
Merge-CIPolicy -OutputFilePath $xml -PolicyPaths $xml -Rules $own | Out-Null
foreach ($opt in 16, 17, 11) { Set-RuleOption -FilePath $xml -Option $opt }   # yeniden başlatmasız güncelleme, ek politikalar, script denetimi kapalı
if ($Mode -eq 'Audit') { Set-RuleOption -FilePath $xml -Option 3 } else { Set-RuleOption -FilePath $xml -Option 3 -Delete }
[xml]$doc = Get-Content $xml
$baseId = $doc.SiPolicy.PolicyID
ConvertFrom-CIPolicy -XmlFilePath $xml -BinaryFilePath "$dir\base.cip" | Out-Null
Install-CIPolicyFile "$dir\base.cip" $baseId
@{ basePolicyId = $baseId; mode = $Mode } | ConvertTo-Json | Set-Content $baseInfo -Encoding utf8
Write-Host "Temel politika yüklendi: $baseId ($Mode)."
if ($script:restartNeeded) { Write-Host "Politika bilgisayar yeniden başlatılınca etkin olur." -ForegroundColor Yellow }
Restart-Protection
Start-Sleep 5
& "$env:ProgramFiles\DivineGuard\divineguard.exe" appcontrol status
if ($Mode -eq 'Audit' -and -not $info) {
    Write-Host ""
    Write-Host "İsteğe bağlı: kurulu programları şimdi taratıp onaylamak için (uzun sürebilir):"
    Write-Host "  & '$env:ProgramFiles\DivineGuard\divineguard.exe' appcontrol inventory"
}
