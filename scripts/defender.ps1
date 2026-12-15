#Requires -RunAsAdministrator
<#
.SYNOPSIS
  DivineGuard çalışırken Microsoft Defender'ın gerçek zamanlı korumasını kapatır (-Disable) veya bu ayarı geri alır (-Enable).

.DESCRIPTION
  -Disable: DivineGuard servisi açıldığında Defender'ın gerçek zamanlı korumasını kapatır ve kapalı tutar; servis durunca
            geri açar. Ayrıca bir bekçi görev kurulur: DivineGuard çalışmıyorsa (çöktüyse, kaldırıldıysa) Defender'ı
            5 dakika içinde ve her açılışta geri açar. Cihaz hiçbir zaman korumasız kalmaz.
  -Enable:  Ayarı kapatır, Defender'ı açar ve bekçi görevi kaldırır.

  Windows, Kurcalama Koruması (Tamper Protection) açıkken hiçbir programın Defender'ı kapatmasına izin vermez.
  Önce elle kapatın: Windows Güvenliği → Virüs ve tehdit koruması → Ayarları yönet → Kurcalama Koruması.
  Windows Güvenliği "virüs koruması kapalı" uyarısı gösterir; DivineGuard Windows'a antivirüs olarak kayıtlı değildir
  (bu, Microsoft'un ücretli üyelik programını gerektirir).
#>
param(
    [Parameter(Mandatory, ParameterSetName = 'off')][switch]$Disable,
    [Parameter(Mandatory, ParameterSetName = 'on')][switch]$Enable,
    [switch]$Yes
)
$ErrorActionPreference = 'Stop'
$data = "$env:ProgramData\DivineGuard"
$settingsPath = "$data\settings.json"
$flag = "$data\defender-disabled.flag"
$taskName = 'DivineGuard Defender Bekçisi'

# "Virüs koruması kapalı" bildirimleri: Windows Güvenliği'nin ve Defender'ın kendi bildirimleri ilke (policy) ile
# susturulur. Yalnızca DivineGuard'ın yazdığı değerler; -Enable ve kaldırma bunları siler.
$notifyKeys = @(
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Notifications'; Name = 'DisableNotifications' },
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\UX Configuration'; Name = 'Notification_Suppress' }
)
function Set-SecurityNotifications([bool]$hide) {
    foreach ($k in $notifyKeys) {
        if ($hide) {
            New-Item -Path $k.Path -Force | Out-Null
            Set-ItemProperty -Path $k.Path -Name $k.Name -Value 1 -Type DWord
        } elseif (Test-Path $k.Path) {
            Remove-ItemProperty -Path $k.Path -Name $k.Name -ErrorAction SilentlyContinue
        }
    }
}

if (-not (Get-Service DivineGuard -ErrorAction SilentlyContinue)) { throw "Önce DivineGuard'ı kurun (scripts\install-service.ps1)." }

function Set-DisableDefender([bool]$value) {
    $s = if (Test-Path $settingsPath) { Get-Content $settingsPath -Raw | ConvertFrom-Json } else { [pscustomobject]@{} }
    $s | Add-Member -NotePropertyName disableDefender -NotePropertyValue $value -Force
    $tmp = "$settingsPath.tmp"
    $s | ConvertTo-Json -Depth 10 | Set-Content $tmp -Encoding utf8
    Move-Item $tmp $settingsPath -Force
}

if ($Enable) {
    Set-DisableDefender $false
    Restart-Service DivineGuard   # servis ayarı görünce Defender'ı geri açar
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    Set-SecurityNotifications $false
    Start-Sleep 3
    if ((Get-MpComputerStatus).RealTimeProtectionEnabled -eq $false) { Set-MpPreference -DisableRealtimeMonitoring $false }
    Remove-Item $flag -ErrorAction SilentlyContinue
    $st = Get-MpComputerStatus
    Write-Host "Defender gerçek zamanlı koruması: $(if ($st.RealTimeProtectionEnabled) { 'AÇIK' } else { 'hâlâ kapalı (grup ilkesi kapatıyor olabilir)' })"
    Write-Host "Bekçi görev kaldırıldı, Windows Güvenliği bildirimleri yeniden açıldı. Kurcalama Korumasını Windows Güvenliği'nden tekrar açabilirsiniz."
    return
}

$st = Get-MpComputerStatus
if ($st.IsTamperProtected) {
    Write-Host @"
Kurcalama Koruması açık; Windows, Defender'ın programla kapatılmasına izin vermiyor.
Bir kez elle kapatın:  Windows Güvenliği → Virüs ve tehdit koruması → Ayarları yönet → Kurcalama Koruması: Kapalı
Sonra bu betiği tekrar çalıştırın. Hiçbir şey değiştirilmedi.
"@ -ForegroundColor Yellow
    exit 1
}

Write-Host @"
Bu bilgisayarda şu değişiklikler yapılacak:
  - DivineGuard çalışırken Microsoft Defender'ın gerçek zamanlı koruması kapatılır (servis durunca geri açılır).
  - '$taskName' zamanlanmış görevi kurulur (SYSTEM): DivineGuard çalışmıyorsa Defender'ı açılışta ve
    5 dakikada bir kontrol edip geri açar.
  - Windows Güvenliği'nin ve Defender'ın bildirimleri kapatılır ("virüs koruması kapalı" uyarısı tekrar tekrar
    gelmesin). Uyarı: Windows Güvenliği'nin diğer bildirimleri de (ör. güvenlik duvarı kapalı) gösterilmez;
    DivineGuard'ın kendi bildirimleri etkilenmez.
Geri almak için: scripts\defender.ps1 -Enable
"@
if (-not $Yes -and (Read-Host "Devam edilsin mi? (E/H)") -notmatch '^(e|evet|y|yes)$') { Write-Host "İptal edildi; hiçbir şey değiştirilmedi."; return }

# Bekçi: DivineGuard çalışmıyorsa ve Defender'ı o kapatmışsa geri aç.
$check = "if ((Get-Service DivineGuard -ErrorAction SilentlyContinue).Status -ne 'Running' -and (Test-Path '$flag')) { Set-MpPreference -DisableRealtimeMonitoring `$false; Remove-Item '$flag' }"
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command `"$check`""
$triggers = @(
    (New-ScheduledTaskTrigger -AtStartup),
    (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5))
)
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $triggers -Principal $principal -Settings $settings -Force | Out-Null
Write-Host "Bekçi görev kuruldu."
Set-SecurityNotifications $true
Write-Host "Windows Güvenliği bildirimleri kapatıldı (oturumu kapatıp açınca ya da yeniden başlatınca tamamen geçerli olur)."

Set-DisableDefender $true
Restart-Service DivineGuard
Write-Host "Servis yeniden başlatıldı; Defender kapatılıyor..."
for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep 1
    if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { break }
}
$st = Get-MpComputerStatus
if ($st.RealTimeProtectionEnabled) {
    Write-Warning "Defender hâlâ açık. Ayrıntı: & '$env:ProgramFiles\DivineGuard\divineguard.exe' appcontrol status"
} else {
    Write-Host "Defender gerçek zamanlı koruması kapalı; DivineGuard koruyor."
}
