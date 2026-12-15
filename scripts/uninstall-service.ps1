#Requires -RunAsAdministrator
<#
.SYNOPSIS
  DivineGuard'ı kaldırır: servisi durdurup siler, arayüzü kapatır, açılış kaydını ve kısayolları
  kaldırır, program dosyalarını siler. İmzalar, karantina ve kayıtlar (%ProgramData%\DivineGuard)
  korunur; -RemoveData ile onlar da silinir.
#>
param(
    [string]$InstallDir = "$env:ProgramFiles\DivineGuard",
    [switch]$RemoveData
)
$ErrorActionPreference = 'Stop'
$name = 'DivineGuard'

# App Control politikaları DivineGuard olmadan kalırsa (engelleme modunda) yeni programlar hiç çalışamaz: önce onları kaldır.
$ac = "$env:ProgramData\DivineGuard\appcontrol"
if (Test-Path "$ac\base.json") {
    $ids = @((Get-Content "$ac\base.json" -Raw | ConvertFrom-Json).basePolicyId)
    if (Test-Path "$ac\state.json") { $st = Get-Content "$ac\state.json" -Raw | ConvertFrom-Json; $ids += $st.supplementalPolicyId, $st.recentPolicyId }
    foreach ($id in $ids | Where-Object { $_ }) {
        if (Test-Path "$env:SystemRoot\System32\CiTool.exe") {
            $ErrorActionPreference = 'Continue'
            & "$env:SystemRoot\System32\CiTool.exe" --remove-policy $id -json 2>&1 | Out-Null
            $ErrorActionPreference = 'Stop'
        } else {
            # Windows 10: CiTool yok; dosyayı silmek yeterli, politika yeniden başlatınca tamamen kalkar.
            Remove-Item "$env:SystemRoot\System32\CodeIntegrity\CiPolicies\Active\$id.cip" -Force -ErrorAction SilentlyContinue
            $acRestart = $true
        }
    }
    Remove-Item "$ac\base.json"
    Write-Host "App Control politikaları kaldırıldı.$(if ($acRestart) { ' Bilgisayar yeniden başlatılınca tamamen kalkarlar.' })"
}

Get-Process DivineGuard -ErrorAction SilentlyContinue | Stop-Process -Force
Get-Process clamd, freshclam, dgupdate -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$InstallDir\*" } | Stop-Process -Force
if (Get-Service $name -ErrorAction SilentlyContinue) {
    Stop-Service $name -Force -ErrorAction SilentlyContinue
    sc.exe delete $name | Out-Null
    Write-Host "Servis kaldırıldı."
}
# Defender'ı DivineGuard kapattıysa geri aç; bekçi görevi kaldır.
if (Test-Path "$env:ProgramData\DivineGuard\defender-disabled.flag") {
    Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue
    Remove-Item "$env:ProgramData\DivineGuard\defender-disabled.flag" -ErrorAction SilentlyContinue
    Write-Host "Microsoft Defender gerçek zamanlı koruması geri açıldı."
}
Unregister-ScheduledTask -TaskName 'DivineGuard Defender Bekçisi' -Confirm:$false -ErrorAction SilentlyContinue
# defender.ps1 -Disable'ın kapattığı Windows Güvenliği bildirimlerini geri aç.
Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Notifications' -Name DisableNotifications -ErrorAction SilentlyContinue
Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\UX Configuration' -Name Notification_Suppress -ErrorAction SilentlyContinue
Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'DivineGuard' -ErrorAction SilentlyContinue
Remove-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DivineGuard' -Recurse -ErrorAction SilentlyContinue
Remove-Item "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\DivineGuard.lnk", "$env:PUBLIC\Desktop\DivineGuard.lnk" -ErrorAction SilentlyContinue
if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir; Write-Host "Program dosyaları silindi." }
if ($RemoveData) {
    Remove-Item -Recurse -Force "$env:ProgramData\DivineGuard" -ErrorAction SilentlyContinue
    Write-Host "Veriler (imzalar, karantina, kayıtlar) silindi."
}
