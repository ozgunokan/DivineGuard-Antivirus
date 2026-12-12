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

Get-Process DivineGuard -ErrorAction SilentlyContinue | Stop-Process -Force
Get-Process clamd, freshclam, dgupdate -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$InstallDir\*" } | Stop-Process -Force
if (Get-Service $name -ErrorAction SilentlyContinue) {
    Stop-Service $name -Force -ErrorAction SilentlyContinue
    sc.exe delete $name | Out-Null
    Write-Host "Servis kaldırıldı."
}
Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'DivineGuard' -ErrorAction SilentlyContinue
Remove-Item "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\DivineGuard.lnk", "$env:PUBLIC\Desktop\DivineGuard.lnk" -ErrorAction SilentlyContinue
if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir; Write-Host "Program dosyaları silindi." }
if ($RemoveData) {
    Remove-Item -Recurse -Force "$env:ProgramData\DivineGuard" -ErrorAction SilentlyContinue
    Write-Host "Veriler (imzalar, karantina, kayıtlar) silindi."
}
