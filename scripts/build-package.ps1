<#
.SYNOPSIS
  Sürüm paketini hazırlar: servis, arayüz ve komut satırı aracını derler; kurulum betikleri, lisans ve
  README ile birlikte tek klasöre koyar. GitHub Actions bu klasörü SignPath'e imzalatır ve yayınlar.
  Yönetici izni gerekmez; sisteme bir şey kurmaz.
.EXAMPLE
  .\scripts\build-package.ps1 -Version 0.1.0
#>
param(
    [Parameter(Mandatory)][string]$Version,
    [string]$OutDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'artifacts\package')
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Sürüm 1.2.3 biçiminde olmalı: $Version" }

if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Force $OutDir | Out-Null

$common = @('-c', 'Release', '-r', 'win-x64', '--self-contained', 'false', "-p:Version=$Version", '-p:DebugType=none')
foreach ($p in @(
        @{ Project = 'DivineGuard.Service'; Dir = 'service' },
        @{ Project = 'DivineGuard.App'; Dir = 'app' },
        @{ Project = 'DivineGuard.Cli'; Dir = 'cli' })) {
    Write-Host "Derleniyor: $($p.Project)"
    dotnet publish "$root\src\$($p.Project)" @common -o "$OutDir\$($p.Dir)" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "$($p.Project) derlenemedi." }
}

New-Item -ItemType Directory "$OutDir\scripts" | Out-Null
foreach ($f in 'install-service.ps1', 'uninstall-service.ps1', 'appcontrol.ps1', 'defender.ps1', 'clamav-talos-signing-key.asc') {
    Copy-Item "$root\scripts\$f" "$OutDir\scripts\$f"
}
Copy-Item "$root\LICENSE", "$root\README.md" $OutDir
Copy-Item -Recurse "$root\rules" "$OutDir\rules"

# Paketteki kendi dosyalarımızın ürün adı ve sürümü tutarlı mı? (SignPath bunu şart koşar.)
$ours = Get-ChildItem $OutDir -Recurse -Include 'DivineGuard*.exe', 'DivineGuard*.dll', 'divineguard.exe'
foreach ($f in $ours) {
    $vi = $f.VersionInfo
    if ($vi.ProductName -ne 'DivineGuard' -or -not $vi.ProductVersion.StartsWith($Version)) {
        throw "Ürün bilgisi tutarsız: $($f.Name) — '$($vi.ProductName)' $($vi.ProductVersion)"
    }
}
Write-Host "Paket hazır: $OutDir ($($ours.Count) DivineGuard dosyası, sürüm $Version)"
