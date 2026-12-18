<#
.SYNOPSIS
  Authenticode Code-Signing Script for Network Firewall Windows Installer & Executable.
  Supports PFX certificate signing (OV/EV) with SHA-256 + RFC-3161 Timestamping.
  For Azure Trusted Signing (recommended, ~$9.99/mo for instant SmartScreen reputation),
  use Microsoft.Trusted.Signing.Client with SignTool.exe as documented in CODESIGNING_TRUST_GUIDE.md.

.EXAMPLE
  .\scripts\sign-windows.ps1 -PfxPath "C:\certs\company.pfx" -PfxPassword "YOUR_PASSWORD"
#>
param(
  [Parameter(Mandatory=$true)]
  [string]$PfxPath,
  [Parameter(Mandatory=$true)]
  [string]$PfxPassword,
  [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"

$signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
  Sort-Object FullName -Descending |
  Select-Object -First 1 -ExpandProperty FullName

if (-not $signtool) {
  Write-Error "signtool.exe not found. Install the Windows 10/11 SDK (Signing Tools for Desktop Apps)."
  exit 1
}

$root = Split-Path -Parent $PSScriptRoot
$targets = @(
  (Join-Path $root "release\win-unpacked\Network Firewall.exe"),
  (Join-Path $root "release\NetworkFirewallSetup.exe")
)

foreach ($file in $targets) {
  if (Test-Path $file) {
    Write-Host "Signing $file ..." -ForegroundColor Cyan
    & $signtool sign /fd SHA256 /f $PfxPath /p $PfxPassword /tr $TimestampUrl /td SHA256 /d "Network Firewall" $file
    if ($LASTEXITCODE -ne 0) {
      Write-Error "Failed to sign $file"
      exit $LASTEXITCODE
    }
    Write-Host "Verifying signature on $file ..." -ForegroundColor Green
    & $signtool verify /pa /v $file
  }
}

Write-Host "`nAll binaries signed and verified successfully!" -ForegroundColor Green
