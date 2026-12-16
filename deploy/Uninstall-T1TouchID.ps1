<#
.SYNOPSIS
    Cleanly removes Apple T1 Touch ID Boot Camp Bridge services, registry keys, and OEM drivers.
#>
[CmdletBinding()]
param(
    [switch]$PurgeState
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run Uninstall-T1TouchID.ps1 from an elevated Administrator PowerShell prompt."
}

Write-Host "[1/4] Stopping services and restoring WbioSrvc dependencies..."
Stop-Service WbioSrvc -Force -ErrorAction SilentlyContinue
Stop-Service T1TouchIDBridge -Force -ErrorAction SilentlyContinue
sc.exe config WbioSrvc depend= RpcSs | Out-Null
if (Get-Service -Name "T1TouchIDBridge" -ErrorAction SilentlyContinue) {
    sc.exe delete T1TouchIDBridge | Out-Null
}

Write-Host "[2/4] Removing WbioSrvc Virtual Sensor & Database keys..."
Remove-Item "HKLM:\SYSTEM\CurrentControlSet\Services\WbioSrvc\Service Providers\Fingerprint\Virtual Sensors\{A1707054-05AC-8600-A170-705431424900}" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "HKLM:\SYSTEM\CurrentControlSet\Services\WbioSrvc\Databases\{A17070DB-05AC-8600-9111-543142490001}" -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "[3/4] Removing OEM driver packages (t1_touchid_wbdi.inf & t1_ncm_winusb.inf)..."
$oemList = pnputil.exe /enum-drivers
$currentOem = $null
foreach ($line in $oemList) {
    if ($line -match 'Published Name:\s*(oem\d+\.inf)') {
        $currentOem = $Matches[1]
    } elseif ($currentOem -and ($line -match 'Original Name:\s*(t1_touchid_wbdi\.inf|t1_ncm_winusb\.inf)')) {
        Write-Host "      Uninstalling $currentOem ($($Matches[1]))..."
        pnputil.exe /delete-driver $currentOem /uninstall /force | Out-Null
        $currentOem = $null
    }
}

Write-Host "[4/4] Cleaning runtime directory..."
$runtimeDir = "C:\ProgramData\T1TouchIDBridge"
if ($PurgeState) {
    Remove-Item $runtimeDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item "$env:SystemRoot\System32\WinBioDatabase\A17070DB-05AC-8600-9111-543142490001.DAT" -Force -ErrorAction SilentlyContinue
    Write-Host "      Purged $runtimeDir and Windows Hello database."
} else {
    Write-Host "      Preserved $runtimeDir (pass -PurgeState to remove catacombs and FDRData)."
}

Start-Service WbioSrvc -ErrorAction SilentlyContinue
Write-Host "Uninstall complete."