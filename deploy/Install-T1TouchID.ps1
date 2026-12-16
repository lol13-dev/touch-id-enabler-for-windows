<#
.SYNOPSIS
    Installs Apple T1 Touch ID Boot Camp Bridge (v1.0.0-RC) on MacBook Pro A1707.
.DESCRIPTION
    Trusts local driver certificate, stages signed MI_04/MI_05 NCM WinUSB and MI_07 WBDI
    drivers, selects USB Configuration 2, extracts static FDRData read-only from Apple EFI,
    registers WbioSrvc Virtual Sensor/Database keys, and starts T1TouchIDBridge.
#>
[CmdletBinding()]
param(
    [switch]$IncludeCamera
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run Install-T1TouchID.ps1 from an elevated Administrator PowerShell prompt."
}

$scriptDir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot   = Split-Path -Parent $scriptDir
$pkgDir     = Join-Path $scriptDir "package"
$runtimeDir = "C:\ProgramData\T1TouchIDBridge"

$t1Dev = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
    Where-Object { $_.InstanceId -match 'VID_05AC&PID_8600' } | Select-Object -First 1
if (-not $t1Dev) {
    throw "Apple T1 composite device (VID_05AC&PID_8600) was not detected on this system."
}

Write-Host "[1/6] Importing driver signing certificate..."
$cerPath = Join-Path $pkgDir "T1TouchIDBridgeLocal.cer"
if (Test-Path $cerPath) {
    certutil.exe -addstore -f Root $cerPath | Out-Null
    certutil.exe -addstore -f TrustedPublisher $cerPath | Out-Null
}

Write-Host "[2/6] Staging runtime files into $runtimeDir..."
New-Item -ItemType Directory -Path "$runtimeDir\fdr_backup", "$runtimeDir\t1_state", "$runtimeDir\sim_python" -Force | Out-Null

foreach ($dirName in @("python", "site-packages")) {
    $srcSub = Join-Path $repoRoot $dirName
    if (Test-Path $srcSub) {
        Copy-Item "$srcSub\*" (Join-Path $runtimeDir $dirName) -Recurse -Force
    }
}
Copy-Item (Join-Path $repoRoot "sim_python\*.py") "$runtimeDir\sim_python\" -Force

foreach ($binName in @("t1_bridge_svc.exe", "t1_touchid_core.dll")) {
    $cand = @(
        (Join-Path $pkgDir $binName),
        (Join-Path $repoRoot "target\release\$binName"),
        (Join-Path $repoRoot "build\Release\$binName")
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($cand) {
        Copy-Item $cand (Join-Path $runtimeDir $binName) -Force
    }
}

Write-Host "[3/6] Extracting static FDRData from Apple EFI (read-only) if absent..."
$fdrDst = Join-Path $runtimeDir "fdr_backup\FDRData"
if (-not (Test-Path $fdrDst)) {
    $mountedTemp = $false
    if (-not (Test-Path "S:\")) {
        mountvol S: /S
        $mountedTemp = $true
    }
    try {
        $efiFdr = "S:\EFI\APPLE\EMBEDDEDOS\FDRData"
        if (Test-Path $efiFdr) {
            Copy-Item $efiFdr $fdrDst -Force
            Write-Host "      Copied static FDRData to $fdrDst"
        } else {
            Write-Warning "S:\EFI\APPLE\EMBEDDEDOS\FDRData not found; copy FDRData manually before starting service."
        }
    }
    finally {
        if ($mountedTemp -and (Test-Path "S:\")) {
            mountvol S: /d
        }
    }
}

Write-Host "[4/6] Configuring USB Configuration 2 & disabling Fast Startup..."
$usbRoot = "HKLM:\SYSTEM\CurrentControlSet\Enum\USB"
Get-ChildItem $usbRoot -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -like "VID_05AC&PID_8600*" } |
    ForEach-Object {
        Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object {
            $devParams = Join-Path $_.PSPath "Device Parameters"
            if (Test-Path $devParams) {
                New-ItemProperty -Path $devParams -Name "OriginalConfigurationValue" -PropertyType DWord -Value 1 -Force | Out-Null
            }
        }
    }
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" -Name "HiberbootEnabled" -Type DWord -Value 0 -Force

Write-Host "[5/6] Installing signed WinUSB & WBDI driver packages..."
pnputil.exe /add-driver (Join-Path $pkgDir "t1_ncm_winusb.inf") /install
pnputil.exe /add-driver (Join-Path $pkgDir "t1_touchid_wbdi.inf") /install
if ($IncludeCamera -and (Test-Path (Join-Path $pkgDir "t1_camera_winusb.inf"))) {
    pnputil.exe /add-driver (Join-Path $pkgDir "t1_camera_winusb.inf") /install
}

Write-Host "[6/6] Registering WbioSrvc database, virtual sensor, and T1TouchIDBridge service..."
$dbKey = "HKLM:\SYSTEM\CurrentControlSet\Services\WbioSrvc\Databases\{A17070DB-05AC-8600-9111-543142490001}"
New-Item -Path $dbKey -Force | Out-Null
New-ItemProperty -Path $dbKey -Name "BiometricType" -PropertyType DWord  -Value 8 -Force | Out-Null
New-ItemProperty -Path $dbKey -Name "Attributes"    -PropertyType DWord  -Value 1 -Force | Out-Null
New-ItemProperty -Path $dbKey -Name "AutoCreate"    -PropertyType DWord  -Value 1 -Force | Out-Null
New-ItemProperty -Path $dbKey -Name "AutoName"      -PropertyType DWord  -Value 1 -Force | Out-Null
New-ItemProperty -Path $dbKey -Name "InitialSize"   -PropertyType DWord  -Value 32 -Force | Out-Null
New-ItemProperty -Path $dbKey -Name "Format"        -PropertyType String -Value "A17070DB-05AC-8600-9111-543142490001" -Force | Out-Null

$vsKey  = "HKLM:\SYSTEM\CurrentControlSet\Services\WbioSrvc\Service Providers\Fingerprint\Virtual Sensors\{A1707054-05AC-8600-A170-705431424900}"
$cfgKey = "$vsKey\Configurations"
$c0Key  = "$cfgKey\0"
New-Item -Path $c0Key -Force | Out-Null
New-ItemProperty -Path $vsKey  -Name "Capabilities"         -PropertyType DWord  -Value 0x00000081 -Force | Out-Null
New-ItemProperty -Path $vsKey  -Name "DeviceDescription"    -PropertyType String -Value "Apple T1 Touch ID Biometric Sensor" -Force | Out-Null
New-ItemProperty -Path $vsKey  -Name "Manufacturer"         -PropertyType String -Value "Apple Inc." -Force | Out-Null
New-ItemProperty -Path $vsKey  -Name "ModelName"            -PropertyType String -Value "Apple T1 Mesa" -Force | Out-Null
New-ItemProperty -Path $vsKey  -Name "SubType"              -PropertyType DWord  -Value 0 -Force | Out-Null
New-ItemProperty -Path $vsKey  -Name "Version"              -PropertyType QWord  -Value 0x0000000100000001 -Force | Out-Null
New-ItemProperty -Path $cfgKey -Name "DefaultConfiguration" -PropertyType DWord  -Value 0 -Force | Out-Null
New-ItemProperty -Path $c0Key  -Name "DatabaseId"           -PropertyType String -Value "A17070DB-05AC-8600-9111-543142490001" -Force | Out-Null
New-ItemProperty -Path $c0Key  -Name "SensorAdapterBinary"  -PropertyType String -Value "t1_touchid_wbdi.dll" -Force | Out-Null
New-ItemProperty -Path $c0Key  -Name "EngineAdapterBinary"  -PropertyType String -Value "t1_touchid_wbdi.dll" -Force | Out-Null
New-ItemProperty -Path $c0Key  -Name "StorageAdapterBinary" -PropertyType String -Value "t1_touchid_wbdi.dll" -Force | Out-Null
New-ItemProperty -Path $c0Key  -Name "SensorMode"           -PropertyType DWord  -Value 1 -Force | Out-Null
New-ItemProperty -Path $c0Key  -Name "SystemSensor"         -PropertyType DWord  -Value 1 -Force | Out-Null

$binPath = "`"$runtimeDir\python\python.exe`" -u `"$runtimeDir\sim_python\t1_live_bridge.py`" --service --mode live-t1 --verbose --log-file `"$runtimeDir\t1_bridge_service.log`""
if (-not (Get-Service -Name "T1TouchIDBridge" -ErrorAction SilentlyContinue)) {
    sc.exe create T1TouchIDBridge binPath= $binPath start= auto obj= LocalSystem DisplayName= "Apple T1 Touch ID Bridge Service" | Out-Null
} else {
    sc.exe config T1TouchIDBridge binPath= $binPath start= auto obj= LocalSystem | Out-Null
}
sc.exe config WbioSrvc depend= RpcSs/T1TouchIDBridge | Out-Null

Start-Service T1TouchIDBridge
Start-Sleep -Seconds 3
Set-Service WbioSrvc -StartupType Automatic
Start-Service WbioSrvc

Write-Host "Installation complete. Reboot once if USB Configuration 2 was newly applied, then enroll Touch ID in Settings -> Sign-in options."