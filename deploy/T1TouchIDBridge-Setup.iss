; =============================================================================
; Apple T1 Touch ID Bridge — Single-File Inno Setup 6 Installer (v1.0.0-RC2)
; Target: MacBook Pro 13"/15" Touch Bar (A1706 / A1707, USB\VID_05AC&PID_8600)
; OS:     Windows 10 22H2 x64 (Boot Camp)
; =============================================================================

#define AppName        "Apple T1 Touch ID Bridge"
#define AppVersion     "1.0.0-RC2"
#define AppPublisher   "touchid-bootcamp-bridge"
#define AppExeName     "t1_bridge_svc.exe"

; --- Source paths ---
#define RepoRoot       "C:\Users\Morgan Irvine CI\OneDrive\Documents\project_untuk_windows10_A1707\touchid-bootcamp-bridge"
#define RuntimeRoot    "C:\ProgramData\T1TouchIDBridge"
#define PkgDir         RepoRoot + "\deploy\package"
#define StagingDir     RepoRoot + "\deploy\staging"
#define ProtectExe     StagingDir + "\t1_protect_svc.exe"
#define CertFile       PkgDir + "\T1TouchIDBridgeLocal.cer"

[Setup]
AppId={{A1707054-05AC-8600-1000-543142490001}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={commonappdata}\T1TouchIDBridge
DisableDirPage=yes
DisableProgramGroupPage=yes
InfoBeforeFile={#RepoRoot}\deploy\PRE_INSTALL_NOTICE.txt
InfoAfterFile={#RepoRoot}\deploy\POST_INSTALL_NOTICE.txt
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
Uninstallable=yes
CreateUninstallRegKey=yes
UninstallDisplayName={#AppName} ({#AppVersion})
UninstallDisplayIcon={app}\{#AppExeName}
OutputDir={#RepoRoot}\deploy\output
OutputBaseFilename=T1TouchIDBridge-Setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=no
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Types]
Name: "standard"; Description: "Standard Installation (Touch ID + Driver Protection)"
Name: "full";     Description: "Full Installation (Touch ID + Driver Protection + FaceTime HD Camera)"
Name: "custom";   Description: "Custom Installation"; Flags: iscustom

[Components]
Name: "core";    Description: "Apple T1 Touch ID Bridge, WBDI & CDC-NCM Drivers (MI_04, MI_05, MI_07)"; Types: standard full custom; Flags: fixed
Name: "protect"; Description: "AppleT1SystemProtection Driver Guard Service (Recommended)"; Types: standard full custom
Name: "camera";  Description: "FaceTime HD Camera WinUSB Driver & DirectShow/FrameServer Bridge (MI_00 / MI_01, Optional)"; Types: full

[Tasks]
Name: "disable_s3s4"; Description: "Disable S3 Sleep, S4 Hibernate && Hybrid Sleep (Recommended for A1706/A1707 Display-Off Idle)"; Flags: unchecked

[Dirs]
Name: "{app}\cert"
Name: "{app}\drivers\wbdi"
Name: "{app}\drivers\ncm"
Name: "{app}\drivers\camera"; Components: camera
Name: "{app}\camera";         Components: camera
Name: "{app}\protect";        Components: protect
Name: "{app}\t1_state"
Name: "{app}\fdr_backup"

[Files]
; --- Core Bridge Service & Signed Local Code-Signing Certificate ---
Source: "{#StagingDir}\t1_bridge_svc.exe"; DestDir: "{app}"; Flags: ignoreversion restartreplace; Components: core
Source: "{#CertFile}"; DestDir: "{app}\cert"; Flags: ignoreversion; Components: core

; --- Microsoft-Signed VC++ Runtime DLLs for Clean Windows 10 Installs (never overwrites existing) ---
Source: "{#RuntimeRoot}\python\vcruntime140.dll";   DestDir: "{sys}"; Flags: onlyifdoesntexist uninsneveruninstall; Components: core
Source: "{#RuntimeRoot}\python\vcruntime140_1.dll"; DestDir: "{sys}"; Flags: onlyifdoesntexist uninsneveruninstall; Components: core

; --- WBDI Driver Package (MI_07, Rust core statically linked) + System32\WinBioPlugIns ---
Source: "{#PkgDir}\t1_touchid_wbdi.inf"; DestDir: "{app}\drivers\wbdi"; Flags: ignoreversion; Components: core
Source: "{#PkgDir}\t1_touchid_wbdi.cat"; DestDir: "{app}\drivers\wbdi"; Flags: ignoreversion; Components: core
Source: "{#PkgDir}\t1_touchid_wbdi.dll"; DestDir: "{app}\drivers\wbdi"; Flags: ignoreversion; Components: core
Source: "{#PkgDir}\t1_touchid_wbdi.dll"; DestDir: "{sys}\WinBioPlugIns"; Flags: ignoreversion restartreplace; Components: core

; --- CDC-NCM WinUSB Driver Package (MI_04 + MI_05, replaces Zadig) ---
Source: "{#PkgDir}\t1_ncm_winusb.inf"; DestDir: "{app}\drivers\ncm"; Flags: ignoreversion; Components: core
Source: "{#PkgDir}\t1_ncm_winusb.cat"; DestDir: "{app}\drivers\ncm"; Flags: ignoreversion; Components: core

; --- Optional FaceTime HD Camera Driver + User-Mode DirectShow/MF Bridges ---
Source: "{#PkgDir}\t1_camera_winusb.inf";             DestDir: "{app}\drivers\camera"; Flags: ignoreversion; Components: camera
Source: "{#PkgDir}\t1_camera_winusb.cat";             DestDir: "{app}\drivers\camera"; Flags: ignoreversion; Components: camera
Source: "{#RuntimeRoot}\camera\t1_camera_dshow.dll";    DestDir: "{app}\camera"; Flags: ignoreversion restartreplace; Components: camera
Source: "{#RuntimeRoot}\camera\t1_camera_mfsource.dll"; DestDir: "{app}\camera"; Flags: ignoreversion restartreplace; Components: camera

; --- Bridge Python Scripts, Embedded Runtime & site-packages (excludes personal state & backups) ---
Source: "{#RuntimeRoot}\sim_python\*"; DestDir: "{app}\sim_python"; \
  Excludes: "*.pyc,__pycache__\*,*.log,*.bak*,*.tmp,*.DAT,FDRData,record.xart,t1_state\*,fdr_backup\*,t1_state_backup_*,backups\*"; \
  Flags: ignoreversion recursesubdirs createallsubdirs; Components: core
Source: "{#RuntimeRoot}\python\*"; DestDir: "{app}\python"; \
  Excludes: "*.pyc,__pycache__\*,*.log,*.bak*,*.tmp,*.DAT,FDRData,record.xart"; \
  Flags: ignoreversion restartreplace recursesubdirs createallsubdirs; Components: core
Source: "{#RuntimeRoot}\site-packages\*"; DestDir: "{app}\site-packages"; \
  Excludes: "*.pyc,__pycache__\*,pip\*,pip-*.dist-info\*,build\*,build-*.dist-info\*,pyproject_hooks\*,pyproject_hooks-*.dist-info\*"; \
  Flags: ignoreversion restartreplace recursesubdirs createallsubdirs; Components: core

; --- Optional AppleT1SystemProtection Guard Service ---
Source: "{#ProtectExe}"; DestDir: "{app}\protect"; Flags: ignoreversion restartreplace; Components: protect

[Registry]
; --- Windows Biometric Service (WbioSrvc) Database Registration (bare GUIDs for Format & DatabaseId) ---
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Databases\{{A17070DB-05AC-8600-9111-543142490001}"; ValueType: dword;  ValueName: "BiometricType";    ValueData: "8"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Databases\{{A17070DB-05AC-8600-9111-543142490001}"; ValueType: dword;  ValueName: "Attributes";       ValueData: "1"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Databases\{{A17070DB-05AC-8600-9111-543142490001}"; ValueType: dword;  ValueName: "AutoCreate";       ValueData: "1"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Databases\{{A17070DB-05AC-8600-9111-543142490001}"; ValueType: dword;  ValueName: "AutoName";         ValueData: "0"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Databases\{{A17070DB-05AC-8600-9111-543142490001}"; ValueType: dword;  ValueName: "InitialSize";      ValueData: "3"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Databases\{{A17070DB-05AC-8600-9111-543142490001}"; ValueType: string; ValueName: "FilePath";         ValueData: "{sys}\WinBioDatabase\A17070DB-05AC-8600-9111-543142490001.DAT"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Databases\{{A17070DB-05AC-8600-9111-543142490001}"; ValueType: string; ValueName: "ConnectionString"; ValueData: ""
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Databases\{{A17070DB-05AC-8600-9111-543142490001}"; ValueType: string; ValueName: "Format";           ValueData: "A17070DB-05AC-8600-9111-543142490001"

; --- WbioSrvc Virtual Sensor Registration ---
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Service Providers\Fingerprint\Virtual Sensors\{{A1707054-05AC-8600-A170-705431424900}"; ValueType: string; ValueName: "Description";  ValueData: "Apple T1 iBridge Touch ID Biometric Sensor"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Service Providers\Fingerprint\Virtual Sensors\{{A1707054-05AC-8600-A170-705431424900}"; ValueType: string; ValueName: "Manufacturer"; ValueData: "Apple Inc."
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Service Providers\Fingerprint\Virtual Sensors\{{A1707054-05AC-8600-A170-705431424900}"; ValueType: string; ValueName: "Model";        ValueData: "T1 Touch ID (A1706/A1707)"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Service Providers\Fingerprint\Virtual Sensors\{{A1707054-05AC-8600-A170-705431424900}"; ValueType: string; ValueName: "SerialNumber"; ValueData: "A1707-T1-TOUCHID"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Service Providers\Fingerprint\Virtual Sensors\{{A1707054-05AC-8600-A170-705431424900}\Configurations\0"; ValueType: dword;  ValueName: "SensorMode";          ValueData: "1"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Service Providers\Fingerprint\Virtual Sensors\{{A1707054-05AC-8600-A170-705431424900}\Configurations\0"; ValueType: dword;  ValueName: "SystemSensor";        ValueData: "1"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Service Providers\Fingerprint\Virtual Sensors\{{A1707054-05AC-8600-A170-705431424900}\Configurations\0"; ValueType: string; ValueName: "SensorAdapterBinary"; ValueData: "t1_touchid_wbdi.dll"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Service Providers\Fingerprint\Virtual Sensors\{{A1707054-05AC-8600-A170-705431424900}\Configurations\0"; ValueType: string; ValueName: "EngineAdapterBinary"; ValueData: "t1_touchid_wbdi.dll"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Service Providers\Fingerprint\Virtual Sensors\{{A1707054-05AC-8600-A170-705431424900}\Configurations\0"; ValueType: string; ValueName: "StorageAdapterBinary"; ValueData: "t1_touchid_wbdi.dll"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\WbioSrvc\Service Providers\Fingerprint\Virtual Sensors\{{A1707054-05AC-8600-A170-705431424900}\Configurations\0"; ValueType: string; ValueName: "DatabaseId";          ValueData: "A17070DB-05AC-8600-9111-543142490001"

; --- Always Disable Fast Startup (required so USB Config 2 enumerates cleanly on cold boot) ---
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Power"; ValueType: dword; ValueName: "HiberbootEnabled"; ValueData: "0"; Components: core

; --- Optional Component: Prevent Windows Update Automatic Driver Overwrites ---
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching"; ValueType: dword; ValueName: "SearchOrderConfig"; ValueData: "0"; Components: protect

[Run]
; --- Step 3a: Harden ProgramData ACLs (SYSTEM + Admins Full, Users Read-Only) ---
Filename: "{sys}\icacls.exe"; Parameters: """{app}"" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F /grant:r *S-1-5-32-544:(OI)(CI)F /grant:r *S-1-5-32-545:(OI)(CI)RX"; \
  StatusMsg: "Applying security permissions to runtime directory..."; Flags: runhidden

; --- Step 3a (Camera): Isolated LocalService/UWP ACLs strictly for {app}\camera ---
Filename: "{sys}\icacls.exe"; Parameters: """{app}"" /grant *S-1-5-19:(RX)"; \
  StatusMsg: "Granting non-recursive traversal for FrameServer..."; Flags: runhidden; Components: camera
Filename: "{sys}\icacls.exe"; Parameters: """{app}\camera"" /grant *S-1-5-19:(OI)(CI)RX /grant *S-1-15-2-1:(OI)(CI)RX"; \
  StatusMsg: "Applying FrameServer & UWP permissions to camera plugins..."; Flags: runhidden; Components: camera

; --- Step 3b: Import Local Code-Signing Certificate into Root & TrustedPublisher ---
Filename: "{sys}\certutil.exe"; Parameters: "-addstore -f Root ""{app}\cert\T1TouchIDBridgeLocal.cer"""; \
  StatusMsg: "Installing T1TouchIDBridgeLocal certificate (Root)..."; Flags: runhidden
Filename: "{sys}\certutil.exe"; Parameters: "-addstore -f TrustedPublisher ""{app}\cert\T1TouchIDBridgeLocal.cer"""; \
  StatusMsg: "Installing T1TouchIDBridgeLocal certificate (TrustedPublisher)..."; Flags: runhidden; AfterInstall: PostCertSetup

; --- Step 3c: Stage/Install Signed PnP Drivers (strictly MI_04, MI_05, MI_07; optional MI_00/MI_01) ---
Filename: "{sys}\pnputil.exe"; Parameters: "/add-driver ""{app}\drivers\ncm\t1_ncm_winusb.inf"" /install"; \
  StatusMsg: "Installing CDC-NCM WinUSB driver (MI_04 / MI_05)..."; Flags: runhidden
Filename: "{sys}\pnputil.exe"; Parameters: "/add-driver ""{app}\drivers\wbdi\t1_touchid_wbdi.inf"" /install"; \
  StatusMsg: "Installing Touch ID WBDI driver (MI_07)..."; Flags: runhidden
Filename: "{sys}\pnputil.exe"; Parameters: "/add-driver ""{app}\drivers\camera\t1_camera_winusb.inf"" /install"; \
  StatusMsg: "Installing FaceTime HD Camera WinUSB driver (MI_00 / MI_01)..."; Flags: runhidden; Components: camera
Filename: "{sys}\regsvr32.exe"; Parameters: "/s ""{app}\camera\t1_camera_dshow.dll"""; \
  StatusMsg: "Registering FaceTime HD DirectShow filter..."; Flags: runhidden; Components: camera
Filename: "{sys}\regsvr32.exe"; Parameters: "/s ""{app}\camera\t1_camera_mfsource.dll"""; \
  StatusMsg: "Registering FaceTime HD Media Foundation source..."; Flags: runhidden; Components: camera

; --- Step 5: Optional Task — Disable S3 Sleep, S4 Hibernate & Hybrid Sleep ---
Filename: "{sys}\powercfg.exe"; Parameters: "/hibernate off"; \
  StatusMsg: "Disabling Hibernate (S4)..."; Flags: runhidden; Tasks: disable_s3s4
Filename: "{sys}\powercfg.exe"; Parameters: "/change standby-timeout-ac 0"; Flags: runhidden; Tasks: disable_s3s4
Filename: "{sys}\powercfg.exe"; Parameters: "/change standby-timeout-dc 0"; Flags: runhidden; Tasks: disable_s3s4
Filename: "{sys}\powercfg.exe"; Parameters: "/setacvalueindex SCHEME_CURRENT 238c9fa8-0aad-41ed-83f4-97be242c8f20 94ac6d29-73ce-41a6-809f-6363ba21b47e 0"; Flags: runhidden; Tasks: disable_s3s4
Filename: "{sys}\powercfg.exe"; Parameters: "/setdcvalueindex SCHEME_CURRENT 238c9fa8-0aad-41ed-83f4-97be242c8f20 94ac6d29-73ce-41a6-809f-6363ba21b47e 0"; Flags: runhidden; Tasks: disable_s3s4
Filename: "{sys}\powercfg.exe"; Parameters: "/setactive SCHEME_CURRENT"; \
  StatusMsg: "Applying power configuration..."; Flags: runhidden; Tasks: disable_s3s4

[Code]
const
  UNINSTALL_REG_KEY   = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{A1707054-05AC-8600-1000-543142490001}_is1';
  POLICY_RESTRICT_KEY = 'SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions';
  BIOS_REG_KEY        = 'HARDWARE\DESCRIPTION\System\BIOS';
  T1_USB_ENUM_KEY     = 'SYSTEM\CurrentControlSet\Enum\USB\VID_05AC&PID_8600';
  T1_MI07_ENUM_KEY    = 'SYSTEM\CurrentControlSet\Enum\USB\VID_05AC&PID_8600&MI_07';
  T1_ACPI_ENUM_KEY    = 'SYSTEM\CurrentControlSet\Enum\ACPI\APP7777';
  WINBIO_DAT_NAME     = 'A17070DB-05AC-8600-9111-543142490001.DAT';

var
  gInstallModifiedServices: Boolean;
  gInstallSucceeded: Boolean;
  gNeedsConfig2Reboot: Boolean;
  gProtectWasRunning: Boolean;
  gSleepRecoveryWasRunning: Boolean;
  gBridgeWasRunning: Boolean;
  gWbioWasRunning: Boolean;
  gAlreadyInstalled: Boolean;
  gInstalledVersion: string;
  gUninstallExe: string;
  gIsModifyMode: Boolean;
  gSuppressExitPrompt: Boolean;
  MaintPage: TInputOptionWizardPage;

// -----------------------------------------------------------------------------
// Helper: Command-line switch check, Boolean string, and Registry subkey check
// -----------------------------------------------------------------------------
function HasCommandLineSwitch(const SwitchName: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
  begin
    if CompareText(ParamStr(I), SwitchName) = 0 then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function BoolWord(const B: Boolean): string;
begin
  if B then Result := 'yes' else Result := 'no';
end;

function HasRegistrySubkeys(const SubKey: string): Boolean;
var
  Names: TArrayOfString;
begin
  Result := RegGetSubkeyNames(HKLM, SubKey, Names) and (GetArrayLength(Names) > 0);
end;

function IsSupportedT1MacModel(const Manufacturer, Product: string): Boolean;
var
  P: string;
begin
  Result := False;
  if Pos('APPLE', Uppercase(Manufacturer)) = 0 then
    Exit;

  P := Uppercase(Trim(Product));
  // 2016-2017 MacBook Pro 13" (A1706) and 15" (A1707) with Touch Bar & Apple T1
  if (P = 'MACBOOKPRO13,2') or
     (P = 'MACBOOKPRO13,3') or
     (P = 'MACBOOKPRO14,2') or
     (P = 'MACBOOKPRO14,3') then
    Result := True;
end;

// -----------------------------------------------------------------------------
// HARDWARE GATE: Block non-T1 MacBooks (A1708, T2, older) & standard Windows PCs
// -----------------------------------------------------------------------------
function CheckHardwareCompatibility(): Boolean;
var
  Manufacturer, Product, Reason, Msg: string;
  IsApple, IsT1Model, HasT1Usb, HasT1Acpi, SimulateUnsupported: Boolean;
begin
  Result := True;

  if HasCommandLineSwitch('/FORCEHARDWARE') then
  begin
    Log('Hardware compatibility check bypassed via /FORCEHARDWARE.');
    Exit;
  end;

  Manufacturer := '';
  Product      := '';
  RegQueryStringValue(HKLM, BIOS_REG_KEY, 'SystemManufacturer', Manufacturer);
  RegQueryStringValue(HKLM, BIOS_REG_KEY, 'SystemProductName', Product);
  Manufacturer := Trim(Manufacturer);
  Product      := Trim(Product);
  if Manufacturer = '' then Manufacturer := 'Unknown';
  if Product = '' then Product := 'Unknown';

  IsApple   := (Pos('APPLE', Uppercase(Manufacturer)) > 0);
  IsT1Model := IsSupportedT1MacModel(Manufacturer, Product);
  HasT1Usb  := HasRegistrySubkeys(T1_USB_ENUM_KEY);
  HasT1Acpi := HasRegistrySubkeys(T1_ACPI_ENUM_KEY);

  SimulateUnsupported := HasCommandLineSwitch('/TESTUNSUPPORTED');
  if SimulateUnsupported then
  begin
    IsT1Model := False;
    HasT1Usb  := False;
    HasT1Acpi := False;
  end;

  Log('Hardware check: Manufacturer="' + Manufacturer + '", Product="' + Product +
      '", IsT1Model=' + BoolWord(IsT1Model) +
      ', HasT1Usb=' + BoolWord(HasT1Usb) +
      ', HasT1Acpi=' + BoolWord(HasT1Acpi));

  // Hard block on standard Windows laptops/PCs and non-T1 Macs
  if (not IsT1Model) and (not HasT1Usb) and (not HasT1Acpi) then
  begin
    if IsApple and (not SimulateUnsupported) then
      Reason := 'This Mac does not have an Apple T1 chip (A1708 non-Touch Bar, 2018-2020 Apple T2, and older Macs are NOT supported).'
    else
      Reason := 'This computer appears to be a standard Windows PC rather than an Apple T1 MacBook Pro.';

    Msg :=
      'Unsupported Hardware Detected' + #13#10 + #13#10 +
      'Detected system: ' + Manufacturer + ' - ' + Product + #13#10 + #13#10 +
      Reason + #13#10 + #13#10 +
      '{#AppName} ONLY supports 2016-2017 MacBook Pro 13-inch (A1706) and 15-inch (A1707) ' +
      'with Touch Bar running Windows 10 via Boot Camp (Apple T1: USB\VID_05AC&PID_8600).' + #13#10 + #13#10 +
      'Installing on unsupported hardware will not enable Touch ID and may interfere with ' +
      'Windows Hello (WbioSrvc). Setup will now exit.';

    SuppressibleMsgBox(Msg, mbCriticalError, MB_OK, IDOK);
    Result := False;
    Exit;
  end;

  // Soft warning: Recognized T1 Mac, but USB\VID_05AC&PID_8600 is not enumerated yet
  if not HasT1Usb then
  begin
    Msg :=
      'Apple T1 USB Device Not Detected' + #13#10 + #13#10 +
      'Detected system: ' + Manufacturer + ' - ' + Product + #13#10 + #13#10 +
      'Your MacBook model is supported, but USB\VID_05AC&PID_8600 was not found in Windows.' + #13#10 +
      'Please make sure Apple Boot Camp Support Software is installed before continuing.' + #13#10 + #13#10 +
      'Do you want to continue anyway? (Select NO to exit and install Boot Camp drivers first.)';

    if SuppressibleMsgBox(Msg, mbError, MB_YESNO or MB_DEFBUTTON2, IDNO) <> IDYES then
    begin
      Result := False;
      Exit;
    end;
  end;
end;

// -----------------------------------------------------------------------------
// Helper: Run a hidden system command and return exit code
// -----------------------------------------------------------------------------
function RunHidden(const ExeName, Params: string): Integer;
var
  ResultCode: Integer;
begin
  Result := -1;
  if Exec(ExpandConstant('{sys}\') + ExeName, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := ResultCode;
end;

// -----------------------------------------------------------------------------
// Helper: Check if a Windows service exists / is currently RUNNING
// -----------------------------------------------------------------------------
function ServiceExists(const ServiceName: string): Boolean;
begin
  Result := (RunHidden('sc.exe', 'query "' + ServiceName + '"') = 0);
end;

function QueryServiceHasState(const ServiceName, StateToken: string): Boolean;
var
  OutFile: string;
  Lines: TArrayOfString;
  I, Rc: Integer;
begin
  Result := False;
  OutFile := ExpandConstant('{tmp}\sc_state_') + ServiceName + '.txt';
  if Exec(ExpandConstant('{cmd}'), '/C ""' + ExpandConstant('{sys}\sc.exe') + '" query "' + ServiceName + '" > "' + OutFile + '" 2>&1"', '', SW_HIDE, ewWaitUntilTerminated, Rc) then
  begin
    if LoadStringsFromFile(OutFile, Lines) then
    begin
      for I := 0 to GetArrayLength(Lines) - 1 do
      begin
        if Pos(Uppercase(StateToken), Uppercase(Lines[I])) > 0 then
        begin
          Result := True;
          Break;
        end;
      end;
    end;
  end;
  DeleteFile(OutFile);
end;

function IsServiceRunning(const ServiceName: string): Boolean;
begin
  Result := QueryServiceHasState(ServiceName, 'RUNNING');
end;

// -----------------------------------------------------------------------------
// Helper: Stop / Start a Windows service and wait up to MaxWaitMs
// -----------------------------------------------------------------------------
procedure StopServiceAndWait(const ServiceName: string; MaxWaitMs: Integer);
var
  Elapsed: Integer;
begin
  if not ServiceExists(ServiceName) then
    Exit;

  Log('Stopping service: ' + ServiceName);
  RunHidden('sc.exe', 'stop "' + ServiceName + '"');

  Elapsed := 0;
  while Elapsed < MaxWaitMs do
  begin
    if QueryServiceHasState(ServiceName, 'STOPPED') then
      Exit;
    Sleep(500);
    Elapsed := Elapsed + 500;
  end;
  Log('WARNING: Timed out waiting for ' + ServiceName + ' to stop.');
end;

procedure StartServiceAndWait(const ServiceName: string; MaxWaitMs: Integer);
var
  Elapsed: Integer;
begin
  if not ServiceExists(ServiceName) then
    Exit;

  Log('Starting service: ' + ServiceName);
  RunHidden('sc.exe', 'start "' + ServiceName + '"');

  Elapsed := 0;
  while Elapsed < MaxWaitMs do
  begin
    if IsServiceRunning(ServiceName) then
      Exit;
    Sleep(500);
    Elapsed := Elapsed + 500;
  end;
  Log('WARNING: Timed out waiting for ' + ServiceName + ' to reach RUNNING.');
end;

// -----------------------------------------------------------------------------
// Helper: Update existing service via sc config, or create if absent
// -----------------------------------------------------------------------------
procedure CreateOrUpdateService(const ServiceName, ConfigArgs: string);
var
  Rc: Integer;
begin
  if ServiceExists(ServiceName) then
  begin
    Log('Updating existing service: ' + ServiceName);
    Rc := RunHidden('sc.exe', 'config "' + ServiceName + '" ' + ConfigArgs);
  end
  else
  begin
    Log('Creating new service: ' + ServiceName);
    Rc := RunHidden('sc.exe', 'create "' + ServiceName + '" ' + ConfigArgs);
  end;
  if Rc <> 0 then
    Log('WARNING: sc create/config for ' + ServiceName + ' returned exit code ' + IntToStr(Rc));
end;

// -----------------------------------------------------------------------------
// Helper: Remove a specific T1 OEM driver package by original INF filename
// (Never touches usbccgp.sys / oem5.inf or unrelated drivers)
// -----------------------------------------------------------------------------
procedure UninstallOemDriverByName(const TargetInfName: string);
var
  OutFile, Line, LowerLine, CurrentOem, OrigName, TargetLower: string;
  Lines: TArrayOfString;
  I, ColonPos, Rc: Integer;
begin
  TargetLower := Lowercase(TargetInfName);
  OutFile := ExpandConstant('{tmp}\t1_pnp_enum.txt');
  if not Exec(ExpandConstant('{cmd}'), '/C ""' + ExpandConstant('{sys}\pnputil.exe') + '" /enum-drivers > "' + OutFile + '" 2>&1"', '', SW_HIDE, ewWaitUntilTerminated, Rc) then
    Exit;

  if not LoadStringsFromFile(OutFile, Lines) then
  begin
    DeleteFile(OutFile);
    Exit;
  end;

  CurrentOem := '';
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    Line := Trim(Lines[I]);
    LowerLine := Lowercase(Line);

    if Pos('published name', LowerLine) = 1 then
    begin
      ColonPos := Pos(':', Line);
      if ColonPos > 0 then
        CurrentOem := Trim(Copy(Line, ColonPos + 1, Length(Line) - ColonPos));
    end
    else if Pos('original name', LowerLine) = 1 then
    begin
      ColonPos := Pos(':', Line);
      if ColonPos > 0 then
      begin
        OrigName := Lowercase(Trim(Copy(Line, ColonPos + 1, Length(Line) - ColonPos)));
        if (CurrentOem <> '') and (OrigName = TargetLower) then
        begin
          Log('Deleting OEM driver package: ' + CurrentOem + ' (' + OrigName + ')');
          RunHidden('pnputil.exe', '/delete-driver ' + CurrentOem + ' /uninstall /force');
          CurrentOem := '';
        end;
      end;
    end;
  end;

  DeleteFile(OutFile);
end;

procedure UninstallMatchingOemDrivers();
begin
  UninstallOemDriverByName('t1_touchid_wbdi.inf');
  UninstallOemDriverByName('t1_ncm_winusb.inf');
  UninstallOemDriverByName('t1_camera_winusb.inf');
end;

// -----------------------------------------------------------------------------
// BARRIERS: 1) Hardware Compatibility Gate  2) Existing Installation Detection
// -----------------------------------------------------------------------------
function InitializeSetup(): Boolean;
var
  UninsStr, Msg, VerLabel: string;
begin
  Result := True;
  gAlreadyInstalled   := False;
  gInstalledVersion   := '';
  gUninstallExe       := '';
  gIsModifyMode       := False;
  gSuppressExitPrompt := False;

  // Barrier 1: Stop immediately on non-T1 MacBooks or standard Windows laptops
  if not CheckHardwareCompatibility() then
  begin
    Result := False;
    Exit;
  end;

  // Barrier 2: Detect existing installation & gate behind Maintenance Mode
  if RegKeyExists(HKLM, UNINSTALL_REG_KEY) then
  begin
    gAlreadyInstalled := True;
    RegQueryStringValue(HKLM, UNINSTALL_REG_KEY, 'DisplayVersion', gInstalledVersion);
    if RegQueryStringValue(HKLM, UNINSTALL_REG_KEY, 'UninstallString', UninsStr) then
      gUninstallExe := RemoveQuotes(Trim(UninsStr));
  end
  else if ServiceExists('T1TouchIDBridge') or
          FileExists(ExpandConstant('{commonappdata}\T1TouchIDBridge\sim_python\t1_live_bridge.py')) then
  begin
    gAlreadyInstalled := True;
    gInstalledVersion := 'existing manual setup';
  end;

  if gAlreadyInstalled then
  begin
    if gInstalledVersion <> '' then
      VerLabel := ' (' + gInstalledVersion + ')'
    else
      VerLabel := '';

    if gInstalledVersion = '{#AppVersion}' then
    begin
      Msg :=
        '{#AppName}' + VerLabel + ' and its T1 drivers are already installed on this computer.' + #13#10 + #13#10 +
        'Re-installing over a working setup is not necessary unless you want to modify optional components (FaceTime HD Camera / Driver Protection), repair files, or uninstall.' + #13#10 + #13#10 +
        'Your enrolled Touch ID fingerprints will be preserved.' + #13#10 + #13#10 +
        'Do you want to open Maintenance Mode (Modify / Repair / Uninstall)?' + #13#10 +
        'Select NO to exit safely without making any changes.';
    end
    else
    begin
      Msg :=
        'An existing installation of {#AppName}' + VerLabel + ' was detected on this computer.' + #13#10 + #13#10 +
        'Continue to upgrade to {#AppVersion}, modify components, or uninstall?' + #13#10 +
        'Your enrolled Touch ID fingerprints (t1_state, fdr_backup, WinBioDatabase) will be preserved.' + #13#10 + #13#10 +
        'Select NO to exit safely without making any changes.';
    end;

    if SuppressibleMsgBox(Msg, mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) <> IDYES then
    begin
      Result := False;
      Exit;
    end;
  end;
end;

procedure InitializeWizard();
begin
  if gAlreadyInstalled then
  begin
    MaintPage := CreateInputOptionPage(
      wpWelcome,
      'Existing Installation Detected',
      '{#AppName} is already installed on this computer.',
      'Select what you would like to do, then click Next:',
      True,
      False
    );
    MaintPage.Add('Modify or repair installation (change optional components or refresh files)');
    if (gUninstallExe <> '') and FileExists(gUninstallExe) then
      MaintPage.Add('Uninstall {#AppName} (launches native uninstaller)');
    MaintPage.SelectedValueIndex := 0;
  end;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  // Skip newcomer pre-install notice when user is modifying an existing setup
  if gAlreadyInstalled and (PageID = wpInfoBefore) then
    Result := True;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Rc: Integer;
begin
  Result := True;
  if gAlreadyInstalled and (MaintPage <> nil) and (CurPageID = MaintPage.ID) then
  begin
    if (gUninstallExe <> '') and FileExists(gUninstallExe) and (MaintPage.SelectedValueIndex = 1) then
    begin
      Log('User chose Uninstall from Maintenance page; launching ' + gUninstallExe);
      Exec(gUninstallExe, '', '', SW_SHOW, ewNoWait, Rc);
      gSuppressExitPrompt := True;
      WizardForm.Close;
      Result := False;
    end
    else
    begin
      gIsModifyMode := True;
    end;
  end;
end;

procedure CancelButtonClick(CurPageID: Integer; var Cancel, Confirm: Boolean);
begin
  if gSuppressExitPrompt then
    Confirm := False;
end;

// -----------------------------------------------------------------------------
// Helper: Recursively copy directory (non-destructive snapshot backup)
// -----------------------------------------------------------------------------
procedure CopyDirRecursive(const SrcDir, DstDir: string);
var
  FindRec: TFindRec;
  SrcPath, DstPath: string;
begin
  if not DirExists(SrcDir) then
    Exit;
  ForceDirectories(DstDir);
  if FindFirst(AddBackslash(SrcDir) + '*', FindRec) then
  begin
    try
      repeat
        if (FindRec.Name <> '.') and (FindRec.Name <> '..') then
        begin
          SrcPath := AddBackslash(SrcDir) + FindRec.Name;
          DstPath := AddBackslash(DstDir) + FindRec.Name;
          if (FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then
            CopyDirRecursive(SrcPath, DstPath)
          else
            CopyFile(SrcPath, DstPath, False);
        end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

// -----------------------------------------------------------------------------
// Helper: Snapshot existing t1_state\, fdr_backup\, and WinBioDatabase .DAT
// -----------------------------------------------------------------------------
procedure BackupExistingBiometricState();
var
  BaseDir, BackupRoot, DatSrc: string;
  HasState: Boolean;
begin
  BaseDir := ExpandConstant('{commonappdata}\T1TouchIDBridge');
  DatSrc  := ExpandConstant('{sys}\WinBioDatabase\') + WINBIO_DAT_NAME;

  HasState := DirExists(BaseDir + '\t1_state') or
              DirExists(BaseDir + '\fdr_backup') or
              FileExists(DatSrc);
  if not HasState then
    Exit;

  BackupRoot := BaseDir + '\backups\pre_install_' + GetDateTimeString('yyyymmdd_hhnnss', #0, #0);
  Log('Snapshotting existing Touch ID state to: ' + BackupRoot);
  ForceDirectories(BackupRoot);

  if DirExists(BaseDir + '\t1_state') then
    CopyDirRecursive(BaseDir + '\t1_state', BackupRoot + '\t1_state');
  if DirExists(BaseDir + '\fdr_backup') then
    CopyDirRecursive(BaseDir + '\fdr_backup', BackupRoot + '\fdr_backup');
  if FileExists(DatSrc) then
    CopyFile(DatSrc, BackupRoot + '\' + WINBIO_DAT_NAME, False);
end;

// -----------------------------------------------------------------------------
// Helper: Temporarily lift DenyDeviceIDs=1 so pnputil is not blocked (0xE0000248)
// -----------------------------------------------------------------------------
procedure LiftDenyDevicePolicyForPnP();
var
  Val: Cardinal;
begin
  if RegQueryDWordValue(HKLM, POLICY_RESTRICT_KEY, 'DenyDeviceIDs', Val) then
  begin
    if Val <> 0 then
    begin
      Log('Temporarily setting DenyDeviceIDs = 0 during driver operation...');
      RegWriteDWordValue(HKLM, POLICY_RESTRICT_KEY, 'DenyDeviceIDs', 0);
    end;
  end;
end;

// -----------------------------------------------------------------------------
// STEP 1 (PRE-INSTALL): Stop guard, sibling python users, WbioSrvc & bridge
// -----------------------------------------------------------------------------
function PrepareToInstall(var NeedsRestart: Boolean): string;
begin
  Result := '';
  gInstallModifiedServices := True;
  gInstallSucceeded        := False;
  gNeedsConfig2Reboot      := False;

  gProtectWasRunning       := IsServiceRunning('AppleT1SystemProtection');
  gSleepRecoveryWasRunning := IsServiceRunning('T1SleepRecoverySvc');
  gWbioWasRunning          := IsServiceRunning('WbioSrvc');
  gBridgeWasRunning        := IsServiceRunning('T1TouchIDBridge');

  // 1. Stop AppleT1SystemProtection FIRST so its 60s loop cannot re-lock DenyDeviceIDs
  StopServiceAndWait('AppleT1SystemProtection', 15000);
  LiftDenyDevicePolicyForPnP();

  // 2. Stop T1SleepRecoverySvc (if present) so its shared python.exe releases DLL handles
  StopServiceAndWait('T1SleepRecoverySvc', 15000);

  // 3. Stop FrameServer briefly if installing, updating, or removing camera plugins
  if (WizardIsComponentSelected('camera') or
      FileExists(ExpandConstant('{app}\camera\t1_camera_mfsource.dll'))) and
     IsServiceRunning('FrameServer') then
    StopServiceAndWait('FrameServer', 10000);

  // 4. Temporarily disable & stop WbioSrvc to release WBDI DLL handles
  RunHidden('sc.exe', 'config WbioSrvc start= disabled');
  StopServiceAndWait('WbioSrvc', 15000);

  // 5. Stop T1TouchIDBridge to release WinUSB (MI_04/05/07) & python.exe handles
  StopServiceAndWait('T1TouchIDBridge', 15000);

  // 6. Preserve existing t1_state\, fdr_backup\, and .DAT across upgrades
  BackupExistingBiometricState();
end;

// -----------------------------------------------------------------------------
// STEP 3 (POST-CERT): Read-only EFI FDRData extraction + USB Config 2
// -----------------------------------------------------------------------------
procedure ExtractFdrDataFromEfiReadOnly();
var
  FdrDst, FdrSrc: string;
  Mounted: Boolean;
  Rc: Integer;
begin
  FdrDst := ExpandConstant('{app}\fdr_backup\FDRData');
  if FileExists(FdrDst) then
  begin
    Log('Existing fdr_backup\FDRData preserved; skipping EFI mount.');
    Exit;
  end;

  ForceDirectories(ExpandConstant('{app}\fdr_backup'));
  Mounted := False;
  try
    Rc := RunHidden('mountvol.exe', 'S: /S');
    if Rc = 0 then
    begin
      Mounted := True;
      FdrSrc := 'S:\EFI\APPLE\EMBEDDEDOS\FDRData';
      if FileExists(FdrSrc) then
      begin
        if CopyFile(FdrSrc, FdrDst, True) then
          Log('Copied FDRData read-only from Apple EFI partition.')
        else
          Log('WARNING: Failed to copy FDRData from ' + FdrSrc);
      end
      else
        Log('WARNING: FDRData not found at ' + FdrSrc);
    end
    else
      Log('WARNING: mountvol S: /S returned exit code ' + IntToStr(Rc));
  finally
    if Mounted then
    begin
      RunHidden('mountvol.exe', 'S: /D');
      Log('Unmounted EFI partition S: immediately.');
    end;
  end;
end;

procedure ConfigureUsbConfig2();
var
  SubKeys, Mi07Keys: TArrayOfString;
  I: Integer;
  DevParamsKey: string;
  CurVal: Cardinal;
begin
  if not RegGetSubkeyNames(HKLM, T1_USB_ENUM_KEY, SubKeys) then
  begin
    Log('WARNING: Enum key not found: ' + T1_USB_ENUM_KEY);
    gNeedsConfig2Reboot := True;
    Exit;
  end;

  for I := 0 to GetArrayLength(SubKeys) - 1 do
  begin
    DevParamsKey := T1_USB_ENUM_KEY + '\' + SubKeys[I] + '\Device Parameters';
    if (not RegQueryDWordValue(HKLM, DevParamsKey, 'OriginalConfigurationValue', CurVal)) or (CurVal <> 1) then
    begin
      gNeedsConfig2Reboot := True;
      Log('USB Config 2 was not previously active on ' + SubKeys[I] + '; Config 2 reboot required.');
    end;

    if RegWriteDWordValue(HKLM, DevParamsKey, 'OriginalConfigurationValue', 1) then
      Log('Set OriginalConfigurationValue = 1 on ' + DevParamsKey)
    else
      Log('WARNING: Could not write OriginalConfigurationValue on ' + DevParamsKey);
  end;

  // Also flag fresh Config 2 boot if MI_07 has never enumerated yet
  if (not RegGetSubkeyNames(HKLM, T1_MI07_ENUM_KEY, Mi07Keys)) or (GetArrayLength(Mi07Keys) = 0) then
  begin
    gNeedsConfig2Reboot := True;
    Log('MI_07 has not enumerated yet; deferring guard lock until post-reboot Config 2 PnP binding.');
  end;
end;

procedure PostCertSetup();
begin
  ExtractFdrDataFromEfiReadOnly();
  ConfigureUsbConfig2();
end;

// -----------------------------------------------------------------------------
// STEPS 4 & 6 (POST-INSTALL): Register/Start Services & Clean Unchecked Components
// -----------------------------------------------------------------------------
procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, CamDshow, CamMf: string;
begin
  if CurStep = ssPostInstall then
  begin
    AppDir := ExpandConstant('{app}');

    // Modify mode cleanup: remove Camera component if user unchecked it
    if gIsModifyMode and (not WizardIsComponentSelected('camera')) then
    begin
      CamDshow := AppDir + '\camera\t1_camera_dshow.dll';
      CamMf    := AppDir + '\camera\t1_camera_mfsource.dll';
      if FileExists(CamDshow) then
      begin
        Log('Modify mode: unregistering and removing FaceTime HD DirectShow filter...');
        RunHidden('regsvr32.exe', '/u /s "' + CamDshow + '"');
        DeleteFile(CamDshow);
      end;
      if FileExists(CamMf) then
      begin
        Log('Modify mode: unregistering and removing FaceTime HD Media Foundation source...');
        RunHidden('regsvr32.exe', '/u /s "' + CamMf + '"');
        DeleteFile(CamMf);
      end;
      UninstallOemDriverByName('t1_camera_winusb.inf');
    end;

    // Step 4a: Register/Update T1TouchIDBridge
    CreateOrUpdateService(
      'T1TouchIDBridge',
      'binPath= "' + AppDir + '\python\python.exe -u ' + AppDir + '\sim_python\t1_live_bridge.py --service --mode live-t1 --verbose --log-file ' + AppDir + '\t1_bridge_service.log" start= auto obj= LocalSystem DisplayName= "Apple T1 Touch ID Bridge Service"'
    );
    RunHidden('sc.exe', 'description T1TouchIDBridge "User-mode Apple T1 iBridge CDC-NCM, xART, and SEP bridge for Windows Hello Touch ID."');
    RunHidden('sc.exe', 'failure T1TouchIDBridge reset= 60 actions= restart/2000/restart/5000/restart/10000');

    // Step 4b: Wire WbioSrvc dependency on T1TouchIDBridge
    RunHidden('sc.exe', 'config WbioSrvc start= auto depend= RpcSs/T1TouchIDBridge');

    if not gNeedsConfig2Reboot then
    begin
      StartServiceAndWait('T1TouchIDBridge', 30000);
      StartServiceAndWait('WbioSrvc', 15000);

      // Step 4c: Resume T1SleepRecoverySvc if it was running before install
      if gSleepRecoveryWasRunning then
        StartServiceAndWait('T1SleepRecoverySvc', 15000);
    end
    else
    begin
      Log('Config 2 reboot pending; services registered as AUTO_START and will launch after restart.');
    end;

    // Step 6: Optional AppleT1SystemProtection — Register & Start STRICTLY LAST
    if WizardIsComponentSelected('protect') then
    begin
      CreateOrUpdateService(
        'AppleT1SystemProtection',
        'binPath= "' + AppDir + '\protect\t1_protect_svc.exe" start= auto obj= LocalSystem DisplayName= "Apple T1 System Protection"'
      );
      RunHidden('sc.exe', 'description AppleT1SystemProtection "Protects Apple T1 (VID_05AC&PID_8600) WinUSB/WBDI bindings against Windows Update overwrites."');
      RunHidden('sc.exe', 'failure AppleT1SystemProtection reset= 60 actions= restart/5000/restart/10000/restart/30000');

      if gNeedsConfig2Reboot then
      begin
        // On fresh Config 1 -> Config 2 installs, defer guard until post-reboot PnP binding
        Log('Fresh Config 2 install: setting AppleT1SystemProtection to delayed-auto (deferred until post-reboot).');
        RunHidden('sc.exe', 'config AppleT1SystemProtection start= delayed-auto');
      end
      else
      begin
        StartServiceAndWait('AppleT1SystemProtection', 15000);
      end;
    end
    else if gIsModifyMode then
    begin
      // Modify mode cleanup: remove Protection service if user unchecked it
      if ServiceExists('AppleT1SystemProtection') then
      begin
        Log('Modify mode: removing unchecked AppleT1SystemProtection service...');
        RunHidden('sc.exe', 'delete AppleT1SystemProtection');
      end;
      if FileExists(AppDir + '\protect\t1_protect_svc.exe') then
        DeleteFile(AppDir + '\protect\t1_protect_svc.exe');
    end;

    gInstallSucceeded := True;
  end;
end;

// Always show the "Yes, restart now / No, restart later" decision before Finish
function NeedRestart(): Boolean;
begin
  Result := True;
end;

// -----------------------------------------------------------------------------
// ROLLBACK SAFETY: Restore stopped services if user cancels or an error occurs
// -----------------------------------------------------------------------------
procedure DeinitializeSetup();
begin
  if gInstallModifiedServices and (not gInstallSucceeded) then
  begin
    Log('Install did not complete; restoring pre-install service states...');
    RunHidden('sc.exe', 'config WbioSrvc start= auto');
    if gBridgeWasRunning then
      StartServiceAndWait('T1TouchIDBridge', 20000);
    if gWbioWasRunning then
      StartServiceAndWait('WbioSrvc', 15000);
    if gSleepRecoveryWasRunning then
      StartServiceAndWait('T1SleepRecoverySvc', 15000);
    if gProtectWasRunning then
      StartServiceAndWait('AppleT1SystemProtection', 15000);
  end;
end;

// -----------------------------------------------------------------------------
// STEP 7 (CLEAN UNINSTALL): Guard first -> Services -> Camera COM -> OEM INFs -> State prompt
// -----------------------------------------------------------------------------
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  BaseDir, DatFile, CamDshow, CamMf, PromptMsg: string;
begin
  if CurUninstallStep = usUninstall then
  begin
    // 1. Stop & delete AppleT1SystemProtection FIRST and lift DenyDeviceIDs
    StopServiceAndWait('AppleT1SystemProtection', 15000);
    RunHidden('sc.exe', 'delete AppleT1SystemProtection');
    LiftDenyDevicePolicyForPnP();

    // 2. Stop sibling python/camera services so shared DLLs are unlocked
    StopServiceAndWait('T1SleepRecoverySvc', 15000);
    if IsServiceRunning('FrameServer') then
      StopServiceAndWait('FrameServer', 10000);

    // 3. Stop WbioSrvc and T1TouchIDBridge
    StopServiceAndWait('WbioSrvc', 15000);
    StopServiceAndWait('T1TouchIDBridge', 15000);

    // 4. Restore WbioSrvc default dependency and remove T1TouchIDBridge
    RunHidden('sc.exe', 'config WbioSrvc depend= RpcSs start= auto');
    RunHidden('sc.exe', 'delete T1TouchIDBridge');

    // 5. Unregister optional FaceTime HD Camera COM filters if installed
    CamDshow := ExpandConstant('{app}\camera\t1_camera_dshow.dll');
    CamMf    := ExpandConstant('{app}\camera\t1_camera_mfsource.dll');
    if FileExists(CamDshow) then
      RunHidden('regsvr32.exe', '/u /s "' + CamDshow + '"');
    if FileExists(CamMf) then
      RunHidden('regsvr32.exe', '/u /s "' + CamMf + '"');

    // 6. Remove only matching T1 OEM driver packages (never usbccgp.sys)
    UninstallMatchingOemDrivers();
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    BaseDir := ExpandConstant('{commonappdata}\T1TouchIDBridge');
    DatFile := ExpandConstant('{sys}\WinBioDatabase\') + WINBIO_DAT_NAME;

    if (not UninstallSilent) and
       (DirExists(BaseDir + '\t1_state') or DirExists(BaseDir + '\fdr_backup') or FileExists(DatFile)) then
    begin
      PromptMsg :=
        'Do you also want to delete your enrolled Touch ID biometric state?' + #13#10 + #13#10 +
        '  - ' + BaseDir + '\t1_state\' + #13#10 +
        '  - ' + BaseDir + '\fdr_backup\' + #13#10 +
        '  - ' + DatFile + #13#10 + #13#10 +
        'WARNING: record.xart is monotonic on the Apple T1 Secure Enclave. ' +
        'Select NO (recommended) to preserve your enrolled fingerprints for future reinstalls.';

      if MsgBox(PromptMsg, mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(BaseDir + '\t1_state', True, True, True);
        DelTree(BaseDir + '\fdr_backup', True, True, True);
        if FileExists(DatFile) then
          DeleteFile(DatFile);
      end;
    end;
  end;
end;
