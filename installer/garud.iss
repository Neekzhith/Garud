; Garud Windows Installer (Inno Setup 6)
; Compiles to: dist\Garud-Setup-v<AppVersion>-win64.exe
;
; Packages ONLY release binaries and public docs (zero deploy.ps1, .pdb, logs, or data\).

#define AppName "Garud"
#ifndef AppVersion
#define AppVersion "0.1.0-beta.1"
#endif
#define AppPublisher "Garud"
#define AppURL "https://github.com/Neekzhith/Garud"
#define ServiceName "GarudService"

[Setup]
AppId={{7E8B3D2C-9C64-4F51-A4B2-6F1C9E3A5D80}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} v{#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}/issues
AppUpdatesURL={#AppURL}/releases
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableDirPage=no
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=Garud-Setup-v{#AppVersion}-win64
SetupIconFile=..\assets\garud.ico
UninstallDisplayIcon={app}\garud-ui.exe
InfoBeforeFile=license-summary.txt
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
WizardResizable=no
WizardImageFile=wizard-banner.bmp,wizard-banner-200.bmp
WizardSmallImageFile=wizard-small.bmp,wizard-small-200.bmp
CloseApplications=yes
RestartApplications=no
VersionInfoVersion=0.1.0.0
VersionInfoProductVersion=0.1.0.0
VersionInfoTextVersion={#AppVersion}
VersionInfoProductTextVersion={#AppVersion}
VersionInfoCompany={#AppPublisher}
VersionInfoProductName={#AppName}
VersionInfoDescription={#AppName} Installer (v{#AppVersion})

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
SetupWindowTitle=Install {#AppName} v{#AppVersion}
WelcomeLabel1=Install {#AppName}
WelcomeLabel2=Driver-free system monitor, forensic process inspector, and per-app firewall for Windows 10/11.%n%nThis installs the background service and desktop app. No account or telemetry is included.
WizardInfoBefore=License & Privacy Notice
InfoBeforeLabel=Please review this short summary before continuing.
InfoBeforeClickLabel=No acceptance is required to install or run Garud (GPLv3 Section 9).
WizardSelectTasks=Choose Options
SelectTasksDesc=Select startup, shortcut, and update preferences.
SelectTasksLabel2=You can change any of these later in Windows Settings or Garud Customize.
FinishedHeadingLabel={#AppName} is ready
FinishedLabelNoIcons=The background service is running and starts automatically with Windows.
FinishedLabel=The background service is running. On Windows 11, check the ^ chevron near the clock to pin Garud's tray icon.

[Tasks]
Name: "autostart"; Description: "Start Garud UI at sign-in"; GroupDescription: "Startup:"
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked
Name: "checkupdates"; Description: "Notify me when updates are available (checks GitHub Releases only)"; GroupDescription: "Updates (optional):"; Flags: unchecked

[Dirs]
; Daemon state lives under %ProgramData%\Garud in installed mode, writable only by SYSTEM and Administrators.
Name: "{commonappdata}\{#AppName}"; Permissions: system-full admins-full; Flags: uninsneveruninstall

[Files]
Source: "..\target\release\garud-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\garud-daemon.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\garud.exe"; DestDir: "{app}"; Flags: ignoreversion
; Copied before ssPostInstall starts GarudService so installed mode (%ProgramData%\Garud) is active immediately.
Source: "installed.marker"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\BETA.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\garud-ui.exe"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\garud-ui.exe"; Tasks: desktopicon

[Registry]
; Per-user login autostart for the UI (checked by default; user can uncheck or toggle in Windows Settings -> Apps -> Startup).
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#AppName}"; ValueData: """{app}\garud-ui.exe"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
; Launch Garud UI normally (non-elevated GUI, no console window) after ssPostInstall starts the new GarudService binary.
Filename: "{app}\garud-ui.exe"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
; Must run BEFORE any data cleanup so Garud-owned IFEO launch blocks revert cleanly.
Filename: "{app}\garud-daemon.exe"; Parameters: "--uninstall-service"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallGarudService"

[Code]
function ServiceExists(): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\sc.exe'), 'query {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

function IsDaemonRunning(): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\cmd.exe'), '/c tasklist /NH /FI "IMAGENAME eq garud-daemon.exe" | find /I "garud-daemon.exe" >nul', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

procedure StopRunningProcesses();
var
  ResultCode, Attempt: Integer;
begin
  // Stop UI first so no pipe client keeps handles open.
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM garud-ui.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  // Stop existing GarudService (even if installed from an older portable location) and wait until process exits.
  if ServiceExists() then
    Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  for Attempt := 1 to 30 do
  begin
    if not IsDaemonRunning() then
      Break;
    Sleep(500);
  end;

  // Force-terminate any stubborn older daemon instance so the new binary always starts cleanly.
  if IsDaemonRunning() then
  begin
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM garud-daemon.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    for Attempt := 1 to 10 do
    begin
      if not IsDaemonRunning() then
        Break;
      Sleep(300);
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopRunningProcesses();
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
  Params, MarkerPath, UpdateFlag, DaemonExe, ProgDataDir: String;
begin
  if CurStep = ssPostInstall then
  begin
    DaemonExe := ExpandConstant('{app}\garud-daemon.exe');
    ProgDataDir := ExpandConstant('{commonappdata}\{#AppName}');

    // 1. Persist chosen update preference into installed.marker before starting service or UI.
    MarkerPath := ExpandConstant('{app}\installed.marker');
    if WizardIsTaskSelected('checkupdates') then
      UpdateFlag := '1'
    else
      UpdateFlag := '0';
    SaveStringToFile(MarkerPath, 'installed=1' + #10 + 'updates=' + UpdateFlag + #10, False);

    // 2. Tighten %ProgramData%\Garud ACL strictly (strip inherited Users permissions).
    Exec(ExpandConstant('{sys}\icacls.exe'),
         '"' + ProgDataDir + '" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F',
         '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

    // 3. Ensure GarudService exists and ALWAYS points at the newly installed binary BEFORE starting it.
    if ServiceExists() then
    begin
      Params := 'config {#ServiceName} binPath= "\"' + DaemonExe + '\"" start= auto';
      Exec(ExpandConstant('{sys}\sc.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    end
    else
    begin
      Exec(DaemonExe, '--install-service', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    end;

    // 4. Start the new GarudService binary (preserves %ProgramData%\Garud, %LOCALAPPDATA%\Garud, and IFEO blocks).
    Exec(DaemonExe, '--start-service', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;

function InitializeUninstall(): Boolean;
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM garud-ui.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ProgDataDir, LocalDataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    ProgDataDir := ExpandConstant('{commonappdata}\{#AppName}');
    LocalDataDir := ExpandConstant('{localappdata}\{#AppName}');
    if DirExists(ProgDataDir) or DirExists(LocalDataDir) then
    begin
      if MsgBox('Remove saved Garud history, firewall rules, and UI settings?' + #13#10 +
                '(' + ProgDataDir + ' and ' + LocalDataDir + ')',
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        if DirExists(ProgDataDir) then
          DelTree(ProgDataDir, True, True, True);
        if DirExists(LocalDataDir) then
          DelTree(LocalDataDir, True, True, True);
      end;
    end;
  end;
end;
