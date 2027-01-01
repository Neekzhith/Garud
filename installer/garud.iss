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
LicenseFile=..\LICENSE
Compression=lzma2/max
SolidCompression=yes
#if VER >= EncodeVer(6,7,0)
WizardStyle=modern dynamic includetitlebar
#else
WizardStyle=modern
#endif
WizardSmallImageFile=..\assets\garud-logo.png
WizardImageAlphaFormat=defined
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
WelcomeLabel1=Welcome to Garud
WelcomeLabel2=Thanks for trying Garud v{#AppVersion}, an open-source, driver-free system monitor and per-app firewall built in Rust.%n%nThis quick setup installs the background monitor service and desktop app. No cloud account or telemetry is included.
FinishedHeadingLabel=Garud is ready
FinishedLabelNoIcons=Garud has been installed on your computer. The background service starts automatically with Windows.
FinishedLabel=Garud has been installed on your computer. Tip: on Windows 11, check the ^ overflow chevron near the clock to pin Garud's tray icon.

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked
Name: "autostart"; Description: "Open Garud UI when I sign in to Windows"; GroupDescription: "Startup:"

[Dirs]
; Daemon state lives under %ProgramData%\Garud in installed mode, writable only by SYSTEM and Administrators.
Name: "{commonappdata}\{#AppName}"; Permissions: system-full admins-full; Flags: uninsneveruninstall

[Files]
Source: "..\target\release\garud-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\garud-daemon.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\garud.exe"; DestDir: "{app}"; Flags: ignoreversion
; Copied before [Run] so GarudService starts in installed mode (%ProgramData%\Garud) on first install.
Source: "installed.marker"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\BETA.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\garud-ui.exe"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\garud-ui.exe"; Tasks: desktopicon

[Registry]
; Optional per-user login autostart for the UI (the background service starts at boot independently).
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#AppName}"; ValueData: """{app}\garud-ui.exe"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
; Tighten %ProgramData%\Garud ACL strictly (strip inherited Users permissions).
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\{#AppName}"" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F"; Flags: runhidden waituntilterminated
; Register GarudService on fresh installs, or update binPath safely on upgrades.
Filename: "{app}\garud-daemon.exe"; Parameters: "--install-service"; Flags: runhidden waituntilterminated; Check: not ServiceExists
Filename: "{app}\garud-daemon.exe"; Parameters: "--start-service"; Flags: runhidden waituntilterminated
; Offer to launch Garud UI after installation finishes.
Filename: "{app}\garud-ui.exe"; Description: "Open Garud now"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
; Must run BEFORE any data cleanup so Garud-owned IFEO launch blocks revert cleanly.
Filename: "{app}\garud-daemon.exe"; Parameters: "--uninstall-service"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallGarudService"

[Code]
var
  UpdatesPage: TInputOptionWizardPage;

procedure InitializeWizard();
begin
  // Dedicated, plain-English update preference page (opt-in vs fully offline).
  UpdatesPage := CreateInputOptionPage(
    wpSelectTasks,
    'Update Preferences',
    'Choose whether Garud should check GitHub for new releases',
    'Garud never sends telemetry or system data off your PC. You can change this choice anytime in Customize.',
    True,
    False
  );
  UpdatesPage.Add('Notify me when updates are available (checks GitHub Releases only)');
  UpdatesPage.Add('Keep Garud completely offline (never contact GitHub automatically)');
  UpdatesPage.SelectedValueIndex := 1;
end;

function ServiceExists(): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\sc.exe'), 'query {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

procedure StopRunningProcesses();
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM garud-ui.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1000);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopRunningProcesses();
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
  Params, MarkerPath, UpdateFlag: String;
begin
  if CurStep = ssPostInstall then
  begin
    // Persist chosen update preference into installed.marker before user launches UI.
    MarkerPath := ExpandConstant('{app}\installed.marker');
    if UpdatesPage.SelectedValueIndex = 0 then
      UpdateFlag := '1'
    else
      UpdateFlag := '0';
    SaveStringToFile(MarkerPath, 'installed=1' + #10 + 'updates=' + UpdateFlag + #10, False);

    // Ensure existing service points to the newly chosen install folder on upgrades.
    if ServiceExists() then
    begin
      Params := 'config {#ServiceName} binPath= "\"' + ExpandConstant('{app}\garud-daemon.exe') + '\"" start= auto';
      Exec(ExpandConstant('{sys}\sc.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    end;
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
