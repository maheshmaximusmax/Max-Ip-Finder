; Max Ip Finder — Professional Inno Setup 6 Installer Script
; Compile with: ISCC.exe installer\MaxIpFinder.iss
; Optional Authenticode signing: pass /DSignConfigured /Smaxsign="signtool.exe ..." from build_all.ps1 / CI

#define AppName "Max Ip Finder"
#define AppVersion "1.2.0"
#define AppPublisher "Max Engineering Tools"
#define AppURL "https://github.com/maheshmaximusmax/Max-Ip-Finder"
#define AppSupportURL "https://github.com/maheshmaximusmax/Max-Ip-Finder/issues"
#define AppExeName "Max Ip Finder.exe"
#define SourceDir "..\dist\Max Ip Finder"

[Setup]
; Stable GUID so future versions upgrade cleanly in place without duplicate Add/Remove Programs entries
AppId={{8E5F32A4-9C4D-4F1E-B72A-2C6D8A4E1100}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppSupportURL}
AppUpdatesURL={#AppURL}/releases/latest
AppCopyright=Copyright (c) 2026 {#AppPublisher}
AppComments=Fast, offline IP & MAC finder for industrial PLCs, drives, HMIs, routers, and LAN devices.

; Default to per-user (no Admin prompt needed), with dialog option to install for all users
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
AllowNoIcons=yes
DisableProgramGroupPage=auto

; Modern Windows 10/11 wizard look & HiDPI scaling
WizardStyle=modern
WizardSizePercent=110
WizardImageFile=wizard_large.bmp
WizardSmallImageFile=wizard_small.bmp
SetupIconFile=..\assets\max_ip_finder.ico
UninstallDisplayIcon={app}\{#AppExeName}
UninstallDisplayName={#AppName}
UninstallFilesDir={app}\uninstall

LicenseFile=..\LICENSE
OutputDir=..\release
OutputBaseFilename=Max Ip Finder Setup

; Architecture & OS floor
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0

; Ultra-compact solid LZMA2 compression
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes

; Safe upgrade-in-place & running-app detection (matches app.py mutex)
AppMutex=Local\MaxIpFinder_SingleInstance_v1
CloseApplications=yes
CloseApplicationsFilter=Max Ip Finder.exe
RestartApplications=no

; File Version metadata on Setup.exe itself
VersionInfoVersion={#AppVersion}.0
VersionInfoCompany={#AppPublisher}
VersionInfoDescription={#AppName} Installer
VersionInfoProductName={#AppName}
VersionInfoProductVersion={#AppVersion}.0
VersionInfoCopyright=Copyright (c) 2026 {#AppPublisher}
UsePreviousAppDir=yes
UsePreviousGroup=yes
UsePreviousTasks=yes

#ifdef SignConfigured
SignTool=maxsign
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Comment: "Fast offline IP & MAC finder for PLCs, drives, HMIs & LAN devices"
Name: "{group}\{cm:UninstallProgram,{#AppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon; Comment: "Fast offline IP & MAC finder"

[Run]
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(AppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\uninstall"

[Code]
procedure InitializeWizard();
begin
  WizardForm.WelcomeLabel2.Caption :=
    'This wizard will install {#AppName} {#AppVersion} on your computer.' + #13#10 + #13#10 +
    'Features: unified IP & MAC discovery, NetBIOS/mDNS/UPnP device names, HTTP/SSH banners, ' +
    'Gateway/DNS badges, OS stack hints, and 36-port verification — zero Python required.' + #13#10 + #13#10 +
    'Optional Npcap (from npcap.com) unlocks cross-subnet scanning and PROFINET DCP.';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    if not UninstallSilent then
    begin
      DataDir := ExpandConstant('{localappdata}\{#AppName}');
      if DirExists(DataDir) then
      begin
        if MsgBox(
          'Do you also want to remove your saved device notes and custom OUI list in:' + #13#10 +
          DataDir + '?',
          mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        begin
          DelTree(DataDir, True, True, True);
        end;
      end;
    end;
  end;
end;
