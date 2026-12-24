; Windows installer for the AudiDashboard desktop app (Inno Setup 6).
; Built by .github/workflows/release.yml:  ISCC /DAppVersion=<tag> packaging\audidash-desktop.iss
; Per-user install (no administrator rights), Start menu shortcut, uninstaller. The binaries are
; not code-signed: Windows SmartScreen warns ("Mais informações" > "Executar assim mesmo").

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{6F3B2A61-6C1D-4B8E-9E0A-5D1A7C3E0B21}
AppName=SOC AudiDashboard
AppVersion={#AppVersion}
AppPublisher=SOC AudiDashboard (open source, Apache-2.0)
DefaultDirName={localappdata}\Programs\AudiDashboard
DefaultGroupName=SOC AudiDashboard
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=lowest
OutputDir=..\out
OutputBaseFilename=audidash-desktop-{#AppVersion}-windows-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayName=SOC AudiDashboard

[Languages]
Name: "brazilianportuguese"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "..\dist\audidash-desktop\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\SOC AudiDashboard"; Filename: "{app}\audidash-desktop.exe"
Name: "{autodesktop}\SOC AudiDashboard"; Filename: "{app}\audidash-desktop.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

; Only folders this installer creates, never {app} itself: it may hold someone's files.
[InstallDelete]
Type: filesandordirs; Name: "{app}\_internal"
Type: filesandordirs; Name: "{app}\runtime"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\_internal"
Type: filesandordirs; Name: "{app}\runtime"

[Run]
Filename: "{app}\audidash-desktop.exe"; Description: "{cm:LaunchProgram,SOC AudiDashboard}"; Flags: nowait postinstall skipifsilent
