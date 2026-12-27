; Built by build.ps1 -Installer, which passes AppVersion.
[Setup]
AppId={{6F0C1B0E-5B39-4C55-9D0B-0E2A6C7B41D3}
AppName=ISTJM
AppVersion={#AppVersion}
DefaultDirName={autopf}\ISTJM
DisableProgramGroupPage=yes
DisableDirPage=yes
; Installs for the current user only, so no administrator password is needed.
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
AppMutex=ISTJM.Running
SetupIconFile=..\src\istjm.ico
UninstallDisplayIcon={app}\istjm.exe
OutputDir=..\build
OutputBaseFilename=ISTJM-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Tasks]
Name: desktopicon; Description: "Put an icon on the desktop"

[Files]
Source: "..\build\istjm.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\ISTJM"; Filename: "{app}\istjm.exe"
Name: "{autodesktop}\ISTJM"; Filename: "{app}\istjm.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\istjm.exe"; Description: "Open ISTJM"; Flags: nowait postinstall skipifsilent

[Registry]
Root: HKCU; Subkey: "Software\ISTJM"; Flags: dontcreatekey uninsdeletekey
