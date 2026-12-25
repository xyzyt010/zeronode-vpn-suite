; Inno Setup script — ZeroNode VPN Client installer (CI, x64 + arm64)
; Usage:
;   ISCC.exe /DMyAppVersion=0.5.0 /DArch=x64   /DStageDir=..\dist\win-installer-x64   tools\installer-client-ci.iss
;   ISCC.exe /DMyAppVersion=0.5.0 /DArch=arm64 /DStageDir=..\dist\win-installer-arm64 tools\installer-client-ci.iss
#ifndef MyAppVersion
  #define MyAppVersion "0.2.0"
#endif
#ifndef Arch
  #define Arch "x64"
#endif
#ifndef StageDir
  #define StageDir "..\dist\win-installer-x64"
#endif
#if Arch == "arm64"
  #define InnoArch "arm64"
#else
  #define InnoArch "x64compatible"
#endif

#define MyAppName "ZeroNode VPN"
#define MyAppPublisher "ZeroNode"
#define MyAppExeName "vpn-client.exe"

[Setup]
AppId={{3B9E7C2A-1F4D-4A6E-9C55-7E1A2B8D0F31}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
OutputDir=..\dist\installers
OutputBaseFilename=ZeroNode-VPN-Client-Setup-{#Arch}
SetupIconFile={#StageDir}\icon.ico
Compression=lzma
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed={#InnoArch}
ArchitecturesInstallIn64BitMode={#InnoArch}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=ZeroNode VPN Client Setup ({#Arch})
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoVersion={#MyAppVersion}
UninstallDisplayIcon={app}\icon.ico

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#StageDir}\bin\vpn-client.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "{#StageDir}\bin\wintun.dll"; DestDir: "{app}\bin"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\bin\wireguard.exe"; DestDir: "{app}\bin"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\bin\wg.exe"; DestDir: "{app}\bin"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\bin\assets\tor\*"; DestDir: "{app}\bin\assets\tor"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "{#StageDir}\icon.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\ZeroNode VPN Client"; Filename: "{app}\bin\{#MyAppExeName}"; IconFilename: "{app}\icon.ico"
Name: "{group}\Uninstall ZeroNode VPN"; Filename: "{uninstallexe}"
Name: "{autodesktop}\ZeroNode VPN Client"; Filename: "{app}\bin\{#MyAppExeName}"; Tasks: desktopicon; IconFilename: "{app}\icon.ico"

[Registry]
; Always run as admin: tunnels (Wintun/routes) fail without it.
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"; ValueType: string; ValueName: "{app}\bin\{#MyAppExeName}"; ValueData: "RUNASADMIN"; Flags: uninsdeletevalue

[Run]
Filename: "{app}\bin\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent shellexec
