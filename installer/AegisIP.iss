#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

#ifndef AppArch
  #error AppArch must be set to x64 or x86
#endif

#ifndef BuildRoot
  #define BuildRoot "..\build"
#endif

#define PayloadRoot BuildRoot + "\\" + "win-" + AppArch
#if AppArch == "x64"
  #define AllowedArchitectures "x64compatible"
#else
  #define AllowedArchitectures "x86"
#endif

[Setup]
AppId={{B62D89C6-A1F2-48E8-9BD4-4F2026BB9DA1}
AppName=AegisIP Sentinel
AppVersion={#AppVersion}
AppPublisher=AegisIP Sentinel
DefaultDirName={autopf}\AegisIP Sentinel
DefaultGroupName=AegisIP Sentinel
UninstallDisplayIcon={app}\App\AegisIP.App.exe
OutputDir=..\dist
OutputBaseFilename=AegisIP-Sentinel-win-{#AppArch}-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
CloseApplications=yes
RestartApplications=no
ArchitecturesAllowed={#AllowedArchitectures}
#if AppArch == "x64"
ArchitecturesInstallIn64BitMode=x64compatible
#endif
Uninstallable=yes
VersionInfoVersion={#AppVersion}
VersionInfoDescription=AegisIP Sentinel Windows installer

[Files]
Source: "{#PayloadRoot}\app\*"; DestDir: "{app}\App"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#PayloadRoot}\service\*"; DestDir: "{app}\Service"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "ManageService.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "ManageService.ps1"; Flags: dontcopy

[Icons]
Name: "{autoprograms}\AegisIP Sentinel"; Filename: "{app}\App\AegisIP.App.exe"
Name: "{autodesktop}\AegisIP Sentinel"; Filename: "{app}\App\AegisIP.App.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""{app}\scripts\ManageService.ps1"" -Action Install -ServiceExe ""{app}\Service\AegisIP.Service.exe"""; Flags: runhidden waituntilterminated; StatusMsg: "Installing and starting the AegisIP service..."

[Code]
function InitializeSetup(): Boolean;
var
  WinVer: TWindowsVersion;
begin
  GetWindowsVersionEx(WinVer);
  Result := (WinVer.NTPlatform) and
    (WinVer.Major = 10) and
    (WinVer.Minor = 0) and
    ((WinVer.Build >= 19044) and (WinVer.Build < 22000) or
     (WinVer.Build >= 22621));
  if not Result then
    MsgBox('AegisIP Sentinel requires Windows 10 build 19044-21999 or Windows 11 build 22621 or later.',
      mbError, MB_OK);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  ScriptPath: String;
  PowerShellPath: String;
begin
  Result := '';
  ExtractTemporaryFile('ManageService.ps1');
  ScriptPath := ExpandConstant('{tmp}\ManageService.ps1');
  PowerShellPath := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  if not Exec(PowerShellPath,
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath + '" -Action Stop',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    ResultCode := -1;
  if ResultCode <> 0 then
    Result := 'The existing AegisIP service could not be stopped. Setup has been cancelled.';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
  PowerShellPath: String;
  ScriptPath: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    PowerShellPath := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
    ScriptPath := ExpandConstant('{app}\scripts\ManageService.ps1');
    if not Exec(PowerShellPath,
      '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath + '" -Action Remove',
      '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
      ResultCode := -1;
    if ResultCode <> 0 then
      RaiseException('The AegisIP service could not be removed. The uninstaller stopped to avoid leaving a broken service.');
  end;
end;