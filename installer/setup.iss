[Setup]
AppId={{8F3C2A71-5B9E-4D0A-9C1E-7A2B6D4E9F10}
AppName=SafeGuardPC
AppVersion=2.0.0
DefaultDirName={autopf}\SafeGuardPC
DisableDirPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\Output
OutputBaseFilename=SafeGuardPC_Setup
SetupIconFile=..\assets\shield.ico
UninstallDisplayIcon={app}\SafeGuardPC.exe

[Files]
Source: "..\dist\SafeGuardPC.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "install_task.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\install_task.ps1"" -ExePath ""{app}\SafeGuardPC.exe"""; Flags: runhidden waituntilterminated
Filename: "schtasks.exe"; Parameters: "/Run /TN SafeGuardPC"; Description: "Start SafeGuardPC"; Flags: postinstall runhidden

[UninstallDelete]
Type: files; Name: "{app}\config.json"
Type: filesandordirs; Name: "{app}\logs"

[Code]
procedure KillApp();
var Code: Integer;
begin
  Exec('taskkill.exe', '/F /IM SafeGuardPC.exe', '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  KillApp();
  Result := '';
end;

function InitializeUninstall(): Boolean;
var Code: Integer;
begin
  Result := Exec(ExpandConstant('{app}\SafeGuardPC.exe'), '--verify', '',
                 SW_SHOW, ewWaitUntilTerminated, Code) and (Code = 0);
  if Result then
  begin
    Exec('schtasks.exe', '/Delete /TN SafeGuardPC /F', '', SW_HIDE, ewWaitUntilTerminated, Code);
    KillApp();
    Exec(ExpandConstant('{app}\SafeGuardPC.exe'), '--cleanup', '',
         SW_HIDE, ewWaitUntilTerminated, Code);
  end;
end;