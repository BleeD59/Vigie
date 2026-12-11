; Installeur Windows de Vigie (Inno Setup 6).
;
;   ISCC.exe /DAppVersion=0.1.0-beta.1 /DNumVersion=0.1.0 scripts\windows\vigie.iss
;   (depuis apps\desktop) → dist\Vigie-Setup-0.1.0-beta.1.exe
;
; Installation pour l'utilisateur courant, sans droits administrateur
; (%LOCALAPPDATA%\Programs\Vigie) : une mise à jour se réinstalle par-dessus
; sans mot de passe administrateur. Contenu :
;   - vigie-desktop.exe : l'application de bureau ;
;   - bin\vigie.exe     : la ligne de commande (ajout facultatif au PATH de
;                         l'utilisateur) ;
;   - LICENSE, NOTICE, keys\vigie.pub.
; Les données (bases, réglages) restent dans %APPDATA%\Vigie\Vigie, conservées
; à la désinstallation.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef NumVersion
  #define NumVersion "0.0.0"
#endif
#ifndef SourceExe
  ; Binaires du workspace Cargo : target\ à la racine du dépôt.
  #define SourceExe "..\..\..\..\target\release\vigie-desktop.exe"
#endif
#ifndef CliExe
  #define CliExe "..\..\..\..\target\release\vigie.exe"
#endif
#define RepoRoot "..\..\..\.."

[Setup]
; Identifiant fixe : ne jamais le changer, il relie les versions entre elles.
AppId={{7B3C2E8A-5D41-4F6B-9A2E-8C1D4E7F9B30}
AppName=Vigie
AppVersion={#AppVersion}
AppVerName=Vigie {#AppVersion}
VersionInfoVersion={#NumVersion}.0
VersionInfoProductVersion={#NumVersion}.0
VersionInfoProductTextVersion={#AppVersion}
AppPublisher=Vigie (BleeD59)
AppPublisherURL=https://github.com/BleeD59/Vigie
AppSupportURL=https://github.com/BleeD59/Vigie/issues
AppUpdatesURL=https://github.com/BleeD59/Vigie/releases
AppCopyright=Vigie, fork de Herald (async-herald) — AGPL-3.0-only
DefaultDirName={autopf}\Vigie
DefaultGroupName=Vigie
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\..\dist
OutputBaseFilename=Vigie-Setup-{#AppVersion}
SetupIconFile=..\..\assets\windows\vigie.ico
UninstallDisplayIcon={app}\vigie-desktop.exe
UninstallDisplayName=Vigie
LicenseFile={#RepoRoot}\LICENSE
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; Le PATH de l'utilisateur est modifié : prévenir les autres programmes.
ChangesEnvironment=yes
; Ferme l'app si elle tourne pendant une mise à jour.
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
french.AddToPath=Ajouter la commande « vigie » au PATH de l'utilisateur
english.AddToPath=Add the "vigie" command to the user PATH

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "{cm:AddToPath}"; Flags: unchecked

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "vigie-desktop.exe"; Flags: ignoreversion
Source: "{#CliExe}"; DestDir: "{app}\bin"; DestName: "vigie.exe"; Flags: ignoreversion
Source: "{#RepoRoot}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepoRoot}\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepoRoot}\keys\vigie.pub"; DestDir: "{app}\keys"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Vigie"; Filename: "{app}\vigie-desktop.exe"
Name: "{autodesktop}\Vigie"; Filename: "{app}\vigie-desktop.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; \
  ValueData: "{olddata};{app}\bin"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}\bin'))

[Run]
Filename: "{app}\vigie-desktop.exe"; Description: "{cm:LaunchProgram,Vigie}"; Flags: nowait postinstall skipifsilent

[Code]
{ Vrai si le dossier n'est pas déjà dans le PATH de l'utilisateur. }
function NeedsAddPath(Dir: string): Boolean;
var
  Paths: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Paths) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Paths) + ';') = 0;
end;

{ Désinstallation : retire le dossier bin du PATH de l'utilisateur. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Paths, Dir: string;
  P: Integer;
begin
  if CurUninstallStep <> usPostUninstall then
    exit;
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Paths) then
    exit;
  Dir := ';' + ExpandConstant('{app}\bin');
  P := Pos(Uppercase(Dir), Uppercase(Paths));
  if P > 0 then
  begin
    Delete(Paths, P, Length(Dir));
    RegWriteExpandStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Paths);
  end;
end;
