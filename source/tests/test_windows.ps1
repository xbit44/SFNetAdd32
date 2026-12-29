# Run a local Win32 candidate with a private copy of the shipped profiles.
param([Parameter(Mandatory=$true)][string]$Candidate)
$ErrorActionPreference = 'Stop'
$Candidate = (Resolve-Path -LiteralPath $Candidate).Path
$profilePath = Join-Path $PSScriptRoot '../SFNetAdd32-profiles.ini'
$lab = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ('net-smoke-'+[guid]::NewGuid().ToString('N')))
$exe = Join-Path $lab.FullName 'SFNetAdd32.exe'
if (-not ('SFNetAddSmoke' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public class SFNetAddSmoke {
  delegate bool EnumProc(IntPtr h,IntPtr p);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc proc, IntPtr p);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
  [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h,StringBuilder s,int n);
  [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder s,int n);
  [DllImport("user32.dll")] static extern bool PostMessage(IntPtr h,uint m,IntPtr w,IntPtr l);
  public static string CheckAndClose(uint pid) {
    string title="";
    EnumWindows((h,p)=>{
      uint id;
      GetWindowThreadProcessId(h,out id);
      if(id!=pid) return true;
      var s=new StringBuilder(256);
      GetClassName(h,s,256);
      if(s.ToString()!="SFNetAdd32Main") return true;
      GetWindowText(h,s,256);
      title=s.ToString();
      PostMessage(h,16,IntPtr.Zero,IntPtr.Zero);
      return false;
    },IntPtr.Zero);
    return title;
  }
}
'@
}
$proc = $null
try {
  Copy-Item -LiteralPath $Candidate -Destination $exe
  Copy-Item -LiteralPath $profilePath -Destination $lab.FullName
  $proc=Start-Process -FilePath $exe -WorkingDirectory $lab.FullName -WindowStyle Hidden -PassThru
  if(!$proc.WaitForInputIdle(10000)){throw 'No GUI startup'}
  $title=[SFNetAddSmoke]::CheckAndClose($proc.Id)
  if(!$proc.WaitForExit(5000) -or $proc.ExitCode -ne 0 -or $title -notlike 'SFNetAdd32 v*'){throw "Startup failed $title"}
  $title
  $log=Get-Content -LiteralPath (Join-Path $lab.FullName 'SFNetAdd32.log') -Raw
  $log
  if($log -notmatch 'Loaded .NA profiles: 16\b'){throw 'Check profile count'}
} finally {
  if ($proc) {
    if (!$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
    $proc.Dispose()
  }
  # Only clean the known files created for this run.
  foreach ($name in 'SFNetAdd32.exe','SFNetAdd32-profiles.ini','SFNetAdd32.log','SFNetAdd32.cfg') {
    $file = Join-Path $lab.FullName $name
    if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file }
  }
  if (!(Get-ChildItem -LiteralPath $lab.FullName -Force)) {
    Remove-Item -LiteralPath $lab.FullName
  }
}
