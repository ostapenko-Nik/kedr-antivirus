# Test only an unused installation path. Do not upgrade or remove any existing installation.
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$version = ([xml](Get-Content Directory.Build.props -Raw)).Project.PropertyGroup.Version
$msi = (Resolve-Path "artifacts/Kedr-$version-win-x64.msi").Path
$exe = Join-Path $env:LOCALAPPDATA 'Programs/Kedr Antivirus/Kedr.exe'
$menu = Join-Path ([Environment]::GetFolderPath('Programs')) 'Kedr Antivirus'
if ((Test-Path (Split-Path $exe)) -or (Test-Path $menu) -or (Test-Path HKCU:\Software\Kedr\Antivirus) -or (Get-Process Kedr -ErrorAction SilentlyContinue)) {
    throw 'Kedr is already installed or running. Use an empty test environment.'
}
function Invoke-KedrPackageTest([string]$operation) {
    $log = Join-Path (Split-Path $msi) "msi-$operation.log"
    $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -WindowStyle Hidden -Wait -PassThru -ArgumentList @(
        "/$operation", ('"{0}"' -f $msi), '/qn', '/norestart', '/l*v', ('"{0}"' -f $log)
    )
    if ($p.ExitCode -ne 0) { throw "MSI error $($p.ExitCode). Check $log" }
}
Invoke-KedrPackageTest 'i'
try {
    $expected = Get-FileHash "artifacts/Kedr-$version-win-x64.exe"
    if ((Get-FileHash -LiteralPath $exe).Hash -ne $expected.Hash) { throw 'Installed EXE hash mismatch' }
    if ((Get-ChildItem -LiteralPath $menu -Filter '*.lnk').Count -ne 2) { throw 'Shortcuts missing' }
    $app = Start-Process -FilePath $exe -ArgumentList '--self-test' -PassThru -WindowStyle Hidden
    if (!$app.WaitForExit(60000) -or $app.ExitCode -ne 0) { throw 'Application self-test failed' }
    Write-Output 'PASS installation, executable hash, Start shortcuts and desktop self-test'
}
finally { Invoke-KedrPackageTest 'x' }
if ((Test-Path $exe) -or (Test-Path $menu) -or (Test-Path HKCU:\Software\Kedr\Antivirus)) { throw 'Uninstall incomplete' }
Write-Output 'PASS removal of application, menu and registry entry'
