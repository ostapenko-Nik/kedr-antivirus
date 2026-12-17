# Run with PowerShell 7 from a checkout on Windows x64.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-Location (Join-Path $PSScriptRoot '..')
$version = ([xml](Get-Content Directory.Build.props -Raw)).Project.PropertyGroup.Version
$dest = (New-Item -Type Directory -Force -Path artifacts).FullName
$publish = Join-Path $dest "win-x64-$version"
$name = "Kedr-$version-win-x64"
dotnet tool restore
node tests/browser.test.mjs
dotnet build Kedr.sln -c Release
dotnet run --project tests/Kedr.Tests -c Release --no-build
dotnet list Kedr.sln package --vulnerable --include-transitive
dotnet publish src/Kedr -c Release -r win-x64 --self-contained true -o $publish `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true
if (!(Test-Path "$publish/Kedr.exe")) { throw 'Missing executable' }
dotnet tool run wix build installer/Kedr.wxs -arch x64 -d "Version=$version" -d "Source=$publish" -o "$dest/$name.msi"
Copy-Item "$publish/Kedr.exe" "$dest/$name.exe" -Force
$zip = "$dest/Kedr-Browser-$version.zip"
Compress-Archive -Path 'browser/*.html','browser/*.json','browser/*.mjs','browser/*.js' -DestinationPath $zip -Force
$checksums = Get-FileHash -Algorithm SHA256 -LiteralPath "$dest/$name.msi","$dest/$name.exe",$zip |
    ForEach-Object { '{0}  {1}' -f $_.Hash.ToLowerInvariant(), (Split-Path $_.Path -Leaf) }
$checksums | Set-Content "$dest/SHA256SUMS.txt" -Encoding ascii
$checksums
