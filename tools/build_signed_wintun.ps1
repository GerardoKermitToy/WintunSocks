[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SourceDirectory,
    [Parameter(Mandatory=$true)][string]$CertificateFile,
    [Parameter(Mandatory=$true)][string]$AdditionalCertificateFile,
    [Parameter(Mandatory=$true)][Security.SecureString]$CertificatePassword,
    [Parameter(Mandatory=$true)][string]$CertificateSubject,
    [Parameter(Mandatory=$true)][string]$CatalogTool,
    [string]$TimestampServer = 'http://timestamp.digicert.com',
    [switch]$Deploy
)
# Explicit signing workflow. No installation, driver loading, certificate-store
# changes, test-signing-policy changes or adapter/route mutations.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$source = (Resolve-Path -LiteralPath $SourceDirectory).Path
$certificate = (Resolve-Path -LiteralPath $CertificateFile).Path
$additional = (Resolve-Path -LiteralPath $AdditionalCertificateFile).Path
$catalogToolPath = (Resolve-Path -LiteralPath $CatalogTool).Path
$root = Split-Path $PSScriptRoot -Parent
$buildPatch = Join-Path $root 'patches\wintun-build-0.14.2.patch'
& git -C $source apply --reverse --check $buildPatch 2>$null
if ($LASTEXITCODE -ne 0) {
    & git -C $source apply --check $buildPatch
    if ($LASTEXITCODE -ne 0) { throw 'Wintun build-settings patch does not match this source tree' }
    & git -C $source apply $buildPatch
    if ($LASTEXITCODE -ne 0) { throw 'Cannot apply Wintun 0.14.2 build settings' }
}
$output = Join-Path $root 'build\wintun-owned'
$package = Join-Path $source 'Release\amd64\driver'
$backup = Join-Path $output ('previous-source-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $backup | Out-Null
foreach ($name in 'driver','wintun.dll','wintun.pdb') {
    $old = Join-Path $source ('Release\amd64\' + $name)
    if (Test-Path -LiteralPath $old) { Copy-Item -LiteralPath $old -Destination $backup -Recurse }
}
$props = Get-Content -LiteralPath (Join-Path $source 'wintun.props') -Raw
if ($props -notmatch '<WintunVersionMaj>0</WintunVersionMaj>' -or
    $props -notmatch '<WintunVersionMin>14</WintunVersionMin>' -or
    $props -notmatch '<WintunVersionRel>2</WintunVersionRel>') {
    throw 'Source version must remain 0.14.2'
}
$driverProject = Join-Path $source 'driver\driver.vcxproj'
if ((Get-Content -LiteralPath $driverProject -Raw) -notmatch '/INTEGRITYCHECK') {
    throw 'Driver project must explicitly enable /INTEGRITYCHECK'
}
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$env:PATH = (Split-Path $vswhere -Parent) + ';' + $env:PATH
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'Visual Studio C++ tools not found' }
Import-Module (Join-Path $vs 'Common7\Tools\Microsoft.VisualStudio.DevShell.dll')
Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64'
$msbuild = Join-Path $vs 'MSBuild\Current\Bin\amd64\MSBuild.exe'
$signtool = (Get-Command signtool.exe -ErrorAction Stop).Source
& $msbuild $driverProject /t:Rebuild /m /nologo `
    '/p:Configuration=Release;Platform=x64;ForcedTargetVersion=Windows10;DriverTargetPlatform=Desktop;SignMode=Off;EnableInf2cat=false' `
    ('/flp:logfile=' + (Join-Path $output 'driver-build.log') + ';verbosity=normal')
if ($LASTEXITCODE -ne 0) { throw 'Kernel driver build failed' }
$sys = Join-Path $package 'wintun.sys'
$bytes = [IO.File]::ReadAllBytes($sys)
$pe = [BitConverter]::ToInt32($bytes, 0x3c)
if (([BitConverter]::ToUInt16($bytes, $pe + 24 + 70) -band 0x80) -eq 0) {
    throw 'The driver is missing FORCE_INTEGRITY (/INTEGRITYCHECK)'
}
if ([Diagnostics.FileVersionInfo]::GetVersionInfo($sys).FileVersion -ne '0.14.2') {
    throw 'The driver version changed'
}
function Sign-Artifact([string]$File, [string]$Log) {
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($CertificatePassword)
    try {
        $password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
        & $signtool sign /fd sha256 /td SHA256 /ac $additional /f $certificate /p $password `
            /n $CertificateSubject /tr $TimestampServer $File 2>&1 | Tee-Object -FilePath $Log
        if ($LASTEXITCODE -ne 0) { throw "Signing failed: $File" }
    } finally {
        $password = $null
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
    }
}
Sign-Artifact $sys (Join-Path $output 'sign-driver.log')
# The catalogue must be regenerated after SYS signing and embedded in the API
# together with that exact signed SYS and stamped INF.
& $catalogToolPath ('/driver:' + $package) '/os:10_X64,10_CO_X64,10_NI_X64,10_GE_X64' /uselocaltime `
    2>&1 | Tee-Object -FilePath (Join-Path $output 'catalog.log')
if ($LASTEXITCODE -ne 0) { throw 'Driver catalog generation failed' }
$cat = Join-Path $package 'wintun.cat'
Sign-Artifact $cat (Join-Path $output 'sign-catalog.log')
& (Join-Path $PSScriptRoot 'build_owned_wintun.ps1') -SourceDirectory $source
$dll = Join-Path $output 'wintun.dll'
Sign-Artifact $dll (Join-Path $output 'sign-dll.log')
foreach ($file in $sys,$cat,$dll) {
    & $signtool verify /pa /all /v $file 2>&1 | Tee-Object -FilePath (Join-Path $output 'verify-signatures.log') -Append
    if ($LASTEXITCODE -ne 0) { throw "Signature verification failed: $file" }
}
foreach ($name in 'wintun.sys','wintun.inf') {
    & $signtool verify /pa /v /c $cat (Join-Path $package $name) `
        2>&1 | Tee-Object -FilePath (Join-Path $output 'verify-catalog.log') -Append
    if ($LASTEXITCODE -ne 0) { throw "Catalog membership verification failed: $name" }
}
Copy-Item -LiteralPath $dll -Destination (Join-Path $source 'Release\amd64\wintun.dll') -Force
Copy-Item -LiteralPath (Join-Path $output 'wintun.pdb') -Destination (Join-Path $source 'Release\amd64\wintun.pdb') -Force
if ($Deploy) {
    $destination = Join-Path $root 'wintun.dll'
    if (Test-Path -LiteralPath $destination) { Copy-Item -LiteralPath $destination -Destination (Join-Path $backup 'application-wintun.dll') }
    Copy-Item -LiteralPath $dll -Destination $destination -Force
}
Write-Host "Signed Wintun 0.14.2: $dll; SYS has FORCE_INTEGRITY; previous source artifacts: $backup"
Write-Host 'No driver was installed or loaded; no adapters or routes were changed.'
