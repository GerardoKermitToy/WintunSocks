[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SourceDirectory,
    [switch]$Deploy
)
# Builds only the user-mode API. Never builds/installs/uninstalls a kernel driver,
# creates an adapter, changes signing policy, signs files or contacts a server.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path $PSScriptRoot -Parent
$source = (Resolve-Path -LiteralPath $SourceDirectory).Path
$patch = Join-Path $root 'patches\wintun-ownership.patch'
$output = Join-Path $root 'build\wintun-owned'
$intermediate = Join-Path $output 'intermediate'

# Refuse unrelated revisions rather than applying a partial/guessed edit.
& git -C $source apply --reverse --check $patch 2>$null
if ($LASTEXITCODE -ne 0) {
    & git -C $source apply --check $patch
    if ($LASTEXITCODE -ne 0) { throw 'Wintun ownership patch does not match this source tree' }
    & git -C $source apply $patch
    if ($LASTEXITCODE -ne 0) { throw 'Cannot apply Wintun ownership patch' }
}

$package = Join-Path $source 'Release\amd64\driver'
New-Item -ItemType Directory -Force -Path $output,$intermediate,(Join-Path $output 'driver') | Out-Null
foreach ($name in 'wintun.sys','wintun.inf','wintun.cat') {
    # Preserve the supplied package byte-for-byte. Rebuilding the API must not
    # replace a signed driver with a locally rebuilt/unsigned one.
    Copy-Item -LiteralPath (Join-Path $package $name) -Destination (Join-Path $output ('driver\' + $name))
}
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$env:PATH = (Split-Path $vswhere -Parent) + ';' + $env:PATH
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'Visual Studio C++ tools not found' }
Import-Module (Join-Path $vs 'Common7\Tools\Microsoft.VisualStudio.DevShell.dll')
Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64'
$msbuild = Join-Path $vs 'MSBuild\Current\Bin\amd64\MSBuild.exe'
& $msbuild (Join-Path $source 'api\api.vcxproj') /t:Build /m /nologo `
    '/p:Configuration=Release;Platform=x64;ForcedTargetVersion=Windows10;DriverTargetPlatform=Desktop' `
    ('/p:OutDir=' + $output + '\') ('/p:IntDir=' + $intermediate + '\') `
    ('/flp:logfile=' + (Join-Path $output 'api-build.log') + ';verbosity=normal')
if ($LASTEXITCODE -ne 0) { throw 'Wintun API build failed' }
$dll = Join-Path $output 'wintun.dll'
$linker = Join-Path $vs 'VC\Tools\MSVC'
$toolset = Get-ChildItem -LiteralPath $linker -Directory | Sort-Object Name -Descending | Select-Object -First 1
$exports = & (Join-Path $toolset.FullName 'bin\Hostx64\x64\link.exe') /dump /exports $dll
if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect the built DLL exports' }
$expected = @(Get-Content -LiteralPath (Join-Path $source 'api\exports.def') | ForEach-Object {
    if ($_ -match '^\s*(Wintun[A-Za-z]+)\s*$') { $matches[1] }
} | Sort-Object -Unique)
$actual = @($exports | ForEach-Object {
    if ($_ -match '^\s*\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+(\w+)(?:\s+=.*)?\s*$') { $matches[1] }
} | Sort-Object -Unique)
if (-not $expected.Count -or @(Compare-Object $expected $actual).Count) {
    throw 'The built DLL exports do not match the standard Wintun API'
}
foreach ($name in 'wintun.sys','wintun.inf','wintun.cat') {
    if ((Get-FileHash (Join-Path $package $name)).Hash -ne
        (Get-FileHash (Join-Path $output ('driver\' + $name))).Hash) {
        throw "Driver package changed: $name"
    }
}
if ($Deploy) {
    $destination = Join-Path $root 'wintun.dll'
    if (Test-Path -LiteralPath $destination) {
        $backup = Join-Path $output ('previous-' + [guid]::NewGuid().ToString('N') + '.dll')
        Copy-Item -LiteralPath $destination -Destination $backup
        Write-Host "Previous DLL preserved: $backup"
    }
    Copy-Item -LiteralPath $dll -Destination $destination -Force
}
Write-Host "Ownership-safe API DLL: $dll (not Authenticode-signed; embedded driver package unchanged)"
