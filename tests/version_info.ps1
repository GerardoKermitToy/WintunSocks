# Read PE version resources only: no application startup, DLL loading or elevation.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Console,
    [Parameter(Mandatory)][string]$Silent,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][ValidateRange(0, 1)][int]$DebugBuild
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$checks = 0
function Check-Equal($Actual, $Expected, [string]$Label) {
    if ($Actual -cne $Expected) { throw "${Label}: expected '$Expected', got '$Actual'" }
    $script:checks++
}
$parsed = [version]$Version
$numericVersion = '{0}.{1}.{2}.{3}' -f $parsed.Major, $parsed.Minor, $parsed.Build, ([Math]::Max(0, $parsed.Revision))
foreach ($executable in @($Console, $Silent)) {
    $name = [IO.Path]::GetFileNameWithoutExtension($executable)
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo((Resolve-Path -LiteralPath $executable).Path)
    Check-Equal $info.FileVersion $Version "$name FileVersion"
    Check-Equal $info.ProductVersion $Version "$name ProductVersion"
    $fileParts = '{0}.{1}.{2}.{3}' -f $info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart
    $productParts = '{0}.{1}.{2}.{3}' -f $info.ProductMajorPart, $info.ProductMinorPart, $info.ProductBuildPart, $info.ProductPrivatePart
    Check-Equal $fileParts $numericVersion "$name numeric FileVersion"
    Check-Equal $productParts $numericVersion "$name numeric ProductVersion"
    Check-Equal $info.InternalName $name "$name InternalName"
    Check-Equal $info.OriginalFilename "$name.exe" "$name OriginalFilename"
    Check-Equal $info.ProductName 'wintun-socks' "$name ProductName"
    $description = if ($executable -eq $Silent) { 'Wintun SOCKS5 bridge (console-free)' } else { 'Wintun SOCKS5 bridge (console)' }
    Check-Equal $info.FileDescription $description "$name FileDescription"
    Check-Equal $info.IsDebug ([bool]$DebugBuild) "$name Debug flag"
}
Write-Host "$checks version-resource checks passed"
