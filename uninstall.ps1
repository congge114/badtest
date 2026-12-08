param(
    [string]$TargetDir = (Join-Path $env:USERPROFILE '.gemini\config\plugins\badtest')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($TargetDir)) { throw 'TargetDir is required.' }
$target = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TargetDir)).TrimEnd('\', '/')
$root = [IO.Path]::GetPathRoot($target + '\').TrimEnd('\', '/')
$profileDir = [IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\', '/')
if (!$target -or $target -eq $root -or $target -eq $profileDir) {
    throw 'Unsafe target directory.'
}

$entry = Get-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
if ($null -eq $entry) { return }
$parent = Split-Path -Parent $target
for ($ancestor = Get-Item -LiteralPath $parent -Force; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Target parent contains a reparse point: $($ancestor.FullName)"
    }
}
if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    if ($entry.PSIsContainer) { [IO.Directory]::Delete($target) }
    else { [IO.File]::Delete($target) }
} else {
    try {
        $existingFile = Get-Item -LiteralPath (Join-Path $target 'plugin.json') -Force
        if (!$entry.PSIsContainer -or $existingFile.PSIsContainer -or
            ($existingFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid manifest file.' }
        $existingJson = Get-Content -LiteralPath $existingFile.FullName -Raw -Encoding UTF8
        $existingManifest = ConvertFrom-Json -InputObject $existingJson
        if ($existingJson -notmatch '^\s*\{' -or $existingManifest.name -isnot [string] -or
            $existingManifest.name -cne 'badtest') { throw 'Invalid manifest identity.' }
    } catch {
        throw "Refusing to remove target without a valid badtest manifest: $target"
    }
    Remove-Item -LiteralPath $target -Recurse -Force
}
Write-Output "Removed badtest from $target"
