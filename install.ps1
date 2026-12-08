param(
    [string]$TargetDir = (Join-Path $env:USERPROFILE '.gemini\config\plugins\badtest'),
    [switch]$Symlink,
    [switch]$Force
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($TargetDir)) { throw 'TargetDir is required.' }
$sourceDir = [IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\', '/')
$manifestPath = Join-Path $sourceDir 'plugin.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($manifest.name -cne 'badtest') { throw 'Invalid badtest manifest.' }

$target = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TargetDir)).TrimEnd('\', '/')
$root = [IO.Path]::GetPathRoot($target + '\').TrimEnd('\', '/')
$profileDir = [IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\', '/')
$comparison = [StringComparison]::OrdinalIgnoreCase
if (!$target -or $target -eq $root -or $target -eq $profileDir -or
    $target -eq $sourceDir -or $target.StartsWith($sourceDir + '\', $comparison) -or
    $sourceDir.StartsWith($target + '\', $comparison)) {
    throw 'Unsafe target directory.'
}

$parent = Split-Path -Parent $target
$null = [IO.Directory]::CreateDirectory($parent)
for ($ancestor = Get-Item -LiteralPath $parent -Force; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Target parent contains a reparse point: $($ancestor.FullName)"
    }
}

$bundleItems = @(
    'plugin.json', '.claude-plugin', 'package.json', 'README.md', 'LICENSE', '.gitattributes',
    '.badtestignore', 'assets', 'agents', 'rules', 'skills', 'install.sh', 'install.ps1',
    'uninstall.sh', 'uninstall.ps1'
)

function Copy-PluginBundle($From, $To, $AllowedNames) {
    $null = [IO.Directory]::CreateDirectory($To)
    foreach ($item in Get-ChildItem -LiteralPath $From -Force) {
        if ($null -ne $AllowedNames -and $item.Name -cnotin $AllowedNames) { continue }
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Unexpected reparse point in bundle: $($item.FullName)"
        }
        $destination = Join-Path $To $item.Name
        if ($item.PSIsContainer) { Copy-PluginBundle $item.FullName $destination }
        else { [IO.File]::Copy($item.FullName, $destination) }
    }
}

function Move-PluginEntry($From, $To) {
    $entry = Get-Item -LiteralPath $From -Force
    if ($entry.PSIsContainer) { [IO.Directory]::Move($From, $To) }
    else { [IO.File]::Move($From, $To) }
}

$stage = Join-Path $parent ('.badtest-install.' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($stage)
$bundle = Join-Path $stage 'bundle'
$previous = Join-Path $stage 'previous'
$backedUp = $false
$installed = $false
try {
    if ($Symlink) { $null = New-Item -ItemType SymbolicLink -Path $bundle -Target $sourceDir }
    else { Copy-PluginBundle $sourceDir $bundle $bundleItems }
    $existing = Get-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        if (!$Force) { throw "Target already exists: $target" }
        if (!($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            try {
                $existingFile = Get-Item -LiteralPath (Join-Path $target 'plugin.json') -Force
                if (!$existing.PSIsContainer -or $existingFile.PSIsContainer -or
                    ($existingFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid manifest file.' }
                $existingJson = Get-Content -LiteralPath $existingFile.FullName -Raw -Encoding UTF8
                $existingManifest = ConvertFrom-Json -InputObject $existingJson
                if ($existingJson -notmatch '^\s*\{' -or $existingManifest.name -isnot [string] -or
                    $existingManifest.name -cne 'badtest') { throw 'Invalid manifest identity.' }
            } catch {
                throw "Refusing to replace target without a valid badtest manifest: $target"
            }
        }
        Move-PluginEntry $target $previous
        $backedUp = $true
    }
    Move-PluginEntry $bundle $target
    $installed = $true
} catch {
    if ($backedUp) {
        Move-PluginEntry $previous $target
        $backedUp = $false
    }
    throw
} finally {
    foreach ($path in $bundle, $previous) {
        $entry = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if ($null -eq $entry) { continue }
        if ($path -eq $previous -and $backedUp -and !$installed) { continue }
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            if ($entry.PSIsContainer) { [IO.Directory]::Delete($path) }
            else { [IO.File]::Delete($path) }
        } else {
            Remove-Item -LiteralPath $path -Recurse -Force
        }
    }
    if ((Get-ChildItem -LiteralPath $stage -Force | Measure-Object).Count -eq 0) {
        [IO.Directory]::Delete($stage)
    }
}
Write-Output "Installed badtest at $target"
