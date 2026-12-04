<#
Copyright 2026 Julien Bombled

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
#>

[CmdletBinding()]
param(
    [string]$TargetDir = 'target/release',
    [string]$OutDir = 'dist',
    [string]$Version = '',
    [ValidateSet('x64', 'arm64', 'x86')]
    [string]$Arch = 'x64',
    [switch]$IncludeWinDivert,
    [string]$WinDivertDir = 'third_party/windivert/bin',
    [string]$WixPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-WixExecutable {
    param([string]$ExplicitPath)

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (-not (Test-Path -LiteralPath $ExplicitPath)) {
            throw "WiX executable not found at: $ExplicitPath"
        }
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }

    $cmd = Get-Command -Name 'wix' -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
        return $cmd.Source
    }

    $dotnetTool = Join-Path $env:USERPROFILE '.dotnet\tools\wix.exe'
    if (Test-Path -LiteralPath $dotnetTool) {
        return $dotnetTool
    }

    throw 'WiX Toolset CLI (wix.exe) was not found in PATH or %USERPROFILE%\.dotnet\tools.'
}

function Assert-WixUtilExtension {
    param([string]$WixExecutable)

    # The wxs runs its uninstall actions through WixQuietExec (WixToolset.Util.wixext), so the extension
    # must be installed and match the major version of the wix CLI.
    $wixVersionText = ((& $WixExecutable --version) | Select-Object -First 1)
    if ($LASTEXITCODE -ne 0 -or $wixVersionText -notmatch '^(\d+)\.(\d+)\.(\d+)') {
        throw "Could not determine the WiX CLI version from '$WixExecutable --version'."
    }
    $wixMajor = $Matches[1]
    $wixFullVersion = "$($Matches[1]).$($Matches[2]).$($Matches[3])"

    $installed = @(& $WixExecutable extension list -g)
    if ($LASTEXITCODE -ne 0) {
        throw "'wix extension list -g' failed with exit code $LASTEXITCODE"
    }
    $found = $installed | Where-Object { $_ -match "WixToolset\.Util\.wixext\s+$wixMajor\." }
    if (-not $found) {
        throw "WiX extension WixToolset.Util.wixext $wixMajor.x is not installed. Install it with: wix extension add -g WixToolset.Util.wixext/$wixFullVersion"
    }
}

function ConvertTo-MsiVersion {
    param([string]$DisplayVersion)

    $core = ($DisplayVersion -split '[-+]', 2)[0]
    $parts = $core -split '\.'
    if ($parts.Count -lt 2 -or $parts.Count -gt 4) {
        throw "Unsupported version format for MSI conversion: '$DisplayVersion'"
    }

    $nums = foreach ($part in $parts) {
        $parsed = 0
        if (-not [int]::TryParse($part, [ref]$parsed) -or $parsed -lt 0) {
            throw "Non-numeric version segment '$part' in '$DisplayVersion'"
        }
        $parsed
    }

    # MSI ProductVersion allows Major<=255, Minor<=255, Build<=65535.
    # Map CalVer YYYY.MMDD.PATCH -> (YYYY - 2000).MM.(DD * 100 + PATCH).
    $major = $nums[0]
    $minor = $nums[1]
    $build = if ($nums.Count -ge 3) { $nums[2] } else { 0 }

    if ($major -ge 2000 -and $minor -ge 101 -and $minor -le 1231) {
        $calMajor = $major - 2000
        $calMonth = [int][math]::Floor($minor / 100)
        $calDay = $minor % 100
        $calBuild = ($calDay * 100) + $build
        if ($calMajor -le 255 -and $calMonth -ge 1 -and $calMonth -le 12 -and $calBuild -le 65535) {
            return "$calMajor.$calMonth.$calBuild"
        }
    }

    if ($major -le 255 -and $minor -le 255 -and $build -le 65535) {
        return "$major.$minor.$build"
    }

    throw "Version '$DisplayVersion' exceeds MSI bounds (Major<=255, Minor<=255, Build<=65535)."
}

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$resolvedTargetDir = if ([System.IO.Path]::IsPathRooted($TargetDir)) {
    $TargetDir
} else {
    Join-Path $repoRoot $TargetDir
}
$resolvedOutDir = if ([System.IO.Path]::IsPathRooted($OutDir)) {
    $OutDir
} else {
    Join-Path $repoRoot $OutDir
}
$resolvedWinDivertDir = if ([System.IO.Path]::IsPathRooted($WinDivertDir)) {
    $WinDivertDir
} else {
    Join-Path $repoRoot $WinDivertDir
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    $cargoToml = Get-Content -LiteralPath (Join-Path $repoRoot 'Cargo.toml') -Raw
    if ($cargoToml -match '(?m)^version\s*=\s*"([^"]+)"') {
        $Version = $Matches[1]
    }
}
if ([string]::IsNullOrWhiteSpace($Version)) {
    throw 'Failed to determine package version from Cargo.toml.'
}

$msiVersion = ConvertTo-MsiVersion -DisplayVersion $Version
$wixExe = Resolve-WixExecutable -ExplicitPath $WixPath
Assert-WixUtilExtension -WixExecutable $wixExe

$cliExe = Join-Path $resolvedTargetDir 'routeward.exe'
$desktopExe = Join-Path $resolvedTargetDir 'routeward-desktop.exe'
$iconPath = Join-Path $repoRoot 'assets\branding\routeward.ico'
$wxsPath = Join-Path $PSScriptRoot 'RouteWard.wxs'

foreach ($required in @($cliExe, $desktopExe, $iconPath, $wxsPath)) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "Required build input not found: $required"
    }
}

New-Item -ItemType Directory -Path $resolvedOutDir -Force | Out-Null
$stageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("routeward-msi-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

try {
    Copy-Item -LiteralPath $cliExe -Destination (Join-Path $stageDir 'routeward.exe')
    Copy-Item -LiteralPath $desktopExe -Destination (Join-Path $stageDir 'routeward-desktop.exe')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'install-service.ps1') -Destination (Join-Path $stageDir 'install-service.ps1')
    Copy-Item -LiteralPath (Join-Path $repoRoot 'tools\fetch-windivert.ps1') -Destination (Join-Path $stageDir 'fetch-windivert.ps1')

    foreach ($docName in @('LICENSE', 'NOTICE')) {
        $docPath = Join-Path $repoRoot $docName
        if (Test-Path -LiteralPath $docPath) {
            Copy-Item -LiteralPath $docPath -Destination (Join-Path $stageDir $docName)
        }
    }

    $includeWinDivertFlag = 'no'
    $winDivertSysName = if ($Arch -eq 'x86') { 'WinDivert32.sys' } else { 'WinDivert64.sys' }
    if ($IncludeWinDivert) {
        # tools/fetch-windivert.ps1 only extracts the x64 binaries; there is no x86 or arm64 driver to embed.
        if ($Arch -ne 'x64') {
            throw "-IncludeWinDivert is only supported for -Arch x64 (requested: $Arch): tools/fetch-windivert.ps1 extracts the x64 WinDivert binaries only."
        }
        $winDivertFiles = @('WinDivert.dll', $winDivertSysName, 'WinDivert-LICENSE.txt', 'WinDivert-README.txt')
        foreach ($wdFile in $winDivertFiles) {
            $wdSource = Join-Path $resolvedWinDivertDir $wdFile
            if (-not (Test-Path -LiteralPath $wdSource)) {
                throw "WinDivert file '$wdFile' not found in: $resolvedWinDivertDir (run tools/fetch-windivert.ps1)"
            }
            Copy-Item -LiteralPath $wdSource -Destination (Join-Path $stageDir $wdFile)
        }
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'THIRD_PARTY_NOTICES.txt') -Destination (Join-Path $stageDir 'THIRD_PARTY_NOTICES.txt')
        $includeWinDivertFlag = 'yes'
    }

    $msiName = "routeward-${Version}-windows-${Arch}.msi"
    $msiPath = Join-Path $resolvedOutDir $msiName
    if (Test-Path -LiteralPath $msiPath) {
        Remove-Item -LiteralPath $msiPath -Force
    }

    $wixArgs = @(
        'build',
        $wxsPath,
        '-arch', $Arch,
        '-ext', 'WixToolset.Util.wixext',
        '-d', "MsiVersion=$msiVersion",
        '-d', "DisplayVersion=$Version",
        '-d', "StageDir=$stageDir",
        '-d', "IconPath=$iconPath",
        '-d', "IncludeWinDivert=$includeWinDivertFlag",
        '-d', "WinDivertSysName=$winDivertSysName",
        '-pdbtype', 'none',
        '-o', $msiPath
    )

    & $wixExe @wixArgs
    if ($LASTEXITCODE -ne 0) {
        throw "WiX MSI build failed with exit code $LASTEXITCODE"
    }

    $hash = (Get-FileHash -LiteralPath $msiPath -Algorithm SHA256).Hash.ToLowerInvariant()
    # LF line ending so `sha256sum -c` accepts the sidecar on every platform.
    [System.IO.File]::WriteAllText("${msiPath}.sha256", "$hash  $msiName`n", [System.Text.Encoding]::ASCII)
    Write-Output "Built $msiPath (MSI ProductVersion $msiVersion)"
}
finally {
    if (Test-Path -LiteralPath $stageDir) {
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
