# Ciphy CLI installer for Windows (PowerShell 5.1+ compatible).
#
# Install:
#   irm https://raw.githubusercontent.com/Bvesroy/ciphy/main/install.ps1 | iex
#   # pinned version:
#   $env:CIPHY_VERSION = 'v1.2.3'; irm https://raw.githubusercontent.com/Bvesroy/ciphy/main/install.ps1 | iex
#
# Uninstall (run the downloaded script file; -Uninstall cannot be passed
# through the irm | iex one-liner against a remote script):
#   .\install.ps1 -Uninstall
#   $env:CIPHY_UNINSTALL_CONFIG = '1'; .\install.ps1 -Uninstall   # also removes config dir
#
# Parameters / environment:
#   -Version                       Release tag (default: $env:CIPHY_VERSION, else "latest";
#                                  a leading "v" is added if missing, e.g. 1.2.3 -> v1.2.3)
#   -InstallDir                    Install directory (default: $env:CIPHY_INSTALL_DIR, else
#                                  $env:LOCALAPPDATA\Programs\ciphy)
#   -Uninstall                     Remove installed binaries instead of installing
#   CIPHY_HOME                     Config dir (default: $HOME\.ciphy)
#   CIPHY_UNINSTALL_CONFIG         Set to '1' to also remove the config dir on uninstall
#   CIPHY_COSIGN_PUBKEY            Cosign public key file; enables cosign blob
#                                  verification of checksums.txt when a
#                                  checksums.txt.sig asset is published
#   CIPHY_MINISIGN_PUBKEY          Minisign public key; same, for minisign signatures
#
# Release assets (shared contract with scripts/release-check.sh and the
# release workflow): plain binaries named
#   ciphy-windows-amd64.exe  ciphy-windows-arm64.exe
# plus checksums.txt in sha256sum format ("<sha256>  <filename>" per line).
#
# Safety: downloads go to a temp dir (removed in `finally`), the SHA-256 in
# checksums.txt is verified with Get-FileHash before anything is installed,
# and the binary is staged inside the install dir then moved into place.
# This script does not change execution policy; the documented irm | iex
# pattern above is the only supported remote invocation. If your policy
# blocks running a local .\install.ps1 file, that is intentional on your
# machine -- use the irm | iex form or adjust policy yourself.

param(
    [switch]$Uninstall,
    [string]$Version = $env:CIPHY_VERSION,
    [string]$InstallDir = $env:CIPHY_INSTALL_DIR
)

if ($PSVersionTable.PSVersion.Major -lt 5) {
    throw "PowerShell 5.1 or newer is required (found $($PSVersionTable.PSVersion))."
}

$ErrorActionPreference = 'Stop'
$Repo = 'Bvesroy/ciphy'

function Write-Info([string]$Message) {
    Write-Host $Message
}

function Resolve-InstallDir {
    if ([string]::IsNullOrWhiteSpace($InstallDir)) {
        if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            throw "LOCALAPPDATA is not set; pass -InstallDir explicitly."
        }
        $script:InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\ciphy'
    }
    $root = [System.IO.Path]::GetPathRoot($script:InstallDir)
    if ($script:InstallDir -eq $root) {
        throw "Refusing to use unsafe InstallDir: $script:InstallDir"
    }
}

function Get-ConfigDir {
    if (-not [string]::IsNullOrWhiteSpace($env:CIPHY_HOME)) {
        return $env:CIPHY_HOME
    }
    return (Join-Path $HOME '.ciphy')
}

function Remove-FromUserPath([string]$Dir) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ([string]::IsNullOrWhiteSpace($userPath)) { return }
    $entries = @($userPath.Split(';') | Where-Object { $_ -ne '' -and $_ -ne $Dir })
    [Environment]::SetEnvironmentVariable('Path', ($entries -join ';'), 'User')
}

function Invoke-Uninstall {
    Resolve-InstallDir
    $removed = $false
    foreach ($name in @('ciphy.exe', 'ciphy-server.exe', 'cipherserver.exe')) {
        $target = Join-Path $script:InstallDir $name
        if (Test-Path -LiteralPath $target) {
            Remove-Item -LiteralPath $target -Force
            Write-Info "removed $target"
            $removed = $true
        }
    }
    if (-not $removed) {
        Write-Info "no ciphy binary found in $script:InstallDir (nothing to remove)"
    }
    Remove-FromUserPath $script:InstallDir

    $configDir = Get-ConfigDir
    if ($env:CIPHY_UNINSTALL_CONFIG -eq '1') {
        $configRoot = [System.IO.Path]::GetPathRoot($configDir)
        if ($configDir -eq $configRoot -or $configDir -eq $HOME) {
            throw "Refusing to remove unsafe config dir: $configDir"
        }
        if (Test-Path -LiteralPath $configDir) {
            Remove-Item -LiteralPath $configDir -Recurse -Force
            Write-Info "removed config dir $configDir"
        } else {
            Write-Info "config dir $configDir not found (nothing to remove)"
        }
    } else {
        Write-Info "kept config dir $configDir (set CIPHY_UNINSTALL_CONFIG=1 to remove it)"
    }
    Write-Info "uninstall complete."
}

if ($Uninstall) {
    Invoke-Uninstall
    return
}

Resolve-InstallDir

# ---- architecture detection -------------------------------------------------
$arch = $null
$procArch = $env:PROCESSOR_ARCHITECTURE
if ($procArch -eq 'ARM64') {
    $arch = 'arm64'
} elseif ($procArch -eq 'AMD64' -or $procArch -eq 'x64') {
    $arch = 'amd64'
} else {
    try {
        $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        if ($osArch -eq 'Arm64') { $arch = 'arm64' }
        elseif ($osArch -eq 'X64') { $arch = 'amd64' }
    } catch {
        $arch = $null
    }
}
if ($null -eq $arch) {
    if ([Environment]::Is64BitOperatingSystem) {
        $arch = 'amd64'
    } else {
        throw "Unsupported architecture: $procArch (only ARM64 and x64/AMD64 are supported)"
    }
}

$asset = "ciphy-windows-$arch.exe"

# ---- version -> download base URL -------------------------------------------
if ([string]::IsNullOrWhiteSpace($Version)) { $Version = 'latest' }
if ($Version -eq 'latest') {
    $baseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $tag = $Version
    if (-not $tag.StartsWith('v')) { $tag = "v$tag" }
    $baseUrl = "https://github.com/$Repo/releases/download/$tag"
}
$assetUrl = "$baseUrl/$asset"
$checksumsUrl = "$baseUrl/checksums.txt"

Write-Info "ciphy installer: arch=$arch asset=$asset"
Write-Info "downloading $assetUrl"

# PowerShell 5.1 defaults may negotiate TLS 1.0; require TLS 1.2.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {
    Write-Warning "could not set TLS 1.2: $($_.Exception.Message)"
}

$tmpDir = Join-Path $env:TEMP ("ciphy-install-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
try {
    $assetPath = Join-Path $tmpDir $asset
    $checksumsPath = Join-Path $tmpDir 'checksums.txt'
    Invoke-WebRequest -UseBasicParsing -Uri $assetUrl -OutFile $assetPath
    Invoke-WebRequest -UseBasicParsing -Uri $checksumsUrl -OutFile $checksumsPath

    if (-not (Test-Path -LiteralPath $assetPath) -or (Get-Item -LiteralPath $assetPath).Length -eq 0) {
        throw "downloaded asset is missing or empty: $asset"
    }
    if (-not (Test-Path -LiteralPath $checksumsPath) -or (Get-Item -LiteralPath $checksumsPath).Length -eq 0) {
        throw "downloaded checksums.txt is missing or empty"
    }

    # ---- SHA-256 verification (required; abort before installing) ----------
    $expected = $null
    foreach ($line in (Get-Content -LiteralPath $checksumsPath)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $parts = $line.Trim() -split '\s+'
        if ($parts.Count -lt 2) { continue }
        $name = $parts[1].TrimStart('*')
        if ($name -eq $asset) { $expected = $parts[0]; break }
    }
    if ([string]::IsNullOrWhiteSpace($expected)) {
        throw "no checksum entry for $asset in checksums.txt; refusing to install unverified binary."
    }
    $actual = (Get-FileHash -LiteralPath $assetPath -Algorithm SHA256).Hash
    if ($actual.ToLowerInvariant() -ne $expected.ToLowerInvariant()) {
        throw "SHA-256 mismatch for $asset (expected $expected, got $actual); refusing to install."
    }
    Write-Info "SHA-256 verified for $asset"

    # ---- optional signature verification ------------------------------------
    # checksums.txt.sig is an optional release asset. If a verifier and its
    # public key are configured AND the signature asset was published, a
    # failed verification aborts the install. In every other case the
    # signature is reported as NOT verified -- never claimed otherwise.
    $sigPath = Join-Path $tmpDir 'checksums.txt.sig'
    $sigPresent = $false
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "$checksumsUrl.sig" -OutFile $sigPath -ErrorAction Stop
        if ((Test-Path -LiteralPath $sigPath) -and (Get-Item -LiteralPath $sigPath).Length -gt 0) {
            $sigPresent = $true
        }
    } catch {
        $sigPresent = $false
    }
    $sigStatus = 'not-verified'
    if ($sigPresent) {
        $cosign = Get-Command cosign -ErrorAction SilentlyContinue
        $minisign = Get-Command minisign -ErrorAction SilentlyContinue
        if ($null -ne $cosign -and -not [string]::IsNullOrWhiteSpace($env:CIPHY_COSIGN_PUBKEY)) {
            & cosign verify-blob --key $env:CIPHY_COSIGN_PUBKEY --signature $sigPath $checksumsPath | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "cosign signature verification of checksums.txt FAILED; refusing to install."
            }
            $sigStatus = 'verified (cosign)'
        } elseif ($null -ne $minisign -and -not [string]::IsNullOrWhiteSpace($env:CIPHY_MINISIGN_PUBKEY)) {
            & minisign -V -P $env:CIPHY_MINISIGN_PUBKEY -m $checksumsPath -x $sigPath | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "minisign signature verification of checksums.txt FAILED; refusing to install."
            }
            $sigStatus = 'verified (minisign)'
        } else {
            Write-Warning "checksums.txt.sig is published but no verifier is configured (need cosign+CIPHY_COSIGN_PUBKEY or minisign+CIPHY_MINISIGN_PUBKEY)."
        }
    }
    if ($sigStatus.StartsWith('verified')) {
        Write-Info "signature: $sigStatus"
    } else {
        Write-Warning "signature: NOT verified (SHA-256 checksum only). Install cosign/minisign and set CIPHY_COSIGN_PUBKEY/CIPHY_MINISIGN_PUBKEY to enable signature verification."
    }

    # ---- install (staged move inside install dir: never partial) -----------
    New-Item -ItemType Directory -Path $script:InstallDir -Force | Out-Null
    $dest = Join-Path $script:InstallDir 'ciphy.exe'
    $tmpDest = Join-Path $script:InstallDir (".ciphy.tmp." + [guid]::NewGuid().ToString('N') + ".exe")
    try {
        Copy-Item -LiteralPath $assetPath -Destination $tmpDest -Force
        Move-Item -LiteralPath $tmpDest -Destination $dest -Force
    } catch {
        if (Test-Path -LiteralPath $tmpDest) { Remove-Item -LiteralPath $tmpDest -Force -ErrorAction SilentlyContinue }
        throw
    }
    Write-Info "installed $dest"

    # ---- server binary (same release; best-effort) --------------------------
    $serverAsset = "ciphy-server-windows-$arch.exe"
    try {
        $serverPath = Join-Path $tmpDir $serverAsset
        Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/$serverAsset" -OutFile $serverPath
        if ((Test-Path -LiteralPath $serverPath) -and (Get-Item -LiteralPath $serverPath).Length -gt 0) {
            $expectedSrv = $null
            foreach ($line in (Get-Content -LiteralPath $checksumsPath)) {
                if ([string]::IsNullOrWhiteSpace($line)) { continue }
                $parts = $line.Trim() -split '\s+'
                if ($parts.Count -lt 2) { continue }
                if ($parts[1].TrimStart('*') -eq $serverAsset) { $expectedSrv = $parts[0]; break }
            }
            if ([string]::IsNullOrWhiteSpace($expectedSrv)) {
                Write-Warning "no checksum entry for $serverAsset; skipping server install."
            } else {
                $actualSrv = (Get-FileHash -LiteralPath $serverPath -Algorithm SHA256).Hash
                if ($actualSrv.ToLowerInvariant() -ne $expectedSrv.ToLowerInvariant()) {
                    throw "SHA-256 mismatch for $serverAsset; refusing to install server."
                }
                $serverDest = Join-Path $script:InstallDir 'ciphy-server.exe'
                $tmpServerDest = Join-Path $script:InstallDir (".ciphy-server.tmp." + [guid]::NewGuid().ToString('N') + ".exe")
                Copy-Item -LiteralPath $serverPath -Destination $tmpServerDest -Force
                Move-Item -LiteralPath $tmpServerDest -Destination $serverDest -Force
                Write-Info "installed $serverDest"
            }
        }
    } catch {
        Write-Warning "server binary not installed ($($_.Exception.Message)). Client install above succeeded; get the server from the release page if needed."
    }

    # ---- user PATH (add install dir if missing) -----------------------------
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @()
    if (-not [string]::IsNullOrWhiteSpace($userPath)) {
        $entries = @($userPath.Split(';') | Where-Object { $_ -ne '' })
    }
    if ($entries -notcontains $script:InstallDir) {
        $entries += $script:InstallDir
        [Environment]::SetEnvironmentVariable('Path', ($entries -join ';'), 'User')
        Write-Info "added $script:InstallDir to your user PATH (new terminals will pick it up)"
    }
    if (($env:Path.Split(';') | Where-Object { $_ -eq $script:InstallDir }).Count -eq 0) {
        $env:Path = "$script:InstallDir;$env:Path"
    }

    # ---- completion hint -----------------------------------------------------
    $helpOut = ''
    try {
        $helpOut = (& $dest --help 2>&1 | Out-String)
    } catch {
        $helpOut = ''
    }
    if ($helpOut -match 'completion') {
        Write-Info "shell completion: a 'completion' command was detected. Run 'ciphy completion --help' to see how to install completions for your shell."
    } else {
        Write-Info "shell completion: no 'completion' command detected in 'ciphy --help'; skipping completion setup."
    }

    Write-Info "done. Run 'ciphy' to start."
} finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
