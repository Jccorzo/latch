<#
.SYNOPSIS
Installs latch.exe and latchd.exe from a GitHub release.

.DESCRIPTION
NOT USEFUL YET. Latch does not support Windows: the programs start, but latchd
stops at once with an error. This script is ready for the release that changes
that. Until then it installs only with -IgnoreUnsupported. Under WSL, use
install.sh inside the Linux system.

It writes to %USERPROFILE%\.latch\bin or <Prefix>\bin, needs no administrator
rights, and changes the user's PATH only with -ModifyPath. Downloads are
checked in a temporary directory before anything is replaced.

.PARAMETER Version
The version to install, for example 0.1.0. Default: LATCH_VERSION, or the
latest release.

.NOTES
LATCH_REPOSITORY  Download from this GitHub repository (owner/name).
LATCH_BASE_URL    For testing only: download from this URL instead of
                  https://github.com/<owner>/<name>/releases.
#>
[CmdletBinding()]
param(
    [string] $Version = $env:LATCH_VERSION,
    [string] $Prefix,
    [switch] $ModifyPath,
    [switch] $AllowDowngrade,
    [switch] $ChecksumOnly,
    [switch] $IgnoreUnsupported
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # the progress bar makes downloads slow

# The release workflow writes the repository it runs in here.
$DefaultRepository = 'Jccorzo/latch'

function Install-Latch {
    if ($env:OS -ne 'Windows_NT') { throw 'this script is for Windows; use install.sh on Linux and macOS' }
    if (-not $IgnoreUnsupported) {
        throw 'Latch does not support Windows yet. Use install.sh inside WSL, or -IgnoreUnsupported to install programs that cannot do their work.'
    }
    $machine = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    if ($machine -ne 'AMD64') { throw "there is no Latch build for Windows on $machine" }
    $target = 'x86_64-pc-windows-msvc'

    $repository = if ($env:LATCH_REPOSITORY) { $env:LATCH_REPOSITORY } else { $DefaultRepository }
    if ($repository -notmatch '^[\w.-]+/[\w.-]+$') { throw "`"$repository`" is not a GitHub repository; expected owner/name" }
    $base = if ($env:LATCH_BASE_URL) { $env:LATCH_BASE_URL } else { "https://github.com/$repository/releases" }
    if ($env:LATCH_BASE_URL) { Write-Host "Testing: downloading from $base (LATCH_BASE_URL)." }
    if (-not $Prefix) { $Prefix = Join-Path $env:USERPROFILE '.latch' }
    $bin = Join-Path $Prefix 'bin'
    # Windows PowerShell 5.1 may offer only older protocols by itself.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $work = Join-Path ([IO.Path]::GetTempPath()) ('latch-install.' + [IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory $work | Out-Null
    $staged = @()
    try {
        $sums = Join-Path $work 'SHA256SUMS'
        $wanted = $Version -replace '^v', ''
        if ($wanted) {
            if ($wanted -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') { throw "`"$wanted`" is not a version; expected something like 0.1.0" }
            Get-File "$base/download/v$wanted/SHA256SUMS" $sums
        } else {
            Get-File "$base/latest/download/SHA256SUMS" $sums
            $line = Select-String -Path $sums -Pattern "^[0-9a-f]{64} [ *]latch-v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)-$target\.zip$" | Select-Object -First 1
            if (-not $line) { throw "the latest release has no build for $target" }
            $wanted = $line.Matches[0].Groups[1].Value
        }
        $name = "latch-v$wanted-$target"
        $line = @(Select-String -Path $sums -Pattern "^([0-9a-f]{64}) [ *]$([regex]::Escape($name))\.zip$")
        if ($line.Count -ne 1) { throw "release v$wanted has no build for $target" }
        $expected = $line[0].Matches[0].Groups[1].Value

        $installed = Get-ProgramVersion (Join-Path $bin 'latch.exe') 'latch'
        if ($installed) {
            if ($installed -eq $wanted -and (Get-ProgramVersion (Join-Path $bin 'latchd.exe') 'latchd') -eq $wanted) {
                Write-Host "Latch $wanted is already installed in $bin."
                Set-LatchPath $bin
                return
            }
            if (-not $AllowDowngrade -and (Compare-Version $wanted $installed) -lt 0) {
                throw "Latch $installed is installed, which is newer than $wanted; nothing was changed. Use -AllowDowngrade to replace it."
            }
        }

        Write-Host "Downloading Latch $wanted for $target."
        $archive = Join-Path $work "$name.zip"
        Get-File "$base/download/v$wanted/$name.zip" $archive
        $actual = (Get-FileHash -Algorithm SHA256 $archive).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { throw "the checksum of $name.zip is wrong; nothing was changed. Expected $expected, got $actual" }
        Write-Host "Checksum: $actual matches SHA256SUMS."
        Test-Provenance $archive

        Expand-Archive $archive (Join-Path $work 'unpacked')
        New-Item -ItemType Directory $bin -Force | Out-Null
        foreach ($program in 'latchd', 'latch') {
            $new = Join-Path $bin ".$program.new.$PID.exe"
            $staged += $new
            Copy-Item ([IO.Path]::Combine($work, 'unpacked', $name, "$program.exe")) $new
            if ((Get-ProgramVersion $new $program) -ne $wanted) { throw "the downloaded $program does not run on this machine; nothing was changed" }
        }
        foreach ($program in 'latchd', 'latch') {
            # Windows does not replace a program that is running.
            try { Move-Item (Join-Path $bin ".$program.new.$PID.exe") (Join-Path $bin "$program.exe") -Force }
            catch { throw "cannot replace $program.exe in ${bin}: $($_.Exception.Message) If it is running, stop it and run this again." }
        }
        Write-Host "Installed latch and latchd $wanted in $bin."
        Set-LatchPath $bin
        Write-Host ''
        Write-Host 'Next, once Windows is supported: latchd, then latch init.'
    } finally {
        Remove-Item (@($work) + $staged) -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Get-File([string] $Url, [string] $Path) {
    try { Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Path }
    catch { throw "cannot download ${Url}: $($_.Exception.Message)" }
}

function Get-ProgramVersion([string] $Path, [string] $Name) {
    if (-not (Test-Path $Path -PathType Leaf)) { return $null }
    try { $answer = & $Path --version 2>$null } catch { return $null }
    if ("$answer" -match "^$Name (\d\S*)$") { return $Matches[1] }
}

# Negative when $A is older than $B, by the rules of semantic versioning.
function Compare-Version([string] $A, [string] $B) {
    $coreA, $preA = $A -split '-', 2
    $coreB, $preB = $B -split '-', 2
    $order = ([version] $coreA).CompareTo([version] $coreB)
    if ($order -ne 0) { return $order }
    if (-not $preA -or -not $preB) { return [int] [bool] $preB - [int] [bool] $preA }
    $partsA = $preA -split '\.'
    $partsB = $preB -split '\.'
    for ($i = 0; $i -lt [Math]::Min($partsA.Count, $partsB.Count); $i++) {
        $numberA = $partsA[$i] -match '^\d+$'
        $numberB = $partsB[$i] -match '^\d+$'
        $order = if ($numberA -and $numberB) { ([long] $partsA[$i]).CompareTo([long] $partsB[$i]) }
        elseif ($numberA) { -1 } elseif ($numberB) { 1 }
        else { [string]::CompareOrdinal($partsA[$i], $partsB[$i]) }
        if ($order -ne 0) { return $order }
    }
    return $partsA.Count - $partsB.Count
}

function Test-Provenance([string] $Archive) {
    $skipped = 'Only the checksum was checked: it finds a damaged download, not a forged release.'
    if ($ChecksumOnly) { Write-Host "Signature: not checked (-ChecksumOnly). $skipped"; return }
    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
        Write-Host "Signature: not checked, because gh is not installed. $skipped"
        return
    }
    $bundle = Join-Path $work 'provenance.sigstore.json'
    Get-File "$base/download/v$wanted/provenance.sigstore.json" $bundle
    $workflow = "$repository/.github/workflows/release.yml"
    & gh attestation verify $Archive --bundle $bundle --repo $repository --signer-workflow $workflow --source-ref "refs/tags/v$wanted"
    if ($LASTEXITCODE -ne 0) {
        throw "gh could not confirm that $repository built this archive; nothing was changed. If you accept that, use -ChecksumOnly."
    }
}

function Set-LatchPath([string] $Bin) {
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ("$user;$env:Path" -split ';' -contains $Bin) { return }
    if (-not $ModifyPath) {
        Write-Host "PATH: $Bin is not on it. Add it yourself, or run this again with -ModifyPath."
        return
    }
    [Environment]::SetEnvironmentVariable('Path', (@($user, $Bin) | Where-Object { $_ }) -join ';', 'User')
    Write-Host "PATH: added $Bin for your user. Open a new terminal to use it."
}

try { Install-Latch }
catch {
    [Console]::Error.WriteLine("latch install: $($_.Exception.Message)")
    exit 1
}
