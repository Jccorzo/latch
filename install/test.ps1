# Tests install.ps1 against made-up releases on a local HTTP server.
#
#   pwsh install/test.ps1
#
# Written to run on Linux too, where the made-up programs are shell scripts and
# the variables that say "Windows on AMD64" are set by hand. That tests the
# script's logic, not Windows: replacing a running program and writing the
# user's PATH are not covered. Needs python3 for the server.

$ErrorActionPreference = 'Stop'
if ($env:OS -eq 'Windows_NT') { throw 'the made-up programs are shell scripts; run this on Linux or macOS' }

$root = Join-Path ([IO.Path]::GetTempPath()) ('latch-ps1-test.' + [IO.Path]::GetRandomFileName())
$script = Join-Path $PSScriptRoot 'install.ps1'
$archiver = [IO.Path]::Combine($PSScriptRoot, '..', 'packaging', 'archive.py')
$python = (Get-Command python3).Source
$target = 'x86_64-pc-windows-msvc'
$server = $null

function New-Release([string] $Version, [string] $Damage) {
    $name = "latch-v$Version-$target"
    $programs = [IO.Path]::Combine($root, 'build', $name)
    $dir = [IO.Path]::Combine($root, 'www', 'download', "v$Version")
    New-Item -ItemType Directory $programs, $dir -Force | Out-Null
    $files = foreach ($program in 'latch', 'latchd') {
        $path = Join-Path $programs "$program.exe"
        [IO.File]::WriteAllText($path, "#!/bin/sh`necho `"$program $Version`"`n")
        chmod 755 $path
        $path
    }
    & $python $archiver "$dir/$name.zip" $name $files
    $hash = (Get-FileHash "$dir/$name.zip").Hash.ToLowerInvariant()
    if ($Damage -eq 'changed') { Add-Content "$dir/$name.zip" 'x' }
    if ($Damage -eq 'missing') { Remove-Item "$dir/$name.zip" }
    [IO.File]::WriteAllText("$dir/SHA256SUMS", "$hash  $name.zip`n")
}

function Test-Install([string] $What, [string[]] $Options, [int] $Exit, [string] $Says, [string] $Installed) {
    # Expand-Archive on Linux drops the executable bit, which Windows does
    # not have. The wrapper puts it back on the staged copy.
    $output = & pwsh -NoProfile -File (Join-Path $root 'run.ps1') @Options 2>&1 | Out-String
    if ($LASTEXITCODE -ne $Exit) { throw "${What}: ended with $LASTEXITCODE, expected $Exit`n$output" }
    if (-not $output.Contains($Says)) { throw "${What}: did not say `"$Says`"`n$output" }
    $bin = [IO.Path]::Combine($root, 'home', '.latch', 'bin')
    $files = (Get-ChildItem $bin -Force -ErrorAction SilentlyContinue | ForEach-Object Name | Sort-Object) -join ' '
    if ($Installed) {
        if ($files -ne 'latch.exe latchd.exe') { throw "${What}: found $files" }
        foreach ($program in 'latch', 'latchd') {
            $answer = & "$bin/$program.exe" --version
            if ($answer -ne "$program $Installed") { throw "${What}: $program says $answer" }
        }
    } elseif ($files) { throw "${What}: left $files behind" }
    if (Get-ChildItem ([IO.Path]::GetTempPath()) -Filter 'latch-install.*') { throw "${What}: left a temporary directory" }
    Write-Host "ok: $What"
}

try {
    New-Item -ItemType Directory "$root/www/latest", "$root/home" -Force | Out-Null
    New-Release 0.9.0
    New-Release 0.10.0
    New-Release 0.10.0-rc.1
    New-Release 1.0.0 changed
    New-Release 1.0.1 missing
    New-Item -ItemType SymbolicLink "$root/www/latest/download" -Target "$root/www/download/v0.10.0" | Out-Null
    [IO.File]::WriteAllText("$root/run.ps1", @"
function Copy-Item { Microsoft.PowerShell.Management\Copy-Item @args; chmod 755 `$args[1] }
. '$script' @args
exit `$LASTEXITCODE
"@)
    [IO.File]::WriteAllText("$root/server.py", @'
import functools, http.server, sys
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=sys.argv[1])
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
print(server.server_port, flush=True)
server.serve_forever()
'@)
    $server = Start-Process $python "$root/server.py", "$root/www" -PassThru -RedirectStandardOutput "$root/port" -RedirectStandardError "$root/server.log"
    while (-not (Get-Content "$root/port" -ErrorAction SilentlyContinue)) { Start-Sleep -Milliseconds 100 }

    $env:LATCH_BASE_URL = "http://127.0.0.1:$((Get-Content "$root/port").Trim())"
    $env:PROCESSOR_ARCHITECTURE = 'AMD64'
    $env:USERPROFILE = "$root/home"
    Test-Install 'not Windows' @() 1 'this script is for Windows'
    $env:OS = 'Windows_NT'
    Test-Install 'refuses without the switch' @() 1 'does not support Windows yet'
    $go = '-IgnoreUnsupported', '-ChecksumOnly'
    Test-Install 'wrong checksum' ($go + '-Version', '1.0.0') 1 'is wrong; nothing was changed'
    Test-Install 'missing file' ($go + '-Version', '1.0.1') 1 'cannot download'
    Test-Install 'no such release' ($go + '-Version', '7.7.7') 1 'cannot download'
    Test-Install 'bad version' ($go + '-Version', '../x') 1 'is not a version'
    Test-Install 'named version' ($go + '-Version', 'v0.9.0') 0 'Installed latch and latchd 0.9.0' 0.9.0
    Test-Install 'failure keeps the old one' ($go + '-Version', '1.0.0') 1 'is wrong' 0.9.0
    Test-Install 'upgrade to the latest' $go 0 'Installed latch and latchd 0.10.0' 0.10.0
    Test-Install 'run again' $go 0 'already installed' 0.10.0
    Test-Install 'downgrade' ($go + '-Version', '0.9.0') 1 'newer than 0.9.0' 0.10.0
    Test-Install 'downgrade to a pre-release' ($go + '-Version', '0.10.0-rc.1') 1 'newer than 0.10.0-rc.1' 0.10.0
    Test-Install 'allowed downgrade' ($go + '-Version', '0.9.0', '-AllowDowngrade') 0 'Installed' 0.9.0
    $env:PROCESSOR_ARCHITECTURE = 'ARM64'
    Test-Install 'unsupported machine' $go 1 'no Latch build for Windows on ARM64' 0.9.0
    Write-Host 'install.ps1: all tests passed'
} finally {
    if ($server) { Stop-Process $server }
    Remove-Item $root -Recurse -Force
}
