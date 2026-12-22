# Signs the programs in the Windows archives and packs them again. Run by the
# release workflow, only when the secrets exist.
#
#   packaging/sign-windows.ps1 <unsigned directory> <output directory>
#
# From the environment: CERTIFICATE_PFX (base64) and CERTIFICATE_PASSWORD.
#
# To verify: this has never run. Certificate authorities now keep the keys of
# new code signing certificates in hardware or in a cloud service, and then
# there is no .pfx file. Such a certificate needs the vendor's own signing
# command in place of signtool's /f.
param(
    [Parameter(Mandatory)] [string] $Unsigned,
    [Parameter(Mandatory)] [string] $Out
)
$ErrorActionPreference = 'Stop'

$work = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
New-Item -ItemType Directory $work, $Out -Force | Out-Null
$pfx = Join-Path $work 'certificate.pfx'
try {
    [IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:CERTIFICATE_PFX))
    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\*\x64\signtool.exe'
    $signtool = Get-ChildItem $kits | Sort-Object { [version] $_.Directory.Parent.Name } | Select-Object -Last 1
    if (-not $signtool) { throw 'signtool.exe was not found' }
    foreach ($archive in Get-ChildItem $Unsigned -Filter '*.zip') {
        $name = $archive.BaseName
        Expand-Archive $archive.FullName $work
        $programs = (Get-ChildItem (Join-Path $work $name) -Filter '*.exe').FullName
        & $signtool.FullName sign /f $pfx /p $env:CERTIFICATE_PASSWORD /fd sha256 /tr http://timestamp.digicert.com /td sha256 $programs
        if ($LASTEXITCODE -ne 0) { throw "signtool sign failed: $LASTEXITCODE" }
        & $signtool.FullName verify /pa $programs
        if ($LASTEXITCODE -ne 0) { throw "signtool verify failed: $LASTEXITCODE" }
        $files = (Get-ChildItem (Join-Path $work $name)).FullName
        python (Join-Path $PSScriptRoot 'archive.py') (Join-Path $Out "$name.zip") $name $files
        if ($LASTEXITCODE -ne 0) { throw 'packing failed' }
    }
} finally {
    Remove-Item $work -Recurse -Force
}
