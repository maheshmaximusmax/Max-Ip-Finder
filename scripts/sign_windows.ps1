param(
    [Parameter(Mandatory = $true)]
    [string[]]$Files,
    [string]$Description = "Max Ip Finder",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = 'Stop'

function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $kits = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if ($kits) { return $kits.FullName }
    return $null
}

$pfxPath = $env:WINDOWS_CERT_PFX_PATH
$pfxBase64 = $env:WINDOWS_CERT_PFX_BASE64
$pfxPassword = $env:WINDOWS_CERT_PASSWORD
$tempPfx = $null

if (-not $pfxPath -and -not $pfxBase64) {
    Write-Warning "[UNSIGNED] No code-signing certificate configured (set WINDOWS_CERT_PFX_BASE64 + WINDOWS_CERT_PASSWORD or WINDOWS_CERT_PFX_PATH)."
    exit 0
}

if (-not $pfxPassword) {
    Write-Warning "[UNSIGNED] Certificate provided without WINDOWS_CERT_PASSWORD; skipping Authenticode signing."
    exit 0
}

$signtool = Find-SignTool
if (-not $signtool) {
    throw "Code signing certificate was provided, but signtool.exe was not found on this machine."
}

try {
    if (-not $pfxPath -and $pfxBase64) {
        $tempPfx = Join-Path ([IO.Path]::GetTempPath()) ("maxipfinder_" + [Guid]::NewGuid().ToString("N") + ".pfx")
        [IO.File]::WriteAllBytes($tempPfx, [Convert]::FromBase64String($pfxBase64))
        $pfxPath = $tempPfx
    }

    foreach ($file in $Files) {
        if (-not (Test-Path -LiteralPath $file)) {
            throw "File not found for signing: $file"
        }
        Write-Host "Signing $file ..."
        & $signtool sign /f "$pfxPath" /p "$pfxPassword" /fd SHA256 /tr "$TimestampUrl" /td SHA256 /d "$Description" "$file"
        if ($LASTEXITCODE -ne 0) {
            throw "signtool sign failed for $file (exit $LASTEXITCODE)"
        }
        & $signtool verify /pa /all "$file"
        if ($LASTEXITCODE -ne 0) {
            throw "signtool verify failed for $file (exit $LASTEXITCODE)"
        }
        Write-Host "Verified Authenticode signature on $file"
    }
}
finally {
    if ($tempPfx -and (Test-Path -LiteralPath $tempPfx)) {
        Remove-Item -LiteralPath $tempPfx -Force -ErrorAction SilentlyContinue
    }
}
