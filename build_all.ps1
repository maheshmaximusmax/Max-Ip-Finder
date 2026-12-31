$ErrorActionPreference = 'Continue'
if (Test-Path Variable:PSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $false
}
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $root
New-Item -ItemType Directory -Force -Path (Join-Path $root 'build'), (Join-Path $root 'release') | Out-Null

function Find-ISCC {
    $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($p in @(
        'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
        'C:\Program Files\Inno Setup 6\ISCC.exe'
    )) {
        if (Test-Path -LiteralPath $p) { return $p }
    }
    return $null
}

$signScript = Join-Path $root 'scripts\sign_windows.ps1'
$signCmd = Join-Path $root 'scripts\sign_one.cmd'
$hasSignEnv = (([bool]$env:WINDOWS_CERT_PFX_PATH -or [bool]$env:WINDOWS_CERT_PFX_BASE64) -and [bool]$env:WINDOWS_CERT_PASSWORD)

Write-Host '[1/5] Building PyInstaller onedir payload...'
python -m PyInstaller --noconfirm --clean MaxIpFinder_onedir.spec
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller onedir build failed' }

Write-Host '[2/5] Building PyInstaller portable EXE...'
python -m PyInstaller --noconfirm --clean MaxIpFinder_portable.spec
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller portable build failed' }

Copy-Item -LiteralPath "$root\dist\Max Ip Finder Portable.exe" -Destination "$root\release\Max Ip Finder Portable.exe" -Force

# Sign application binary BEFORE packaging inside the installer so installed EXE & Portable EXE are both signed
if ($hasSignEnv -and (Test-Path -LiteralPath $signScript)) {
    Write-Host '[3/5] Signing Max Ip Finder.exe and Portable EXE...'
    $tempPfx = $null
    try {
        if (-not $env:WINDOWS_CERT_PFX_PATH -and $env:WINDOWS_CERT_PFX_BASE64) {
            $tempPfx = Join-Path ([IO.Path]::GetTempPath()) ("maxipfinder_build_" + [Guid]::NewGuid().ToString("N") + ".pfx")
            [IO.File]::WriteAllBytes($tempPfx, [Convert]::FromBase64String($env:WINDOWS_CERT_PFX_BASE64))
            $env:WINDOWS_CERT_PFX_PATH = $tempPfx
        }
        & powershell -NoProfile -ExecutionPolicy Bypass -File "$signScript" -Files "$root\dist\Max Ip Finder\Max Ip Finder.exe","$root\release\Max Ip Finder Portable.exe" -Description "Max Ip Finder"
        if ($LASTEXITCODE -ne 0) { throw 'Authenticode signing failed for app binaries' }
    }
    finally {
        if ($tempPfx -and (Test-Path -LiteralPath $tempPfx)) {
            Remove-Item -LiteralPath $tempPfx -Force -ErrorAction SilentlyContinue
            $env:WINDOWS_CERT_PFX_PATH = ''
        }
    }
} else {
    Write-Host '[3/5] Skipping Authenticode signing (no certificate configured — build will be unsigned).'
}

$iscc = Find-ISCC
if ($iscc) {
    Write-Host "[4/5] Compiling professional Inno Setup 6 installer via $iscc ..."
    $tempPfx = $null
    try {
        $isccArgs = @()
        if ($hasSignEnv -and (Test-Path -LiteralPath $signCmd)) {
            if (-not $env:WINDOWS_CERT_PFX_PATH -and $env:WINDOWS_CERT_PFX_BASE64) {
                $tempPfx = Join-Path ([IO.Path]::GetTempPath()) ("maxipfinder_inno_" + [Guid]::NewGuid().ToString("N") + ".pfx")
                [IO.File]::WriteAllBytes($tempPfx, [Convert]::FromBase64String($env:WINDOWS_CERT_PFX_BASE64))
                $env:WINDOWS_CERT_PFX_PATH = $tempPfx
            }
            $isccArgs += '/DSignConfigured=1'
            $isccArgs += "/Smaxsign=`$q$signCmd`$q `$f"
        }
        $isccArgs += (Join-Path $root 'installer\MaxIpFinder.iss')
        & $iscc @isccArgs
        if ($LASTEXITCODE -ne 0) { throw 'Inno Setup compilation failed' }
        Write-Host '[5/5] Inno Setup installer built cleanly.'
    }
    finally {
        if ($tempPfx -and (Test-Path -LiteralPath $tempPfx)) {
            Remove-Item -LiteralPath $tempPfx -Force -ErrorAction SilentlyContinue
            $env:WINDOWS_CERT_PFX_PATH = ''
        }
    }
} else {
    Write-Warning 'Inno Setup 6 (ISCC.exe) not found locally — falling back to built-in C# Setup wizard. Install Inno Setup 6 or use GitHub Actions release.yml for the Inno Setup installer.'
    $csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path -LiteralPath $csc)) {
        throw "Neither Inno Setup 6 nor .NET Framework compiler ($csc) was found."
    }

    Write-Host '[4/5] Compressing onedir payload to payload.zip...'
    $zipPath = Join-Path $root 'build\payload.zip'
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    python -c "import os, zipfile; src=r'$root\dist\Max Ip Finder'; dst=r'$zipPath'; zf=zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED, compresslevel=9); [zf.write(os.path.join(r,f), os.path.relpath(os.path.join(r,f), src).replace(os.sep,'/')) for r,_,fs in os.walk(src) for f in fs]; zf.close(); print('payload.zip bytes:', os.path.getsize(dst))"
    if ($LASTEXITCODE -ne 0) { throw 'payload.zip creation failed' }

    Write-Host '[5/5] Compiling fallback Uninstaller & Setup wizard...'
    $uninstExe = Join-Path $root 'build\Uninstall.exe'
    & $csc /nologo /target:winexe /optimize+ /platform:anycpu `
        /out:"$uninstExe" `
        /win32icon:"$root\assets\max_ip_finder.ico" `
        /win32manifest:"$root\installer\app.manifest" `
        /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll `
        "$root\installer\Uninstall.cs"
    if ($LASTEXITCODE -ne 0) { throw 'Uninstall.exe compile failed' }

    $setupExe = Join-Path $root 'release\Max Ip Finder Setup.exe'
    & $csc /nologo /target:winexe /optimize+ /platform:anycpu `
        /out:"$setupExe" `
        /win32icon:"$root\assets\max_ip_finder.ico" `
        /win32manifest:"$root\installer\app.manifest" `
        /resource:"$zipPath,payload.zip" `
        /resource:"$uninstExe,Uninstall.exe" `
        /resource:"$root\assets\max_ip_finder.ico,app.ico" `
        /resource:"$root\assets\logo_96.png,logo.png" `
        /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll `
        /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll `
        "$root\installer\Setup.cs"
    if ($LASTEXITCODE -ne 0) { throw 'Setup.exe compile failed' }
}

Write-Host 'Done!'
Get-ChildItem -LiteralPath "$root\release" -File | Select-Object Name, Length, LastWriteTime
