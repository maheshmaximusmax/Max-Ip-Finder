$ErrorActionPreference = 'Continue'
if (Test-Path Variable:PSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $false
}
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $root
New-Item -ItemType Directory -Force -Path (Join-Path $root 'build'), (Join-Path $root 'release') | Out-Null

$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc)) {
    throw "Required .NET Framework compiler not found at $csc"
}

Write-Host '[1/5] Building PyInstaller onedir payload...'
python -m PyInstaller --noconfirm --clean MaxIpFinder_onedir.spec
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller onedir build failed' }

Write-Host '[2/5] Building PyInstaller portable EXE...'
python -m PyInstaller --noconfirm --clean MaxIpFinder_portable.spec
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller portable build failed' }

Write-Host '[3/5] Compressing onedir payload to payload.zip...'
$zipPath = Join-Path $root 'build\payload.zip'
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
python -c "import os, zipfile; src=r'$root\dist\Max Ip Finder'; dst=r'$zipPath'; zf=zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED, compresslevel=9); [zf.write(os.path.join(r,f), os.path.relpath(os.path.join(r,f), src).replace(os.sep,'/')) for r,_,fs in os.walk(src) for f in fs]; zf.close(); print('payload.zip bytes:', os.path.getsize(dst))"
if ($LASTEXITCODE -ne 0) { throw 'payload.zip creation failed' }

Write-Host '[4/5] Compiling Uninstaller...'
$uninstExe = Join-Path $root 'build\Uninstall.exe'
& $csc /nologo /target:winexe /optimize+ /platform:anycpu `
    /out:"$uninstExe" `
    /win32icon:"$root\assets\max_ip_finder.ico" `
    /win32manifest:"$root\installer\app.manifest" `
    /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll `
    "$root\installer\Uninstall.cs"
if ($LASTEXITCODE -ne 0) { throw 'Uninstall.exe compile failed' }

Write-Host '[5/5] Compiling single-file Setup wizard...'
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

Copy-Item -LiteralPath "$root\dist\Max Ip Finder Portable.exe" -Destination "$root\release\Max Ip Finder Portable.exe" -Force
Write-Host 'Done!'
Get-ChildItem -LiteralPath "$root\release" | Select-Object Name, Length, LastWriteTime
