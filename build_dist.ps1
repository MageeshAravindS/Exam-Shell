# =====================================================================
# ExamShell Master Build & Distribution Packager
# Builds self-contained release bundle and unified single-file installer.
# =====================================================================

$ErrorActionPreference = "Stop"

$workspaceRoot = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($workspaceRoot)) {
    $workspaceRoot = Get-Location
}

$distDir = Join-Path $workspaceRoot "dist\ExamShell-Release"
$setupExeRoot = Join-Path $workspaceRoot "dist\ExamShell-Setup.exe"

Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "         Building ExamShell Self-Contained Release Bundle      " -ForegroundColor Cyan
Write-Host "==============================================================" -ForegroundColor Cyan

# 0. Terminate lingering instances
Get-Process "ExamShell.App", "ExamShell.Watchdog", "ExamShell.Cli", "ExamShell.Installer" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# 1. Clean dist directory
if (Test-Path (Join-Path $workspaceRoot "dist")) {
    Write-Host "`n[1/6] Cleaning existing dist directory..." -ForegroundColor Yellow
    Remove-Item (Join-Path $workspaceRoot "dist") -Recurse -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Path $distDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $distDir "driver") -Force | Out-Null

# 2. Publish Main Solution
Write-Host "`n[2/6] Publishing ExamShell runtime & applications (win-x64)..." -ForegroundColor Green

# Publish Watchdog (Supervisor) as self-contained runtime base
dotnet publish "$workspaceRoot\src\ExamShell.Watchdog\ExamShell.Watchdog.csproj" `
    -c Release `
    -r win-x64 `
    --self-contained true `
    -p:PublishSingleFile=false `
    -o $distDir

# Publish App and Cli into same directory (sharing the runtime)
dotnet publish "$workspaceRoot\src\ExamShell.App\ExamShell.App.csproj" `
    -c Release `
    -r win-x64 `
    --self-contained false `
    -o $distDir

dotnet publish "$workspaceRoot\src\ExamShell.Cli\ExamShell.Cli.csproj" `
    -c Release `
    -r win-x64 `
    --self-contained false `
    -o $distDir

# Clean unnecessary symbol and xml doc files from release
Get-ChildItem -Path $distDir -Include *.pdb, *.xml -Recurse | Remove-Item -Force -ErrorAction SilentlyContinue

# 3. Bundle Native Driver & Signed Config
Write-Host "`n[3/6] Bundling Interception Kernel Driver and Signed Config..." -ForegroundColor Green

# Interception DLL
Copy-Item "$workspaceRoot\Interception\library\x64\interception.dll" $distDir -Force
Copy-Item "$workspaceRoot\Interception\library\x64\interception.dll" (Join-Path $distDir "driver") -Force

# Interception Installer
Copy-Item "$workspaceRoot\Interception\command line installer\install-interception.exe" (Join-Path $distDir "driver") -Force

# Re-sign and copy config
dotnet run --project "$workspaceRoot\src\ExamShell.Cli\ExamShell.Cli.csproj" -- config init --out (Join-Path $distDir "ExamShellConfig.json")

# 4. Generate Launcher & Setup batch helpers
Write-Host "`n[4/6] Generating Helper Launcher scripts..." -ForegroundColor Green

# Driver Setup Script (Install-Driver.bat)
$driverBat = @"
@echo off
:: ExamShell Interception Driver Installer
:: Must be run as Administrator
echo ===================================================
echo     Installing ExamShell Interception Driver
echo ===================================================
echo.
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [ERROR] Administrator privileges required.
    echo Please right-click this script and select 'Run as administrator'.
    pause
    exit /b 1
)

cd /d "%~dp0driver"
echo Running install-interception.exe /install...
install-interception.exe /install
echo.
echo [STATUS] Driver installation completed.
echo NOTE: If this is the first installation, a computer restart is required for the driver to engage.
echo.
pause
"@
Set-Content -Path (Join-Path $distDir "Install-Driver.bat") -Value $driverBat

# Master Launcher Script (Run-ExamShell.bat)
$runBat = @"
@echo off
:: ExamShell Live Launch Script
cd /d "%~dp0"
echo Starting ExamShell Watchdog Supervisor...
ExamShell.Watchdog.exe --supervisor %*
"@
Set-Content -Path (Join-Path $distDir "Run-ExamShell.bat") -Value $runBat

# Dev Mode Launcher (Run-DevMode.bat)
$devBat = @"
@echo off
:: ExamShell Dev Mode Launch Script (Ctrl+Shift+F12 to exit)
cd /d "%~dp0"
echo Starting ExamShell in Dev Mode...
ExamShell.Watchdog.exe --dev %*
"@
Set-Content -Path (Join-Path $distDir "Run-DevMode.bat") -Value $devBat

# VM Testing Launcher (Run-VmMode.bat)
$vmBat = @"
@echo off
:: ExamShell Virtual Machine Mode Launch Script (--allow-vm)
cd /d "%~dp0"
echo Starting ExamShell with VM execution permitted...
ExamShell.Watchdog.exe --allow-vm %*
"@
Set-Content -Path (Join-Path $distDir "Run-VmMode.bat") -Value $vmBat

# 5. Build Standalone Installer (ExamShell.Installer)
Write-Host "`n[5/6] Building ExamShell.Installer runtime..." -ForegroundColor Green

$installerDir = "$workspaceRoot\src\ExamShell.Installer"
$installerOut = Join-Path $workspaceRoot "dist\installer-bin"

dotnet publish "$installerDir\ExamShell.Installer.csproj" `
    -c Release `
    -r win-x64 `
    --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -o $installerOut

# 6. Stream-Zip Payload and Attach Overlay
Write-Host "`n[6/6] Packaging unified standalone installer (ExamShell-Setup.exe)..." -ForegroundColor Green

$payloadZip = Join-Path $workspaceRoot "dist\Payload.zip"
if (Test-Path $payloadZip) { Remove-Item $payloadZip -Force }

# Stream compression via .NET ZipFile (fast, low memory)
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($distDir, $payloadZip, [System.IO.Compression.CompressionLevel]::Fastest, $false)

# Create ExamShell-Setup.exe with payload overlay
$rawInstaller = Join-Path $installerOut "ExamShell.Installer.exe"
$installerBytes = [System.IO.File]::ReadAllBytes($rawInstaller)
$zipBytes = [System.IO.File]::ReadAllBytes($payloadZip)
$combinedBytes = New-Object byte[] ($installerBytes.Length + $zipBytes.Length)
[System.Buffer]::BlockCopy($installerBytes, 0, $combinedBytes, 0, $installerBytes.Length)
[System.Buffer]::BlockCopy($zipBytes, 0, $combinedBytes, $installerBytes.Length, $zipBytes.Length)

[System.IO.File]::WriteAllBytes($setupExeRoot, $combinedBytes)
Copy-Item $setupExeRoot (Join-Path $distDir "ExamShell-Setup.exe") -Force

# Cleanup temp files
Remove-Item $installerOut -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item $payloadZip -Force -ErrorAction SilentlyContinue

Write-Host "`n==============================================================" -ForegroundColor Cyan
Write-Host "               Build Completed Successfully!                  " -ForegroundColor Cyan
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "Single-File Installer: $setupExeRoot" -ForegroundColor Green
Write-Host "Release Directory    : $distDir" -ForegroundColor Yellow
Write-Host "`nInstaller File Size  : $([math]::Round((Get-Item $setupExeRoot).Length / 1MB, 2)) MB" -ForegroundColor Cyan
