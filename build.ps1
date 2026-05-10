param(
    [switch]$NoClean
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$pyinstaller = Get-Command pyinstaller -ErrorAction SilentlyContinue
if (-not $pyinstaller) {
    Write-Host "pyinstaller is not installed in this environment." -ForegroundColor Yellow
    Write-Host "Install it with: pip install pyinstaller"
    exit 1
}

if (-not $NoClean) {
    if (Test-Path "build") { Remove-Item -Recurse -Force "build" }
    if (Test-Path "dist") { Remove-Item -Recurse -Force "dist" }
    Get-ChildItem -Filter "*.spec" | Remove-Item -Force -ErrorAction SilentlyContinue
}

Write-Host "Building CLI (onedir)..." -ForegroundColor Cyan
pyinstaller --clean --onedir --name stegtool main/stegtool_prototype.py

$tkCheck = "import tkinter as tk; r=tk.Tk(); r.destroy(); print('ok')"
cmd /c "python -c ""$tkCheck"" 1>nul 2>nul"
$tkOk = $LASTEXITCODE -eq 0

if ($tkOk) {
    Write-Host "Building GUI (onedir)..." -ForegroundColor Cyan
    pyinstaller --clean --onedir --windowed --name stegtool-gui main/stegtool_gui.py
    Write-Host "GUI:  dist/stegtool-gui\\stegtool-gui.exe"
} else {
    Write-Host "Skipping GUI build: Tcl/Tk runtime is not usable in current Python install." -ForegroundColor Yellow
    Write-Host "Repair Python (enable Tcl/Tk) and rerun build.ps1 to generate GUI package."
}

Write-Host "Build complete." -ForegroundColor Green
Write-Host "CLI:  dist/stegtool\\stegtool.exe"
