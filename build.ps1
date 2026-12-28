# Rebuild NetStatMonitor.exe
# If an icon.ico file exists in this folder, it is embedded into the exe.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$pyArgs = @("-m", "PyInstaller", "--noconfirm", "--onefile", "--windowed",
            "--name", "NetStatMonitor")

if (Test-Path ".\icon.ico") {
    $pyArgs += @("--icon", "icon.ico")
    Write-Host "Embedding icon.ico" -ForegroundColor Green
} else {
    Write-Host "No icon.ico found - exe will use the default PyInstaller icon." -ForegroundColor Yellow
    Write-Host "Drop your icon.ico in this folder and re-run build.ps1 to embed it."
}

foreach ($f in @("logo_light.png", "logo_dark.png")) {
    if (Test-Path ".\$f") {
        $pyArgs += @("--add-data", "$f;.")
        Write-Host "Bundling $f" -ForegroundColor Green
    }
}

python @pyArgs netstat_monitor.py
Write-Host "Done -> dist\NetStatMonitor.exe" -ForegroundColor Green