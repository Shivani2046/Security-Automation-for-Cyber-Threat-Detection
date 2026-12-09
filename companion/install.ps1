# Registers "Open with ThreatShield" for the current user (no admin rights needed).
# Usage (PowerShell, from the companion folder):  .\install.ps1
# If you built ThreatShieldOpen.exe with PyInstaller, it is used automatically.

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe  = Join-Path $here "dist\ThreatShieldOpen.exe"

if (Test-Path $exe) {
    $command = "`"$exe`" `"%1`""
} else {
    $pythonw = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
    if (-not $pythonw) { throw "pythonw.exe not found. Install Python 3 or build the .exe first." }
    $script  = Join-Path $here "threatshield_open.py"
    $command = "`"$pythonw`" `"$script`" `"%1`""
}
$icon = Join-Path $here "threatshield.ico"

# 1) Right-click menu entry on every file type
$menu = "HKCU:\Software\Classes\*\shell\ThreatShield"
New-Item -Path "$menu\command" -Force | Out-Null
Set-ItemProperty -Path $menu -Name "(default)" -Value "Open with ThreatShield"
if (Test-Path $icon) { Set-ItemProperty -Path $menu -Name "Icon" -Value $icon }
Set-ItemProperty -Path "$menu\command" -Name "(default)" -Value $command

# 2) Appear in the "Open with" chooser
$app = "HKCU:\Software\Classes\Applications\ThreatShieldOpen.exe"
New-Item -Path "$app\shell\open\command" -Force | Out-Null
Set-ItemProperty -Path $app -Name "FriendlyAppName" -Value "ThreatShield"
Set-ItemProperty -Path "$app\shell\open\command" -Name "(default)" -Value $command
New-Item -Path "$app\SupportedTypes" -Force | Out-Null
foreach ($ext in ".pdf",".docx",".zip",".exe",".apk",".txt",".png",".jpg",".eml",".js",".vbs",".bat",".ps1",".msi",".rar",".7z") {
    Set-ItemProperty -Path "$app\SupportedTypes" -Name $ext -Value ""
    New-Item -Path "HKCU:\Software\Classes\$ext\OpenWithList\ThreatShieldOpen.exe" -Force | Out-Null
}

Write-Host "Installed. Right-click any file and choose 'Open with ThreatShield'." -ForegroundColor Green
Write-Host "Command: $command"
