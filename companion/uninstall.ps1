# Removes the ThreatShield file handler for the current user.
Remove-Item -Path "HKCU:\Software\Classes\*\shell\ThreatShield" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "HKCU:\Software\Classes\Applications\ThreatShieldOpen.exe" -Recurse -Force -ErrorAction SilentlyContinue
foreach ($ext in ".pdf",".docx",".zip",".exe",".apk",".txt",".png",".jpg",".eml",".js",".vbs",".bat",".ps1",".msi",".rar",".7z") {
    Remove-Item -Path "HKCU:\Software\Classes\$ext\OpenWithList\ThreatShieldOpen.exe" -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "ThreatShield file handler removed." -ForegroundColor Yellow
