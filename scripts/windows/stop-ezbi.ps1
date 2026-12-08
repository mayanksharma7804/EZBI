# Stop EZBI and let WSL go idle again.
#   powershell -ExecutionPolicy Bypass -File scripts\windows\stop-ezbi.ps1
param([string]$Distro = "Ubuntu-24.04")

$repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$wslRepo = (wsl.exe -d $Distro -u root -- wslpath -a "$repo").Trim()
wsl.exe -d $Distro -u root -- bash -c "cd '$wslRepo' && docker compose down"

Get-CimInstance Win32_Process -Filter "Name='wsl.exe'" |
    Where-Object { $_.CommandLine -like "*ezbi-keepalive*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Write-Host "EZBI stopped."
