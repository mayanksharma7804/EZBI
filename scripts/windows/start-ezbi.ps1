# Start EZBI on Windows (WSL2) and keep it running until stop-ezbi.ps1.
# WSL shuts an idle distro down after a minute or so; a hidden `sleep infinity` keeps it alive,
# so the Chrome extension can always reach http://localhost:8000.
#
#   powershell -ExecutionPolicy Bypass -File scripts\windows\start-ezbi.ps1
param([string]$Distro = "Ubuntu-24.04")

$repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$wslRepo = (wsl.exe -d $Distro -u root -- wslpath -a "$repo").Trim()

Write-Host "Starting EZBI in WSL ($Distro)..."
wsl.exe -d $Distro -u root -- bash -c "cd '$wslRepo' && bash scripts/ezbi.sh up"

$keeper = Get-CimInstance Win32_Process -Filter "Name='wsl.exe'" |
    Where-Object { $_.CommandLine -like "*ezbi-keepalive*" }
if (-not $keeper) {
    # Created through WMI so it does not belong to this console's process tree: closing the
    # terminal that ran this script does not stop EZBI. 0x08000000 = CREATE_NO_WINDOW.
    $cmd = "wsl.exe -d $Distro -u root -- bash -c `"exec -a ezbi-keepalive sleep infinity`""
    $startup = New-CimInstance -ClassName Win32_ProcessStartup -ClientOnly -Property @{ ShowWindow = [uint16]0 }
    Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
        CommandLine = $cmd; ProcessStartupInformation = $startup } | Out-Null
}
Write-Host ""
Write-Host "EZBI is running at http://localhost:8000 (paste the API key above into the extension's options)."
Write-Host "Stop it with: powershell -ExecutionPolicy Bypass -File scripts\windows\stop-ezbi.ps1"
