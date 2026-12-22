# ==============================================================================
# Setup Local Wi-Fi Access and Domain Name 'securefilesharingsystem'
# ==============================================================================

# Self-elevate if not running as Administrator
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList ("-NoProfile -ExecutionPolicy Bypass -File `"{0}`"" -f $MyInvocation.MyCommand.Path)
    Exit
}

Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "  Configuring 'securefilesharingsystem' for Local Wi-Fi Access" -ForegroundColor Cyan
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host ""

$hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
$hostsContent = Get-Content $hostsPath -Raw

if ($hostsContent -notmatch "securefilesharingsystem") {
    Write-Host "Adding domain mapping to hosts file..." -ForegroundColor Yellow
    $entry = "`r`n`r`n# Secure File Sharing System Local Domain`r`n127.0.0.1 securefilesharingsystem`r`n192.168.1.16 securefilesharingsystem`r`n127.0.0.1 securefilesharingsystem.local`r`n192.168.1.16 securefilesharingsystem.local`r`n"
    Add-Content -Path $hostsPath -Value $entry
    Write-Host "Domain mapped successfully." -ForegroundColor Green
} else {
    Write-Host "'securefilesharingsystem' is already present in hosts file." -ForegroundColor Green
}

Write-Host "Configuring Windows Firewall to allow Port 8000..." -ForegroundColor Yellow
try {
    Remove-NetFirewallRule -DisplayName "Secure File Sharing System (Port 8000)" -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName "Secure File Sharing System (Port 8000)" -Direction Inbound -Protocol TCP -LocalPort 8000 -Action Allow -Profile Any | Out-Null
    Write-Host "Firewall rule created successfully." -ForegroundColor Green
} catch {
    Write-Host "Note: Firewall command returned: $_" -ForegroundColor DarkGray
}

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "  SUCCESS! Access URLs:" -ForegroundColor Cyan
Write-Host "  On this PC:     http://securefilesharingsystem:8000/" -ForegroundColor Green
Write-Host "  On Same Wi-Fi:  http://192.168.1.16:8000/" -ForegroundColor Green
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host ""
Read-Host "Press Enter to exit..."
