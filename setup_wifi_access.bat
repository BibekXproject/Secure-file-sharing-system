@echo off
:: ==============================================================================
:: Setup Local Wi-Fi Access and Domain Name 'securefilesharingsystem'
:: Run as Administrator to update Windows hosts and firewall
:: ==============================================================================

:: Check for administrative rights
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

echo ==============================================================
echo   Configuring 'securefilesharingsystem' for Local Wi-Fi Access
echo ==============================================================
echo.

:: 1. Add Domain mapping to Windows hosts file
set HOSTS_FILE=%SystemRoot%\System32\drivers\etc\hosts

findstr /i "securefilesharingsystem" "%HOSTS_FILE%" >nul
if %errorLevel% neq 0 (
    echo Adding 'securefilesharingsystem' to %HOSTS_FILE%...
    echo. >> "%HOSTS_FILE%"
    echo # Secure File Sharing System Local Domain >> "%HOSTS_FILE%"
    echo 127.0.0.1 securefilesharingsystem >> "%HOSTS_FILE%"
    echo 192.168.1.16 securefilesharingsystem >> "%HOSTS_FILE%"
    echo 127.0.0.1 securefilesharingsystem.local >> "%HOSTS_FILE%"
    echo 192.168.1.16 securefilesharingsystem.local >> "%HOSTS_FILE%"
    echo Domain name mapped successfully.
) else (
    echo 'securefilesharingsystem' is already configured in %HOSTS_FILE%.
)

echo.
:: 2. Configure Windows Defender Firewall to allow Port 8000 on Wi-Fi
echo Allowing inbound traffic on TCP Port 8000 in Windows Firewall...
netsh advfirewall firewall delete rule name="Secure File Sharing System (Port 8000)" >nul 2>&1
netsh advfirewall firewall add rule name="Secure File Sharing System (Port 8000)" dir=in action=allow protocol=TCP localport=8000 profile=any >nul

echo Firewall rule applied successfully.
echo.
echo ==============================================================
echo   CONFIGURATION COMPLETE!
echo ==============================================================
echo   You can now access the system:
echo.
echo   On this computer:
echo     http://securefilesharingsystem:8000/
echo     http://192.168.1.16:8000/
echo.
echo   On any phone or device on the same Wi-Fi:
echo     http://192.168.1.16:8000/
echo ==============================================================
echo.
pause
