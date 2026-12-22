@echo off
rem WinSCP's portable release (winscp.net), GPL. It is only ever run. Usage: tools\fetch-winscp.cmd DIRECTORY
setlocal
if "%~1"=="" (echo usage: %~nx0 DIRECTORY & exit /b 2)
set "NAME=WinSCP-6.7.2-Portable.zip"
set "SHA256=003abeb70e01674b3b817e0df748f5d431950cdc05c69f93908fa6ad5a716fd9"
if not exist "%~1\winscp" mkdir "%~1\winscp"
curl.exe -fsSL -o "%~1\%NAME%" "https://sourceforge.net/projects/winscp/files/WinSCP/6.7.2/%NAME%/download" || exit /b 1
certutil -hashfile "%~1\%NAME%" SHA256 | findstr /i /c:"%SHA256%" >nul || (echo %NAME% does not have the expected SHA-256 & exit /b 1)
tar -xf "%~1\%NAME%" -C "%~1\winscp" || exit /b 1
echo %~1\winscp
