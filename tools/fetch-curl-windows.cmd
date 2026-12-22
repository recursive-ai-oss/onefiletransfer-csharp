@echo off
rem The official curl build for Windows (curl.se/windows), which uses LibreSSL and so reads PEM certificates and keys. It is
rem run only, by the tests, when it comes first on PATH. Usage: tools\fetch-curl-windows.cmd DIRECTORY
setlocal
if "%~1"=="" (echo usage: %~nx0 DIRECTORY & exit /b 2)
set "NAME=curl-8.24.0_4-win64-mingw"
set "SHA256=0dde57adcdb805c3eb0a1200d944527c19c16bddc84c5465ce3efdad7b4e4064"
if not exist "%~1" mkdir "%~1"
curl.exe -fsSL -o "%~1\%NAME%.zip" "https://curl.se/windows/dl-8.24.0_4/%NAME%.zip" || exit /b 1
certutil -hashfile "%~1\%NAME%.zip" SHA256 | findstr /i /c:"%SHA256%" >nul || (echo %NAME%.zip does not have the expected SHA-256 & exit /b 1)
tar -xf "%~1\%NAME%.zip" -C "%~1" || exit /b 1
echo %~1\%NAME%\bin
