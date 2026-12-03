@echo off
cd /d "%~dp0"
powershell -NoProfile -Command "Start-Process -FilePath '%~dp0sentinella.exe' -ArgumentList '-open' -WorkingDirectory '%~dp0' -Verb RunAs"
