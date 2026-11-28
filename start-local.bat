@echo off
title DSP Real-World Challenge 2569 - Exam Results Server
cd /d "%~dp0"
where node >nul 2>nul
if %errorlevel% neq 0 (
    echo [!] Node.js is not installed. Opening index.html directly in browser...
    start "" "%~dp0index.html"
    exit /b
)
echo Starting local secure server at http://127.0.0.1:3000 ...
start "" "http://127.0.0.1:3000"
node server.js
pause
