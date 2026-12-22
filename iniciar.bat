@echo off
title DevGuard Auditoria - DevFeraBoy
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
    echo.
    echo [ERRO] O Node.js nao foi encontrado neste computador.
    echo Instale a versao 20 ou mais nova em https://nodejs.org
    echo Depois, clique duas vezes neste arquivo de novo.
    echo.
    pause
    exit /b 1
)

echo.
echo ==========================================
echo   DevGuard Auditoria - por DevFeraBoy
echo ==========================================
echo.
echo Iniciando o servidor local...
echo O navegador vai abrir em http://localhost:3000
echo.
echo Para encerrar, feche esta janela ou aperte Ctrl+C.
echo.

rem Abre o navegador depois de 2 segundos, dando tempo do servidor subir.
start "" /min powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 2; Start-Process 'http://localhost:3000'"

node server.js

echo.
echo O servidor foi encerrado.
pause
