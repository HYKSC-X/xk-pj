@echo off
setlocal EnableExtensions
chcp 65001 >nul 2>nul
title xk-pj 卸载
set "HERE=%~dp0"
set "NODE_EXE="
for /f "delims=" %%I in ('where node 2^>nul') do if not defined NODE_EXE set "NODE_EXE=%%I"
if not defined NODE_EXE if exist "%USERPROFILE%\.dsh\dsh-runtimes" (
  for /d %%D in ("%USERPROFILE%\.dsh\dsh-runtimes\*") do (
    if not defined NODE_EXE if exist "%%D\dependencies\node\bin\node.exe" set "NODE_EXE=%%D\dependencies\node\bin\node.exe"
  )
)
if not defined NODE_EXE (
  echo [xk] 没找到 node。
  pause
  exit /b 1
)
"%NODE_EXE%" "%HERE%tools\unsetup.mjs" %*
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" (echo [xk] 卸载完成，重启 DSH 生效) else (echo [xk] 卸载失败，退出码 %RC%)
pause
exit /b %RC%
