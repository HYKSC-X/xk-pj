@echo off
setlocal EnableExtensions
chcp 65001 >nul 2>nul
title xk-pj 安装
set "HERE=%~dp0"
set "NODE_EXE="

rem 1) PATH 里的 node
for /f "delims=" %%I in ('where node 2^>nul') do if not defined NODE_EXE set "NODE_EXE=%%I"

rem 2) DSH 自带的 node（桌面端装在 dsh-runtimes 下）
if not defined NODE_EXE if exist "%USERPROFILE%\.dsh\dsh-runtimes" (
  for /d %%D in ("%USERPROFILE%\.dsh\dsh-runtimes\*") do (
    if not defined NODE_EXE if exist "%%D\dependencies\node\bin\node.exe" set "NODE_EXE=%%D\dependencies\node\bin\node.exe"
  )
)

if not defined NODE_EXE (
  echo.
  echo [xk] 没找到 node。请先安装 Node.js 20 或更高版本，或确认 DSH 桌面端已装好。
  echo.
  pause
  exit /b 1
)

"%NODE_EXE%" "%HERE%tools\setup.mjs" %*
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" (echo [xk] 安装完成) else (echo [xk] 安装失败，退出码 %RC%)
pause
exit /b %RC%
