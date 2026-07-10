@echo off
setlocal EnableDelayedExpansion

REM AICodeaudit + Dify 状态查看（Windows）

set "ROOT_DIR=%~dp0..\.."
pushd "%ROOT_DIR%"

echo [INFO] AICodeaudit 服务状态
echo [INFO] 工作目录: %CD%

where docker >nul 2>&1 || (echo [ERR] 未找到 docker & exit /b 1)
docker info >nul 2>&1 || (echo [ERR] 请启动 Docker Desktop & exit /b 1)

docker compose version >nul 2>&1 && (set "COMPOSE=docker compose") || set "COMPOSE=docker-compose"
%COMPOSE% version >nul 2>&1 || (echo [ERR] 需要 Docker Compose & exit /b 1)

if not exist ".env" echo [WARN] 未找到 .env，可能尚未安装

echo.
%COMPOSE% ps

call :read_env_var APP_PORT
if "!APP_PORT_VAL!"=="" set "APP_PORT_VAL=8081"

echo.
echo [INFO] ========== 服务状态 ==========
call :check_http "http://127.0.0.1:!APP_PORT_VAL!/api/license/status" APP_OK
if "!APP_OK!"=="1" (
  echo   AICodeaudit : 正常 ^(http://localhost:!APP_PORT_VAL!^)
) else (
  echo   AICodeaudit : 不可访问
)
call :check_http "http://127.0.0.1:80/" DIFY_OK
if "!DIFY_OK!"=="1" (
  echo   Dify        : 可访问 ^(http://localhost:80^)
) else (
  echo   Dify        : 不可访问
)
echo.

popd
exit /b 0

:check_http
set "%~2=0"
powershell -NoProfile -Command "try { $r=Invoke-WebRequest -Uri '%~1' -UseBasicParsing -TimeoutSec 5; if ($r.StatusCode -ge 200 -and $r.StatusCode -lt 400) { exit 0 } else { exit 1 } } catch { exit 1 }"
if not errorlevel 1 set "%~2=1"
exit /b 0

:read_env_var
set "%~1_VAL="
for /f "usebackq tokens=1,* delims==" %%a in (".env") do (
  if /i "%%a"=="%~1" set "%~1_VAL=%%b"
)
exit /b 0
