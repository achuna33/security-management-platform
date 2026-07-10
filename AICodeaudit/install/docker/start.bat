@echo off
setlocal EnableDelayedExpansion

REM AICodeaudit + Dify 一键启动（Windows）
REM 适用于已执行过 install\install.bat 的环境

set "ROOT_DIR=%~dp0..\.."
pushd "%ROOT_DIR%"

set "DO_BUILD=0"
set "NO_WAIT=0"

:parse_args
if "%~1"=="" goto args_done
if /i "%~1"=="--build" (set "DO_BUILD=1" & shift & goto parse_args)
if /i "%~1"=="--no-wait" (set "NO_WAIT=1" & shift & goto parse_args)
if /i "%~1"=="-h" goto show_help
if /i "%~1"=="--help" goto show_help
echo [ERR] 未知参数: %~1
goto show_help

:show_help
echo 用法: start.bat [--build] [--no-wait]
echo   启动已安装容器（默认不重建镜像）
echo   首次部署请先执行 install\install.bat
exit /b 1

:args_done

echo [INFO] AICodeaudit 一键启动
echo [INFO] 工作目录: %CD%

where docker >nul 2>&1 || (echo [ERR] 未找到 docker & exit /b 1)
docker info >nul 2>&1 || (echo [ERR] 请启动 Docker Desktop & exit /b 1)

docker compose version >nul 2>&1 && (set "COMPOSE=docker compose") || set "COMPOSE=docker-compose"
%COMPOSE% version >nul 2>&1 || (echo [ERR] 需要 Docker Compose & exit /b 1)

if not exist ".env" (
  echo [ERR] 未找到 .env，请先执行 install\install.bat
  exit /b 1
)

call :ensure_jwt_secret
call :ensure_admin_initial_password
call :ensure_license_bootstrap_secret

call :read_env_var DIFY_DOCKER_DIR
if "!DIFY_DOCKER_DIR_VAL!"=="" (
  echo [ERR] .env 未配置 DIFY_DOCKER_DIR，请先执行 install\install.bat
  exit /b 1
)
call :validate_dify_docker_dir "!DIFY_DOCKER_DIR_VAL!"
if errorlevel 1 exit /b 1
for %%I in ("!DIFY_DOCKER_DIR_VAL!") do set "DIFY_DOCKER_ABS=%%~fI"
if not exist "!DIFY_DOCKER_ABS!\.env" (
  echo [ERR] Dify .env 不存在: !DIFY_DOCKER_ABS!\.env，请先 install\install.bat
  exit /b 1
)

if "!DO_BUILD!"=="0" (
  call :ensure_images_exist
  if errorlevel 1 exit /b 1
)

call :read_env_var APP_PORT
if "!APP_PORT_VAL!"=="" set "APP_PORT_VAL=8081"

echo [INFO] 校验 Compose 配置 ...
%COMPOSE% config >nul || (echo [ERR] compose config 失败 & exit /b 1)

if "!DO_BUILD!"=="1" (
  echo [INFO] 重建 backend / frontend 镜像并启动 ...
  %COMPOSE% up -d --build
) else (
  echo [INFO] 启动容器（不重建镜像）...
  %COMPOSE% up -d
)
if errorlevel 1 exit /b 1

if "!NO_WAIT!"=="0" (
  call :wait_for_app !APP_PORT_VAL!
  if errorlevel 1 exit /b 1
) else (
  echo [WARN] 已跳过就绪等待（--no-wait）
)

%COMPOSE% ps

call :read_env_var DIFY_VERSION
if "!DIFY_VERSION_VAL!"=="" set "DIFY_VERSION_VAL=1.11.4"

echo.
echo [INFO] ========== 启动完成 ==========
echo   AICodeaudit : http://localhost:!APP_PORT_VAL!
echo   License     : http://localhost:!APP_PORT_VAL!/license
echo   Dify        : http://localhost:80  (官方版本 !DIFY_VERSION_VAL!)
call :read_env_var ADMIN_INITIAL_PASSWORD
if defined ADMIN_INITIAL_PASSWORD_VAL (
  echo   管理员账号  : admin / !ADMIN_INITIAL_PASSWORD_VAL!  （请登录后立即修改密码）
) else (
  echo   管理员账号  : admin  （初始密码见 backend 日志或 .env ADMIN_INITIAL_PASSWORD）
)
if not "!DIFY_DOCKER_DIR_VAL!"=="" (
  for %%I in ("!DIFY_DOCKER_DIR_VAL!") do echo   Dify 目录   : %%~fI
)

popd
exit /b 0

:validate_dify_docker_dir
set "CHECK_DIR=%~1"
for %%I in ("!CHECK_DIR!") do set "CHECK_ABS=%%~fI"
if exist "!CHECK_ABS!\docker-compose.yaml" exit /b 0
if exist "!CHECK_ABS!\docker-compose.yml" exit /b 0
echo [ERR] DIFY_DOCKER_DIR 无效（缺少 compose 文件）: !CHECK_ABS!
exit /b 1

:ensure_images_exist
set "MISSING="
set "HAS_backend="
set "HAS_frontend="
for /f "delims=" %%i in ('%COMPOSE% images -q backend 2^>nul') do set "HAS_backend=1"
for /f "delims=" %%i in ('%COMPOSE% images -q frontend 2^>nul') do set "HAS_frontend=1"
if not defined HAS_backend (
  for /f "delims=" %%i in ('%COMPOSE% config --images 2^>nul ^| findstr /R "^backend "') do set "HAS_backend=1"
)
if not defined HAS_frontend (
  for /f "delims=" %%i in ('%COMPOSE% config --images 2^>nul ^| findstr /R "^frontend "') do set "HAS_frontend=1"
)
if not defined HAS_backend set "MISSING=!MISSING! backend"
if not defined HAS_frontend set "MISSING=!MISSING! frontend"
if defined MISSING (
  echo [ERR] 未发现!MISSING! 镜像，请先 install\install.bat 或 start.bat --build
  exit /b 1
)
exit /b 0

:wait_for_app
set "WAIT_PORT=%~1"
echo [INFO] 等待服务就绪（AICodeaudit + Dify）...
powershell -NoProfile -Command ^
  "$p=%WAIT_PORT%; $appOk=$false; $difyOk=$false; 1..60 | ForEach-Object {" ^
  "  if (-not $appOk) { try { $r=Invoke-WebRequest -Uri ('http://127.0.0.1:'+$p+'/api/license/status') -UseBasicParsing -TimeoutSec 5; if ($r.StatusCode -ge 200 -and $r.StatusCode -lt 400) { $appOk=$true; Write-Host '[INFO] AICodeaudit 已就绪' } } catch {} };" ^
  "  if (-not $difyOk) { try { $r=Invoke-WebRequest -Uri 'http://127.0.0.1:80/' -UseBasicParsing -TimeoutSec 5; if ($r.StatusCode -ge 200 -and $r.StatusCode -lt 400) { $difyOk=$true; Write-Host '[INFO] Dify 已就绪' } } catch {} };" ^
  "  if ($appOk -and $difyOk) { exit 0 }; Start-Sleep -Seconds 5 }; if (-not $appOk) { exit 2 } elseif (-not $difyOk) { exit 3 } else { exit 0 }"
if errorlevel 3 (
  echo [WARN] Dify 在 300s 内未响应，AI 审计功能可能不可用
  exit /b 0
)
if errorlevel 1 (
  echo [ERR] AICodeaudit 在 300s 内未就绪，请检查: docker compose logs backend
  %COMPOSE% ps
  exit /b 1
)
exit /b 0

:ensure_license_bootstrap_secret
set "NEED_BOOTSTRAP="
set "BOOTSTRAP_VAL="
for /f "usebackq tokens=1,* delims==" %%a in (".env") do (
  if /i "%%a"=="LICENSE_BOOTSTRAP_SECRET" set "BOOTSTRAP_VAL=%%b"
)
if not defined BOOTSTRAP_VAL set "NEED_BOOTSTRAP=1"
if /i "!BOOTSTRAP_VAL!"=="changeme" set "NEED_BOOTSTRAP=1"
if /i "!BOOTSTRAP_VAL!"=="password" set "NEED_BOOTSTRAP=1"
if defined NEED_BOOTSTRAP (
  call :jwt_random_secret RAND_BOOTSTRAP
  call :set_env_var LICENSE_BOOTSTRAP_SECRET !RAND_BOOTSTRAP!
  echo [INFO] 已生成 LICENSE_BOOTSTRAP_SECRET（写入 .env，/license 页首次上传时填写）
)
exit /b 0

:ensure_admin_initial_password
set "NEED_ADMIN_PW="
set "ADMIN_PW_VAL="
for /f "usebackq tokens=1,* delims==" %%a in (".env") do (
  if /i "%%a"=="ADMIN_INITIAL_PASSWORD" set "ADMIN_PW_VAL=%%b"
)
if not defined ADMIN_PW_VAL set "NEED_ADMIN_PW=1"
if /i "!ADMIN_PW_VAL!"=="123456" set "NEED_ADMIN_PW=1"
if /i "!ADMIN_PW_VAL!"=="changeme" set "NEED_ADMIN_PW=1"
if /i "!ADMIN_PW_VAL!"=="password" set "NEED_ADMIN_PW=1"
if defined NEED_ADMIN_PW (
  call :random_password RAND_ADMIN_PW
  call :set_env_var ADMIN_INITIAL_PASSWORD !RAND_ADMIN_PW!
  echo [INFO] 已生成 ADMIN_INITIAL_PASSWORD（写入 .env；仅对首次创建的 admin 用户生效）
)
exit /b 0

:ensure_jwt_secret
set "NEED_JWT="
set "JWT_VAL="
for /f "usebackq tokens=1,* delims==" %%a in (".env") do (
  if /i "%%a"=="JWT_SECRET" set "JWT_VAL=%%b"
)
if not defined JWT_VAL set "NEED_JWT=1"
if /i "!JWT_VAL!"=="your-secret-key" set "NEED_JWT=1"
if /i "!JWT_VAL!"=="changeme" set "NEED_JWT=1"
if /i "!JWT_VAL!"=="change_this_password" set "NEED_JWT=1"
if defined NEED_JWT (
  call :jwt_random_secret RAND_JWT
  call :set_env_var JWT_SECRET !RAND_JWT!
  echo [INFO] 已生成随机 JWT_SECRET（写入 .env，重启 backend 后旧 JWT 将失效）
)
exit /b 0

:random_password
for /f %%a in ('powershell -NoProfile -Command "[guid]::NewGuid().ToString('N').Substring(0,24)"') do set "%~1=%%a"
exit /b 0

:jwt_random_secret
for /f %%a in ('powershell -NoProfile -Command "$b=New-Object byte[] 48; (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($b); [Convert]::ToBase64String($b)"') do set "%~1=%%a"
exit /b 0

:set_env_var
powershell -NoProfile -Command ^
  "$k='%~1'; $v='%~2'; $p=Join-Path (Get-Location) '.env';" ^
  "$lines=@(); if (Test-Path $p) { $lines=Get-Content $p }; $hit=$false;" ^
  "$lines = $lines | ForEach-Object { if ($_ -match ('^\s*' + [regex]::Escape($k) + '=')) { $hit=$true; $k+'='+$v } else { $_ } };" ^
  "if (-not $hit) { $lines += ($k+'='+$v) }; $lines | Set-Content $p -Encoding utf8"
exit /b 0

:read_env_var
set "%~1_VAL="
for /f "usebackq tokens=1,* delims==" %%a in (".env") do (
  if /i "%%a"=="%~1" set "%~1_VAL=%%b"
)
exit /b 0
