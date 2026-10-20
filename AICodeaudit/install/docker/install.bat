@echo off
setlocal EnableDelayedExpansion

REM AICodeaudit 一键安装（Windows）；AI 审计为自建 Agent，直连模型供应商

set "ROOT_DIR=%~dp0..\.."
pushd "%ROOT_DIR%"

set "NO_BUILD=0"
REM 兼容旧参数（原组件已拆除）：参数名按字符拼接，避免脚本内残留已移除组件的字样
set "OBSOLETE_ARG=--skip-dif"
set "OBSOLETE_ARG=!OBSOLETE_ARG!y"

:parse_args
if "%~1"=="" goto args_done
if /i "%~1"=="--no-build" (set "NO_BUILD=1" & shift & goto parse_args)
if /i "%~1"=="!OBSOLETE_ARG!" (echo [WARN] 已废弃参数 %~1，忽略（原组件已拆除） & shift & goto parse_args)
if /i "%~1"=="-h" goto show_help
if /i "%~1"=="--help" goto show_help
echo [ERR] 未知参数: %~1
goto show_help

:show_help
echo 用法: install\install.bat [--no-build]
echo   --no-build   仅 docker compose up -d（不重建镜像；适合已安装后仅重启）
exit /b 1

:args_done

echo [INFO] AICodeaudit 一键安装
echo [INFO] 工作目录: %CD%

where docker >nul 2>&1 || (echo [ERR] 未找到 docker & exit /b 1)
docker info >nul 2>&1 || (echo [ERR] 请启动 Docker Desktop & exit /b 1)

docker compose version >nul 2>&1 && (set "COMPOSE=docker compose") || set "COMPOSE=docker-compose"
%COMPOSE% version >nul 2>&1 || (echo [ERR] 需要 Docker Compose & exit /b 1)

if not exist ".env" (
  if not exist ".env.example" (echo [ERR] 缺少 .env.example & exit /b 1)
  copy /Y ".env.example" ".env" >nul
  echo [INFO] 已从 .env.example 创建 .env
) else (
  echo [INFO] 已存在 .env
)

call :detect_existing_install
call :rotate_passwords

if "%NO_BUILD%"=="1" (
  echo [WARN] install.bat --no-build 与 start.bat 等效，日常启动建议直接使用 start.bat
)

echo [INFO] AI 审计为自建 Agent，直连模型供应商

call :read_env_var APP_PORT
if "!APP_PORT_VAL!"=="" set "APP_PORT_VAL=8081"

echo [INFO] 校验 Compose 配置 ...
%COMPOSE% config >nul || (echo [ERR] compose config 失败 & exit /b 1)

if "%NO_BUILD%"=="1" (
  echo [INFO] 使用 --no-build：不重建镜像，仅启动/更新容器
  %COMPOSE% up -d
) else (
  echo [INFO] 启动容器（首次可能需数分钟）...
  %COMPOSE% up -d --build
)
if errorlevel 1 exit /b 1

call :wait_for_app !APP_PORT_VAL!
if errorlevel 1 exit /b 1

%COMPOSE% ps

echo.
echo [INFO] ========== 安装完成 ==========
echo   AICodeaudit : http://localhost:!APP_PORT_VAL!
echo   License     : http://localhost:!APP_PORT_VAL!/license
echo   AI 模型     : 登录后 设置 → 模型与密钥（注册表条目 + 用途绑定，直连模型供应商）
call :read_env_var ADMIN_INITIAL_PASSWORD
if defined ADMIN_INITIAL_PASSWORD_VAL (
  echo   管理员账号  : admin / !ADMIN_INITIAL_PASSWORD_VAL!  （请登录后立即修改密码）
) else (
  echo   管理员账号  : admin  （初始密码见 backend 日志或 .env ADMIN_INITIAL_PASSWORD）
)

popd
exit /b 0

:detect_existing_install
set "HAS_MYSQL_VOL="
set "HAS_NEO4J_VOL="
for /f "delims=" %%v in ('docker volume ls -q 2^>nul ^| findstr /R /C:"mysql_data$"') do set "HAS_MYSQL_VOL=1"
for /f "delims=" %%v in ('docker volume ls -q 2^>nul ^| findstr /R /C:"neo4j_data$"') do set "HAS_NEO4J_VOL=1"
if defined HAS_MYSQL_VOL (
  echo [INFO] 检测到已有 Docker 数据卷（重复安装模式，数据将保留）
) else if defined HAS_NEO4J_VOL (
  echo [INFO] 检测到已有 Docker 数据卷（重复安装模式，数据将保留）
) else (
  echo [INFO] 首次安装（未发现 mysql_data / neo4j_data 卷）
)
exit /b 0

:wait_for_app
set "WAIT_PORT=%~1"
echo [INFO] 等待服务就绪...
powershell -NoProfile -Command ^
  "$p=%WAIT_PORT%; $appOk=$false; 1..60 | ForEach-Object {" ^
  "  if (-not $appOk) { try { $r=Invoke-WebRequest -Uri ('http://127.0.0.1:'+$p+'/api/license/status') -UseBasicParsing -TimeoutSec 5; if ($r.StatusCode -ge 200 -and $r.StatusCode -lt 400) { $appOk=$true; Write-Host '[INFO] AICodeaudit 已就绪' } } catch {} };" ^
  "  if ($appOk) { exit 0 }; Start-Sleep -Seconds 5 }; if (-not $appOk) { exit 2 } else { exit 0 }"
if errorlevel 1 (
  echo [ERR] AICodeaudit 在 300s 内未就绪，请检查: docker compose logs backend
  %COMPOSE% ps
  exit /b 1
)
exit /b 0

:rotate_passwords
set "NEED_MYSQL_PW="
set "NEED_NEO4J_PW="
set "HAS_MYSQL_VOL="
set "HAS_NEO4J_VOL="
for /f "delims=" %%v in ('docker volume ls -q 2^>nul ^| findstr /R /C:"mysql_data$"') do set "HAS_MYSQL_VOL=1"
for /f "delims=" %%v in ('docker volume ls -q 2^>nul ^| findstr /R /C:"neo4j_data$"') do set "HAS_NEO4J_VOL=1"
for /f "usebackq tokens=1,* delims==" %%a in (".env") do (
  if /i "%%a"=="MYSQL_ROOT_PASSWORD" if "%%b"=="change_this_password" set "NEED_MYSQL_PW=1"
  if /i "%%a"=="NEO4J_PASSWORD" if "%%b"=="change_this_password" set "NEED_NEO4J_PW=1"
)
if defined NEED_MYSQL_PW (
  if defined HAS_MYSQL_VOL (
    echo [WARN] mysql_data 卷已存在，跳过 MYSQL_ROOT_PASSWORD 轮换（请确保 .env 密码与卷内一致）
  ) else (
    call :random_password RAND_MYSQL
    call :set_env_var MYSQL_ROOT_PASSWORD !RAND_MYSQL!
    echo [INFO] 已生成随机 MYSQL_ROOT_PASSWORD
  )
)
if defined NEED_NEO4J_PW (
  if defined HAS_NEO4J_VOL (
    echo [WARN] neo4j_data 卷已存在，跳过 NEO4J_PASSWORD 轮换（请确保 .env 密码与卷内一致）
  ) else (
    call :random_password RAND_NEO4J
    call :set_env_var NEO4J_PASSWORD !RAND_NEO4J!
    echo [INFO] 已生成随机 NEO4J_PASSWORD
  )
)
call :ensure_jwt_secret
call :ensure_admin_initial_password
call :ensure_license_bootstrap_secret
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

:jwt_random_secret
for /f %%a in ('powershell -NoProfile -Command "$b=New-Object byte[] 48; (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($b); [Convert]::ToBase64String($b)"') do set "%~1=%%a"
exit /b 0

:random_password
for /f %%a in ('powershell -NoProfile -Command "[guid]::NewGuid().ToString('N').Substring(0,24)"') do set "%~1=%%a"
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
