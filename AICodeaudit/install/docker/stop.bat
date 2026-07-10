@echo off
setlocal EnableDelayedExpansion

REM AICodeaudit + Dify 一键停止（Windows）

set "ROOT_DIR=%~dp0..\.."
pushd "%ROOT_DIR%"

set "REMOVE_VOLUMES=0"

:parse_args
if "%~1"=="" goto args_done
if /i "%~1"=="--volumes" (set "REMOVE_VOLUMES=1" & shift & goto parse_args)
if /i "%~1"=="-v" (set "REMOVE_VOLUMES=1" & shift & goto parse_args)
if /i "%~1"=="-h" goto show_help
if /i "%~1"=="--help" goto show_help
echo [ERR] 未知参数: %~1
goto show_help

:show_help
echo 用法: stop.bat [--volumes ^|-v]
echo   停止容器（默认保留数据卷）
exit /b 1

:args_done

echo [INFO] AICodeaudit 一键停止
echo [INFO] 工作目录: %CD%

where docker >nul 2>&1 || (echo [ERR] 未找到 docker & exit /b 1)
docker info >nul 2>&1 || (echo [ERR] 请启动 Docker Desktop & exit /b 1)

docker compose version >nul 2>&1 && (set "COMPOSE=docker compose") || set "COMPOSE=docker-compose"
%COMPOSE% version >nul 2>&1 || (echo [ERR] 需要 Docker Compose & exit /b 1)

if "!REMOVE_VOLUMES!"=="1" (
  echo [WARN] 将删除数据卷，此操作不可恢复
  %COMPOSE% down -v
  echo [INFO] 容器已停止，数据卷已删除
) else (
  %COMPOSE% down
  echo [INFO] 容器已停止（数据卷已保留）
)

%COMPOSE% ps 2>nul
popd
exit /b 0
