# AICodeaudit Docker 安装版 @VERSION@

本包为 **Docker Compose** 部署制品，需在宿主机安装 Docker 与 Compose v2。

## 前置条件

- Docker 20.10+
- `docker compose` 子命令
- `curl`（健康检查）
- 宿主机 Docker 守护进程已运行（CodeQL 默认使用 docker 模式）
- **推荐**：包内已含 `third-party/dify-offline-*.tar.gz`，安装时**无需访问 GitHub**；若无离线包则需 `git` 在线拉取

## 一键启动（推荐）

解压后进入目录，执行：

```bash
tar xzf aicodeaudit-docker-@VERSION@.tar.gz
cd aicodeaudit-docker-@VERSION@
chmod +x 一键启动.sh install.sh start.sh stop.sh status.sh
./一键启动.sh
```

首次会自动 `cp .env.example .env`、安装（优先解压离线 Dify）并启动；之后再次执行仅启动。

- 仅安装：`./一键启动.sh --install-only`
- 小内存仅 AICodeaudit：`./一键启动.sh --standalone`

## 分步安装（可选）

1. `cp .env.example .env` 并按需修改密码、`APP_PORT`
2. `./install.sh` → `./start.sh`

包内目录：`artifacts/backend/code-audit-backend.jar`、`artifacts/frontend/`、`third-party/dify-offline-*.tar.gz`。

访问：AICodeaudit `http://localhost:8081`（以 `.env` 中 `APP_PORT` 为准）

详细说明：<https://github.com/achuna33/AICodeaudit/blob/main/docs/docker.md>

## 校验包完整性

```bash
sha256sum -c aicodeaudit-docker-@VERSION@.tar.gz.sha256
```

## 版本信息

见同目录 `MANIFEST.txt`。
