# AICodeaudit Docker 安装版 @VERSION@

本包为 **Docker Compose** 部署制品，需在宿主机安装 Docker 与 Compose v2。

## 前置条件

- Docker 20.10+
- `docker compose` 子命令
- `git`、`curl`（首次安装会从 GitHub 拉取官方 Dify）
- 宿主机 Docker 守护进程已运行（CodeQL 默认使用 docker 模式）

## 安装步骤

1. 解压本包并进入目录：

   ```bash
   tar xzf aicodeaudit-docker-@VERSION@.tar.gz
   cd aicodeaudit-docker-@VERSION@
   ```

2. 配置环境：

   ```bash
   cp .env.example .env
   # 编辑 .env：修改密码、APP_PORT 等
   ```

3. 一键安装（首次会拉取 Dify；镜像由包内 **预构建 JAR / 前端静态资源** 组装，无需 backend 源码）：

   ```bash
   chmod +x install.sh start.sh stop.sh status.sh
   ./install.sh
   ```

   包内目录：`artifacts/backend/code-audit-backend.jar`、`artifacts/frontend/`。

4. 日常启动：

   ```bash
   ./start.sh
   ```

- 小内存服务器仅部署 AICodeaudit：`./install.sh --standalone`
- 访问：AICodeaudit `http://localhost:8081`（以 `.env` 中 `APP_PORT` 为准）

详细说明：<https://github.com/achuna33/AICodeaudit/blob/main/docs/docker.md>

## 校验包完整性

```bash
sha256sum -c aicodeaudit-docker-@VERSION@.tar.gz.sha256
```

## 版本信息

见同目录 `MANIFEST.txt`。
