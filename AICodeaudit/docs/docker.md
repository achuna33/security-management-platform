# Docker 一键部署

> 安装方式总览见 [installation.md](installation.md)。本机（非 Docker）部署见 [install-native.md](install-native.md)。

使用 Docker Compose 拉起 **前端 + 后端 + MySQL + Neo4j**（可选通过 `include` 同栈启动 Dify），无需在本机单独安装 JDK、Node、数据库。

脚本位于 `install/docker/`；仓库根目录 `install.sh`、`start.sh` 等为转发入口。

## 前置条件

- [Docker](https://docs.docker.com/get-docker/) 20.10+
- [Docker Compose](https://docs.docker.com/compose/install/) v2（`docker compose` 子命令）
- 宿主机已运行 Docker 守护进程（CodeQL 扫描默认走 **docker** 模式，会调用宿主机 Docker）
- 与 Dify 一体化部署时：已安装 **git**、**curl**；推荐用 `./install.sh` 从 GitHub 拉取官方 Dify

## 一键安装（首次）

```bash
chmod +x install.sh start.sh stop.sh status.sh && ./install.sh
```

脚本会按 `.env` 中 `DIFY_VERSION`（默认 `1.11.4`）克隆官方 Dify 到 `../dify`，再执行 `docker compose up -d --build`，并等待 AICodeaudit 与 Dify 就绪。

## 日常运维

```bash
./start.sh          # 启动
./status.sh         # 状态与健康检查
./stop.sh           # 停止（保留数据卷）
./stop.sh --volumes # 停止并删除数据卷
```

Windows：`start.bat` / `status.bat` / `stop.bat`

## 安装场景

| 场景 | 命令 |
|------|------|
| 首次安装 | `./install.sh` |
| 重复安装 / 升级 Dify | `./install.sh`（修改 `.env` 中 `DIFY_VERSION` 后执行） |
| **日常启动** | `./start.sh` |
| 查看状态 | `./status.sh` |
| 停止服务 | `./stop.sh` |
| 仅重启（不重建镜像） | `./start.sh` 或 `./install.sh --no-build` |
| 已有外部 Dify | `./install.sh --skip-dify` |

> `docker-compose.yml` 通过 `include` 引用 `${DIFY_DOCKER_DIR}/docker-compose.yaml`。**同栈 Dify 时必须先有 Dify 目录**（由 `./install.sh` 克隆，或手动准备并配置 `DIFY_DOCKER_DIR`）。不可在未拉取 Dify 的情况下直接 `docker compose up`。

手动启动（需已准备好 Dify 目录与 `.env`）：

```bash
cp .env.example .env
# 确保 DIFY_DOCKER_DIR 指向有效 Dify docker 目录（通常先执行 ./install.sh 一次）
docker compose up -d --build
```

首次构建会下载依赖并编译前后端，可能需要数分钟。与 Dify 同栈时建议宿主机 **16GB+ 内存**。

## 访问系统

| 项目 | 值 |
|------|-----|
| AICodeaudit | http://localhost:8081（或 `.env` 中 `APP_PORT`） |
| License（首次） | http://localhost:8081/license — 上传厂商 `.lic` 后再登录 |
| 管理员账号 | `admin`（初始密码见 `.env` 中 `ADMIN_INITIAL_PASSWORD` 或首次 backend 启动日志） |
| Dify（同栈） | http://localhost:80 |

## 常用命令

```bash
docker compose ps
docker compose logs -f backend
docker compose down
docker compose down -v   # 同时删除数据卷
```

## 配置

| 变量 | 说明 | 默认 |
|------|------|------|
| `DIFY_VERSION` | 官方 Dify git tag | `1.11.4` |
| `DIFY_INSTALL_DIR` | 官方仓库克隆目录 | `../dify` |
| `DIFY_DOCKER_DIR` | Dify Compose 目录 | `../dify/docker` |
| `APP_PORT` | Web 入口（映射到 frontend 容器 8080） | `8081` |
| `MYSQL_ROOT_PASSWORD` | MySQL root 密码 | 安装脚本随机生成 |
| `NEO4J_PASSWORD` | Neo4j 密码 | 安装脚本随机生成 |
| `JWT_SECRET` | 后端 JWT HS256 签名密钥（≥32 字符） | 安装/启动脚本随机生成 |
| `ADMIN_INITIAL_PASSWORD` | 首次创建 `admin` 的初始密码（≥12 字符） | 安装/启动脚本随机生成 |
| `DIFY_API_URL` | 容器内访问 Dify 的 API 根 URL | `http://nginx/v1/chat-messages` |
| `CORS_ALLOWED_ORIGINS` | 浏览器跨域允许的 Origin（逗号分隔） | 见 `application-docker.properties` |
| `LICENSE_ENFORCEMENT` | 强制开启 License 校验（`true`/`1`） | Compose 注入 `true` |
| `AICODEAUDIT_DEPLOYMENT_MODE` | 部署模式标记（`production` 等） | Compose 注入 `production` |
| `LICENSE_BOOTSTRAP_SECRET` | 首次上传 `.lic` 的 Bootstrap 密钥（≥16 字符） | `install.sh` 自动生成 |
| `CODEQL_RUNNER_MODE` | `docker` / `local` | `docker` |
| `JAVA_OPTS` | 后端 JVM 参数 | `-Xms512m -Xmx2g` |

Dify 自身的 `SECRET_KEY`、PostgreSQL、Redis 等在其目录下的 `.env` 中配置（路径即 `DIFY_DOCKER_DIR/.env`）。首次安装时脚本会自动生成 Dify `SECRET_KEY`。

修改 `.env` 后执行 `docker compose up -d`（代码变更需加 `--build` 或使用 `./install.sh`）。修改 `JWT_SECRET` 后须重启 `backend`，所有已登录用户需重新登录。

## 数据库初始化

MySQL 容器只创建空库 `aicodeaudit`。**表结构、索引与默认 admin 用户**在 backend 首次启动时由 Hibernate、`schema.sql` 与 `DataInitializer` 完成，无需在 MySQL 中手工导入 SQL。

## CodeQL（可选）

- **docker 模式（默认）**：挂载 `/var/run/docker.sock`，在宿主机运行 CodeQL 容器。
- **local 模式**：将 `codeql-*.zip` 放入 `third-party/`，设置 `CODEQL_RUNNER_MODE=local` 后重建镜像。

## 数据持久化

- `mysql_data` — MySQL
- `neo4j_data` — Neo4j
- `uploads_data` — 上传文件

重复安装时上述卷默认保留。若 `.env` 中数据库密码与卷内初始化密码不一致，backend 将无法连库（安装脚本在检测到已有卷时会跳过密码轮换并给出 WARN）。

## 架构

```
浏览器 → frontend (Nginx:8080) → /api → backend (Spring Boot:8082)
                                      ↓
                              mysql:3306  neo4j:7687
                                      ↓（可选）
                              Dify nginx / api
```

## 故障排查

1. **backend 一直未 healthy**：`docker compose logs backend`，常见为数据库密码不一致或首次初始化较慢（healthcheck `start_period` 约 3 分钟）。
2. **neo4j 不健康**：`docker compose logs neo4j`，检查 `NEO4J_PASSWORD`。
3. **连不上 Dify**：在「环境变量」中确认 `DIFY_API_URL`；同栈默认应为 `http://nginx/v1/chat-messages`。
4. **CodeQL 失败**：确认宿主机 `docker ps` 正常。
5. **端口占用**：修改 `APP_PORT`，例如 `9080`。
6. **compose config 报 Dify 路径不存在**：先执行 `./install.sh` 拉取 Dify，或配置 `--skip-dify` 并设置有效 `DIFY_DOCKER_DIR`。

安装脚本已知问题与修复记录见 [install/docker/ISSUES.md](../install/docker/ISSUES.md)。目录结构见 [install/STRUCTURE.md](../install/STRUCTURE.md)。
