# Docker 一键部署

> 安装方式总览见 [installation.md](installation.md)。本机（非 Docker）部署见 [install-native.md](install-native.md)。

使用 Docker Compose 按剖面拉起代码审计系统（前端 nginx 网关 + backend + MySQL + Neo4j + 分析 worker），无需在本机单独安装 JDK、Node、数据库。

脚本位于 `install/docker/`；仓库根目录 `install.sh`、`start.sh` 等为转发入口。

## 前置条件

- [Docker](https://docs.docker.com/get-docker/) 20.10+
- [Docker Compose](https://docs.docker.com/compose/install/) v2（`docker compose` 子命令）
- 宿主机已运行 Docker 守护进程（CodeQL 扫描默认走 **docker** 模式，会调用宿主机 Docker）
- 已安装 **curl**（安装/就绪探测使用）

## 部署剖面

| 剖面 | 命令 | 内存建议 | 说明 |
|------|------|----------|------|
| **core** | `./install.sh --profile core` | ≥ 8 GB | 仅代码审计 |
| full（默认） | `./install.sh` | ≥ 8 GB | 同 core（兼容旧名；Dify 已拆除） |
| standalone | `./install.sh --standalone` | ≥ 10 GB | 代码审计 + 漏洞运营 |
| full-stack | `./install.sh --profile full-stack` | ≥ 10 GB | 代码审计 + 漏洞运营 |

可选 overlay（写入 `.env`，install/start 自动叠加）：

```bash
# COMPOSE_OVERLAYS=redis,php-deep,node-deep,csharp-deep,python-deep,cpp-deep,java-deep,codeql
```

- `redis`：事件总线（默认关闭；不叠则行为与改造前一致）
- `php-deep` / `node-deep` / `csharp-deep` / `python-deep` / `cpp-deep`：对应语言 HTTP worker
- `java-deep`：`JAVA_DEEP_WORKER_ENABLED=true`（容器默认已在核心栈）
- `codeql`：去掉 backend 的 `docker.sock`，CodeQL 改 local（默认仍挂 socket）

## 一键安装（首次）

```bash
chmod +x install.sh start.sh stop.sh status.sh
./install.sh --profile core          # 仅代码审计
# ./install.sh --standalone          # 代码审计 + 漏洞运营
```

## 日常运维

```bash
./start.sh          # 启动
./status.sh         # 状态与健康检查
./stop.sh           # 停止（保留数据卷）
./stop.sh --volumes # 停止并删除数据卷
```

Windows：`start.bat` / `status.bat` / `stop.bat`（剖面拼装以 POSIX `install.sh` 为准）

## 安装场景

| 场景 | 命令 |
|------|------|
| 仅代码审计 | `./install.sh --profile core` |
| 代码审计（兼容旧名 full） | `./install.sh`（**不再部署 Dify**） |
| 代码审计 + 漏洞运营 | `./install.sh --standalone` |
| 代码审计 + 漏洞运营 | `./install.sh --profile full-stack` |
| **日常启动** | `./start.sh` |
| 查看状态 | `./status.sh` |
| 停止服务 | `./stop.sh` |
| 仅重启（不重建镜像） | `./start.sh` 或 `./install.sh --no-build` |

> Dify 已拆除。LLM 在 **设置 → 模型与密钥** 填写 Endpoint 与 API Key，由自建 Agent 直连。
> 直接 `docker compose -f docker-compose.yml up -d --build` 即可，不要再叠加 `docker-compose.dify.yml`。

手动启动核心栈：

```bash
cp .env.example .env
docker compose -f docker-compose.yml up -d --build
```

首次构建会下载依赖并编译前后端，可能需要数分钟。

## 访问系统

| 项目 | 值 |
|------|-----|
| AICodeaudit | http://localhost:8081（或 `.env` 中 `APP_PORT`） |
| License（首次） | http://localhost:8081/license — 上传厂商 `.lic` 后再登录 |
| 管理员账号 | `admin`（初始密码见 `.env` 中 `ADMIN_INITIAL_PASSWORD` 或首次 backend 启动日志） |
| 自建 Agent | 设置 → 模型与密钥（直连上游，无独立端口） |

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
| `APP_PORT` | Web 入口（映射到 frontend 容器 8080） | `8081` |
| `MYSQL_ROOT_PASSWORD` | MySQL root 密码 | 安装脚本随机生成 |
| `NEO4J_PASSWORD` | Neo4j 密码 | 安装脚本随机生成 |
| `JWT_SECRET` | 后端 JWT HS256 签名密钥（≥32 字符） | 安装/启动脚本随机生成 |
| `ADMIN_INITIAL_PASSWORD` | 首次创建 `admin` 的初始密码（≥12 字符） | 安装/启动脚本随机生成 |
| `CORS_ALLOWED_ORIGINS` | 浏览器跨域允许的 Origin（逗号分隔） | 见 `application-docker.properties` |
| `LICENSE_ENFORCEMENT` | 强制开启 License 校验（`true`/`1`） | Compose 注入 `true` |
| `AICODEAUDIT_DEPLOYMENT_MODE` | 部署模式标记（`production` 等） | Compose 注入 `production` |
| `LICENSE_BOOTSTRAP_SECRET` | 首次上传 `.lic` 的 Bootstrap 密钥（≥16 字符） | `install.sh` 自动生成 |
| `CODEQL_RUNNER_MODE` | `docker` / `local` | `docker` |
| `JAVA_OPTS` | 后端 JVM 参数 | `-Xms512m -Xmx2g` |

修改 `.env` 后执行 `./start.sh`（代码变更加 `--build`）。修改 `JWT_SECRET` 后须重启 `backend`，所有已登录用户需重新登录。宿主默认只映射前端网关（`${APP_PORT:-8081}`）；MinIO / worker / backend 仅 compose 内网可达。CodeQL 默认仍挂载宿主机 `docker.sock`（可用 `COMPOSE_OVERLAYS=codeql` 改为 local）。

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

backend 内置自建 Agent（AI 审计直连模型供应商 HTTP，无 Dify 中间层）。
```

## 故障排查

1. **backend 一直未 healthy**：`docker compose logs backend`，常见为数据库密码不一致或首次初始化较慢（healthcheck `start_period` 约 3 分钟）。
2. **neo4j 不健康**：`docker compose logs neo4j`，检查 `NEO4J_PASSWORD`。
3. **AI 审计连不上模型供应商**：设置 → 模型与密钥，确认 Endpoint / API Key / 模型名；自建 Agent 从 backend 直连供应商。
4. **CodeQL 失败**：确认宿主机 `docker ps` 正常。
5. **端口占用**：修改 `APP_PORT`，例如 `9080`。
6. **旧环境曾部署 Dify**：新版安装/启动不再拉起 Dify；`dify/docker` 占位目录已随 Dify 拆除从仓库删除（2026-10），旧环境残留容器可 `docker rm -f $(docker ps -aq --filter name=dify)` 后清理对应卷。

安装脚本已知问题与修复记录见 [install/docker/ISSUES.md](../install/docker/ISSUES.md)。目录结构见 [install/STRUCTURE.md](../install/STRUCTURE.md)。
