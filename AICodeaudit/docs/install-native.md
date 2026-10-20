# 本机安装（非 Docker）

在不使用 Docker Compose 的情况下，在本机安装 **JDK、MySQL、Neo4j** 与 AICodeaudit。**CentOS/RHEL/Rocky 推荐一条命令全装**：

```bash
sudo sh install/native/install.sh
```

向导 4 步：运行环境 → MySQL/Neo4j → 本地配置 → 启动与验证。成功后访问 **http://127.0.0.1:8081/**。脚本**不部署任何模型中间件**，AI 模型在安装后于后台 **设置 → 模型与密钥** 填写。

> **纯裸机（禁止 Docker）**：见 **[裸机依赖安装指南](install-native-bare-metal.md)**。  
> 若允许 Docker，仍推荐 [Docker 一体化部署](docker.md)。

## 前置条件

| 组件 | 版本要求 | 向导是否自动安装 |
|------|----------|------------------|
| JDK | **8** | 是（RHEL: openjdk-headless） |
| Maven / Node | 3.6+ / 18+ | 仅**源码开发**需要；打包版不要求 |
| MySQL | 5.7+ / 8.x | 是 |
| Neo4j | **5.26**（与 Docker `neo4j:5.26-community` 对齐） | 是（离线包优先；RHEL 系 yum/dnf 源） |
| nginx | 反代前端 | 是 |
| CodeQL | 可选 | 否 |

- 内存建议 **≥ 8GB**
- 首次全装约 **15–30 分钟**

一键检查：

```bash
sh install/native/check-prereqs.sh
```

**打包版**检查 Java、JAR、MySQL 3306、Neo4j 7687；**不要求** Maven/Node。AI 一项**不检查**模型服务端口——模型凭据在后台设置页维护。

## 服务管理

```bash
sh install/native/start-native.sh
sh install/native/stop-native.sh
sh install/native/status-native.sh
```

完整步骤：[install-native-bare-metal.md](install-native-bare-metal.md)。

## 1. 数据库

### MySQL

创建库（名称与 `application.properties` 默认一致）：

```sql
CREATE DATABASE IF NOT EXISTS aicodeaudit
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

### Neo4j

- 默认连接：`bolt://localhost:7687`
- 用户：`neo4j`，密码在本地配置文件中设置

## 2. 后端配置

```bash
sh install/native/setup-local.sh
```

编辑 `config/application-local.properties`（勿提交 Git，不打进 JAR）：

```properties
spring.datasource.password=你的MySQL密码
spring.neo4j.authentication.password=你的Neo4j密码

# 本地开发可跳过 License（勿用于生产）
license.enforcement.enabled=false
license.enforcement.allow-disable-in-dev=true

# 未配置 JWT_SECRET 时的临时开发开关
security.jwt.allow-insecure-dev-secret=true
```

也可用环境变量（与 `application.properties` 中占位符对应）：

```bash
export MYSQL_PASSWORD='...'
export NEO4J_PASSWORD='...'
```

### AI 模型（设置页配置，无需改配置文件）

AI 审计与对话由 backend 内置的**自建 Agent 直连模型供应商**，安装脚本不部署任何模型中间件。启动后进入后台 **设置 → 模型与密钥**（旧「AI 模型配置」页已收敛到此）填写 Endpoint、API Key 与模型名即可，**无需**在 `application-local.properties` 中新增模型相关配置项。

RAG 知识库为项目内**本地索引**（项目配置页构建 / 重建），纯本地分块，不需要外部向量库或 Embedding 服务。

### CodeQL（本机模式）

```properties
codeql.runner.mode=local
codeql.cli.path=/绝对路径/to/codeql
```

或将 CLI 放在 `tools/codeql/codeql`，并参考 [codeql-install.md](codeql-install.md)。

## 3. 启动

### 开发模式（前后端分离）

```bash
cd backend && mvn spring-boot:run
```

```bash
cd frontend && npm install && npm run dev
```

| 服务 | 地址 |
|------|------|
| 后端 API | http://localhost:8082 |
| 前端（Vite） | http://localhost:5173（代理 `/api` → 8082） |

默认账号：`admin` / `123456`（在关闭 License  enforcement 时）。

### 生产式本机部署（概要）

**方式 A — 一键打包到 `Releases/`（推荐）**

```bash
sh scripts/build-release.sh
# 产物：Releases/<version>/backend/code-audit-backend.jar
#       Releases/<version>/frontend/（静态站点）
```

详见 [Releases/README.md](../Releases/README.md)。

**方式 B — 手动构建**

1. `cd frontend && npm ci && npm run build` → 静态资源在 `frontend/dist`
2. `cd backend && mvn -DskipTests package` → `target/*.jar`
3. 使用 **systemd**、**supervisor** 或 **nginx** 托管 JAR 与静态站点
4. 配置 `license.enforcement.enabled=true`、`JWT_SECRET`、`LICENSE_BOOTSTRAP_SECRET`（≥16 字符）
5. 通过 nginx 将浏览器访问的 Origin 加入 `cors.allowed-origins`

本仓库 **install/native/** 提供 systemd/nginx 模板与 `start-native.sh`；打包版解压后运行 `sudo sh install/native/install.sh` 即可。

## 开发与验收（RHEL 系 Linux）

```bash
sh scripts/pack-native-release.sh
sh scripts/deploy-native-centos-test.sh
RUN_INSTALL=1 sh scripts/deploy-native-centos-test.sh
sh scripts/verify-native-rhel-install.sh
```

## 4. 与 Docker 版的配置对应关系

| Docker（根目录 `.env`） | 本机（`application-local.properties` / 环境变量） |
|-------------------------|--------------------------------------------------|
| `MYSQL_ROOT_PASSWORD` | `spring.datasource.password` / `MYSQL_PASSWORD` |
| `NEO4J_PASSWORD` | `spring.neo4j.authentication.password` / `NEO4J_PASSWORD` |
| `JWT_SECRET` | `security.jwt.secret` / `JWT_SECRET` |
| `CODEQL_RUNNER_MODE=local` | `codeql.runner.mode=local` |
| `LICENSE_BOOTSTRAP_SECRET` | `license.bootstrap.secret` |

## 5. 常见问题

**Q: 后端启动报数据库连接失败？**  
确认 MySQL 已启动、库名 `aicodeaudit` 存在、`application-local.properties` 密码正确。

**Q: 前端能打开但 API 401 / 连不上？**  
确认后端在 `8082` 监听；Vite 代理见 `frontend/vite.config.ts`。

**Q: AI 审计不可用？**  
进入后台 **设置 → 模型与密钥**，确认 Endpoint、API Key、模型名已保存且可连通；模型调用由 backend 直连供应商，无需额外服务或端口。

**Q: CodeQL 扫描失败？**  
本机部署建议使用 `codeql.runner.mode=local` 并安装 CLI；勿在未安装 Docker 的环境使用默认 `docker` 模式。

## 相关文档

- [纯裸机依赖：MySQL / Neo4j](install-native-bare-metal.md)
- [安装方式总览](installation.md)
- [Docker 部署](docker.md)
- [backend/README.md](../backend/README.md)
