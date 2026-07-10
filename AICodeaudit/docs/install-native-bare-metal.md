# 纯裸机安装依赖（MySQL / Neo4j / Dify）

Native 安装**不使用 Docker**。推荐 **一条命令** 由向导自动安装并启动全部组件：

```bash
sudo sh install/native/install.sh   # CentOS/RHEL/Rocky
sh install/native/install.sh        # macOS（Homebrew）
```

向导 5 步流水线：

| 步骤 | 内容 |
|------|------|
| 1 | JDK 8、curl、git、nginx、Python、Node/pnpm |
| 2 | PostgreSQL、Redis、Weaviate、Dify 源码 |
| 3 | MySQL + Neo4j（已有实例会提示凭据） |
| 4 | `application-local.properties` |
| 5 | 启动服务 + `check-prereqs.sh` |

**若系统已有 MySQL**（3306 已监听），向导会提示输入账号密码，验证后初始化 `aicodeaudit` 库。Neo4j 同理（7687）。

也可单独运行子脚本：

```bash
sh install/native/install-runtime.sh
sh install/native/install-dify-baremetal.sh
sh install/native/install-deps-baremetal.sh
```

---

## 1. MySQL（AICodeaudit 业务库）

### Linux（Debian / Ubuntu）

```bash
sudo apt-get update
sudo apt-get install -y mysql-server
sudo systemctl enable --now mysql

# 初始化库
sudo mysql < install/native/sql/init-aicodeaudit.sql
```

### Linux（RHEL / CentOS / Rocky）

```bash
sudo dnf install -y mysql-server
sudo systemctl enable --now mysqld
sudo mysql < install/native/sql/init-aicodeaudit.sql
```

### macOS

```bash
brew install mysql
brew services start mysql
mysql < install/native/sql/init-aicodeaudit.sql
```

### 与 AICodeaudit 对接

`application-local.properties` 或环境变量：

```properties
spring.datasource.password=你的MySQL密码
```

或 `export MYSQL_PASSWORD='...'`（与 `application.properties` 占位符一致）。

---

## 2. Neo4j（调用图）

### Linux（Debian / Ubuntu，官方 APT 源）

参见 [Neo4j 官方 Debian 安装文档](https://neo4j.com/docs/operations-manual/current/installation/linux/debian/)。概要：

```bash
# 按 Neo4j 文档添加 GPG 与 apt 源后：
sudo apt-get install -y neo4j
sudo systemctl enable --now neo4j
```

首次登录须修改 `neo4j` 用户密码（浏览器 `http://localhost:7474` 或 `neo4j-admin dbms set-initial-password`）。

### macOS

```bash
brew install neo4j
brew services start neo4j
```

### 与 AICodeaudit 对接

```properties
spring.neo4j.authentication.password=你的Neo4j密码
```

默认 URI：`bolt://localhost:7687`。

---

## 3. Dify（裸机源码部署，无 Docker）

Dify **官方推荐 Docker**；纯裸机须走 [Local Source Code Start](https://docs.dify.ai/en/self-host/advanced-deployments/local-source-code) 路线，在宿主机安装并配置：

| 中间件 | 用途 |
|--------|------|
| PostgreSQL | Dify 主库 |
| Redis | 队列 / 缓存 |
| Weaviate（或替代向量库） | 知识库向量 |
| Python 3.10+、Poetry | Dify API / Worker |
| Node.js 18+、pnpm | Dify Web |

### 建议步骤概要

1. 克隆指定版本（与 AICodeaudit `.env` 中 `DIFY_VERSION` 对齐，如 `1.11.4`）：

   ```bash
   git clone --depth 1 --branch 1.11.4 https://github.com/langgenius/dify.git ../dify
   ```

2. 在宿主机安装 **PostgreSQL、Redis、Weaviate**（均使用系统包或官方安装包，不用 Docker）。

3. 按 Dify 文档配置 `dify/api/.env`（数据库、Redis、向量库连接）。

4. 分别启动 API、Worker、Web（多个终端或 systemd 单元）。

5. 确认 API 可访问，例如：`http://127.0.0.1:5001`。

6. 在 AICodeaudit 中配置：

   ```properties
   DIFY_API_URL=http://127.0.0.1:5001/v1/chat-messages
   ```

   并在系统设置中配置各项目 Dify API Key / 工作流。

> **资源提示**：Dify 裸机全栈对内存要求较高（建议 ≥8GB 可用）。若仅需 SAST、项目管理，可暂不部署 Dify。

### 不使用 Dify 时

仅部署 MySQL + Neo4j + AICodeaudit 即可使用除 **AI 审计、RAG 知识库** 外的功能。

---

## 4. 推荐安装顺序（裸机）

```text
1. MySQL  → init-aicodeaudit.sql
2. Neo4j  → 设密码、确认 bolt://localhost:7687
3.（可选）Dify 源码 + PostgreSQL + Redis + 向量库
4. sh install/native/setup-local.sh → 编辑 application-local.properties
5. 启动 AICodeaudit JAR 或 mvn spring-boot:run
6. nginx 托管前端静态资源（Release 包内 frontend/）
```

---

## 5. 与 Docker 版对比

| 项 | 裸机 Native | Docker 版 |
|----|-------------|-----------|
| MySQL | 系统服务 | Compose 容器 |
| Neo4j | 系统服务 | Compose 容器 |
| Dify | 源码 + 多套中间件 | `install.sh` 拉取并 Compose |
| CodeQL | 建议 `local` + CLI | 默认 `docker` |

---

## 相关文档

- [本机安装总览](install-native.md)
- [安装方式选择](installation.md)
- [Dify 源码启动（官方）](https://docs.dify.ai/en/self-host/advanced-deployments/local-source-code)
