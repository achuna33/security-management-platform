# 纯裸机安装依赖（MySQL / Neo4j）

Native 安装**不使用 Docker**，也**不部署任何模型中间件**。推荐 **一条命令** 由向导自动安装并启动：

```bash
sudo sh install/native/install.sh   # CentOS/RHEL/Rocky
sh install/native/install.sh        # macOS（Homebrew）
```

向导 4 步流水线：

| 步骤 | 内容 |
|------|------|
| 1 | JDK 8、curl、git、nginx、Python、Node/pnpm |
| 2 | MySQL + Neo4j（已有实例会提示凭据） |
| 3 | `application-local.properties` |
| 4 | 启动服务 + `check-prereqs.sh` |

审计走自建 Agent：在 **设置 → 模型与密钥** 填写 Endpoint 与 API Key，backend 直连模型供应商，无需额外服务或端口。RAG 知识库为项目内本地索引（项目配置页构建），不需要外部向量库。

**若系统已有 MySQL**（3306 已监听），向导会提示输入账号密码，验证后初始化 `aicodeaudit` 库。Neo4j 同理（7687）。

也可单独运行子脚本：

```bash
sh install/native/install-runtime.sh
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

## 3. 推荐安装顺序（裸机）

```text
1. MySQL  → init-aicodeaudit.sql
2. Neo4j  → 设密码、确认 bolt://localhost:7687
3. sh install/native/setup-local.sh → 编辑 application-local.properties
4. 启动 AICodeaudit JAR 或 mvn spring-boot:run
5. 后台 设置 → 模型与密钥 填写 Endpoint / API Key（自建 Agent 直连，无需额外中间件）
6. nginx 托管前端静态资源（Release 包内 frontend/）
```

---

## 4. 与 Docker 版对比

| 项 | 裸机 Native | Docker 版 |
|----|-------------|-----------|
| MySQL | 系统服务 | Compose 容器 |
| Neo4j | 系统服务 | Compose 容器 |
| AI 模型 | 后台设置页填 Endpoint / API Key | 同左，`install.sh` 不部署模型中间件 |
| CodeQL | 建议 `local` + CLI | 默认 `docker` |

---

## 相关文档

- [本机安装总览](install-native.md)
- [安装方式选择](installation.md)
