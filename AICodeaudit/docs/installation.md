# 安装方式选择

AICodeaudit 提供两种部署路径，按环境选择其一即可。

| 方式 | 适用场景 | 文档 | 入口脚本 |
|------|----------|------|----------|
| **Docker 一体化** | 生产/演示、不想在本机装 JDK/MySQL/Neo4j | [Docker 部署](docker.md) | `./install.sh`、`./start.sh` |
| **本机安装（纯裸机）** | 禁止 Docker；一键装 JDK/MySQL/Neo4j | [裸机依赖指南](install-native-bare-metal.md) | `sudo sh install/native/install.sh` |

## 对比摘要

| 项 | Docker 版 | 非 Docker 版 |
|----|-----------|----------------|
| 依赖 | Docker、Compose、（可选）git | JDK 8、MySQL、Neo4j（向导可自动安装） |
| 配置 | 仓库根目录 `.env` | `application-local.properties` + 环境变量 |
| 启动 | `./start.sh` → 容器 | `install/native/start-native.sh`（或开发：`mvn` + `npm run dev`） |
| AI 模型 | 后台 **设置 → 模型与密钥** 填 Endpoint / API Key（自建 Agent 直连） | 同左；安装脚本不部署模型中间件 |
| CodeQL | 默认 `local` 模式（compose 不挂载 `docker.sock`）；CLI 需自备，不随发布包分发 | 推荐 `local` + `third-party/` CLI |
| License | 生产强制（Compose 注入） | 开发可关闭 enforcement |

## 快速入口

### Docker（推荐生产）

```bash
chmod +x install.sh start.sh stop.sh status.sh
./install.sh
./start.sh
```

脚本位于 `install/docker/`，根目录 `install.sh` 等为转发入口。

### 本机（一键安装或开发）

**打包版 / RHEL 生产：**

```bash
sudo sh install/native/install.sh
sh install/native/status-native.sh
```

**源码开发：**

```bash
sh install/native/check-prereqs.sh
sh install/native/setup-local.sh
cd backend && mvn spring-boot:run
cd frontend && npm install && npm run dev
```

## 目录结构

安装脚本分三层，详见 **[install/STRUCTURE.md](install/STRUCTURE.md)**：

```
install/                          # ① 源码（唯一维护处）
├── STRUCTURE.md                  # 三层关系说明（推荐阅读）
├── README.md                     # 本目录索引
├── docker/                       # Docker 实现 + ISSUES.md
└── native/                       # 裸机一键安装实现

./install.sh  start.sh  …         # ② 根目录快捷入口（仅 Docker，转发到 install/docker/）

Releases/dist/aicodeaudit-*/      # ③ 发布包（打包拷贝，勿直接改）
    install/docker/ 或 install/native/
```

## 能否混用？

- **不建议**在同一套数据目录上同时用 Docker 与本机后端连接同一 MySQL/Neo4j，除非明确隔离库名与端口。
- 可从 Docker 版导出数据后迁移到本机，需自行对齐 `.env` 与 `application-local.properties` 中的连接信息。

## GitHub Releases 下载安装

正式版本从 [GitHub Releases](https://github.com/achuna33/security-management-platform/releases) 下载（仓库为私有，需登录）。版本号为日历版本 `vYYYY.MM`；推送 tag 后由 CI 自动构建上传。发布物分「**后端程序**」与「**引擎程序**」两类，**同版本号配套使用**：

| 附件 | 安装版 | 安装方式 |
|------|--------|----------|
| `aicodeaudit-docker-<v>.tar.gz` + `aicodeaudit-backend-images-<v>-<os>-<arch>.tar.gz` | Docker 后端 | `./install.sh --images <镜像包>` |
| `aicodeaudit-native-<v>.tar.gz` | 非 Docker 后端 | JAR + 静态前端，见包内 `INSTALL.md` |
| `aicodeaudit-engines-docker-<v>.tar.gz` + `aicodeaudit-engines-images-<v>-<os>-<arch>.tar.gz` | Docker 引擎（可选） | `./install.sh --images <引擎镜像包>`，须与后端同版本 |
| `aicodeaudit-engines-dist-<v>.tar.gz` | engine-dist（可选） | 供产品内「引擎安装命令」使用 |

Docker 镜像版只做 `docker load`，不从源码构建、不访问外网，联网与离线环境用同一套包。详见 [docker.md](docker.md)「镜像版发布包」与 [github-releases-design.md](github-releases-design.md)。

## 相关文档

- [安装脚本目录结构](../install/STRUCTURE.md)
- [Docker 部署详解](docker.md)
- [本机安装详解](install-native.md)
- [GitHub Releases 发布设计](github-releases-design.md)
- [CodeQL 安装](codeql-install.md)
- [后端 README](../backend/README.md)
