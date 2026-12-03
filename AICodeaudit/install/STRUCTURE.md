# 安装脚本目录结构

本文档说明 **源码仓库**、**根目录快捷入口**、**Releases 发布包** 三处脚本的关系。维护安装逻辑时，只改 `install/` 下的实现；不要直接改 `Releases/dist/` 里的拷贝。

## 三层模型

```
┌─────────────────────────────────────────────────────────────────┐
│  ① 源码（唯一维护处） install/                                    │
│     ├── docker/     Docker Compose 安装实现                       │
│     └── native/     裸机一键安装实现                              │
└────────────────────────────┬────────────────────────────────────┘
                             │  scripts/pack-*-release.sh 复制
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│  ② 发布包（只读拷贝） Releases/dist/aicodeaudit-*-X.Y.Z/         │
│     ├── install/docker/  或  install/native/  （与 ① 同结构）   │
│     ├── backend/ / frontend/ 或 artifacts/  （编译产物）          │
│     └── INSTALL.md  （面向用户的安装说明，打包时生成）             │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│  ③ 根目录快捷入口（仅 Docker，转发到 ①）                          │
│     install.sh  start.sh  stop.sh  status.sh  (+ .bat)          │
│     裸机安装请用：sh install/native/install.sh（无根目录转发）     │
└─────────────────────────────────────────────────────────────────┘
```

| 层级 | 路径 | 是否提交 Git | 谁改 | 用户怎么用 |
|------|------|--------------|------|------------|
| 源码实现 | `install/docker/` | ✅ | 开发者 | 开发 / CI 直接调用 |
| 源码实现 | `install/native/` | ✅ | 开发者 | `sudo sh install/native/install.sh` |
| 根入口 | `./install.sh` 等 | ✅ | 开发者 | Docker 一键：`./install.sh` |
| 构建脚本 | `scripts/pack-*.sh` | ✅ | 维护者 | 打 tar.gz，不面向终端用户 |
| 发布产物 | `Releases/dist/` | ❌ gitignore | **不要手改** | 解压 tar.gz 后按 `INSTALL.md` |

## 两种安装方式对照

| | Docker 版 | 裸机（Native）版 |
|---|-----------|-----------------|
| **适用** | 生产 / 演示，宿主机有 Docker | 禁止 Docker，RHEL/CentOS/Rocky 一键装全栈 |
| **源码入口** | `install/docker/install.sh` | `install/native/install.sh` |
| **根目录快捷** | `./install.sh` → `install/docker/` | 无（请用完整路径） |
| **日常运维** | `./start.sh` `./stop.sh` | `install/native/start-native.sh` 等 |
| **打包脚本** | `scripts/pack-docker-release.sh` | `scripts/pack-native-release.sh` |
| **发布包名** | `aicodeaudit-docker-X.Y.Z.tar.gz` | `aicodeaudit-native-X.Y.Z.tar.gz` |
| **用户文档** | `docs/docker.md` | `docs/install-native-bare-metal.md` |

## install/docker/ — Docker 实现

| 文件 | 职责 |
|------|------|
| `install.sh` / `install.bat` | 首次安装、生成 `.env`；镜像版加 `--images <镜像包>` 导入镜像，升级加 `--upgrade-from <旧目录>` |
| `install-engines.sh` | 镜像版引擎安装：校验与后端同版本 → 导入引擎镜像 → 写 `.env` → 拉起 worker（随引擎安装包分发） |
| `start.sh` / `start.bat` | 启动 Compose |
| `stop.sh` / `stop.bat` | 停止 |
| `status.sh` / `status.bat` | 健康检查 |
| `compose-common.sh` | 共享函数；含 release 模式判断（存在 `docker-compose.release.yml` 即镜像版） |

根目录 `install.sh` 等为 **4 行转发**，便于在仓库根执行；逻辑以本目录为准。

已知问题见 [docker/ISSUES.md](docker/ISSUES.md)（历史台账，仅供追溯；原 `install/ISSUES.md`）。

## install/native/ — 裸机实现

| 文件 | 职责 |
|------|------|
| **`install.sh`** | **主向导（推荐）**：运行环境 → MySQL/Neo4j → 配置 → 启动 |
| `install-runtime.sh` | 仅 JDK / nginx / git / Node / Poetry |
| `install-deps-baremetal.sh` | 仅 MySQL / Neo4j |
| `setup-local.sh` | 生成 `application-local.properties` |
| `start-native.sh` / `stop-native.sh` / `status-native.sh` | 服务启停与状态 |
| **`retry-install.sh`** | 补装失败组件（读取 `.install-status`） |
| `check-prereqs.sh` | 只读环境检查 |
| `lib/` `templates/` `sql/` `neo4j/` `config/` | 共享库、模板与初始化 SQL |

打包版（`RELEASE_LAYOUT=1`）与源码仓库（`RELEASE_LAYOUT=0`）共用同一套脚本；路径检测见 `paths.sh`。

## scripts/ — 构建与验收（不是用户安装入口）

| 脚本 | 用途 |
|------|------|
| `pack-native-release.sh` | 编译产物 + **复制** `install/native/` → 发布包 |
| `pack-docker-release.sh` | Compose（含 release 叠加层）+ **复制** `install/docker/` + 根转发脚本 → Docker 安装包（不含镜像） |
| `pack-images-release.sh` | 构建并 `docker save` 后端镜像包与引擎镜像包 |
| `pack-engine-dist.sh` | 按引擎产出 `engine-dist/<ENGINE>-<版本>.tar.gz` + `index.json`（供「引擎安装命令」） |
| `pack-engines-release.sh` | Docker 引擎安装包 + engine-dist 分发包 |
| `pack-all-releases.sh` | 一次打完全部（`PACK_ENGINES=1` / `PACK_IMAGES=1` 追加引擎与镜像） |
| `build-release.sh` | 编译 JAR / 前端 / 漏洞运营 → `Releases/<version>/` |
| `deploy-native-centos-test.sh` | 同步到 Docker 测试容器（centos-test2） |
| `verify-native-rhel-install.sh` | 裸机安装结果验收 |

## Releases/ — 仅本地构建输出

```
Releases/
├── latest.txt              # 当前推荐版本号
├── README.md               # 维护者说明
├── <version>/              # build-release 中间目录（gitignore）
└── dist/                   # 待上传 tar.gz（gitignore）
    ├── aicodeaudit-native-0.0.1/
    │   ├── backend/ frontend/ config/
    │   ├── install/native/   ← 从 ① 复制，勿在此改逻辑
    │   └── INSTALL.md        ← 从 scripts/templates/ 生成
    └── aicodeaudit-docker-0.0.1/
        ├── install/docker/   ← 从 ① 复制
        ├── install.sh        ← 根转发脚本
        └── docker-compose.yml
```

**原则**：在 `Releases/dist/.../install/` 里看到的内容，都是打包时的快照；修复 bug 请改 `install/`，再执行 `sh scripts/pack-native-release.sh` 重新打包。

## 文档索引

| 文档 | 读者 |
|------|------|
| [docs/installation.md](../docs/installation.md) | 选型：Docker vs 裸机 |
| [install/README.md](README.md) | 本目录快速索引 |
| [install/docker/README.md](docker/README.md) | Docker 脚本参数 |
| [install/native/README.md](native/README.md) | 裸机向导步骤 |
| [docs/docker.md](../docs/docker.md) | Docker 部署详解 |
| [docs/install-native-bare-metal.md](../docs/install-native-bare-metal.md) | 裸机依赖详解 |
| [Releases/README.md](../Releases/README.md) | 发布包构建与 GitHub Releases |

## 常见误区

1. **在 `Releases/dist/...` 里改 install 脚本** → 下次打包会被覆盖；应改 `install/` 后重打。
2. **以为根目录 `install.sh` 也管裸机** → 否，裸机只用 `install/native/install.sh`。
3. **源码开发与打包版混用路径** → 脚本通过 `paths.sh` 自动识别；打包版根目录含 `backend/code-audit-backend.jar`。
4. **两套安装共用同一 MySQL/Neo4j 数据目录** → 不建议，见 [docs/installation.md](../docs/installation.md)。
