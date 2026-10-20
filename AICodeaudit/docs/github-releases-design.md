# GitHub Releases 发布与双安装版设计方案

> **历史说明（2026-10）**：Dify 已从运行时、安装与打包链中拆除。本文档中涉及 Dify 的内容（源码拉取、离线包、中间件）均为历史设计；**当前发布物不再包含任何 Dify 相关产物**。AI 模型在后台「设置 → 模型与密钥」配置，由自建 Agent 直连模型供应商。

## 1. 目标

| 目标 | 说明 |
|------|------|
| **制品上 Releases** | 用户从 [GitHub Releases](https://docs.github.com/en/repositories/releasing-projects-on-github) 下载，无需克隆全仓库即可部署 |
| **Docker 安装版** | 一条命令拉起 Compose（前端 + backend + MySQL + Neo4j + worker），依赖宿主机 Docker |
| **非 Docker 安装版** | JAR + 前端静态资源 + 文档，本机 JDK / MySQL / Neo4j |
| **版本可追溯** | Tag ↔ 构建提交 ↔ 附件 SHA256 ↔ Release Notes |

不在 Releases 中打包的内容（保持现有策略）：

- **历史**：Dify 全量源码 / 离线包 / 中间件 —— 2026-10 起已从运行时与打包链拆除，发布物不再包含
- CodeQL CLI zip、`tools/codeql/`（见 `third-party/` 与安装文档）
- License 私钥、`.env` 真实密码

---

## 2. 总体架构

```mermaid
flowchart LR
  subgraph ci [CI 发布流水线]
    Tag[Git tag vX.Y.Z]
    BuildNative[build-native 制品]
    BuildDocker[build-docker 制品]
    BuildImages[可选: push GHCR 镜像]
    Upload[上传到 GitHub Release]
  end

  subgraph gh [GitHub Release vX.Y.Z]
    N[native tarball]
    D[docker tarball]
    I[backend/frontend 镜像]
    Notes[Release Notes]
  end

  subgraph users [用户]
    U1[非 Docker 用户]
    U2[Docker 用户]
  end

  Tag --> BuildNative --> N
  Tag --> BuildDocker --> D
  Tag --> BuildImages --> I
  N --> Upload
  D --> Upload
  I --> Upload
  Upload --> gh
  N --> U1
  D --> U2
  I --> U2
```

**原则**：源码仓库继续开发；**Releases 只放可部署制品 + 安装脚本子集**；安装文档在 Release Notes 中链接到 `docs/installation.md`（或制品内 `INSTALL.md`）。

---

## 3. 版本与 Tag 规范

| 项 | 规范 |
|----|------|
| Git Tag | `vMAJOR.MINOR.PATCH`（如 `v1.0.0`），与 [SemVer](https://semver.org/) 对齐 |
| Maven / 制品版本 | 发布前将 `backend/pom.xml` 中 `<version>` 从 `0.0.1-SNAPSHOT` 改为 `1.0.0`（去掉 `-SNAPSHOT`） |
| Release 目录名 | 与 Tag 一致：`1.0.0`（无 `v` 前缀）或 `v1.0.0`（二选一，建议 **附件名用 `1.0.0`，Tag 用 `v1.0.0`**） |
| 预发布 | `v1.0.0-rc.1` + GitHub **pre-release** 勾选 |

本地 `Releases/<version>/` 与 CI 输出目录结构保持一致，便于对照。

---

## 4. Release 附件清单（建议）

每个正式版本 **vX.Y.Z** 发布以下资产（命名示例）：

| 附件 | 安装版 | 内容 | 典型大小 |
|------|--------|------|----------|
| `aicodeaudit-native-X.Y.Z.tar.gz` | **非 Docker** | 见 §5 | ~70–100 MB |
| `aicodeaudit-native-X.Y.Z.tar.gz.sha256` | 非 Docker | 校验和 | 极小 |
| `aicodeaudit-docker-X.Y.Z.tar.gz` | **Docker** | 见 §6（JAR + 前端 dist，无源码） | ~65–80 MB（无镜像） |
| `aicodeaudit-docker-X.Y.Z.tar.gz.sha256` | Docker | 校验和 | 极小 |
| `aicodeaudit-backend-X.Y.Z.jar` | 可选 | 单独 JAR，方便只升级后端 | ~64 MB |
| `aicodeaudit-frontend-X.Y.Z.tar.gz` | 可选 | 仅静态前端 | ~3 MB |

**Phase 2（推荐生产 Docker）** 增加容器镜像，不强制打进 tar：

| 镜像 | 说明 |
|------|------|
| `ghcr.io/<org>/aicodeaudit-backend:X.Y.Z` | 后端 |
| `ghcr.io/<org>/aicodeaudit-frontend:X.Y.Z` | 前端（nginx 托管静态 + 反代） |

GitHub 自动生成的 *Source code (zip/tar)* 保留，不作为主推安装包。

---

## 5. 非 Docker 安装版（Native）制品设计

### 5.1 包内目录结构

解压 `aicodeaudit-native-1.0.0.tar.gz` 后：

```
aicodeaudit-native-1.0.0/
├── INSTALL.md                 # 本版快速安装（链到非 Docker 文档要点）
├── MANIFEST.txt               # version / git_commit / built_at
├── backend/
│   ├── code-audit-backend.jar
│   └── RUN.md
├── frontend/                  # Vite dist 全量
│   ├── index.html
│   └── assets/
├── config/
│   ├── application.properties.example   # 生产外部配置模板
│   └── env.example                      # MYSQL_PASSWORD、NEO4J_PASSWORD、JWT_SECRET 等
└── install/native/
    ├── check-prereqs.sh
    └── setup-local.sh         # 可选：生成配置说明
```

### 5.2 用户安装路径

```text
1. 安装 JDK 8、MySQL、Neo4j
2. 解压 native 包
3. 复制 config/env.example → 环境变量或 application 覆盖
4. java -jar backend/code-audit-backend.jar
5. nginx root → frontend/；/api → :8082
```

与现有 [install-native.md](install-native.md)、[Releases/README.md](../Releases/README.md) 一致；**制品内 `INSTALL.md` 写「下载版」最短路径**。

### 5.3 构建来源

- 已有：`scripts/build-release.sh` → `Releases/<version>/`
- 发布脚本扩展：`scripts/pack-native-release.sh` 将上述目录打 tar.gz 并写 `.sha256`

---

## 6. Docker 安装版制品设计

Docker 版 Releases **不强制包含 JAR/前端 dist**（镜像或现场 build 二选一）。

### 6.1 方案 A（Phase 1，与现网一致）：源码 + Compose + 安装脚本

`aicodeaudit-docker-1.0.0.tar.gz` 内容（**不含 backend/frontend 源码**）：

```
aicodeaudit-docker-1.0.0/
├── INSTALL.md
├── MANIFEST.txt
├── artifacts/
│   ├── backend/code-audit-backend.jar
│   └── frontend/              # Vite 构建产物
├── docker-compose.yml         # 已指向 docker/*.Dockerfile.release
├── docker-compose.standalone.yml
├── .env.example
├── install.sh / start.sh / …
├── install/docker/
├── docker/
│   ├── backend.Dockerfile.release
│   ├── frontend.Dockerfile.release
│   ├── backend/entrypoint.sh
│   └── nginx/default.conf
├── scripts/install-codeql.sh
├── third-party/  tools/        # 卷挂载占位
└── docs/
```

用户流程：

```bash
tar xzf aicodeaudit-docker-1.0.0.tar.gz && cd aicodeaudit-docker-1.0.0
cp .env.example .env
./install.sh          # compose up --build（不再拉取模型中间件）
```

**优点**：与仓库行为一致，无需 GHCR。  
**缺点**：首次 `install.sh` 需 **Docker 构建** backend/frontend（git + 网络用于拉基础镜像）。

### 6.2 方案 B（Phase 2，推荐生产）：预构建镜像 + 精简 Compose

Release 附件改为「轻量包」+ GHCR 镜像：

- `docker-compose.release.yml` 中 `image: ghcr.io/.../aicodeaudit-backend:1.0.0`，**去掉 build 段**
- `install.sh` 增加 `--from-release`：不 `--build`，只 `compose pull && up`
- AI 模型由自建 Agent 直连模型供应商，安装时不拉取任何模型中间件；安装后在后台「设置 → 模型与密钥」配置

**优点**：安装快、可复现。  
**缺点**：需维护 GHCR 权限与 CI push。

### 6.3 Docker 与非 Docker 对比（Release 视角）

| 维度 | Native 附件 | Docker 附件（A） | Docker 附件（B） |
|------|-------------|------------------|------------------|
| 是否含 JAR/静态站 | ✅ | ❌（现场 build） | ❌（用镜像） |
| 宿主机依赖 | JDK、DB | Docker、git、curl | Docker、git |
| 适合场景 | 裸机、内网无 Docker | 通用 Compose | 生产快速部署 |

---

## 7. GitHub Release 页面与文档

### 7.1 Release Notes 模板

```markdown
## AICodeaudit v1.0.0

### 安装包

| 类型 | 文件 | 说明 |
|------|------|------|
| 非 Docker | `aicodeaudit-native-1.0.0.tar.gz` | JAR + 前端静态资源 |
| Docker | `aicodeaudit-docker-1.0.0.tar.gz` | Compose + 一键 install/start |

SHA256 见同版本 `*.sha256` 文件。

### 快速开始

- **Docker**：解压 docker 包 → `cp .env.example .env` → `./install.sh`
- **非 Docker**：解压 native 包 → 见包内 `INSTALL.md`

完整文档：[安装方式总览](https://github.com/<org>/AICodeaudit/blob/v1.0.0/docs/installation.md)

### 组件版本

- JDK（非 Docker）：8
```

### 7.2 仓库内文档映射

| 文档 | 受众 |
|------|------|
| [installation.md](installation.md) | 选型 |
| [docker.md](docker.md) | Docker 版 |
| [install-native.md](install-native.md) | 非 Docker 版 |
| [github-releases-design.md](github-releases-design.md) | 维护者 / CI |

---

## 8. CI/CD 流水线设计（GitHub Actions）

触发：`push` tag `v*` 或 `workflow_dispatch`（手动指定版本）。

```yaml
# 逻辑分段（示意，非最终 YAML）
jobs:
  build-native:
    - JDK 8 + jenv/maven
    - Node 20
    - sh scripts/build-release.sh  # RELEASE_VERSION=1.0.0
    - sh scripts/pack-native-release.sh
    - upload: aicodeaudit-native-*.tar.gz + .sha256

  build-docker-bundle:
    - sh scripts/pack-docker-release.sh
    - upload: aicodeaudit-docker-*.tar.gz + .sha256

  build-images:          # Phase 2
    - docker buildx backend / frontend
    - push ghcr.io/...:X.Y.Z

  github-release:
    - needs: [build-native, build-docker-bundle, build-images?]
    - softprops/action-gh-release
    - body from .github/release-notes-template.md
```

**权限**：`contents: write`、`packages: write`（若推 GHCR）。

**密钥**：不使用仓库 Secrets 写 `.env`；仅 `GITHUB_TOKEN` 发布。

---

## 9. 本地 `Releases/` 与 GitHub Releases 关系

| 位置 | 用途 |
|------|------|
| `Releases/<version>/` | 本地构建输出、调试；**gitignore 二进制** |
| `Releases/README.md` | 说明本地目录 ≠ GitHub Releases |
| GitHub Releases 附件 | 对外分发渠道；由 CI 上传，**不提交进 git** |

`Releases/latest.txt` 可保留为本地指针；GitHub 以 **Latest release** 标签为准。

---

## 10. 安全与合规

- 每个 tar.gz / jar 发布 **SHA256** 文件；Release Notes 中说明校验命令
- 制品内仅 `.example` 配置，不含真实密钥
- License 公钥在 JAR 内；`.lic` 由客户持有，不进 Releases
- 可选：Phase 3 增加 `cosign sign` 镜像签名

---

## 11. 实施阶段建议

| 阶段 | 交付 | 工作量 |
|------|------|--------|
| **P0** | `pack-native-release.sh`、`pack-docker-release.sh`；文档 `INSTALL.md` 模板；手动 `gh release create` 上传 | 小 |
| **P1** | `.github/workflows/release.yml`  tag 自动构建并上传 native + docker 包 | 中 |
| **P2** | GHCR 镜像 + `docker-compose.release.yml` + install `--pull` | 中 |
| **P3** | 多架构镜像、`draft`/`prerelease` 流程、SBOM | 大 |

---

## 12. 决策项（需产品/维护者确认）

1. **Docker Phase 1 是否包含完整 `backend/`、`frontend/` 源码**（tar 变大 ~数十 MB）还是仅 Dockerfile + 预构建镜像（Phase 2）？
2. **版本号单一来源**：仅 `pom.xml` 还是增加根目录 `VERSION` 文件供前端/脚本读取？
3. **最低支持平台**：Native 是否区分 `linux-amd64` / `darwin-arm64`（JAR 通用，主要差在外层脚本与文档）？

---

## 13. 与现有仓库的对应关系

| 已有能力 | 设计中的用法 |
|----------|----------------|
| `scripts/build-release.sh` | Native 制品核心构建 |
| `install/docker/*` | Docker 包内安装脚本 |
| `install/native/*` | Native 包内辅助脚本 |
| `docs/installation.md` | Release Notes 链接总览 |
| `.gitignore` Releases/* | 继续忽略本地二进制；CI 直传 GitHub |

## 14. 实现状态（已落地）

| 项 | 路径 |
|----|------|
| Native 打包 | `scripts/pack-native-release.sh` |
| Docker 打包 | `scripts/pack-docker-release.sh` |
| 一键打包 | `scripts/pack-all-releases.sh` |
| CI 发布 | `.github/workflows/release.yml`（`push` tag `v*`） |
| 安装说明模板 | `scripts/templates/INSTALL-*.md` |

**默认决策**：Docker 包仅含 **预构建制品** + `docker/*.Dockerfile.release`；版本号来自 `pom.xml` / Tag；Native 为通用 tar。

**发布步骤**：改 `pom.xml` 版本 → `git tag v1.0.0` → `git push origin v1.0.0`。
