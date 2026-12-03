# GitHub Releases 发布设计（后端程序 / 引擎程序）

> **历史说明（2026-10）**：Dify 已从运行时、安装与打包链中拆除。本文档不涉及任何 Dify 产物。AI 模型在后台「设置 → 模型与密钥」配置，由自建 Agent 直连模型供应商。

## 1. 目标与原则

| 原则 | 说明 |
|------|------|
| **制品上 Releases** | 用户从 GitHub Releases 下载安装包即可部署，无需克隆仓库；仓库为私有，下载需登录 |
| **两类交付物** | 「后端程序」与「引擎程序」分成两组资产，可分别下载、分别安装 |
| **同一 tag、同一 Release、同版本号** | 后端与引擎之间没有运行时兼容门禁，**不设独立版本线**（原因见下） |
| **镜像随 Release 分发** | `docker save` 导出的镜像包作为附件；安装只 `docker load`，不依赖仓库、不访问外网 |
| **版本可追溯** | Tag ↔ 构建提交 ↔ `SHA256SUMS` ↔ `MANIFEST.txt` ↔ CHANGELOG 小节 |

**为什么后端与引擎必须同版本号**：规则包是按任务内联下发给 worker 的，`contractVersion` / `engineVersion` 只在注册表里记录、从不比对。后端和引擎各自发版时，错配会静默发生——引擎照常接单，结果不对也没有告警。因此两类制品从同一个 tag 构建，引擎安装脚本在安装期校验后端目录的 `MANIFEST.txt` 版本与引擎包一致，不一致即中止（`--force` 可跳过，不推荐）。

**为什么不推 GHCR**：私有仓库的 GHCR 镜像拉取需要每个安装点配置 PAT；目标环境多为无外网内网。镜像 tar.gz 作为 Release 附件同时满足联网与离线两种场景。GHCR 作为后续可选项（见 §10）。

**不打包进 Release 的内容**：

- **CodeQL CLI**：GitHub CodeQL Terms 只允许用于开源、研究与演示代码库，本项目为商业授权场景。引擎包内的 `scripts/install-codeql.sh` 供用户自行获取。
- License 私钥、`.env` 真实密码（打包脚本有敏感文件守卫）。

## 2. 版本与 tag

| 项 | 规范 |
|----|------|
| Git tag | `vYYYY.MM`，月内补丁 `vYYYY.MM.N`；预发布 `vYYYY.MM-rc.N`（日历版本，见 `CONTRIBUTING.md`） |
| Maven / 前端基线 | Maven `YYYY.MM-SNAPSHOT`，前端 `YYYY.MM.0`，由 `scripts/release-monthly.sh` 统一升位 |
| 制品版本 | 取自 tag（去掉 `v`），与 Maven 的 `-SNAPSHOT` 基线**年月必须一致**（`build-release.sh` 的版本守卫） |
| Release 名称 | `AICodeaudit v<版本>` |

## 3. Release 资产清单

**后端程序**

| 附件 | 说明 | 典型大小 |
|------|------|----------|
| `aicodeaudit-docker-<v>.tar.gz` | Docker 后端安装包：安装脚本 + 全部 compose 文件 + 文档 | < 1 MB |
| `aicodeaudit-backend-images-<v>-<os>-<arch>.tar.gz` | 后端镜像包：backend、frontend、frontend-integrated、security-agent-verifier、vuln-ops-backend、vuln-ops-frontend、MySQL、Neo4j、MinIO、Redis | ~1 GB |
| `aicodeaudit-native-<v>.tar.gz` | 非 Docker 安装包：JAR + 前端静态资源 + 裸机安装脚本 | ~100 MB |
| `aicodeaudit-backend-<v>.jar` | 单独后端 JAR（仅升级后端） | ~100 MB |

**引擎程序**

| 附件 | 说明 | 典型大小 |
|------|------|----------|
| `aicodeaudit-engines-docker-<v>.tar.gz` | Docker 引擎安装包：`install-engines.sh` + 说明 | < 1 MB |
| `aicodeaudit-engines-images-<v>-<os>-<arch>.tar.gz` | 引擎镜像包：Java、Go、AI 技能、PHP、Node、C#、Python、C++ 八个 worker | ~800 MB |
| `aicodeaudit-engines-dist-<v>.tar.gz` | engine-dist 分发包：`<ENGINE>-<v>.tar.gz` × 8 + `index.json`，供产品内「引擎安装命令」使用 | ~100 MB |

每个附件配 `.sha256`，另有汇总的 `SHA256SUMS`。镜像包单独成文件是因为 GitHub 单个附件上限 2 GiB。表中大小与 §7 的耗时均为估算，首次 rc 发布后按实测修订。

## 4. Docker 镜像版设计

### 4.1 release 叠加层

源码仓库的 compose 文件（`docker-compose*.yml`）保持 `build:` 不变，仍是开发流程的唯一来源。发布包**原样携带**这些文件，另加一组只在发布包里生效的叠加层：

| 文件 | 作用 |
|------|------|
| `docker-compose.release.yml` | 把全部应用服务的 `build:` 置空（`!reset`）并指定 `image: aicodeaudit/<服务>:${AICODEAUDIT_VERSION}`；三个常驻 worker（java-analysis / ai-audit / go-analysis）各挂一个 profile（`engine-java` / `engine-ai` / `engine-go`）；`backend.depends_on` 改写为只依赖 mysql、neo4j、security-agent-verifier；MinIO 固定版本 |
| `docker-compose.release.vuln-ops.yml` | standalone / full-stack 剖面：漏洞运营两个镜像、前端切到集成版镜像、补回对 vuln-ops-backend 的依赖 |
| `docker-compose.release.{php,node,csharp,python,cpp}-deep.yml` | 各 overlay 引擎的 `build:` → 镜像 |

`install/docker/compose-common.sh` 检测到 `docker-compose.release.yml` 即进入 **release 模式**：按剖面自动追加这些文件，`up` 固定 `--no-build --pull never`，启动前校验当前剖面所需镜像全部已在本机。源码仓库没有这些叠加层，开发行为不变。需要 Docker Compose >= 2.24.0（`!reset` / `!override` 标签）。

### 4.2 安装流程

```text
后端：解压 aicodeaudit-docker-<v>.tar.gz
      → ./install.sh --images ../aicodeaudit-backend-images-<v>-<平台>.tar.gz
        生成 .env（随机密码 / 密钥 / token）→ docker load → compose up -d → 等待就绪

引擎：解压 aicodeaudit-engines-docker-<v>.tar.gz
      → ./install.sh --images ../aicodeaudit-engines-images-<v>-<平台>.tar.gz
        校验后端版本一致 → docker load → 写 .env（COMPOSE_PROFILES / COMPOSE_OVERLAYS）
        → 调用后端目录 start.sh（backend 因环境变量变化被重建，worker 启动）
```

`./一键启动.sh` 在镜像版下会自动查找同级目录中同版本的后端镜像包。

### 4.3 升级与数据卷

发布包目录名带版本号。compose 默认用目录名作项目名，这样每个版本都会得到一套**全新的数据卷**，升级后等同于空库。因此发布包的 `.env.example` 注入固定的 `COMPOSE_PROJECT_NAME=aicodeaudit-release`（打包时注入，源码仓库不受影响），跨版本共用同一项目与数据卷。

升级：解压新版本到新目录，执行 `./install.sh --upgrade-from <旧目录> --images <新镜像包>`，沿用旧目录的 `.env`。**新目录没有 `.env` 而旧数据卷还在时，安装直接拒绝**，不会静默生成对不上数据库的新密码。从固定项目名之前的旧安装升级，需手工迁移数据卷。

### 4.4 后端镜像的工具链

发布镜像 `docker/backend.Dockerfile.release` 只 COPY 预构建 JAR，但运行期工具链与现网生产镜像 `backend.Dockerfile.standalone` 保持一致（python3、php-cli、Node 20、Go 1.22、Composer、运行期 Maven 与 Maven 配置）。少任何一项，依赖该工具的功能（「依赖拉取」开关、Python AST、技能脚本钩子）都会在发布版降级。

前端镜像有两个 tag：`aicodeaudit/frontend`（core，不含漏洞运营反代）与 `aicodeaudit/frontend-integrated`（standalone / full-stack）。

MinIO 在源码 compose 中跟随 `latest`；发布流程用 `scripts/resolve-minio-image.sh` 解析出发行 tag 并重打固定引用，写入发布包的 `MANIFEST.txt`，安装时注入。

## 5. 非 Docker 版

`aicodeaudit-native-<v>.tar.gz` 沿用原有设计（JAR + 静态前端 + `install/native/`）。

`aicodeaudit-engines-dist-<v>.tar.gz` 把包内 `engine-dist/` 放入后端的 `engine.install.dist-dir`（Docker 部署：`docker cp engine-dist/. <backend 容器>:/app/engine-dist/`），之后在产品「运维监控 → 扫描引擎」生成安装命令。engine-dist **不含运行时**：目标容器需已有对应运行时（JDK 17、PHP 8+、Node 18+、.NET 8、Python），各引擎的预检命令见包内 `engine-manifest.json`。

## 6. 构建与打包脚本

| 脚本（`AICodeaudit/scripts/`） | 产出 |
|------|------|
| `build-release.sh` | 经聚合 pom 构建（`-pl backend -am`，干净机器无需预先 install 兄弟模块）；前端；漏洞运营后端与前端 → `Releases/<v>/`；版本年月守卫 |
| `pack-native-release.sh` | `aicodeaudit-native-<v>.tar.gz`、`aicodeaudit-backend-<v>.jar` |
| `pack-docker-release.sh` | `aicodeaudit-docker-<v>.tar.gz`（注入固定 compose 项目名） |
| `pack-images-release.sh` | 后端镜像包、引擎镜像包（`docker save \| gzip`） |
| `pack-engine-dist.sh` | `engine-dist/<ENGINE>-<v>.tar.gz` × 8 + `index.json`；`STRICT=1` 任一引擎缺产物即失败 |
| `pack-engines-release.sh` | `aicodeaudit-engines-docker-<v>.tar.gz`、`aicodeaudit-engines-dist-<v>.tar.gz`；校验八个引擎包齐全且版本一致 |
| `resolve-minio-image.sh` | 解析并固定 MinIO 镜像引用 |
| `render-release-notes.sh` | 由 `CHANGELOG.md` 对应小节生成发布说明 |

本地完整打包：

```bash
cd AICodeaudit
STRICT=1 sh scripts/pack-engine-dist.sh      # 需 JDK 17 / Go / Node / PHP+composer / .NET 8 SDK
sh scripts/pack-native-release.sh            # 同时完成后端 + 前端 + 漏洞运营构建
SKIP_BUILD=1 sh scripts/pack-docker-release.sh
sh scripts/pack-engines-release.sh
sh scripts/pack-images-release.sh            # 需 Docker；本机架构决定文件名中的平台标识
```

## 7. CI 流水线（`.github/workflows/release.yml`）

触发：推送 `v*` 标签。

| job | 内容 |
|-----|------|
| `build-engines` | JDK 17 / Go / Node / PHP+composer / .NET 8 SDK → `STRICT=1 pack-engine-dist.sh` → `pack-engines-release.sh`；产物约 100 MB，经 `upload-artifact` 传给下一个 job（保留 1 天） |
| `release` | JDK 8 + Node 20 → `pack-native-release.sh`（含后端、前端、漏洞运营构建）→ `pack-docker-release.sh` → `pack-images-release.sh`（全部镜像 + 两个镜像包）→ 汇总到 `dist/release/` → 生成发布说明 → 上传 |

**为什么镜像在 `release` job 内构建并直接上传**：私有仓库（GitHub Free）的 Actions 存储额度只有 500 MB，约 2 GB 的镜像 tar.gz 不能经 `upload-artifact` 在 job 之间中转。

发布规则：

- 上传步骤只从 `dist/release/` 取文件，并开启 `fail_on_unmatched_files`，杜绝「Release 建了但没有附件」。
- 标签含 `-rc` 时落为**草稿**，人工核对附件后再发布；正式标签直接发布。
- 发布说明由 `CHANGELOG.md` 的 `## v<年.月>` 小节生成。
- 每次 Release 约消耗 60–70 分钟 Actions 额度（私有仓库每月 2000 分钟）。

`ci.yml` 在每次推送时校验 release 叠加层：四种剖面与各 overlay 组合可解析、不含任何 `build:` 段、后端单独安装时不包含引擎 worker。

## 8. 发布操作

```bash
scripts/release-monthly.sh --dry-run     # 预演
scripts/release-monthly.sh               # 定稿 CHANGELOG → 打 tag → 推送 → 升下月基线 → 滚动到下月分支
```

脚本要求工作区干净；**打 tag 前校验 HEAD 已推送且 CI 已通过**（tag 一旦推送即触发对外发布）。确认风险后可用 `--skip-ci-check` 跳过。

首次验证建议用预发布标签干跑：

```bash
git tag v2026.11-rc.1 && git push origin v2026.11-rc.1
```

`release.yml` 会生成一个草稿 Release；核对附件、在干净宿主上完成安装验证后，删除草稿与该标签，再打正式标签。

## 9. 安全与合规

- 每个附件配 `.sha256`，另有 `SHA256SUMS`。
- 打包脚本内置敏感文件守卫：包内出现 `.env` 实值、`*.lic`、`*.pem`、`*.key` 等即中止。
- 制品内只含 `*.example` 配置；License 公钥在 JAR 内，`.lic` 由客户持有。
- `-rc` 标签只产生草稿，不会对外发布。

## 10. 范围外与后续

| 项 | 说明 |
|----|------|
| arm64 镜像与引擎二进制 | 当前只出 linux/amd64；arm64 需 buildx/QEMU 或 arm64 runner，引擎 dist 需交叉编译 |
| GHCR 推送 | 可作为联网环境的加速选项；私有仓库拉取需 PAT |
| 非 Docker 版引擎运行时 | engine-dist 不随包分发 JDK 17 / Node / PHP / .NET / Python |
| 跨主机引擎节点 | 依赖 S3/MinIO 制品分发（集群方案 §5.3） |
| 后端 / 引擎独立版本线 | 需先实现运行时兼容门禁（注册表比对 `contractVersion`，不匹配时拒收并回落） |
| `workflow_dispatch` | 需要工作流文件存在于默认分支 `main`；当前 `main` 落后于月度分支，暂不可用 |

## 11. 实现状态

| 项 | 路径 |
|----|------|
| CI 发布 | [`.github/workflows/release.yml`](../../.github/workflows/release.yml) |
| release 叠加层 | `AICodeaudit/docker-compose.release*.yml` |
| 安装脚本 | `AICodeaudit/install/docker/`（`install.sh`、`install-engines.sh`、`compose-common.sh`） |
| 打包脚本 | `AICodeaudit/scripts/pack-*.sh`、`build-release.sh` |
| 月度发布脚本 | `scripts/release-monthly.sh` |
| 安装说明模板 | `AICodeaudit/scripts/templates/INSTALL-*.md` |
