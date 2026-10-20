# 安装程序已知问题与重复安装说明

> **历史声明**：本文件为 Dify 并存时期的历史问题记录，Dify 已于 2026-10 从运行时/安装/打包链拆除，条目仅供追溯；正文按当时状态原样保留，不再随当前实现更新。

本文档记录 `install/` 一键安装脚本的缺陷审查与修复状态。审查日期：2026-06-01；修复日期：2026-06-01。

---

## 修复状态总览

| # | 优先级 | 问题 | 状态 | 修复方式 |
|---|--------|------|------|----------|
| 1 | P0 | 后端镜像构建失败（JUnit 4 测试） | ✅ 已修复 | `backend/Dockerfile` 改 `-Dmaven.test.skip=true`；`WebhookUrlValidatorTest` 迁移 JUnit 5 |
| 2 | P0 | 前端镜像 `npm ci` peer 冲突 | ✅ 已修复 | 新增 `frontend/.npmrc`（`legacy-peer-deps=true`），Dockerfile 复制 `.npmrc` |
| 3 | P1 | 手动启动缺 Dify 目录 | ✅ 已修复 | `docs/docker.md` 明确必须先有 Dify 目录 |
| 4 | P1 | Windows 无就绪等待 / skip-dify 无校验 | ✅ 已修复 | `install.bat` 增加 PowerShell 健康等待与路径校验 |
| 5 | P1 | Windows 覆盖自定义 Dify 路径 | ✅ 已修复 | `install.bat` 写回实际相对/绝对路径 |
| 6 | P2 | 就绪超时仍报成功 | ✅ 已修复 | `install.sh` / `install.bat` 超时 `exit 1` |
| 7 | P2 | 摘要 Dify 目录路径错误 | ✅ 已修复 | 使用 `dify_normalize_path` 显示绝对路径 |
| 8 | P2 | Dify SECRET_KEY 未自动生成 | ✅ 已修复 | `dify-official.sh` / `install.bat` 首次创建 `.env` 时生成 |
| 9 | P3 | `.env` 解析 / sed 注入 | ✅ 部分修复 | `dify_set_env` 改用 grep 重写，避免 sed 特殊字符问题；仍不支持复杂引号 |
| 10 | P3 | 无 curl / 端口前置检查 | ✅ 已修复 | Linux 检查 curl；Linux/macOS 用 lsof 警告端口占用 |
| 11 | P3 | Dify 浅克隆升级不稳定 | ✅ 已改善 | `fetch refs/tags/<ver>` + `--force`；checkout 失败给出删除目录提示 |
| 12 | P3 | `--no-build` 未文档化 | ✅ 已修复 | `install/README.md`、`docs/docker.md` 增加场景表 |
| — | 重复安装 | 密码轮换与卷不一致 | ✅ 已修复 | 检测到 `mysql_data`/`neo4j_data` 卷时跳过占位符密码轮换 |
| — | 重复安装 | Dify 升级 `.env` 缺字段 | ✅ 已修复 | checkout 后对比 `.env.example` 并 WARN |
| — | 重复安装 | 无「已安装」提示 | ✅ 已修复 | `detect_existing_install` 输出卷信息 |
| 13 | 增强 | 缺少 stop / status 脚本 | ✅ 已修复 | 新增 `stop.sh` / `status.sh`（含 Windows） |
| 14 | 增强 | 仅检查 AICodeaudit 就绪 | ✅ 已修复 | `wait_for_services` 同时探测 Dify :80 |
| 15 | 增强 | 镜像检测误判 | ✅ 已修复 | fallback 至 `docker compose config --images` |
| 16 | 增强 | 启动未校验 Dify `.env` | ✅ 已修复 | `validate_compose_env` 检查 `${DIFY_DOCKER_DIR}/.env` |
| 17 | 增强 | install --no-build 与 start 混淆 | ✅ 已改善 | 使用 `--no-build` 时 WARN 建议 `./start.sh` |
| 18 | P1 | `--skip-dify` 仍会拉取/启动 Dify 栈 | ✅ 已修复 | 新增 `--standalone` + `COMPOSE_MODE=standalone` 使用 `docker-compose.standalone.yml` |
| 19 | P2 | 端口检测仅依赖 lsof（CentOS 常缺失） | ✅ 已修复 | `check_port_available` 回退 `ss` / `netstat` |
| 20 | P2 | 小内存服务器无官方 standalone 路径 | ✅ 已修复 | 纳入 `docker-compose.standalone.yml` 与 standalone Dockerfiles |
| 21 | P0 | 前端 Docker 构建找不到 docs/*.md | ✅ 已修复 | `.dockerignore` 放行 `docs/**`；Dockerfile `COPY docs /docs` |
| 22 | P2 | `install.sh --no-build` 在 source 前调用 warn 报错 | ✅ 已修复 | 将 warn 移到 `compose-common.sh` 加载之后 |
| 23 | P0 | standalone compose 未注入 License/JWT 环境变量 | ✅ 已修复 | `docker-compose.standalone.yml` 补齐 backend env |

---

## 一、原已知缺陷（归档）

<details>
<summary>展开查看审查时的原始缺陷描述</summary>

### P0 — 会导致首次 `--build` 安装失败

- 后端 Dockerfile 使用 `-DskipTests` 仍编译 JUnit 4 测试
- 前端 Dockerfile `npm ci` 与 antd@6 peer 冲突

### P1 — 流程/文档与跨平台不一致

- 手动 `docker compose up` 缺 Dify 目录
- Windows 脚本功能缺失、覆盖自定义路径

### P2 — 误导性输出或弱校验

- 就绪等待超时仍报成功
- 摘要路径错误
- Dify SECRET_KEY 未轮换

### P3 — 边界与运维风险

- `.env` 解析简单、sed 注入、无 curl 检查、浅克隆、文档缺失

</details>

---

## 二、重复安装 / 已安装场景（当前行为）

安装脚本**不区分模式参数**，但会检测环境并调整行为：

### 2.1 AICodeaudit `.env`

| 状态 | 脚本行为 |
|------|----------|
| `.env` 已存在 | 不覆盖 |
| 占位符密码 + **无**数据卷 | 生成随机 MySQL/Neo4j 密码 |
| 占位符密码 + **有**数据卷 | **跳过轮换**，WARN 提示确保密码一致 |
| 密码已自定义 | 不轮换 |

### 2.2 Dify 源码目录

| 状态 | 脚本行为 |
|------|----------|
| 无 `.git` | 浅克隆指定 tag |
| 有 `.git` | fetch tag + checkout；失败提示删除目录重试 |
| `docker/.env` 已存在 | 不覆盖 |
| 新建 `docker/.env` | 从 example 复制并生成 `SECRET_KEY` |
| 升级后 example 有新 key | WARN 列出缺失变量 |

### 2.3 Docker 容器与镜像

| 场景 | 命令 |
|------|------|
| 重建镜像 | `./install.sh`（默认 `--build`） |
| 仅重启 | `./install.sh --no-build` |
| 数据卷 | 始终保留，除非手动 `docker compose down -v` |

### 2.4 就绪检测

- Linux/macOS：`curl` 轮询 `/api/license/status`，最多 300s，超时失败退出
- Windows：PowerShell `Invoke-WebRequest`，同样 300s 超时

---

## 三、场景速查表（修复后）

| 场景 | 预期 | 当前 |
|------|------|------|
| 首次全新安装 | 拉 Dify → build → 启动 → 就绪 | ✅ |
| 已安装，再次 `./install.sh` | 增量更新、保留数据 | ✅（WARN 密码/缺 env key） |
| 已安装，仅重启容器 | `--no-build` | ✅ |
| 升级 `DIFY_VERSION` | git checkout + 提示补 env | ✅（无自动 DB 迁移） |
| 改 `.env` 密码后重装 | 应警告 | ✅ 有卷时跳过轮换并 WARN |
| `--skip-dify` | 校验 `DIFY_DOCKER_DIR` | ✅ Linux + Windows |
| 代码更新后重新部署 | rebuild | ✅ 默认 `--build` |

---

## 四、仍待关注（未自动化）

1. **Dify 数据库 schema 迁移**：升级 tag 后需按 Dify 官方文档自行处理 PostgreSQL/Weaviate 迁移。
2. **复杂 `.env` 值**：含 `=`、引号、行内注释的值仍可能解析异常。
3. **内存/requirements 检查**：仅文档建议 16GB+，脚本不强制检测。

---

## 五、相关文件

| 文件 | 职责 |
|------|------|
| `install.sh` / `start.sh` / `stop.sh` / `status.sh` | 仓库根目录 Docker 入口（转发） |
| `install/docker/install.sh` | Linux/macOS Docker 安装 |
| `install/docker/start.sh` | Linux/macOS 启动 |
| `install/docker/stop.sh` | Linux/macOS 停止 |
| `install/docker/status.sh` | Linux/macOS 状态 |
| `install/docker/compose-common.sh` | 共享 Compose 辅助函数 |
| `install/docker/dify-official.sh` | Dify 克隆/同步/env 处理 |
| `backend/Dockerfile` / `frontend/Dockerfile` | 镜像构建 |
| `frontend/.npmrc` | npm peer 依赖兼容 |

目录结构见 [../STRUCTURE.md](../STRUCTURE.md)。
