# CodeQL CLI 安装说明

## 前置条件

- 从 GitHub CodeQL 发布页下载**官方 CLI 压缩包**（如 `codeql-osx64.zip`、`codeql-linux64.zip`），不是 `github/codeql` 查询源码仓库。
- 服务器已安装 `unzip`（macOS / Linux 通常自带）。

## 推荐目录约定

| 用途 | 路径（相对仓库根） |
|------|-------------------|
| 放置官方 zip（可选） | `third-party/`，按服务器平台使用官方文件名（见下表），或通用名 `codeql-cli.zip` |
| 解压后的 CLI 目录 | `tools/codeql/`（内含可执行文件 `codeql`） |

**`third-party/` 下官方 zip 命名（与 GitHub CLI 发布包一致）**：后端与 `install-codeql.sh` 会按检测到的平台**依次尝试**下列文件名，第一个存在的即被使用；最后均会尝试 `codeql-cli.zip`。

| 平台 | 优先文件名（顺序） |
|------|---------------------|
| Linux x64 | `codeql-linux64.zip` → `codeql-cli.zip` |
| Linux ARM64 | `codeql-linux-arm64.zip` → `codeql-linux64.zip` → `codeql-cli.zip` |
| macOS | `codeql-osx64.zip` → `codeql-cli.zip` |
| Windows x64（JVM 报告为 Windows 时） | `codeql-win64.zip` → `codeql-cli.zip` |
| 未识别 | 仅 `codeql-cli.zip` |

大体积 zip 已加入 `.gitignore`（`third-party/*.zip`），避免误提交。

## 环境变量一览

| 变量 | 用途 |
|------|------|
| `CODEQL_ZIP` | Bash 安装脚本优先使用：官方 zip 路径（绝对路径，或相对**仓库根**的路径）。 |
| `CODEQL_INSTALL_ZIP` | 当未设置 `CODEQL_ZIP` 时使用，语义同上。 |
| `CODEQL_INSTALL_ZIP_PATH` | **JVM / Spring** 使用：覆盖 `codeql.install.zip-path` 的默认值（后端系统设置「安装」默认 zip）。 |
| `CODEQL_CLI_PATH` | 覆盖解压后的 `codeql` 可执行文件路径（对应 `codeql.cli.path`）。 |
| `TARGET_DIR` | 可选：安装目标目录，默认 `<仓库根>/tools/codeql`。 |

说明：Shell 侧使用 `CODEQL_ZIP` / `CODEQL_INSTALL_ZIP`；给 **Java 进程**配置默认 zip 路径时请设置 **`CODEQL_INSTALL_ZIP_PATH`**（与 Bash 变量名区分，避免混淆）。

## 命令行安装

**最简单**：将对应平台的官方 zip 放入 `third-party/`（见上表，或使用通用名 `codeql-cli.zip`），在仓库根执行：

```bash
./scripts/install-codeql.sh
# 或等价入口：
./scripts/install-codeql-env.sh
```

指定其它路径（任选其一）：

```bash
export CODEQL_INSTALL_ZIP=/绝对路径/codeql-osx64.zip
./scripts/install-codeql.sh
```

或：

```bash
export CODEQL_ZIP=/绝对路径/codeql-linux64.zip
# 可选：export TARGET_DIR=/绝对路径/tools/codeql
./scripts/install-codeql.sh
```

脚本会解压到 `<仓库根>/tools/codeql/`，执行 `chmod +x`，并用 `codeql version` 自检。

## 与后端配置对齐

[`application.properties`](../backend/src/main/resources/application.properties) 中：

- `codeql.cli.path` 默认指向 `${user.dir}/../tools/codeql/codeql`（从 `backend` 目录运行时即仓库根下的 `tools/codeql/codeql`）。
- `codeql.install.zip-path` 默认为 `${user.dir}/../third-party/codeql-cli.zip`，可被环境变量 **`CODEQL_INSTALL_ZIP_PATH`** 覆盖；若该路径文件不存在，安装 API 会按 JVM OS/架构在 `third-party/` 下自动匹配平台 zip。
- 使用本机 CLI 扫描时设置：`codeql.runner.mode=local`。
- 环境变量 `CODEQL_CLI_PATH` 可覆盖 CLI 路径（与现有逻辑一致）。

## 系统设置页 / API

- 前端：**系统设置** → **CodeQL 引擎** 标签页可查看状态、填写 zip 路径并触发安装。
- `GET /api/system/codeql/status`：CLI 是否存在、版本、`docker version` 探测、`detectedPlatform`、`candidateZipFiles`、`matchedBundleZip`（`third-party/` 下当前平台匹配到的 zip）等。
- `POST /api/system/codeql/install`：请求体可选 `{ "zipPath": "/服务器路径/xxx.zip" }`；留空时若 `codeql.install.zip-path` 指向的文件存在则用之，否则按检测平台在 `third-party/` 下自动选择 zip；仍不存在则返回 400 并提示候选文件名。

**注意**：安装接口会执行 shell 脚本，仅应在受信环境使用；生产环境建议限制管理员权限。

## 故障排查

- **`GET /api/system/codeql/status` 返回 404（浏览器或 `http://127.0.0.1:5173/...`）**  
  - 前端开发服（Vite）会把 `/api` **代理到** `http://127.0.0.1:8081`。请先在本机直接访问后端验证：  
    `curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8081/api/system/codeql/status`  
  - 若 **8081 上也是 404**，说明当前运行的后端进程**仍是旧构建**，未包含 [`CodeQlSetupController`](../backend/src/main/java/com/codeaudit/code_audit_backend/controller/CodeQlSetupController.java)。请在 **JDK 8** 下重新编译并**重启**后端，例如：  
    `mvn -f backend/pom.xml package -DskipTests` 后再启动 jar / IDE。  
  - 若 8081 返回 **200** 而仅 5173 404，检查 Vite [`vite.config.ts`](../frontend/vite.config.ts) 中 `server.proxy['/api']` 是否指向正确端口，以及是否用了 `vite preview`（需在 `preview` 中同样配置 `proxy`，见该文件）。

- **ZIP 不存在**：确认 `third-party/` 下已放入当前平台对应的 zip（或 `codeql-cli.zip`），或在界面中填写绝对路径；可看 `GET .../status` 中的 `matchedBundleZip`。
- **解压后布局异常**：官方包解压后顶层应为 `codeql/` 目录且内含 `codeql` 可执行文件。
- **权限**：确保运行应用的用户对 `tools/` 有写权限。
