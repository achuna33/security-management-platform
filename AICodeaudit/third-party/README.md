# 第三方大文件目录

## Dify 离线安装包（推荐随发布包分发）

生成（需能访问 GitHub，或指定本地源码）：

```bash
sh scripts/pack-dify-offline.sh
# 或: DIFY_OFFLINE_SRC=/path/to/dify sh scripts/pack-dify-offline.sh
```

产物：`third-party/dify-offline-<DIFY_VERSION>.tar.gz`（默认版本见 `.env.example` 的 `DIFY_VERSION`，当前为 **1.11.4**）。

Docker / Native 安装脚本会**优先**使用该包，无需生产机访问 GitHub。`pack-all-releases.sh` / `pack-*-release.sh` 会自动打入发布包。

---

## CodeQL CLI

将官方 **CodeQL CLI** 压缩包放到本目录。推荐按平台使用官方文件名，例如：

- Linux x64：`codeql-linux64.zip`
- Linux ARM64：`codeql-linux-arm64.zip`（或 `codeql-linux64.zip` / 通用 `codeql-cli.zip`）
- macOS：`codeql-osx64.zip`
- Windows x64：`codeql-win64.zip`
- 任意平台兜底：`codeql-cli.zip`

后端与 `./scripts/install-codeql.sh` 会按当前系统**自动选择**上述候选中第一个存在的文件；也可通过系统设置页 / API 指定其它绝对路径。

- **命令行**：放好 zip 后在仓库根执行 `./scripts/install-codeql.sh`（或 `./scripts/install-codeql-env.sh`）。
- **环境变量**：也可用 `CODEQL_ZIP` / `CODEQL_INSTALL_ZIP` 指向任意路径；给后端 JVM 配置默认 zip 见 `CODEQL_INSTALL_ZIP_PATH`（见文档）。

详见 [docs/codeql-install.md](../docs/codeql-install.md)。
