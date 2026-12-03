# Releases

本目录用于**本地构建**发布制品；对外分发请使用 **GitHub Releases** 附件。设计与流水线说明见 [docs/github-releases-design.md](../docs/github-releases-design.md)。

## 发布物

每个 tag `vYYYY.MM[.N]` 对应一个 Release，分两类交付物、同版本号配套使用：

| 类别 | 附件 |
|------|------|
| 后端程序 | `aicodeaudit-docker-<v>.tar.gz`、`aicodeaudit-backend-images-<v>-<os>-<arch>.tar.gz`、`aicodeaudit-native-<v>.tar.gz`、`aicodeaudit-backend-<v>.jar` |
| 引擎程序 | `aicodeaudit-engines-docker-<v>.tar.gz`、`aicodeaudit-engines-images-<v>-<os>-<arch>.tar.gz`、`aicodeaudit-engines-dist-<v>.tar.gz` |

## 发布（月末，一条命令）

```bash
scripts/release-monthly.sh --dry-run   # 预演
scripts/release-monthly.sh             # 定稿 CHANGELOG → 打 tag 并推送 → 升下月基线 → 滚动到下月分支
```

推送 tag 后由 [`.github/workflows/release.yml`](../../.github/workflows/release.yml) 自动构建并上传。脚本在打 tag 前校验 HEAD 已推送且 CI 已通过；需要跳过时用 `--skip-ci-check`。

首次或重大变更后，先用预发布标签干跑：`git tag v2026.11-rc.1 && git push origin v2026.11-rc.1`，工作流会生成一个**草稿** Release，核对附件并完成安装验证后再删除草稿与标签，打正式标签。

## 本地打包（维护者）

```bash
cd AICodeaudit
sh scripts/pack-all-releases.sh                  # 后端：native 包 + Docker 安装包（会触发构建）
PACK_ENGINES=1 sh scripts/pack-all-releases.sh   # 另打引擎包（需 JDK 17 / Go / Node / PHP+composer / .NET 8 SDK）
PACK_IMAGES=1 sh scripts/pack-all-releases.sh    # 另导出镜像包（需 Docker）
```

也可单独执行各脚本：`pack-native-release.sh`、`pack-docker-release.sh`、`pack-engine-dist.sh`、`pack-engines-release.sh`、`pack-images-release.sh`。

## 目录说明

| 路径 | 说明 |
|------|------|
| `Releases/<version>/` | `build-release.sh` 的中间输出（gitignore） |
| `Releases/dist/` | 待上传的 tar.gz / jar / 镜像包及其 `.sha256`（gitignore） |
| `engine-dist/` | `pack-engine-dist.sh` 的产物（gitignore） |

`Releases/dist/aicodeaudit-*/install/` 下的脚本是从 `install/docker/` 或 `install/native/` 复制的快照，**不是**第二套源码。修改安装逻辑请改仓库 `install/`，再重新打包。详见 [install/STRUCTURE.md](../install/STRUCTURE.md)。

二进制默认**不提交 Git**。
