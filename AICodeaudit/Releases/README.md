# Releases

本目录用于**本地构建**发布制品；对外分发请使用 **GitHub Releases** 附件。

## 本地打包（维护者）

```bash
# 两个安装版（native + docker）-> Releases/dist/
sh scripts/pack-all-releases.sh

# 仅非 Docker
sh scripts/pack-native-release.sh

# 仅 Docker（可不重新编译 JAR）
SKIP_BUILD=1 sh scripts/pack-docker-release.sh
```

产物示例：

```
Releases/dist/
├── aicodeaudit-native-1.0.0.tar.gz
├── aicodeaudit-native-1.0.0.tar.gz.sha256
├── aicodeaudit-docker-1.0.0.tar.gz
├── aicodeaudit-docker-1.0.0.tar.gz.sha256
└── aicodeaudit-backend-1.0.0.jar
```

## 发布到 GitHub

1. 将 `backend/pom.xml` 版本改为正式号（如 `1.0.0`，去掉 `-SNAPSHOT`）。
2. 提交并打 Tag：`git tag v1.0.0 && git push origin v1.0.0`
3. GitHub Actions [`.github/workflows/release.yml`](../.github/workflows/release.yml) 自动构建并上传附件。

手动发布（可选）：

```bash
sh scripts/pack-all-releases.sh
gh release create v1.0.0 Releases/dist/aicodeaudit-* --notes-file release-notes.md
```

## 安装版说明

| 附件 | 用户类型 |
|------|----------|
| `aicodeaudit-native-*.tar.gz` | 本机 JDK + MySQL + Neo4j，见包内 `INSTALL.md` |
| `aicodeaudit-docker-*.tar.gz` | 宿主机 Docker，`./install.sh` |

设计文档：[docs/github-releases-design.md](../docs/github-releases-design.md)

## 目录说明

| 路径 | 说明 |
|------|------|
| `Releases/<version>/` | `build-release.sh` 中间输出（gitignore） |
| `Releases/dist/` | 待上传的 tar.gz / jar（gitignore） |

`Releases/dist/aicodeaudit-*/install/` 下的脚本是从 **`install/docker/`** 或 **`install/native/`** 打包复制的快照，**不是**第二套源码。修改安装逻辑请改仓库 `install/`，再重新打包。详见 [install/STRUCTURE.md](../install/STRUCTURE.md)。

二进制默认**不提交 Git**。
