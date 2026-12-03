# 安装目录

AICodeaudit 有两种部署方式。请先阅读 **[docs/installation.md](../docs/installation.md)** 选型，再查看 **[STRUCTURE.md](STRUCTURE.md)** 了解「源码 / 根入口 / Releases」三层关系。

## 快速入口

| 方式 | 命令 | 实现目录 |
|------|------|----------|
| **Docker** | `./install.sh` → `./start.sh` | [install/docker/](docker/) |
| **裸机** | `sudo sh install/native/install.sh` | [install/native/](native/) |

> 根目录的 `install.sh`、`start.sh` 等 **仅转发 Docker**；裸机没有根目录快捷脚本，请始终使用 `install/native/` 下的路径。

## Docker 版 — `install/docker/`

| 脚本 | 用途 |
|------|------|
| `./install.sh` | 首次安装（根目录转发）；镜像版发布包加 `--images <镜像包>`，升级加 `--upgrade-from <旧目录>` |
| `install-engines.sh` | 镜像版：把扫描引擎（八个 worker）接入同版本的后端安装目录，随引擎安装包分发 |
| `./start.sh` | 日常启动 |
| `./status.sh` | 状态与健康检查 |
| `./stop.sh` | 停止容器 |

Windows：`install.bat`、`start.bat`、`status.bat`、`stop.bat`（转发至 `install\docker\`）。

- 脚本说明：[docker/README.md](docker/README.md)
- 部署详解：[docs/docker.md](../docs/docker.md)
- 已知问题：[docker/ISSUES.md](docker/ISSUES.md)

## 裸机版 — `install/native/`

**一键安装（推荐）：**

```bash
sudo sh install/native/install.sh    # Linux
sh install/native/install.sh         # macOS
```

| 脚本 | 用途 |
|------|------|
| `install.sh` | 主向导（运行环境 + MySQL/Neo4j + 配置 + 启动） |
| `start-native.sh` / `stop-native.sh` / `status-native.sh` | 服务管理 |
| `check-prereqs.sh` | 环境检查（只读） |
| `setup-local.sh` | 仅生成本地配置（开发时可单独用） |

- 脚本说明：[native/README.md](native/README.md)
- 部署详解：[docs/install-native.md](../docs/install-native.md)、[docs/install-native-bare-metal.md](../docs/install-native-bare-metal.md)

## 发布包 vs 源码

| 场景 | 安装脚本位置 |
|------|--------------|
| Git 克隆开发 | 改 `install/docker/` 或 `install/native/` |
| 下载 `aicodeaudit-*.tar.gz` | 解压后使用包内 `install/...`（打包拷贝，见 [STRUCTURE.md](STRUCTURE.md)） |
| 维护者打包 | `sh scripts/pack-all-releases.sh` |

GitHub Release 的 Docker 安装包是**镜像版**：含 `docker-compose.release.yml`，安装脚本据此改为「导入镜像包、不从源码构建」，并区分「后端程序」与「引擎程序」两个包。详见 [docs/docker.md](../docs/docker.md)「镜像版发布包」。

**不要**在 `Releases/dist/` 里直接改安装逻辑。
