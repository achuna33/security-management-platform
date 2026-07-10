# Docker 一键安装

本目录是 **Docker 安装的源码实现**（唯一维护处）。仓库根目录的 `install.sh`、`start.sh` 等仅为转发入口；发布包内的 `install/docker/` 由 `scripts/pack-docker-release.sh` 复制，勿在 `Releases/dist/` 里直接改。

目录结构见 [../STRUCTURE.md](../STRUCTURE.md)。

## 脚本

| 文件 | 说明 |
|------|------|
| `install.sh` / `install.bat` | 首次安装、拉取 Dify、生成 `.env` |
| `start.sh` / `start.bat` | 启动（默认不重建镜像） |
| `status.sh` / `status.bat` | 容器与 HTTP 探测 |
| `stop.sh` / `stop.bat` | 停止（`--volumes` 删数据卷） |
| `compose-common.sh` | 共享函数 |
| `dify-official.sh` | 官方 Dify 克隆/同步 |

Linux / macOS 使用 **POSIX `sh`**（`#!/bin/sh`），适用于仅提供 `sh` 的 Docker/Alpine 环境。

## 一条命令（仓库根目录）

```bash
chmod +x install.sh start.sh stop.sh status.sh && ./install.sh
./start.sh
```

## 参数摘要

**install.sh**

| 参数 | 说明 |
|------|------|
| `--standalone` | 仅 AICodeaudit，不含 Dify |
| `--skip-dify` | 跳过拉取，使用 `.env` 中 `DIFY_DOCKER_DIR` |
| `--no-build` | 不重建镜像（等同 `./start.sh`） |

**start.sh**

| 参数 | 说明 |
|------|------|
| `--build` | 重建 backend / frontend 镜像 |
| `--no-wait` | 不等待 HTTP 就绪 |

完整说明见 [docs/docker.md](../../docs/docker.md)。
