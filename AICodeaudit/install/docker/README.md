# Docker 一键安装

本目录是 **Docker 安装的源码实现**（唯一维护处）。仓库根目录的 `install.sh`、`start.sh` 等仅为转发入口；发布包内的 `install/docker/` 由 `scripts/pack-docker-release.sh` 复制，勿在 `Releases/dist/` 里直接改。

目录结构见 [../STRUCTURE.md](../STRUCTURE.md)。

## 脚本

| 文件 | 说明 |
|------|------|
| `install.sh` / `install.bat` | 首次安装、生成 `.env`、构建并启动容器 |
| `start.sh` / `start.bat` | 启动（默认不重建镜像） |
| `status.sh` / `status.bat` | 容器与 HTTP 探测 |
| `stop.sh` / `stop.bat` | 停止（`--volumes` 删数据卷） |
| `compose-common.sh` | 共享函数 |

Linux / macOS 使用 **POSIX `sh`**（`#!/bin/sh`），适用于仅提供 `sh` 的 Docker/Alpine 环境。

## 一条命令（仓库根目录）

```bash
chmod +x install.sh start.sh stop.sh status.sh && ./install.sh
./start.sh
```

## 模型与密钥

安装过程不部署 AI 中间件。登录后到 **设置 → 模型与密钥**（旧「AI 模型配置」页已收敛到此）填写模型 Endpoint 与 API Key，自建 Agent 直连模型供应商。

## 参数摘要

**install.sh**

| 参数 | 说明 |
|------|------|
| `--profile MODE` | 部署剖面，写入 `.env` 的 `COMPOSE_MODE`：`core`（仅代码审计）/ `full`（同 core，兼容旧名）/ `standalone`（代码审计 + 漏洞运营，别名 `platform`）/ `full-stack`（代码审计 + 漏洞运营） |
| `--standalone` | 同 `--profile standalone`（兼容旧参数） |
| `--no-build` | 不重建镜像（等同 `./start.sh`） |

**start.sh**

| 参数 | 说明 |
|------|------|
| `--build` | 重建 backend / frontend 镜像 |
| `--no-wait` | 不等待 HTTP 就绪 |

完整说明见 [docs/docker.md](../../docs/docker.md)。
