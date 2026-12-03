# Docker 一键安装

本目录是 **Docker 安装的源码实现**（唯一维护处）。仓库根目录的 `install.sh`、`start.sh` 等仅为转发入口；发布包内的 `install/docker/` 由 `scripts/pack-docker-release.sh` 复制，勿在 `Releases/dist/` 里直接改。

目录结构见 [../STRUCTURE.md](../STRUCTURE.md)。

## 脚本

| 文件 | 说明 |
|------|------|
| `install.sh` / `install.bat` | 首次安装、生成 `.env`、导入镜像并启动容器 |
| `install-engines.sh` | 镜像版：导入引擎镜像、把扫描引擎接入同版本的后端安装目录 |
| `start.sh` / `start.bat` | 启动（默认不重建镜像） |
| `status.sh` / `status.bat` | 容器与 HTTP 探测 |
| `stop.sh` / `stop.bat` | 停止（`--volumes` 删数据卷） |
| `compose-common.sh` | 共享函数 |

Linux / macOS 使用 **POSIX `sh`**（`#!/bin/sh`），适用于仅提供 `sh` 的 Docker/Alpine 环境。

> 变量名后紧跟中文或全角符号时必须写 `${VAR}`：macOS 的 `/bin/sh` 会把多字节字符的首字节并入变量名，在 `set -u` 下报「unbound variable」。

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
| `--images 路径` | 导入镜像包后再启动（可重复）。镜像版发布包必用；源码仓库不区分 |
| `--upgrade-from 目录` | 沿用旧版本安装目录的 `.env`（本目录没有 `.env` 时生效）。镜像版升级用 |
| `--no-build` | 不重建镜像（等同 `./start.sh`） |

**start.sh**

| 参数 | 说明 |
|------|------|
| `--build` | 重建 backend / frontend 镜像（仅源码仓库；镜像版忽略并告警） |
| `--no-wait` | 不等待 HTTP 就绪 |

**install-engines.sh**（随引擎安装包分发，根 `install.sh` 转发到它）

| 参数 | 说明 |
|------|------|
| `--images 路径` | 引擎镜像包（可重复；缺省按版本名在同级目录查找） |
| `--backend-dir 目录` | 后端安装目录（缺省自动识别同级唯一的镜像版目录） |
| `--engines 列表` | 要启用的引擎，逗号分隔：`go java ai php node csharp python cpp`；缺省 `all`，`none` 全部停用 |
| `--no-start` | 只导入镜像并写入配置 |
| `--force` | 跳过后端 / 引擎版本一致性校验 |

## 安装形态

| 形态 | 识别方式 | 行为 |
|------|----------|------|
| 源码仓库 | 无 `docker-compose.release.yml` | `install.sh` 执行 `compose up -d --build` |
| 镜像版发布包 | 含 `docker-compose.release.yml` | 全部服务用预构建镜像；`up` 固定 `--no-build --pull never`；启动前校验镜像齐全；需 Compose >= 2.24.0 |

完整说明见 [docs/docker.md](../../docs/docker.md)。
