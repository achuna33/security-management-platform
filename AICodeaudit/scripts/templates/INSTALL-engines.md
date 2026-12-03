# AICodeaudit 扫描引擎安装包 @VERSION@

本包是「**引擎程序**」，与「后端程序」**同版本号配套使用**：安装时会校验后端安装目录的版本与本包一致，不一致即中止。后端与引擎之间没有运行时兼容门禁（规则包按任务内联下发给 worker），版本错配只会静默出错，所以不要混用不同版本。

## 包含的引擎

| 引擎 | 代码 | 说明 |
|------|------|------|
| Java 高精度 | `JAVA_DEEP` | 独立 worker，启用后优先走 worker，不可用时回落内置路径 |
| Go 高精度 | `GO_DEEP` | 自包含二进制 |
| AI 技能 | `AI_MEM` | `ai-audit-worker`（是否启用由后端 `AI_MEM_WORKER_ENABLED` 决定，默认进程内运行） |
| PHP 静态分析 | `PHP_SAST` | |
| Node 静态分析 | `NODE_SAST` | |
| C# 静态分析 | `CSHARP_SAST` | |
| Python 静态分析 | `PYTHON_SAST` | |
| C/C++ 静态分析 | `CPP_SAST` | |

八个引擎默认全部启用。引擎与后端运行在同一台 Docker 宿主上（共享 `uploads_data` 卷交接制品）。

## 前置条件

- 后端已用**同版本**的 `aicodeaudit-docker-@VERSION@.tar.gz` 安装完成（后端目录内已执行 `./install.sh --images ...`）
- 已下载同版本的引擎镜像包 `aicodeaudit-engines-images-@VERSION@-@PLATFORM@.tar.gz`
- Docker Compose >= 2.24.0

## 安装

```bash
sha256sum -c aicodeaudit-engines-docker-@VERSION@.tar.gz.sha256
tar xzf aicodeaudit-engines-docker-@VERSION@.tar.gz
cd aicodeaudit-engines-docker-@VERSION@
chmod +x install.sh install-engines.sh
./install.sh --images ../aicodeaudit-engines-images-@VERSION@-@PLATFORM@.tar.gz
```

`install.sh` 会在同级目录自动识别后端安装目录；同级有多个时加 `--backend-dir <后端目录>`。镜像包放在同级目录且文件名含版本号时，可省略 `--images`。

## 可选参数

| 参数 | 说明 |
|------|------|
| `--engines go,php` | 只启用指定引擎（缺省 `all`）。`go`、`java`、`ai` 三个常驻 worker 各对应一个 compose profile，其余引擎各对应一个 overlay |
| `--engines none` | 停用全部引擎（`redis` 等非引擎 overlay 不受影响） |
| `--no-start` | 只导入镜像并写入配置，不启动 |
| `--force` | 跳过版本一致性校验（不推荐） |

## 安装做了什么

1. 校验后端与引擎版本一致。
2. `docker load` 导入八个 worker 镜像，并确认当前剖面所需镜像全部在本机。
3. 写入后端目录的 `.env`：`COMPOSE_PROFILES` 列出所选常驻 worker 的 profile（`engine-go` / `engine-java` / `engine-ai`），`COMPOSE_OVERLAYS` 列出其余所选引擎的 overlay，并补齐缺失的 worker token。
4. 调用后端目录的 `start.sh`：backend 因环境变量变化会被重建（数据卷保留），worker 容器随即启动。

## 验证

```bash
cd ../aicodeaudit-docker-@VERSION@ && ./status.sh
docker compose logs -f php-analysis-worker      # 换成任意 worker 服务名
```

页面「运维监控 → 扫描引擎」中各实例应显示在线（心跳每 15 秒一次），来源为静态部署。

## 升级

先升级后端（后端目录内 `./install.sh --images <新后端镜像包>`），再用**同版本**的引擎包重复上面的安装步骤。

## 另一个附件：engine-dist 分发包

`aicodeaudit-engines-dist-@VERSION@.tar.gz` 不用于上面的 compose 安装，它供产品内「引擎安装命令」使用（在已有运行时的容器内新增引擎实例）。把包内 `engine-dist/` 的内容放入后端的 `engine.install.dist-dir`：

```bash
# Docker 部署（dist-dir 默认 /app/engine-dist）
docker cp engine-dist/. <backend 容器>:/app/engine-dist/
```

页面「运维监控 → 扫描引擎」即可生成对应引擎的安装命令。`index.json` 中的 `backendVersion` 标明配套后端版本。
