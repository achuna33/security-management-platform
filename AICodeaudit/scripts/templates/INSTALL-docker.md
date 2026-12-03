# AICodeaudit Docker 安装版 @VERSION@（后端程序）

本包是「**后端程序**」的 Docker 安装包：安装脚本 + compose 文件 + 文档。全部服务镜像在配套的镜像包里，安装时只做 `docker load`，**不从源码构建、不访问外网**。

后端单独安装即可使用内置引擎。需要独立的扫描引擎 worker 时，另行下载**同版本**的引擎安装包与引擎镜像包，见下文「安装扫描引擎」。

## 前置条件

- Docker 20.10+
- Docker Compose >= 2.24.0（`docker compose` 子命令；镜像版使用 `!reset` / `!override` 标签）
- `curl`（就绪探测）
- 已下载同版本镜像包 `aicodeaudit-backend-images-@VERSION@-@PLATFORM@.tar.gz`

## 安装

```bash
sha256sum -c aicodeaudit-docker-@VERSION@.tar.gz.sha256
tar xzf aicodeaudit-docker-@VERSION@.tar.gz
cd aicodeaudit-docker-@VERSION@
chmod +x 一键启动.sh install.sh start.sh stop.sh status.sh
./install.sh --images ../aicodeaudit-backend-images-@VERSION@-@PLATFORM@.tar.gz
```

部署剖面：`--profile core`（默认，仅代码审计）；`--standalone`（代码审计 + 漏洞运营）。镜像包放在同级目录且文件名含版本号时，`./一键启动.sh` 会自动识别。

安装过程：生成 `.env` 并随机生成数据库密码、JWT 密钥与各类 token → 导入镜像 → `docker compose up -d` → 等待就绪（最长约 5 分钟）。管理员初始密码在安装结束时打印，也可在 `.env` 的 `ADMIN_INITIAL_PASSWORD` 查看。

访问：`http://localhost:8081`（以 `.env` 中 `APP_PORT` 为准）。首次使用须在 `/license` 页上传 `.lic`。AI 模型在 **设置 → 模型与密钥** 配置。

## 安装扫描引擎（可选，须同版本）

```bash
sha256sum -c aicodeaudit-engines-docker-@VERSION@.tar.gz.sha256 aicodeaudit-engines-images-@VERSION@-@PLATFORM@.tar.gz.sha256
tar xzf aicodeaudit-engines-docker-@VERSION@.tar.gz
cd aicodeaudit-engines-docker-@VERSION@
chmod +x install.sh install-engines.sh
./install.sh --images ../aicodeaudit-engines-images-@VERSION@-@PLATFORM@.tar.gz
```

镜像包不要解压，直接传给 `--images`（`docker load` 会读取压缩包）。引擎安装会校验后端目录的版本与本包一致。详见引擎包内的 `INSTALL.md`。

## 日常运维

```bash
./start.sh            # 启动（不重建镜像）
./status.sh           # 状态与健康检查
./stop.sh             # 停止，保留数据卷
./stop.sh --volumes   # 停止并删除数据卷（不可恢复）
```

## 升级到新版本

镜像版不支持 `--build`。每个版本的安装包解压到新的版本目录，数据保存在 compose 命名卷中（项目名固定为 `aicodeaudit-release`，跨版本共用）：

```bash
tar xzf aicodeaudit-docker-<新版本>.tar.gz
cd aicodeaudit-docker-<新版本>
./install.sh --upgrade-from ../aicodeaudit-docker-@VERSION@ --images ../aicodeaudit-backend-images-<新版本>-@PLATFORM@.tar.gz
```

`--upgrade-from` 沿用旧目录的 `.env`（数据库密码、密钥、引擎开关）。**新目录没有 `.env` 而旧数据卷还在时，安装会直接拒绝**，避免生成对不上数据库的新密码。已安装引擎的环境，随后用同版本的引擎包再执行一次引擎安装。

升级前建议备份：`docker run --rm -v aicodeaudit-release_mysql_data:/data -v "$PWD":/backup alpine tar czf /backup/mysql-<日期>.tar.gz -C /data .`

## 离线安装

本包与镜像包即为离线安装包：在有网的机器上下载并校验，拷贝到目标机后按上文安装，全程不访问外网。CodeQL CLI 不在发布包内（许可证限制），需要时另行获取，见包内 `scripts/install-codeql.sh`。

## 校验包完整性

```bash
sha256sum -c aicodeaudit-docker-@VERSION@.tar.gz.sha256
```

## 包内目录

| 路径 | 内容 |
|------|------|
| `install.sh` `start.sh` `stop.sh` `status.sh` | 根入口（转发到 `install/docker/`） |
| `一键启动.sh` | 未安装则先安装，再启动 |
| `docker-compose*.yml` | 全部剖面的 compose 文件；`docker-compose.release*.yml` 把 `build:` 换成预构建镜像 |
| `.env.example` | 配置模板 |
| `install/docker/` | 安装脚本实现 |
| `docs/` | `docker.md`、`installation.md` |
| `MANIFEST.txt` | 版本、提交、镜像清单 |

## 版本信息

见 `MANIFEST.txt`。
