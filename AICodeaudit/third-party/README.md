# 第三方大文件目录

## 完全离线安装（目标机无外网）

在有网络的 **RHEL 系 Linux x86_64** 构建机执行一次（例如 **Rocky Linux 9**、**Alibaba Cloud Linux 3**）：

```bash
BUILD_OFFLINE_FULL=1 sh scripts/pack-aicodeaudit-bundle.sh
```

会生成并打入：

| 目录 | 内容 |
|------|------|
| `runtime-*/rpms/` | JDK/nginx/python/postgresql/redis/node 等 RPM（按发行版命名，如 `runtime-el9/`、`runtime-el7/`） |
| `runtime-el7-*/rpms/postgresql15*` | CentOS7：PGDG PostgreSQL 15 + `libicu`/`libzstd`（系统自带 PG 9.2 不够） |
| `postgresql-rootfs/<arch>/postgres15.tar.gz` | CentOS7：PostgreSQL 15 rootfs（安装时 chroot，完全离线必需） |
| `tools/uv/` | uv 二进制 |
| `weaviate/` | Weaviate 二进制 |
| `python-wheels/` | poetry/uv/pip 离线 wheel |
| `.offline-install` | 安装脚本离线模式标记 |

CentOS 7 / glibc 2.17 示例：

```bash
BUILD_OFFLINE_FULL=1 TARGET_RUNTIME_TAG=el7 TARGET_ARCH=x86_64 \
  OFFLINE_BUNDLE_SCOPE=all SKIP_OFFLINE_TRANSACTION_TEST=1 \
  sh scripts/pack-aicodeaudit-bundle.sh
```

打包机上会下载的依赖都必须落入 `third-party/` 再打进 `AICodeaudit.tar.gz`；目标机安装不得再访问外网。

---

## MySQL 离线包（RHEL 系 Linux x86_64）

可将离线 RPM 放到 `third-party/mysql-*/`（例如 `mysql-el9/`、`mysql-alinux3/`），安装脚本会按当前系统优先匹配。

推荐（精简，约 60MB，打包默认打入）：

- `mysql-8.0.<x>-1.el9.x86_64.runtime-rpms.tar` — 仅 server/client 运行时 RPM

或完整官方 bundle（约 900MB，`INCLUDE_MYSQL_FULL_BUNDLE=1` 时打入）：

- `mysql-8.0.<x>-1.el9.x86_64.rpm-bundle.tar`

下载示例：

```bash
mkdir -p third-party/mysql-el9
curl -fL -o third-party/mysql-el9/mysql-8.0.40-1.el9.x86_64.rpm-bundle.tar \
  https://cdn.mysql.com/archives/mysql-8.0/mysql-8.0.40-1.el9.x86_64.rpm-bundle.tar
# 可选：从 bundle 抽出 runtime-rpms 再打包（见安装脚本离线逻辑）
```

Native 安装向导在目标机**无外网**时会优先本地安装该包（面向当前 RHEL 系发行版）。

---

## Neo4j 离线包（Linux unix tarball，对齐 Docker `neo4j:5.26-community`）

将 Community unix 发行包放到：

- `third-party/neo4j/neo4j-community-5.26.<x>-unix.tar.gz`

**须与 `docker-compose.yml` 中的 `neo4j:5.26-community` 同属 5.26 线**，不要使用 `2025.x` / `latest`。

若官方 CDN 不可达，可从本机 Docker 镜像导出：

```bash
docker pull neo4j:5.26-community   # 或镜像加速器
# 导出 /var/lib/neo4j 为 neo4j-community-5.26.<x>-unix.tar.gz 放入 third-party/neo4j/
```

安装向导会解压到 `/opt/neo4j` 并注册 systemd；运行时需要 **Java 17 或 21**（优先 21）。

---

## Neo4j 用 JDK（Linux x64）

Neo4j **5.26** 需要 **Java 17 或 21**（推荐 21）。将 Temurin JDK 21 放到：

- `third-party/jdk/OpenJDK21U-jdk_x64_linux_hotspot_*.tar.gz`

目标机：

```bash
sudo mkdir -p /opt/java
sudo tar -xzf third-party/jdk/OpenJDK21U-jdk_x64_linux_hotspot_*.tar.gz -C /opt/java
export NEO4J_JAVA_HOME=/opt/java/jdk-21.0.11+10   # 以实际解压目录名为准
export PATH="$NEO4J_JAVA_HOME/bin:$PATH"
java -version
```

AICodeaudit 后端仍用 **JDK 8**；本包仅给 Neo4j。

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
