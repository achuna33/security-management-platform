# AICodeaudit 非 Docker 安装版 @VERSION@

本包为 **本机部署** 制品（JAR + 前端静态资源）。**一条命令**可自动安装并启动 MySQL、Neo4j、Dify 与本应用（CentOS/RHEL/Rocky 推荐）。

## 前置条件

- root 或 sudo（Linux）
- JDK 8+（向导可自动安装）
- 内存建议 **≥ 8GB**（含 Dify 全栈）
- 首次全装约 **15–30 分钟**

## 一键启动（推荐）

1. 解压本包到目标目录。
2. 执行：

   ```bash
   chmod +x 一键启动.sh
   sudo ./一键启动.sh
   ```

   未安装时自动跑安装向导（运行环境 → Dify → MySQL/Neo4j → 配置 → 启动）；已安装则直接启动。

   包内若含 `third-party/dify-offline-*.tar.gz`，Dify **离线优先**，无需访问 GitHub。

3. 安装成功后：

   - 访问 **http://127.0.0.1:8081/**
   - Dify API：**http://127.0.0.1:5001**

也可：`sudo sh install/native/install.sh` / `./install.sh`。

## 服务管理

```bash
./start.sh
sh install/native/status-native.sh
sh install/native/stop-native.sh
```

## 环境检查

```bash
sh install/native/check-prereqs.sh
```

打包版**不要求** Maven/Node；需 Java、JAR、MySQL 3306、Neo4j 7687 与本地配置。

## 手动配置（可选）

若跳过向导部分步骤，可参考 `config/` 下示例，编辑 `config/application-local.properties`。

## 校验包完整性

```bash
sha256sum -c aicodeaudit-native-@VERSION@.tar.gz.sha256
```

（macOS 可使用 `shasum -a 256 -c`。）

## 版本信息

见同目录 `MANIFEST.txt`。

详细说明见包内 `docs/install-native-bare-metal.md`。
