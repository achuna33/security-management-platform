# 本机安装（纯裸机 / 终端交互）

本目录是 **裸机安装的源码实现**（唯一维护处）。下载的 `aicodeaudit-native-*.tar.gz` 内 `install/native/` 为打包拷贝，修改请回到本仓库路径后重新执行 `sh scripts/pack-native-release.sh`。

目录结构见 [../STRUCTURE.md](../STRUCTURE.md)。

**不使用 Docker**。在 CentOS/RHEL/Rocky 上推荐 **一条命令装完并启动**：

```bash
sudo sh install/native/install.sh
```

macOS 使用 Homebrew，**无需** `sudo`：

```bash
sh install/native/install.sh
```

## 向导流程（5 步）

1. **运行环境**：JDK 8、curl、git、nginx、Python、Node/pnpm
2. **Dify 栈**：PostgreSQL、Redis、Weaviate、Dify 源码与依赖
3. **AICodeaudit 数据库**：MySQL + Neo4j（已有实例会提示凭据）
4. **本地配置**：生成 `application-local.properties`
5. **启动与验证**：启动全部服务并运行 `check-prereqs.sh`

安装成功后访问：

- AICodeaudit：`http://127.0.0.1:8081/`
- Dify API：`http://127.0.0.1:5001`

## 服务管理

| 脚本 | 说明 |
|------|------|
| `start-native.sh` | 启动 MySQL/Neo4j/Dify/后端/nginx |
| `stop-native.sh` | 停止本机服务 |
| `status-native.sh` | 查看端口与进程状态 |
| `start-dify.sh` | 仅启动 Dify 组件 |

## 其它脚本

| 脚本 | 说明 |
|------|------|
| `install.sh` | 主向导（推荐） |
| `install-runtime.sh` | 仅运行环境 |
| `install-dify-baremetal.sh` | 仅 Dify 裸机 |
| `install-deps-baremetal.sh` | 仅 MySQL/Neo4j |
| **`retry-install.sh`** | **补装失败组件** |
| `check-prereqs.sh` | 环境检查（只读） |

## 组件失败重试

每步结果写入 `install/native/.install-status`。

- **交互安装**：某步失败时询问「是否重新安装」
- **非交互**（`AICODEAUDIT_NONINTERACTIVE=1`）：自动重试，默认最多 3 次（`AICODEAUDIT_RETRY_MAX`）

```bash
sh install/native/retry-install.sh              # 重试所有 fail 项
sh install/native/retry-install.sh neo4j      # 只重装 Neo4j
sh install/native/retry-install.sh dify       # 只重装 Dify
sh install/native/retry-install.sh all        # 按顺序重跑全部
```

组件名：`runtime` `dify` `mysql` `neo4j` `db` `config` `start` `check`

## 前置建议（RHEL/CentOS）

- root 或 sudo
- 内存建议 ≥ 8GB（含 Dify 全栈）
- 首次全装约 15–30 分钟

## 文档

- [裸机依赖详解](../../docs/install-native-bare-metal.md)
- [本机安装总览](../../docs/install-native.md)

## 开发与验收

```bash
sh scripts/pack-native-release.sh
sh scripts/deploy-native-centos-test.sh          # 同步到 centos-test2（Rocky Linux 9 + systemd）
RUN_INSTALL=1 sh scripts/deploy-native-centos-test.sh
sh scripts/verify-native-rhel-install.sh
```
