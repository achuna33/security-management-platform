# 漏洞管理平台 — 完全离线安装包（MySQL + JDK + Nginx + 应用）

目标机**无需外网**，**无需**事先安装 JDK / MySQL / Nginx / Maven / Node。

## 一键安装

```bash
tar -xzf vuln-ops-offline-*-linux-x64.tar.gz
cd vuln-ops-offline-*-linux-x64
chmod +x 一键安装.sh start.sh stop.sh status.sh bin/*.sh
./一键安装.sh
# 非交互:
./一键安装.sh --yes
```

安装程序会依次：

1. 初始化并启动 **包内 MySQL**
2. 写入应用与 Nginx 配置
3. 启动 **后端应用**（JDK8）
4. 启动 **Nginx**（静态前端 + `/api` 反代）
5. 输出访问地址与状态

默认访问：**http://主机:8080/**  
默认管理员：**admin / 123456**

后端配置唯一文件：`config/application-offline.properties`（安装时随机生成 MySQL 密码并写入，**不使用 .env**）。

| 组件 | 默认端口 | 说明 |
|------|----------|------|
| Nginx | 8080 | 对外入口（静态 + API 反代） |
| 后端 | 8881 | 仅本机 `127.0.0.1` |
| MySQL | 13306 | 包内库，仅本机 |

## 包内容

| 路径 | 说明 |
|------|------|
| `一键安装.sh` | 一键安装并启动全部中间件 |
| `runtime/jdk8/` | JDK 8 |
| `runtime/mysql/` | MySQL 8（含 libaio） |
| `runtime/nginx/` | Nginx（prefix 模式） |
| `runtime/lib/` | MySQL / Nginx 所需的 OpenSSL、pcre、zlib、numa、libaio、libstdc++ 等运行库 |
| `app/` + `web/` | JAR + 前端 |
| `config/nginx*.conf*` | Nginx 主配置与站点模板 |
| `bin/mysql.sh` `bin/nginx.sh` | 中间件启停 |
| `bin/verify-runtime.sh` | 安装前验证系统、动态库与 MySQL/Nginx/JDK 可执行性 |

## 日常管理

```bash
./start.sh      # MySQL → 应用 → Nginx
./stop.sh       # Nginx → 应用 → MySQL
./status.sh
```

## 目标机要求

- Linux x86_64，glibc ≥ 2.17（兼容 CentOS 7 / RHEL 7 及更新系统）
- 内存建议 ≥ 2GB
- 使用 80 端口时需 root；默认 8080 无需 root

安装脚本不会安装系统 RPM 或访问外网。若系统架构、glibc 版本或包内中间件依赖不满足，`verify-runtime.sh` 会在数据库初始化前直接失败并输出原因。

发布前应在断网的 glibc 2.17 x86_64 环境执行一次 `./一键安装.sh --yes` 验收；安装包不依赖目标机的 JDK、MySQL、Nginx、Maven、Node 或外部软件源。

## 打包（有网机器）

```bash
cd code-audit-report-system
./scripts/pack-offline-native.sh
```
