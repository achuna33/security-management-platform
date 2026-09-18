# 安全综合管理平台 — 同机集成部署

AICodeaudit（SAST 主系统）与 code-audit-report-system（漏洞运营）在同一台机器上部署与联调。

## 架构

| 组件 | 端口（开发） | 端口（Docker Standalone） |
|------|-------------|---------------------------|
| AICodeaudit 前端 | 5173 | 8081 |
| AICodeaudit 后端 | 8082 | 内部 8082 |
| 漏洞运营前端 | 3000 | 经 nginx `/vuln-ops-app/` |
| 漏洞运营后端 | 8881 | 经 nginx `/vuln-ops-api/` |

嵌入访问：`http://localhost:8081/vuln-ops/dashboard`（生产）或 `http://localhost:5173/vuln-ops/dashboard`（开发）

## 快速开始（本地开发）

```bash
# 1. 对齐两侧 JWT / 集成 Token / 数据库配置
chmod +x scripts/*.sh
./scripts/sync-integration-env.sh

# 2. 创建漏洞运营数据库（若尚未创建）
mysql -uroot -p -e "CREATE DATABASE IF NOT EXISTS \`audit-report-system\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"

# 3. 一键启动四个进程
./scripts/dev-integrated.sh

# 停止
./scripts/dev-integrated.sh stop
```

## Docker 同机部署（推荐生产/演示）

Standalone 剖面（`COMPOSE_MODE=standalone`）已**内置漏洞运营**，无需额外 compose 文件：

```bash
cd AICodeaudit
cp .env.example .env
./install.sh --standalone
# 等价：./install.sh --profile standalone
```

安装脚本会自动：
- 生成 `JWT_SECRET`、`INTEGRATION_SYNC_TOKEN`
- 同步到 `../code-audit-report-system/.env`
- 启动 MySQL（双库：`aicodeaudit` + `audit-report-system`）、Neo4j、双后端、双前端、nginx 网关

访问：`http://localhost:8081` → 侧栏「漏洞运营」

### 完整栈（AICodeaudit + Dify + 漏洞运营）

```bash
cd AICodeaudit
./install.sh --profile full-stack
```

等价于 `./install.sh` 后再叠加 `docker-compose.vuln-ops.yml`。

## 集成密钥（必配）

| 变量 | 说明 |
|------|------|
| `JWT_SECRET` | 两系统相同，用于 iframe SSO |
| `INTEGRATION_SYNC_TOKEN` | 两系统相同，用于系统档案 / 漏洞同步（`X-Integration-Token`） |

AICodeaudit 额外：
- `VULN_OPS_API_BASE_URL` — Docker 内为 `http://vuln-ops-backend:8881`；本地开发默认 `http://127.0.0.1:8881`

## 业务联调步骤

1. 登录 AICodeaudit → **系统列表** → 点击「同步」（需集成已配置）
2. 侧栏 **漏洞运营** → 确认 SSO 免登录
3. 项目扫描完成后，在缺陷台账页「同步到漏洞运营」

## 相关文档

- [漏洞运营子系统集成说明](../AICodeaudit/docs/vuln-ops-subsystem-integration.md)
