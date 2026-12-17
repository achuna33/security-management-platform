# 漏洞管理平台

## 项目简介
漏洞管理平台是一个功能完善的漏洞管理系统，提供漏洞记录、统计分析、报告生成等功能，帮助企业有效管理和跟踪安全开发过程中发现的安全问题。

各功能模块的界面与操作步骤（含界面截图）见仓库首页的 [README](../README.md)。

## 功能特点

### 核心功能
- **漏洞管理**：完整的漏洞生命周期管理，包括发现、分类、跟踪、修复和验证
- **项目管理**：支持多项目并行管理，为每个项目维护独立的漏洞数据库
- **统计分析**：提供丰富的数据统计和可视化图表，展示漏洞分布、趋势和修复情况
- **报告生成**：按台账生成正式银行风格 DOCX 审计报告；漏洞台账支持 CSV / DOCX 导入导出
- **权限控制**：基于角色的访问控制，确保数据安全

### 技术亮点
- **前后端分离架构**：采用现代化的前后端分离设计，提高开发效率和系统可维护性
- **响应式界面**：适配各种设备屏幕，提供良好的用户体验
- **高性能数据处理**：优化的数据库查询和缓存机制，支持大量数据的高效处理
- **安全设计**：遵循OWASP安全规范，确保系统自身安全

## 技术栈

### 后端
- **框架**：Spring Boot 2.7.x
- **语言**：Java 11+
- **持久层**：Spring Data JPA + Hibernate
- **数据库**：MySQL 8.0+
- **构建工具**：Maven 3.6.x+

### 前端
- **框架**：React 18+
- **语言**：TypeScript 5.x
- **构建工具**：Vite 7.x
- **UI组件库**：Ant Design 5.x
- **状态管理**：React Context API
- **HTTP客户端**：Axios

## 项目结构

```
vulnerability-management-platform/
├── backend-java/           # 后端Java代码
│   ├── src/main/          # 主源码目录
│   ├── pom.xml            # Maven配置文件
│   └── README.md          # 后端说明文档
├── frontend/              # 前端React代码
│   ├── src/               # 主源码目录
│   ├── package.json       # npm配置文件
│   └── README.md          # 前端说明文档
├── DEPLOYMENT.md          # 部署文档
└── README.md              # 项目主文档
```

## 快速开始

### 环境要求
- Java JDK 11 或更高版本
- MySQL 8.0 或更高版本
- Node.js 18.x 或更高版本
- npm 9.x 或更高版本
- Maven 3.6.x 或更高版本

### 安装步骤

#### 1. 数据库准备（推荐一键脚本）
```bash
cd code-audit-report-system
./scripts/init-mysql.sh
# 按提示输入 MySQL 主机、端口、账号、密码、库名
# 脚本会创建空库并写入 .env；表结构在首次启动后端时自动生成
```

非交互示例：
```bash
MYSQL_HOST=127.0.0.1 MYSQL_PORT=3306 MYSQL_USER=root MYSQL_PASSWORD='your_password' \
MYSQL_DATABASE=audit-report-system ./scripts/init-mysql.sh --yes
```

或手动建库：
```sql
CREATE DATABASE `audit-report-system` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

#### 2. 配置环境变量
若已用 `init-mysql.sh`，`.env` 已写好。否则：
```bash
cp .env.example .env
# 编辑 .env，至少设置 DB_PASSWORD 与 JWT_SECRET
```

#### 3. 后端启动
```bash
cd backend-java
# 从项目根目录加载 .env 后启动（示例）
set -a && source ../.env && set +a
mvn spring-boot:run -Dspring-boot.run.profiles=dev
```

#### 4. 前端启动
```bash
cd frontend
npm install
npm run dev
```

### 访问系统
- 前端地址：http://localhost:3000
- 后端API：http://localhost:8881/api
- 默认账号：admin / 123456

## 完全离线安装包（Linux x86_64，glibc ≥ 2.17）

```bash
./scripts/pack-offline-native.sh
# 产物: dist/vuln-ops-offline-<version>-linux-x64.tar.gz
```

目标机：

```bash
tar -xzf vuln-ops-offline-*-linux-x64.tar.gz
cd vuln-ops-offline-*-linux-x64
./一键安装.sh
```

一键安装会启动 MySQL、后端、Nginx；默认访问 `http://主机:8080/`。安装包包含所需运行库，不访问外网或系统软件源；目标机要求 `glibc >= 2.17`。说明见包内 `INSTALL.md`。

## 详细部署

请参考 [部署指南](DEPLOYMENT_GUIDE.md) 获取完整的部署说明，包括生产环境配置、Nginx部署、SSL配置等内容。

## 开发文档

### 后端开发
- [后端API文档](backend-java/README.md)
- [API 错误约定（统一失败体，对齐主平台）](docs/api-error-conventions.md)
- 库表演进脚本：`backend-java/src/main/resources/db/migration/`（当前为手工/评审用 SQL，`V2`…`V36`；Flyway 尚未启用，生产 `ddl-auto=validate`）

### 前端开发
- [前端开发指南](frontend/README.md)
- [组件库说明](frontend/src/components/README.md)

## 贡献指南

欢迎对本项目进行贡献！请阅读 [贡献指南](CONTRIBUTING.md)。

**待办完成即更新台账（强制）**：任务达到验收标准后，必须同步更新仓库根目录 [`TODO.md`](../TODO.md)（改状态、写验证结果、追加提交记录）。只合代码不回写台账视为未完成。

## 许可证

本项目采用 [MIT License](LICENSE) 开源许可证。

## 联系方式

- 项目地址：[https://github.com/your-organization/vulnerability-management-platform](https://github.com/your-organization/vulnerability-management-platform)
- 问题反馈：[Issues](https://github.com/your-organization/vulnerability-management-platform/issues)
- 开发团队：vulnerability-dev@example.com

---

**版本**：1.0.0  
**最后更新**：2026-01-04
