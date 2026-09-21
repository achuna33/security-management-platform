# 代码审计后端项目

## 项目概述

本项目是一个代码审计后端系统，提供代码仓库管理、项目管理、代码审计、漏洞检测等功能。系统支持Git仓库拉取、源码和字节码分析、漏洞扫描等核心功能。

## 技术栈

- **后端框架**：Spring Boot 2.7.18
- **数据库**：MySQL、Neo4j（用于代码分析图数据）
- **认证**：Spring Security
- **ORM**：Spring Data JPA
- **代码分析**：JavaParser、ASM
- **构建工具**：Maven
- **其他**：Git、CodeQL

## 目录结构

```
backend/
├── src/
│   ├── main/java/com/codeaudit/code_audit_backend/
│   │   ├── config/         # 配置类
│   │   ├── controller/     # 控制器
│   │   ├── entity/         # 实体类
│   │   ├── model/          # 模型类
│   │   ├── repository/     # 数据访问层
│   │   ├── service/        # 服务层
│   │   ├── audit/          # 审计相关
│   │   ├── dto/            # 数据传输对象
│   │   ├── filter/         # 过滤器
│   │   ├── interceptor/    # 拦截器
│   │   ├── neo4j/          # Neo4j相关
│   │   └── utils/          # 工具类
│   ├── main/resources/     # 资源文件
│   └── test/               # 测试文件
├── logs/                   # 日志文件
├── pom.xml                 # Maven配置文件
└── README.md               # 项目说明文档
```

## 核心功能

1. **代码仓库管理**
   - Git仓库拉取和管理
   - 分支管理和切换
   - 仓库文件浏览

2. **项目管理**
   - 项目创建和配置
   - 项目状态管理
   - 项目版本控制

3. **代码审计**
   - 源码分析
   - 字节码分析
   - 漏洞检测

4. **安全扫描**
   - CodeQL扫描
   - 自定义规则扫描
   - 扫描结果管理

5. **用户管理**
   - 用户认证和授权
   - 角色管理

## 快速开始

> 非 Docker 安装总览见 [docs/install-native.md](../docs/install-native.md)；辅助脚本：`sh install/native/setup-local.sh`。

### 环境要求

- JDK 8
- Maven 3.6+
- MySQL 5.7+
- Neo4j 4.0+

### 安装步骤

1. **克隆项目**
   ```bash
   git clone <repository-url>
   cd AICodeaudit/backend
   ```

2. **配置数据库**
   - 创建 MySQL / Neo4j
   - 复制 `../config/application.properties.example` 为 `../config/application-local.properties` 并填写密码（该文件不打进 JAR）

3. **构建项目**
   ```bash
   mvn clean install -DskipTests
   ```

4. **启动服务**
   ```bash
   mvn spring-boot:run
   ```

5. **访问API**
   - 服务默认运行在 `http://localhost:8082`
   - API文档：`http://localhost:8082/swagger-ui.html`

## 配置说明

### 数据库配置

环境默认值在 `application.properties`（本机）；Docker 用 `application-docker.properties`。密码与可维护覆盖写在仓库根 `config/application-local.properties`：

```properties
# MySQL / Neo4j 密码（必填）
spring.datasource.password=your_mysql_password
spring.neo4j.authentication.password=your_neo4j_password
```

也可在该文件中覆盖 `spring.datasource.url`、`spring.neo4j.uri` 等，无需重新打包 JAR。

### 环境变量配置

系统支持通过 `env_variables` 表配置环境变量，主要包括：

- `Branches_Overtime`：Git分支缓存过期时间（秒）
- 其他系统配置参数

## API文档

### 主要API端点

| 端点 | 方法 | 描述 |
|------|------|------|
| `/api/repositories` | GET | 获取所有代码仓库 |
| `/api/repositories` | POST | 创建新代码仓库 |
| `/api/repositories/{id}` | GET | 获取单个代码仓库详情 |
| `/api/repositories/{id}` | PUT | 更新代码仓库信息 |
| `/api/repositories/{id}` | DELETE | 删除代码仓库 |
| `/api/git/branches` | GET | 获取Git分支列表 |
| `/api/projects` | GET | 获取所有项目 |
| `/api/projects` | POST | 创建新项目 |
| `/api/projects/{id}` | GET | 获取单个项目详情 |
| `/api/projects/{id}` | PUT | 更新项目信息 |
| `/api/projects/{id}` | DELETE | 删除项目 |
| `/api/audit/tasks` | GET | 获取审计任务列表 |
| `/api/audit/tasks` | POST | 创建审计任务 |
| `/api/audit/tasks/{id}` | GET | 获取单个审计任务详情 |
| `/api/vulnerabilities` | GET | 获取漏洞列表 |

## 核心服务

1. **GitRepositoryService**：管理Git仓库的拉取、分支获取等操作
2. **ProjectService**：管理项目的创建、配置和状态
3. **AuditTaskService**：管理审计任务的执行和结果
4. **VulnerabilityService**：管理漏洞的检测和处理
5. **GitBranchCacheService**：缓存Git分支信息，提高性能

## 安全注意事项

- 系统使用Spring Security进行认证和授权
- 所有API端点都需要经过认证才能访问
- 敏感操作需要相应的权限
- 定期更新依赖库，避免安全漏洞

## 日志管理

- 日志文件存储在 `logs/` 目录
- 包含错误日志、系统日志等
- 建议定期清理日志文件，避免磁盘空间不足

## Docker 一键部署

在仓库根目录执行：

```bash
docker compose up -d --build
```

浏览器访问 http://localhost:8080 ，默认账号 `admin` / `123456`。

详细说明见 [docs/docker.md](../docs/docker.md)。

## 部署建议

- 生产环境建议使用 Docker Compose 部署（见上文）
- 配置合适的JVM参数，优化性能
- 开启HTTPS，保障数据传输安全
- 配置监控和告警机制

## 开发指南

### 待办完成即更新台账（强制）

任务达到验收标准后，必须在同一次提交（或紧随其后的提交）中更新仓库根目录 `TODO.md`：改状态、写完成内容与验证结果、追加「提交记录」。只合代码不回写台账视为未完成。详见仓库根 [`CONTRIBUTING.md`](../../CONTRIBUTING.md)。

### 代码规范

- 遵循Spring Boot代码规范
- 使用Lombok简化代码
- 保持代码风格一致

### 测试

- 单元测试：`mvn test`（须 JDK 8：`JAVA_HOME=$(/usr/libexec/java_home -v 1.8)`）
- 集成测试：`mvn verify`

### 贡献

1. 在根目录 `TODO.md` 认领或新建编号
2. 创建特性分支
3. 提交代码并回写台账
4. 发起Pull Request

## 问题排查

### 常见问题

1. **端口被占用**：使用 `lsof -i :8082` 查看并停止占用端口的进程
2. **数据库连接失败**：检查数据库配置和服务状态
3. **Git仓库拉取失败**：检查网络连接和仓库权限
4. **内存不足**：调整JVM参数，增加内存分配

### 日志分析

- 错误日志：`logs/error.log`
- 系统日志：`logs/system.log`

## 版本历史

- v1.0.0：初始版本，包含基本功能
- v1.1.0：添加Neo4j支持，优化代码分析
- v1.2.0：增加CodeQL扫描功能

## 商业授权（License）

系统启动后须安装厂商签发的 `.lic` 授权文件方可登录与使用。

### 首次部署

1. 浏览器访问 `/setup/database`，确认（或修改）MySQL / Neo4j 账号密码并测试连通性
2. 保存后访问 `/license`，上传 `.lic`（无需登录）
3. 授权生效后访问 `/login`，使用超级管理员账号登录

> 存量已授权环境会自动跳过配库页；全新安装在未标记 `install.setup.completed` 时会优先进入配库页。

### 签发授权（厂商）

```bash
# 生成密钥（私钥勿提交 Git）
mkdir -p tools/license-generator/keys
openssl genrsa -out tools/license-generator/keys/private.pem 2048
openssl rsa -in tools/license-generator/keys/private.pem -pubout \
  -out backend/src/main/resources/license/public.pem

# 签发
chmod +x tools/license-generator/generate.sh
./tools/license-generator/generate.sh tools/license-generator/keys/private.pem "客户名称" 2027-12-31 customer.lic
```

详见 [tools/license-generator/README.md](../tools/license-generator/README.md)。

### 配置

| 配置项 | 说明 |
|--------|------|
| `license.enforcement.enabled` | 默认 `true`；本地跳过须同时设 `license.enforcement.allow-disable-in-dev=true` |
| `license.enforcement.allow-disable-in-dev` | 仅与 `enabled=false` 联用；`docker`/`prod` profile 或 `LICENSE_ENFORCEMENT=true` 下无效 |
| `LICENSE_BOOTSTRAP_SECRET` | 首次上传 `.lic` 的激活密钥（生产必填，≥16 字符） | `install.sh` 自动生成 |
| `license.bootstrap.secret` | 可选：bootstrap 上传需请求头 `X-License-Bootstrap-Secret` |

## 许可证

本项目采用MIT许可证，详见LICENSE文件。

## 联系方式

- 作者：[Your Name]
- 邮箱：[your.email@example.com]
- 项目地址：[GitHub Repository URL]
