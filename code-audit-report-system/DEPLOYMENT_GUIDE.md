# 漏洞管理平台 - 部署指南

## 项目概述
漏洞管理平台是一个用于管理和展示漏洞的完整解决方案，包含后端API服务和前端管理界面。

## 技术栈

### 后端
- Java 11+
- Spring Boot 2.7.x
- Spring Data JPA
- MySQL 8.0+
- Maven 3.6.x+

### 前端
- React 18+
- TypeScript 5.x
- Vite 7.x
- Ant Design 5.x

## 环境要求

### 系统要求
- Linux/macOS/Windows
- 至少 4GB RAM
- 至少 10GB 可用磁盘空间

### 软件依赖
- Java JDK 11 或更高版本
- MySQL 8.0 或更高版本
- Node.js 18.x 或更高版本
- npm 9.x 或更高版本
- Maven 3.6.x 或更高版本

## 部署前准备

### 1. 数据库配置

1. 安装并启动 MySQL 服务
2. 创建数据库：
   ```sql
   CREATE DATABASE vulnerability_management_platform CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
   ```
3. 创建数据库用户并授权：
   ```sql
   CREATE USER 'audit_user'@'localhost' IDENTIFIED BY 'your_password';
   GRANT ALL PRIVILEGES ON vulnerability_management_platform.* TO 'audit_user'@'localhost';
   FLUSH PRIVILEGES;
   ```

### 2. 配置文件准备

#### 后端配置
编辑后端配置文件 `backend-java/src/main/resources/application.properties`：

```properties
# 数据库连接配置
spring.datasource.url=jdbc:mysql://localhost:3306/vulnerability_management_platform?useSSL=false&serverTimezone=Asia/Shanghai&characterEncoding=utf-8
spring.datasource.username=audit_user
spring.datasource.password=your_password

# JPA配置
spring.jpa.hibernate.ddl-auto=update
spring.jpa.show-sql=true
spring.jpa.properties.hibernate.dialect=org.hibernate.dialect.MySQL8Dialect

# 文件上传配置
spring.servlet.multipart.max-file-size=10MB
spring.servlet.multipart.max-request-size=10MB

# 服务器端口
server.port=8080
```

#### 前端配置
编辑前端配置文件 `frontend/.env.production`（如果不存在则创建）：

```env
# API基础路径
VITE_API_BASE_URL=http://localhost:8080/api
```

## 部署步骤

### 后端部署

#### 方式一：使用Maven直接运行

```bash
# 进入后端目录
cd backend-java

# 编译并运行
mvn spring-boot:run
```

#### 方式二：构建JAR包部署

```bash
# 进入后端目录
cd backend-java

# 构建JAR包
mvn clean package -DskipTests

# 运行JAR包
java -jar target/vulnerability-management-platform-1.0.0.jar
```

### 前端部署

#### 方式一：开发模式运行

```bash
# 进入前端目录
cd frontend

# 安装依赖
npm install

# 启动开发服务器
npm run dev
```

#### 方式二：构建生产版本

```bash
# 进入前端目录
cd frontend

# 安装依赖
npm install

# 构建生产版本
npm run build

# 预览生产版本（可选）
npm run preview
```

#### 方式三：使用Nginx部署

1. 构建前端生产版本：
   ```bash
   npm run build
   ```

2. 配置Nginx：
   ```nginx
   server {
       listen 80;
       server_name localhost;

       # 前端静态资源
       location / {
           root /path/to/frontend/dist;
           index index.html;
           try_files $uri $uri/ /index.html;
       }

       # API代理
       location /api {
           proxy_pass http://localhost:8080/api;
           proxy_set_header Host $host;
           proxy_set_header X-Real-IP $remote_addr;
           proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
       }
   }
   ```

3. 重启Nginx：
   ```bash
   sudo systemctl restart nginx
   ```

## 服务访问

- 前端访问地址：http://localhost:3000
- 后端API地址：http://localhost:8080/api

## 系统初始化

系统首次启动时会自动：
1. 创建必要的数据库表
2. 初始化管理员用户（默认用户名：admin，密码：admin123）
3. 导入OWASP Top 10数据

## 常见问题

### 1. 数据库连接失败
- 检查数据库服务是否正常运行
- 检查数据库连接配置是否正确
- 检查数据库用户权限是否正确

### 2. 端口被占用
- 修改后端端口：编辑 `application.properties` 中的 `server.port`
- 修改前端端口：编辑 `vite.config.ts` 中的 `server.port`

### 3. 前端无法访问后端API
- 检查后端服务是否正常运行
- 检查前端API基础路径配置是否正确
- 检查跨域配置是否正确

### 4. 文件上传失败
- 检查文件大小是否超过配置限制
- 检查上传目录权限是否正确

## 开发相关

### 后端开发
```bash
# 运行单元测试
mvn test

# 运行指定测试类
mvn test -Dtest=ClassNameTest
```

### 前端开发
```bash
# 运行ESLint检查
npm run lint

# 运行TypeScript类型检查
npm run type-check
```

## 版本信息

- 后端版本：1.0.0
- 前端版本：1.0.0

## 联系方式

如有问题，请联系开发团队。