# 漏洞管理平台 - 部署指南

## 系统架构

本系统采用前后端分离架构：
- **后端**：Node.js + Express + MongoDB
- **前端**：React + TypeScript + Material-UI
- **数据库**：MongoDB

## 部署环境要求

### 系统要求
- Node.js 16.x 或更高版本
- npm 8.x 或更高版本
- MongoDB 4.x 或更高版本

### 环境变量

#### 后端环境变量 (.env)
```
PORT=5000
MONGODB_URI=mongodb://localhost:27017/security-dev-automation-tool
JWT_SECRET=your_jwt_secret_key
JWT_EXPIRES_IN=7d
UPLOAD_FOLDER=./uploads
```

#### 前端环境变量 (.env)
```
VITE_API_URL=http://localhost:5000/api
```

## 后端部署

### 1. 安装依赖

```bash
cd backend
npm install
```

### 2. 配置环境变量

创建 `.env` 文件并配置上述环境变量。

### 3. 启动服务

#### 开发模式
```bash
npm run dev
```

#### 生产模式
```bash
npm start
```

## 前端部署

### 1. 安装依赖

```bash
cd frontend
npm install
```

### 2. 配置环境变量

创建 `.env` 文件并配置上述环境变量。

### 3. 构建生产版本

```bash
npm run build
```

### 4. 部署构建文件

将 `dist` 目录中的文件部署到静态文件服务器，如 Nginx、Apache 或 CDN。

## Nginx 配置示例

```nginx
server {
    listen 80;
    server_name example.com;

    # 前端静态文件
    location / {
        root /path/to/frontend/dist;
        index index.html;
        try_files $uri $uri/ /index.html;
    }

    # 后端 API 代理
    location /api {
        proxy_pass http://localhost:5000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
        proxy_cache_bypass $http_upgrade;
    }
}
```

## 数据库配置

### 1. 创建数据库

```bash
mongo
use audit-report-system
```

### 2. 创建用户 (可选)

```bash
db.createUser({
  user: "audituser",
  pwd: "auditpassword",
  roles: [{
    role: "readWrite",
    db: "audit-report-system"
  }]
});
```

## 安全建议

1. 使用 HTTPS 协议
2. 配置适当的 CORS 策略
3. 定期更新依赖包
4. 使用强密码和 JWT 密钥
5. 限制数据库访问权限
6. 启用防火墙和入侵检测系统

## 监控和维护

1. 使用 PM2 或 Systemd 管理 Node.js 进程
2. 配置日志记录和监控
3. 定期备份数据库
4. 监控系统性能和资源使用情况

## 更新系统

### 后端更新

```bash
cd backend
git pull
npm install
npm restart
```

### 前端更新

```bash
cd frontend
git pull
npm install
npm run build
# 部署新的构建文件
```