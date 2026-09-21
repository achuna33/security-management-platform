# 漏洞管理平台 - 前端

## 项目概述
漏洞管理平台前端是一个基于React和TypeScript构建的现代化Web应用，用于管理和展示漏洞信息。该应用提供了直观的用户界面，支持漏洞管理、项目管理、统计分析和报告生成等功能。

## 技术栈

- **框架**：React 18+
- **语言**：TypeScript 5.x
- **构建工具**：Vite 7.x
- **UI组件库**：Ant Design 5.x
- **HTTP客户端**：Axios
- **样式方案**：CSS Modules + Ant Design 主题
- **代码质量**：ESLint + Prettier

## 功能模块

### 1. 漏洞管理
- 漏洞列表展示与筛选
- 漏洞详情查看与编辑
- 漏洞状态跟踪（未修复、已修复、已验证）
- 漏洞导出（CSV）
- 漏洞导入（DOCX / CSV / JSON）
- 审计报告导出（DOCX）

### 2. 项目管理
- 项目列表与详情
- 项目版本管理
- 项目成员管理

### 3. 统计分析
- 漏洞分布图表
- 漏洞趋势分析
- 修复进度统计

### 4. 系统设置
- 用户管理
- 角色与权限配置
- 系统参数设置

## 项目结构

```
frontend/
├── public/              # 静态资源
├── src/
│   ├── assets/          # 图片、图标等资源
│   ├── components/      # 通用组件
│   ├── pages/           # 页面组件
│   ├── services/        # API服务
│   ├── store/           # 状态管理
│   ├── types/           # TypeScript类型定义
│   ├── utils/           # 工具函数
│   ├── App.tsx          # 应用根组件
│   ├── main.tsx         # 应用入口
│   └── index.css        # 全局样式
├── .env.development     # 开发环境配置
├── .env.production      # 生产环境配置
├── eslint.config.js     # ESLint配置
├── package.json         # npm配置
├── tsconfig.json        # TypeScript配置
├── tsconfig.node.json   # Node环境TypeScript配置
└── vite.config.ts       # Vite配置
```

## 快速开始

### 环境要求

- Node.js 18.x 或更高版本
- npm 9.x 或更高版本

### 安装与运行

```bash
# 安装依赖
npm install

# 启动开发服务器
npm run dev

# 构建生产版本
npm run build

# 预览生产版本
npm run preview
```

### 开发服务器
- 默认地址：http://localhost:3000
- API代理：http://localhost:3000/api -> http://localhost:8080/api

## 开发指南

### 待办完成即更新台账（强制）

任务达到验收标准后，必须同步更新仓库根目录 `TODO.md`：改状态、写完成内容与验证结果、追加「提交记录」。只合代码不回写台账视为未完成。详见 [`CONTRIBUTING.md`](../CONTRIBUTING.md)。

### 代码规范

- 遵循TypeScript最佳实践
- 使用ESLint进行代码质量检查
- 使用Prettier格式化代码
- 组件命名使用PascalCase
- 文件命名使用kebab-case

### 组件开发

```typescript
// 组件示例
import React from 'react';
import { Button } from 'antd';
import styles from './CustomButton.module.css';

interface CustomButtonProps {
  text: string;
  onClick: () => void;
}

const CustomButton: React.FC<CustomButtonProps> = ({ text, onClick }) => {
  return (
    <Button className={styles.button} onClick={onClick}>
      {text}
    </Button>
  );
};

export default CustomButton;
```

### API调用

```typescript
// API服务示例
import axios from 'axios';
import { Vulnerability } from '../types';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL;

export const vulnerabilityService = {
  // 获取漏洞列表
  getVulnerabilities: async (params?: any): Promise<Vulnerability[]> => {
    const response = await axios.get(`${API_BASE_URL}/vulnerabilities`, { params });
    return response.data;
  },

  // 创建漏洞
  createVulnerability: async (data: Omit<Vulnerability, 'id'>): Promise<Vulnerability> => {
    const response = await axios.post(`${API_BASE_URL}/vulnerabilities`, data);
    return response.data;
  }
};
```

## 环境配置

### 开发环境
编辑 `.env.development` 文件：

```env
VITE_API_BASE_URL=http://localhost:8080/api
```

### 生产环境
编辑 `.env.production` 文件：

```env
VITE_API_BASE_URL=http://your-api-server.com/api
```

## 构建与部署

### 构建生产版本

```bash
npm run build
```

构建产物将生成在 `dist/` 目录中。

### 部署选项

#### 1. 使用Nginx部署

```nginx
server {
    listen 80;
    server_name your-domain.com;

    location / {
        root /path/to/frontend/dist;
        index index.html;
        try_files $uri $uri/ /index.html;
    }

    location /api {
        proxy_pass http://your-api-server.com/api;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

#### 2. 使用Docker部署

创建 `Dockerfile`：

```dockerfile
FROM nginx:alpine
COPY dist/ /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
```

构建并运行Docker镜像：

```bash
docker build -t vulnerability-management-frontend .
docker run -d -p 80:80 vulnerability-management-frontend
```

## 代码质量与测试

### ESLint检查

```bash
npm run lint
```

### TypeScript类型检查

```bash
npm run type-check
```

### 单元测试

```bash
npm run test
```

## 开发工具推荐

- **IDE**：Visual Studio Code
- **插件**：
  - ESLint
  - Prettier
  - TypeScript Hero
  - Ant Design Snippets

## 版本历史

- v1.0.0 (2026-01-04)：初始版本发布

## 联系方式

如有问题或建议，请联系前端开发团队：frontend-dev@example.com

---

**最后更新**：2026-01-04