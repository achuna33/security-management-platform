# 项目管理功能说明

## 功能概述

项目管理模块允许用户创建、编辑、删除项目，并为项目分配团队成员。该模块提供了完整的前后端实现，支持项目信息的管理和团队协作。

## 后端实现

### 模型定义 (Project.js)

项目模型定义了项目的基本信息，包括名称、描述、负责人、团队成员、状态等字段。

```javascript
// 主要字段说明
- name: 项目名称
- description: 项目描述
- owner: 项目负责人 (用户ID)
- team: 团队成员列表 (用户ID数组)
- status: 项目状态 (active/completed/archived)
- createdAt: 创建时间
- updatedAt: 更新时间
```

### API接口

| 方法 | 路径 | 功能描述 | 权限要求 |
|------|------|----------|----------|
| GET | /api/projects | 获取所有项目 | 登录用户 |
| GET | /api/projects/:id | 获取单个项目 | 登录用户 |
| POST | /api/projects | 创建项目 | 登录用户 |
| PUT | /api/projects/:id | 更新项目 | 项目负责人 |
| DELETE | /api/projects/:id | 删除项目 | 项目负责人 |
| POST | /api/projects/:id/team | 添加团队成员 | 项目负责人 |
| DELETE | /api/projects/:id/team/:userId | 移除团队成员 | 项目负责人 |

### 请求/响应示例

#### 创建项目

```bash
# 请求
POST /api/projects
Content-Type: application/json
Authorization: Bearer <token>

{
  "name": "电商网站安全审计",
  "description": "对公司电商网站进行全面的安全审计",
  "status": "active"
}

# 响应
{
  "_id": "60c72b2f9b1e8c0015f5c8b4",
  "name": "电商网站安全审计",
  "description": "对公司电商网站进行全面的安全审计",
  "owner": "60c72a2f9b1e8c0015f5c8b3",
  "team": [],
  "status": "active",
  "createdAt": "2023-06-14T08:30:00.000Z",
  "updatedAt": "2023-06-14T08:30:00.000Z"
}
```

## 前端实现

### 组件结构

- `ProjectManagement.tsx`: 项目管理主组件，包含项目列表和创建/编辑功能
- `api.ts`: API服务层，封装了与后端通信的方法

### 功能说明

#### 项目列表

- 显示所有项目的基本信息
- 支持按状态筛选项目
- 支持分页显示
- 提供编辑和删除操作按钮

#### 项目创建/编辑

- 填写项目名称和描述
- 设置项目状态
- 选择团队成员
- 保存项目信息

#### 团队管理

- 从系统用户中选择团队成员
- 支持添加和移除团队成员
- 显示当前团队成员列表

### 使用指南

1. **访问项目管理页面**：
   - 在左侧导航栏中点击"项目管理"按钮

2. **创建新项目**：
   - 点击"创建项目"按钮
   - 填写项目名称和描述
   - 选择项目状态
   - 选择团队成员
   - 点击"创建"按钮

3. **编辑项目**：
   - 在项目列表中点击"编辑"按钮
   - 修改项目信息
   - 点击"更新"按钮

4. **删除项目**：
   - 在项目列表中点击"删除"按钮
   - 确认删除操作

5. **管理团队成员**：
   - 在编辑项目页面中，选择"团队成员"标签
   - 添加或移除团队成员
   - 点击"保存"按钮

## 技术栈

### 后端
- Node.js + Express
- MongoDB + Mongoose
- JWT认证

### 前端
- React 18
- TypeScript
- Material-UI
- React Router

## 依赖安装

### 后端依赖
```bash
cd backend
npm install
```

### 前端依赖
```bash
cd frontend
npm install
```

## 运行项目

### 启动后端服务
```bash
cd backend
npm start
```

### 启动前端服务
```bash
cd frontend
npm run dev
```

## 开发说明

### 环境变量

后端需要配置以下环境变量：

```
PORT=5000
MONGO_URI=mongodb://localhost:27017/code-audit-system
JWT_SECRET=your-jwt-secret
```

### API调试

可以使用Postman或其他API调试工具测试后端API接口。

### 前端调试

前端开发服务器支持热更新，可以实时查看修改效果。

## 注意事项

1. 项目负责人只能是一个用户，团队成员可以有多个。
2. 只有项目负责人可以编辑和删除项目。
3. 项目状态只能是active、completed或archived中的一个。
4. 创建项目时，如果不指定负责人，默认使用当前登录用户作为负责人。

## 扩展功能建议

1. 添加项目搜索功能
2. 支持项目标签和分类
3. 添加项目进度跟踪功能
4. 实现项目导出功能
5. 添加项目权限管理细粒度控制

## 常见问题

### Q: 无法创建项目
A: 请检查是否已登录，以及项目名称是否为空。

### Q: 无法编辑项目
A: 请检查是否为项目负责人，或者是否有编辑权限。

### Q: 无法添加团队成员
A: 请检查用户是否存在，以及是否有添加成员的权限。

### Q: 项目列表显示为空
A: 请检查是否有项目数据，或者是否有查看权限。

## 版本历史

- v1.0.0: 初始版本，实现基本的项目管理功能
