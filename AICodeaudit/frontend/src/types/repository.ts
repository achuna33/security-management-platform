// 仓库相关类型定义

// 仓库状态枚举
export enum RepositoryStatus {
  ACTIVE = 'active',
  INACTIVE = 'inactive',
  ERROR = 'error'
}

// 仓库类型枚举
export enum RepositoryType {
  GIT = 'git',
  SVN = 'svn'
}

// 同步状态枚举
export enum SyncStatus {
  SUCCESS = 'success',
  FAILURE = 'failure',
  PENDING = 'pending'
}

// 仓库基本信息接口
export interface CodeRepository {
  id: number;
  repositoryName: string;
  repositoryUrl: string;
  repositoryType: string;
  description: string;
  branch: string;
  credentialId?: number;
  status: string;
  lastSyncTime?: string;
  lastSyncStatus?: string;
  lastCommitHash?: string;
  lastCommitMessage?: string;
  lastCommitAuthor?: string;
  lastCommitTime?: string;
  projectCount: number;
  createTime: string;
  updateTime: string;
  credential?: {
    id: number;
    purpose: string;
    kind: string;
  };
}

// 仓库分支接口
export interface RepositoryBranch {
  id: number;
  repositoryId: number;
  branchName: string;
  isDefault: boolean;
  lastCommitHash?: string;
  lastCommitTime?: string;
  createTime: string;
}

// 仓库提交历史接口
export interface RepositoryCommit {
  hash: string;
  message: string;
  author: string;
  authorEmail: string;
  date: string;
  branch?: string;
}

// 仓库项目关联接口
export interface RepositoryProject {
  id: number;
  repositoryId: number;
  projectId: number;
  branchName: string;
  createTime: string;
  project?: {
    id: number;
    name: string;
    version: string;
  };
}

// 仓库表单数据接口
export interface RepositoryFormData {
  repositoryName: string;
  repositoryUrl: string;
  repositoryType: string;
  description: string;
  branch: string;
  credentialId?: number;
}

// 创建仓库请求接口
export interface RepositoryCreateRequest {
  repositoryName: string;
  repositoryUrl: string;
  repositoryType: string;
  description: string;
  branch: string;
  credentialId?: number;
}

// 更新仓库请求接口
export interface RepositoryUpdateRequest {
  repositoryName?: string;
  repositoryUrl?: string;
  description?: string;
  branch?: string;
  credentialId?: number;
}

// 同步仓库请求接口
export interface RepositorySyncRequest {
  branch?: string;
}

// 仓库测试连接请求接口
export interface RepositoryTestConnectionRequest {
  credentialId?: number;
}

// 仓库测试连接响应接口
export interface RepositoryTestConnectionResponse {
  success: boolean;
  message: string;
  details?: {
    branches?: string[];
    defaultBranch?: string;
  };
}

// 仓库同步响应接口
export interface RepositorySyncResponse {
  success: boolean;
  message: string;
  repository?: CodeRepository;
}

// 仓库列表响应接口
export interface RepositoryListResponse {
  total: number;
  items: CodeRepository[];
}

// 分支列表响应接口
export interface BranchListResponse {
  total: number;
  items: RepositoryBranch[];
}

// 提交历史列表响应接口
export interface CommitListResponse {
  total: number;
  items: RepositoryCommit[];
}

// 项目关联列表响应接口
export interface ProjectListResponse {
  total: number;
  items: RepositoryProject[];
}