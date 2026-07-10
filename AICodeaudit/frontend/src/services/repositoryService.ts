import axios from 'axios';
import type { GitTreeItem, GitFileContent, GitCommit, GitFileDiff, GitDiffSummary } from '../types/git';

export type { GitTreeItem, GitFileContent, GitCommit, GitFileDiff, GitDiffSummary };

// 暂时使用any类型避免导入错误
// 本地类型定义
type CodeRepository = any;
type RepositoryCreateRequest = any;
type RepositoryUpdateRequest = any;
type RepositorySyncRequest = any;
type RepositoryTestConnectionRequest = any;
type RepositoryTestConnectionResponse = any;
type RepositorySyncResponse = any;
type RepositoryListResponse = any;
type RepositoryBranch = any;
type RepositoryCommit = any;
type RepositoryProject = any;

// 基础API路径
const API_BASE_URL = '/api/repositories';

// 仓库API服务
export const repositoryService = {
  // 获取仓库列表
  async getRepositories(params?: {
    page?: number;
    size?: number;
    search?: string;
    status?: string;
    systemId?: string;
  }): Promise<RepositoryListResponse> {
    try {
      const response = await axios.get(API_BASE_URL, { params });
      return response.data;
    } catch (error) {
      console.error('获取仓库列表失败:', error);
      throw error;
    }
  },

  // 获取仓库详情
  async getRepository(id: number): Promise<CodeRepository> {
    try {
      const response = await axios.get(`${API_BASE_URL}/${id}`);
      return response.data;
    } catch (error) {
      console.error(`获取仓库详情失败 (ID: ${id}):`, error);
      throw error;
    }
  },

  // 创建仓库
  async createRepository(data: RepositoryCreateRequest): Promise<CodeRepository> {
    try {
      const response = await axios.post(API_BASE_URL, data);
      return response.data;
    } catch (error) {
      console.error('创建仓库失败:', error);
      throw error;
    }
  },

  // 更新仓库
  async updateRepository(id: number, data: RepositoryUpdateRequest): Promise<CodeRepository> {
    try {
      const response = await axios.put(`${API_BASE_URL}/${id}`, data);
      return response.data;
    } catch (error) {
      console.error(`更新仓库失败 (ID: ${id}):`, error);
      throw error;
    }
  },

  // 删除仓库
  async deleteRepository(id: number): Promise<void> {
    try {
      await axios.delete(`${API_BASE_URL}/${id}`);
    } catch (error) {
      console.error(`删除仓库失败 (ID: ${id}):`, error);
      throw error;
    }
  },

  // 测试仓库连接
  async testConnection(id: number, data?: RepositoryTestConnectionRequest): Promise<RepositoryTestConnectionResponse> {
    try {
      const response = await axios.post(`${API_BASE_URL}/${id}/test`, data);
      return response.data;
    } catch (error) {
      console.error(`测试仓库连接失败 (ID: ${id}):`, error);
      throw error;
    }
  },

  // 同步仓库
  async syncRepository(id: number, data?: RepositorySyncRequest): Promise<RepositorySyncResponse> {
    try {
      const response = await axios.post(`${API_BASE_URL}/${id}/sync`, data);
      return response.data;
    } catch (error) {
      console.error(`同步仓库失败 (ID: ${id}):`, error);
      throw error;
    }
  },

  // 获取仓库分支
  async getBranches(id: number): Promise<RepositoryBranch[]> {
    try {
      const response = await axios.get(`${API_BASE_URL}/${id}/branches`);
      return response.data;
    } catch (error) {
      console.error(`获取仓库分支失败 (ID: ${id}):`, error);
      throw error;
    }
  },

  // 获取提交历史
  async getCommits(id: number, params?: {
    branch?: string;
    page?: number;
    size?: number;
  }): Promise<RepositoryCommit[]> {
    try {
      const response = await axios.get(`${API_BASE_URL}/${id}/commits`, { params });
      return response.data;
    } catch (error) {
      console.error(`获取提交历史失败 (ID: ${id}):`, error);
      throw error;
    }
  },

  // 关联项目
  async linkProject(id: number, projectId: number, branch: string): Promise<RepositoryProject> {
    try {
      const response = await axios.post(`${API_BASE_URL}/${id}/projects`, {
        projectId,
        branch
      });
      return response.data;
    } catch (error) {
      console.error(`关联项目失败 (仓库ID: ${id}, 项目ID: ${projectId}):`, error);
      throw error;
    }
  },

  // 取消项目关联
  async unlinkProject(id: number, projectId: number): Promise<void> {
    try {
      await axios.delete(`${API_BASE_URL}/${id}/projects/${projectId}`);
    } catch (error) {
      console.error(`取消项目关联失败 (仓库ID: ${id}, 项目ID: ${projectId}):`, error);
      throw error;
    }
  },

  // ── Git 探查 API ──────────────────────────────────────────────────────

  /** 获取仓库所有分支名称列表 */
  async gitBranches(id: number): Promise<string[]> {
    const response = await axios.get(`${API_BASE_URL}/${id}/git/branches`);
    return response.data;
  },

  /** 获取指定分支、路径下的目录树（单层懒加载） */
  async gitTree(id: number, branch: string, path: string = ''): Promise<GitTreeItem[]> {
    const response = await axios.get(`${API_BASE_URL}/${id}/git/tree`, {
      params: { branch, path }
    });
    return response.data;
  },

  /** 获取文件内容 */
  async gitFileContent(id: number, branch: string, path: string): Promise<GitFileContent> {
    const response = await axios.get(`${API_BASE_URL}/${id}/git/file/content`, {
      params: { branch, path }
    });
    return response.data;
  },

  /** 获取文件提交历史 */
  async gitFileHistory(id: number, branch: string, path: string = '', page = 0, size = 50): Promise<GitCommit[]> {
    const response = await axios.get(`${API_BASE_URL}/${id}/git/file/history`, {
      params: { branch, path, page, size }
    });
    return response.data;
  },

  /** 生成两个分支之间的 Diff */
  async gitDiff(id: number, baseBranch: string, targetBranch: string, pathFilters?: string[]): Promise<GitDiffSummary> {
    const response = await axios.post(`${API_BASE_URL}/${id}/git/diff`, {
      baseBranch, targetBranch, pathFilters: pathFilters ?? []
    });
    return response.data;
  }
};

export default repositoryService;