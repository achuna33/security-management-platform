// Git 仓库探查相关类型定义

export interface GitTreeItem {
  name: string;
  path: string;
  type: 'blob' | 'tree';
  size: number;
  lastCommitHash?: string;
  lastCommitMessage?: string;
  lastCommitAuthor?: string;
  lastCommitTime?: string;
}

export interface GitFileContent {
  path: string;
  name: string;
  content?: string;
  size: number;
  binary: boolean;
  truncated: boolean;
  encoding: string;
  lastCommitHash?: string;
  lastCommitMessage?: string;
  lastCommitAuthor?: string;
  lastCommitTime?: string;
}

export interface GitCommit {
  hash: string;
  shortHash: string;
  authorName: string;
  authorEmail: string;
  date: string;
  message: string;
  subject: string;
  changeType?: string;
}

export interface GitFileDiff {
  path: string;
  oldPath?: string;
  changeType: 'ADDED' | 'MODIFIED' | 'DELETED' | 'RENAMED';
  additions: number;
  deletions: number;
  hunks: string[];
}

export interface GitDiffSummary {
  baseBranch: string;
  targetBranch: string;
  changedFiles: number;
  totalAdditions: number;
  totalDeletions: number;
  addedFiles: number;
  modifiedFiles: number;
  deletedFiles: number;
  renamedFiles: number;
  truncated: boolean;
  files: GitFileDiff[];
}
