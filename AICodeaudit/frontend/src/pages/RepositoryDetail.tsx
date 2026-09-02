import React, { useState, useEffect, useCallback, useRef } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import {
  Breadcrumb, Tabs, Select, Spin, Button, Tree, Tag, Space,
  Typography, Drawer, List, Avatar, Tooltip, Card, Row, Col,
  Collapse, Empty, Alert, message, Divider, Skeleton
} from 'antd';
import {
  FolderOutlined, FileOutlined, BranchesOutlined, HistoryOutlined,
  DiffOutlined, ArrowLeftOutlined, ReloadOutlined, DownloadOutlined,
  HomeOutlined
} from '@ant-design/icons';
import CodeBlock from '../components/CodeBlock';
import axios from 'axios';
import repositoryService from '../services/repositoryService';
import type { GitTreeItem, GitFileContent, GitCommit, GitDiffSummary, GitFileDiff } from '../types/git';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { getDiffLineStyle, getDiffStatColor } from '../themes/diffStyles';

const { Text } = Typography;
const { TabPane } = Tabs;
const { Option } = Select;
const { Panel } = Collapse;
type GitTreeItemDTO = GitTreeItem;

// ─── 工具函数 ──────────────────────────────────────────────────────────

function detectLanguage(path: string): string {
  const ext = path.split('.').pop()?.toLowerCase() ?? '';
  const map: Record<string, string> = {
    java: 'java', js: 'javascript', ts: 'typescript', tsx: 'tsx',
    jsx: 'jsx', py: 'python', go: 'go', rs: 'rust', cpp: 'cpp',
    c: 'c', cs: 'csharp', rb: 'ruby', php: 'php', sh: 'bash',
    xml: 'xml', html: 'html', css: 'css', scss: 'scss', yaml: 'yaml',
    yml: 'yaml', json: 'json', md: 'markdown', sql: 'sql', kt: 'kotlin',
    swift: 'swift', gradle: 'groovy', properties: 'properties',
  };
  return map[ext] ?? 'text';
}

function formatDate(iso: string): string {
  if (!iso) return '';
  try {
    return new Date(iso).toLocaleString('zh-CN', { hour12: false });
  } catch { return iso; }
}

function changeTypeColor(type: string): string {
  switch (type) {
    case 'ADDED': return 'green';
    case 'DELETED': return 'red';
    case 'RENAMED': return 'purple';
    default: return 'blue';
  }
}

function changeTypeLabel(type: string): string {
  switch (type) {
    case 'ADDED': return '新增';
    case 'DELETED': return '删除';
    case 'RENAMED': return '重命名';
    default: return '修改';
  }
}

// ─── 主页面 ─────────────────────────────────────────────────────────────

const RepositoryDetail: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const repoId = Number(id);
  const navigate = useNavigate();

  const [repoInfo, setRepoInfo] = useState<any>(null);
  const [branches, setBranches] = useState<string[]>([]);
  const [loadingBranches, setLoadingBranches] = useState(false);
  const [activeTab, setActiveTab] = useState('browser');

  useEffect(() => {
    // 1. 先加载仓库基础信息（URL + credentialId），再用轻量 ls-remote 接口拉分支
    setLoadingBranches(true);
    axios.get(`/api/repositories/${repoId}`)
      .then(res => {
        const repo = res.data;
        setRepoInfo(repo);
        // 使用已有的轻量接口（git ls-remote），无需镜像克隆，秒级响应
        const params: Record<string, any> = { gitUrl: repo.repositoryUrl };
        if (repo.credentialId) params.credentialId = repo.credentialId;
        return axios.get('/api/git/branches', { params });
      })
      .then(res => setBranches(Array.isArray(res.data) ? res.data : []))
      .catch(() => message.error('加载分支列表失败'))
      .finally(() => setLoadingBranches(false));
  }, [repoId]);

  return (
    <div style={{ padding: '0 24px 24px' }}>
      <Breadcrumb style={{ marginBottom: 16 }} items={[
        { title: <a onClick={() => navigate('/repositories')}>代码仓库</a> },
        { title: repoInfo?.repositoryName ?? `仓库 #${repoId}` }
      ]} />

      <Space style={{ marginBottom: 16 }}>
        <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/repositories')}>返回列表</Button>
        {repoInfo && (
          <Text type="secondary">
            <BranchesOutlined /> {repoInfo.repositoryUrl}
          </Text>
        )}
      </Space>

      <Tabs activeKey={activeTab} onChange={setActiveTab} type="card" size="large">
        <TabPane tab={<span><FolderOutlined />文件浏览</span>} key="browser">
          <FileBrowserTab repoId={repoId} branches={branches} loadingBranches={loadingBranches}
            defaultBranch={repoInfo?.branch ?? 'HEAD'} />
        </TabPane>
        <TabPane tab={<span><DiffOutlined />分支 Diff</span>} key="diff">
          <BranchDiffTab repoId={repoId} branches={branches} loadingBranches={loadingBranches} />
        </TabPane>
      </Tabs>
    </div>
  );
};

// ─── 文件浏览 Tab ─────────────────────────────────────────────────────

interface FileBrowserProps {
  repoId: number;
  branches: string[];
  loadingBranches: boolean;
  defaultBranch: string;
}

interface TreeNodeData {
  key: string;
  title: React.ReactNode;
  icon: React.ReactNode;
  isLeaf: boolean;
  itemData: GitTreeItem;
  children?: TreeNodeData[];
}

/** 面包屑路径段 */
interface PathSegment { label: string; path: string; }

const FileBrowserTab: React.FC<FileBrowserProps> = ({ repoId, branches, loadingBranches, defaultBranch }) => {
  const tokens = useThemeTokens();
  const [branch, setBranch] = useState<string>('');
  const [treeData, setTreeData] = useState<TreeNodeData[]>([]);
  const [loadingTree, setLoadingTree] = useState(false);
  const [selectedFile, setSelectedFile] = useState<GitFileContent | null>(null);
  const [loadingFile, setLoadingFile] = useState(false);
  const [historyDrawerOpen, setHistoryDrawerOpen] = useState(false);
  const [historyFile, setHistoryFile] = useState<string>('');
  const [historyList, setHistoryList] = useState<GitCommit[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);
  /** 当前浏览路径，用于生成面包屑 */
  const [currentPath, setCurrentPath] = useState<string>('');

  /** 组件级内存缓存：key = `${branch}:${path}` → GitTreeItem[] */
  const treeCache = useRef<Map<string, GitTreeItemDTO[]>>(new Map());
  /** 文件内容内存缓存：key = `${branch}:${path}` → GitFileContent */
  const fileCache = useRef<Map<string, GitFileContent>>(new Map());

  // 分支加载完成后初始化
  useEffect(() => {
    if (branches.length > 0 && !branch) {
      const init = branches.includes(defaultBranch) ? defaultBranch : branches[0];
      setBranch(init);
    }
  }, [branches, defaultBranch]);

  // 切换分支时清空缓存并重新加载根目录
  useEffect(() => {
    if (branch) {
      treeCache.current.clear();
      fileCache.current.clear();
      setCurrentPath('');
      setSelectedFile(null);
      loadTree('');
    }
  }, [branch]);

  const cacheKey = (b: string, p: string) => `${b}:${p}`;

  const loadTree = useCallback((path: string) => {
    const key = cacheKey(branch, path);
    // 内存缓存命中
    if (treeCache.current.has(key)) {
      const cached = treeCache.current.get(key)!;
      if (path === '') setTreeData(cached.map(buildNode));
      return;
    }
    setLoadingTree(true);
    repositoryService.gitTree(repoId, branch, path)
      .then(items => {
        treeCache.current.set(key, items);
        const nodes = items.map(buildNode);
        if (path === '') setTreeData(nodes);
        return nodes;
      })
      .catch(() => message.error('加载目录失败'))
      .finally(() => setLoadingTree(false));
  }, [repoId, branch]);

  const buildNode = (item: GitTreeItem): TreeNodeData => ({
    key: item.path,
    title: (
      <Space size={4}>
        <span>{item.name}</span>
        {item.lastCommitMessage && (
          <Text type="secondary" style={{ fontSize: 11 }} ellipsis>
            {item.lastCommitMessage.length > 36
              ? item.lastCommitMessage.substring(0, 36) + '…'
              : item.lastCommitMessage}
          </Text>
        )}
      </Space>
    ),
    icon: item.type === 'tree' ? <FolderOutlined style={{ color: tokens.color.status.warning }} /> : <FileOutlined />,
    isLeaf: item.type !== 'tree',
    itemData: item,
  });

  // 懒加载目录节点（内存缓存优先）
  const onLoadData = ({ key, children, itemData }: any) => {
    return new Promise<void>((resolve) => {
      if (children) { resolve(); return; }
      const cKey = cacheKey(branch, itemData.path);
      if (treeCache.current.has(cKey)) {
        const cached = treeCache.current.get(cKey)!;
        setTreeData(origin => updateTreeData(origin, key, cached.map(buildNode)));
        resolve();
        return;
      }
      repositoryService.gitTree(repoId, branch, itemData.path)
        .then(items => {
          treeCache.current.set(cKey, items);
          setTreeData(origin => updateTreeData(origin, key, items.map(buildNode)));
          resolve();
        })
        .catch(() => { message.error('加载子目录失败'); resolve(); });
    });
  };

  function updateTreeData(list: TreeNodeData[], key: string, children: TreeNodeData[]): TreeNodeData[] {
    return list.map(node => {
      if (node.key === key) return { ...node, children };
      if (node.children) return { ...node, children: updateTreeData(node.children, key, children) };
      return node;
    });
  }

  // 点击节点：目录更新路径面包屑，文件读取内容
  const onSelect = (_: any, { node }: any) => {
    if (!node.isLeaf) {
      setCurrentPath(node.key);
      return;
    }
    setCurrentPath(node.key);
    const fKey = cacheKey(branch, node.key);
    if (fileCache.current.has(fKey)) {
      setSelectedFile(fileCache.current.get(fKey)!);
      return;
    }
    setLoadingFile(true);
    setSelectedFile(null);
    repositoryService.gitFileContent(repoId, branch, node.key)
      .then(f => { fileCache.current.set(fKey, f); setSelectedFile(f); })
      .catch(() => message.error('加载文件内容失败'))
      .finally(() => setLoadingFile(false));
  };

  // 面包屑：将 currentPath 拆成路径段
  const pathSegments: PathSegment[] = currentPath
    ? currentPath.split('/').reduce<PathSegment[]>((acc, seg, idx, arr) => {
        acc.push({ label: seg, path: arr.slice(0, idx + 1).join('/') });
        return acc;
      }, [])
    : [];

  const openHistory = (filePath: string) => {
    setHistoryFile(filePath);
    setHistoryDrawerOpen(true);
    setLoadingHistory(true);
    repositoryService.gitFileHistory(repoId, branch, filePath)
      .then(commits => setHistoryList(commits))
      .catch(() => message.error('加载文件历史失败'))
      .finally(() => setLoadingHistory(false));
  };

  return (
    <Row gutter={16} style={{ marginTop: 16 }}>
      {/* 左侧：分支选择器 + 面包屑 + 目录树 */}
      <Col span={8} style={{ maxHeight: 'calc(100vh - 260px)', overflowY: 'auto' }}>
        <Space direction="vertical" style={{ width: '100%', marginBottom: 12 }}>
          <Select
            style={{ width: '100%' }}
            placeholder="选择分支"
            value={branch || undefined}
            onChange={setBranch}
            loading={loadingBranches}
            showSearch
            filterOption={(input, option) =>
              String(option?.children ?? '').toLowerCase().includes(input.toLowerCase())
            }
          >
            {branches.map(b => <Option key={b} value={b}>{b}</Option>)}
          </Select>
          <Space size={4} wrap>
            <Button
              size="small" type="text" icon={<HomeOutlined />}
              onClick={() => { setCurrentPath(''); setSelectedFile(null); }}
            />
            {pathSegments.map((seg, i) => (
              <React.Fragment key={seg.path}>
                <Text type="secondary">/</Text>
                <Button
                  size="small" type="link" style={{ padding: '0 2px', height: 'auto' }}
                  onClick={() => setCurrentPath(seg.path)}
                >
                  {seg.label}
                </Button>
              </React.Fragment>
            ))}
          </Space>
          <Button icon={<ReloadOutlined />} size="small"
            onClick={() => { treeCache.current.clear(); fileCache.current.clear(); loadTree(''); }}
            loading={loadingTree}>
            刷新
          </Button>
        </Space>

        {loadingTree && !treeData.length ? (
          <Skeleton active paragraph={{ rows: 8 }} title={false} />
        ) : (
          <Tree
            showIcon
            treeData={treeData}
            loadData={onLoadData}
            onSelect={onSelect}
            style={{ background: 'transparent' }}
          />
        )}
      </Col>

      {/* 右侧：文件内容 */}
      <Col span={16}>
        {loadingFile && (
          <Card size="small">
            <Skeleton active paragraph={{ rows: 18 }} />
          </Card>
        )}
        {!loadingFile && !selectedFile && (
          <Empty description="点击左侧文件查看内容" style={{ marginTop: 80 }} />
        )}
        {!loadingFile && selectedFile && (
          <Card
            size="small"
            title={
              <Space>
                <FileOutlined />
                <Text strong>{selectedFile.path}</Text>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  {(selectedFile.size / 1024).toFixed(1)} KB
                </Text>
              </Space>
            }
            extra={
              <Space>
                {selectedFile.lastCommitMessage && (
                  <Tooltip title={`${selectedFile.lastCommitAuthor} · ${formatDate(selectedFile.lastCommitTime ?? '')}`}>
                    <Text type="secondary" style={{ fontSize: 12 }}>
                      {selectedFile.lastCommitMessage.substring(0, 30)}
                      {selectedFile.lastCommitMessage.length > 30 ? '...' : ''}
                    </Text>
                  </Tooltip>
                )}
                <Button size="small" icon={<HistoryOutlined />}
                  onClick={() => openHistory(selectedFile.path)}>
                  历史
                </Button>
              </Space>
            }
          >
            {selectedFile.binary && (
              <Alert message="二进制文件，无法在线预览" type="info" showIcon
                action={<Button size="small" icon={<DownloadOutlined />}>下载</Button>} />
            )}
            {selectedFile.truncated && (
              <Alert message={`文件超过 5MB，仅支持下载`} type="warning" showIcon style={{ marginBottom: 8 }} />
            )}
            {!selectedFile.binary && !selectedFile.truncated && selectedFile.content && (
              <CodeBlock
                language={detectLanguage(selectedFile.path)}
                showLineNumbers
                wrapLines
                customStyle={{ margin: 0, borderRadius: 4, maxHeight: 'calc(100vh - 360px)', overflowY: 'auto' }}
              >
                {selectedFile.content}
              </CodeBlock>
            )}
          </Card>
        )}
      </Col>

      {/* 文件历史抽屉 */}
      <Drawer
        title={<Space><HistoryOutlined />提交历史 · <Text code>{historyFile}</Text></Space>}
        open={historyDrawerOpen}
        onClose={() => setHistoryDrawerOpen(false)}
        width={520}
      >
        {loadingHistory ? (
          <div style={{ textAlign: 'center', padding: 32 }}><Spin /></div>
        ) : (
          <List
            dataSource={historyList}
            renderItem={commit => (
              <List.Item>
                <List.Item.Meta
                  avatar={<Avatar style={{ background: tokens.color.primary, fontSize: 12 }}>{commit.authorName[0]}</Avatar>}
                  title={
                    <Space>
                      <Text code style={{ fontSize: 12 }}>{commit.shortHash}</Text>
                      <Text>{commit.subject}</Text>
                    </Space>
                  }
                  description={
                    <Space size={4}>
                      <Text type="secondary" style={{ fontSize: 12 }}>{commit.authorName}</Text>
                      <Divider type="vertical" />
                      <Text type="secondary" style={{ fontSize: 12 }}>{formatDate(commit.date)}</Text>
                    </Space>
                  }
                />
              </List.Item>
            )}
            locale={{ emptyText: '暂无提交记录' }}
          />
        )}
      </Drawer>
    </Row>
  );
};

// ─── 分支 Diff Tab ────────────────────────────────────────────────────

interface BranchDiffProps {
  repoId: number;
  branches: string[];
  loadingBranches: boolean;
}

const BranchDiffTab: React.FC<BranchDiffProps> = ({ repoId, branches, loadingBranches }) => {
  const tokens = useThemeTokens();
  const [baseBranch, setBaseBranch] = useState<string>('');
  const [targetBranch, setTargetBranch] = useState<string>('');
  const [diffResult, setDiffResult] = useState<GitDiffSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [filterType, setFilterType] = useState<string>('ALL');
  const [searchText, setSearchText] = useState('');

  const generateDiff = () => {
    if (!baseBranch || !targetBranch) {
      message.warning('请同时选择 Base 分支与 Target 分支');
      return;
    }
    if (baseBranch === targetBranch) {
      message.warning('Base 分支与 Target 分支不能相同');
      return;
    }
    setLoading(true);
    setDiffResult(null);
    repositoryService.gitDiff(repoId, baseBranch, targetBranch)
      .then(result => setDiffResult(result))
      .catch(() => message.error('生成 Diff 失败，请检查分支是否存在'))
      .finally(() => setLoading(false));
  };

  const filteredFiles = diffResult?.files.filter(f => {
    const typeMatch = filterType === 'ALL' || f.changeType === filterType;
    const nameMatch = !searchText || f.path.toLowerCase().includes(searchText.toLowerCase());
    return typeMatch && nameMatch;
  }) ?? [];

  return (
    <div style={{ marginTop: 16 }}>
      {/* 分支选择器 */}
      <Card size="small" style={{ marginBottom: 16 }}>
        <Space wrap>
          <Space>
            <Text strong>Base 分支：</Text>
            <Select
              style={{ width: 220 }}
              placeholder="选择 Base 分支"
              value={baseBranch || undefined}
              onChange={setBaseBranch}
              loading={loadingBranches}
              showSearch
            >
              {branches.map(b => <Option key={b} value={b}>{b}</Option>)}
            </Select>
          </Space>
          <Text type="secondary">→</Text>
          <Space>
            <Text strong>Target 分支：</Text>
            <Select
              style={{ width: 220 }}
              placeholder="选择 Target 分支"
              value={targetBranch || undefined}
              onChange={setTargetBranch}
              loading={loadingBranches}
              showSearch
            >
              {branches.map(b => <Option key={b} value={b}>{b}</Option>)}
            </Select>
          </Space>
          <Button type="primary" icon={<DiffOutlined />} onClick={generateDiff} loading={loading}>
            生成 Diff
          </Button>
        </Space>
      </Card>

      {loading && <div style={{ textAlign: 'center', padding: 64 }}><Spin tip="正在生成 Diff..." size="large" /></div>}

      {diffResult && !loading && (
        <>
          {/* 统计卡片 */}
          <Row gutter={12} style={{ marginBottom: 16 }}>
            {[
              { label: '变更文件', value: diffResult.changedFiles, kind: 'info' as const },
              { label: '新增行', value: `+${diffResult.totalAdditions}`, kind: 'add' as const },
              { label: '删除行', value: `-${diffResult.totalDeletions}`, kind: 'remove' as const },
              { label: '新增文件', value: diffResult.addedFiles, kind: 'add' as const },
              { label: '修改文件', value: diffResult.modifiedFiles, kind: 'info' as const },
              { label: '删除文件', value: diffResult.deletedFiles, kind: 'remove' as const },
            ].map(stat => (
              <Col key={stat.label} span={4}>
                <Card size="small" style={{ textAlign: 'center' }}>
                  <div style={{ fontSize: 22, fontWeight: 700, color: getDiffStatColor(tokens, stat.kind) }}>{stat.value}</div>
                  <div style={{ fontSize: 12, color: tokens.color.text.secondary }}>{stat.label}</div>
                </Card>
              </Col>
            ))}
          </Row>

          {diffResult.truncated && (
            <Alert type="warning" showIcon style={{ marginBottom: 12 }}
              message={`Diff 文件数超过上限（${diffResult.changedFiles}），已截断显示部分结果。`} />
          )}

          {/* 过滤栏 */}
          <Space style={{ marginBottom: 12 }}>
            <Select value={filterType} onChange={setFilterType} style={{ width: 100 }}>
              <Option value="ALL">全部</Option>
              <Option value="ADDED">新增</Option>
              <Option value="MODIFIED">修改</Option>
              <Option value="DELETED">删除</Option>
              <Option value="RENAMED">重命名</Option>
            </Select>
            <input
              placeholder="搜索文件名..."
              value={searchText}
              onChange={e => setSearchText(e.target.value)}
              style={{ padding: '4px 8px', border: `1px solid ${tokens.color.border.default}`, borderRadius: 6, width: 220 }}
            />
          </Space>

          {/* 逐文件 Diff */}
          {filteredFiles.length === 0 ? (
            <Empty description="没有匹配的文件变更" />
          ) : (
            <Collapse>
              {filteredFiles.map((file, idx) => (
                <Panel
                  key={idx}
                  header={
                    <Space>
                      <Tag color={changeTypeColor(file.changeType)}>{changeTypeLabel(file.changeType)}</Tag>
                      <Text strong>{file.path}</Text>
                      {file.oldPath && <Text type="secondary">（原：{file.oldPath}）</Text>}
                      <Space size={4}>
                        <Text style={{ color: getDiffStatColor(tokens, 'add'), fontSize: 12 }}>+{file.additions}</Text>
                        <Text style={{ color: getDiffStatColor(tokens, 'remove'), fontSize: 12 }}>-{file.deletions}</Text>
                      </Space>
                    </Space>
                  }
                >
                  <FileDiffView file={file} />
                </Panel>
              ))}
            </Collapse>
          )}
        </>
      )}

      {!diffResult && !loading && (
        <Empty description={'选择两个分支后点击"生成 Diff"'} style={{ marginTop: 60 }} />
      )}
    </div>
  );
};

// ─── 单文件 Diff 展示 ─────────────────────────────────────────────────

interface FileDiffViewProps {
  file: GitFileDiff;
}

const FileDiffView: React.FC<FileDiffViewProps> = ({ file }) => {
  const tokens = useThemeTokens();
  if (!file.hunks || file.hunks.length === 0) {
    return <Text type="secondary">无可展示的 diff 内容（可能是二进制文件或无内容变更）</Text>;
  }

  return (
    <div style={{ fontFamily: 'monospace', fontSize: 13, overflowX: 'auto' }}>
      {file.hunks.map((hunk, hIdx) => {
        const lines = hunk.split('\n');
        return (
          <div key={hIdx} style={{ marginBottom: 8 }}>
            {lines.map((line, lIdx) => {
              const { bg, color } = getDiffLineStyle(tokens, line);
              return (
                <div key={lIdx} style={{ background: bg, color, padding: '1px 8px', whiteSpace: 'pre', minHeight: 20 }}>
                  {line || ' '}
                </div>
              );
            })}
          </div>
        );
      })}
    </div>
  );
};

export default RepositoryDetail;
