import type { PhpGraphQueryMode } from '../../utils/neo4jRelationGraphUtils';

export type QueryMode = 'cypher' | 'php';

export type PhpGraphMode = PhpGraphQueryMode | 'graph-diff' | 'graph-stats';

export type PhpGraphFormState = {
  projectId: string;
  method: string;
  from: string;
  to: string;
  node: string;
  fromBuild: string;
  toBuild: string;
  nodeType: 'Method' | 'PhpClass' | 'PhpRoute' | 'PhpFile';
  maxHops: number;
  /** 图统计取前 N 个热点，与跳数互不影响 */
  statsLimit: number;
  direction: 'both' | 'out' | 'in';
  includePolymorphic: boolean;
};

export const PHP_MODE_OPTIONS: Array<{ value: PhpGraphMode; label: string; description: string }> = [
  { value: 'entry-chains', label: '入口链（sink → 入口）', description: '从 sink 方法反向追踪可达入口，结果包含路由元数据与完整节点链。' },
  { value: 'paths', label: '最短路径（方法 → 方法）', description: '查询两个 PHP 方法之间的 allShortestPaths，可过滤多态调用边。' },
  { value: 'neighborhood', label: '方法邻域（CALLS）', description: '按方法展开 CALLS 邻域，支持调用方、被调用方或双向。' },
  { value: 'semantic-neighborhood', label: '语义邻域（类 / 路由 / 文件）', description: '查看 Method、Class、Route、File 之间的语义关系。' },
  { value: 'graph-diff', label: '图变更（build diff）', description: '比较两个 PHP graph build 的节点与边变化，结果以表格审计为主。' },
  { value: 'graph-stats', label: '图统计（规模 / 热点）', description: '查看当前有效图的节点、边规模，以及被调用 / 调用最多的热点方法（每个维度各取前 N 个）。' },
];
