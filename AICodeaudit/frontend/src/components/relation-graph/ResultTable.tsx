import React from 'react';
import { Table } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { describeGraphNode, isNeo4jNode, isNeo4jRelationship } from '../../utils/relationGraphModel';
import { KindBadge } from './KindIcon';

type QueryRow = Record<string, unknown>;

/* 列宽按值的类型分配：窄表格按权重分摊，窄过下限才横向滚动（类名是不可断的长串，不能让内容撑列） */
const COLUMN_WEIGHT = { node: 3, relationship: 2.2, object: 1.6, scalar: 1 } as const;
const COLUMN_MIN_WIDTH = { node: 280, relationship: 200, object: 160, scalar: 110 } as const;
type ColumnKind = keyof typeof COLUMN_WEIGHT;

const isEmpty = (value: unknown) => value === null || value === undefined || value === '';

function kindOfColumn(rows: QueryRow[], key: string): ColumnKind {
  for (const row of rows) {
    const value = row?.[key];
    if (isEmpty(value)) continue;
    if (isNeo4jNode(value)) return 'node';
    if (isNeo4jRelationship(value)) return 'relationship';
    if (typeof value === 'object') return 'object';
    return 'scalar';
  }
  return 'scalar';
}

function renderCell(value: unknown, key: string): React.ReactNode {
  if (isEmpty(value)) return <span style={{ color: 'var(--color-text-tertiary)' }}>—</span>;
  if (isNeo4jNode(value)) {
    const desc = describeGraphNode(value, String(value.id));
    const full = desc.fullSubtitle ? `${desc.fullSubtitle}.${desc.fullTitle}` : desc.fullTitle;
    return (
      <div className="rgq-cell" title={full}>
        <KindBadge kind={desc.kind} size={18} iconSize={11} />
        <span className="rgq-cell__main">
          <span className="rgq-cell__title">{desc.fullTitle}</span>
          {desc.fullSubtitle && <span className="rgq-cell__sub">{desc.fullSubtitle}</span>}
        </span>
      </div>
    );
  }
  if (isNeo4jRelationship(value)) {
    const line = value.properties?.line;
    return (
      <div className="rgq-cell">
        <span className="rgq-cell__badge" style={{ ['--kind' as string]: 'var(--rgq-accent)' }}>
          {value.type}
        </span>
        <span className="rgq-cell__main">
          <span className="rgq-cell__title" style={{ fontWeight: 500 }}>
            #{value.startNodeId} → #{value.endNodeId}
          </span>
          {typeof line === 'number' && <span className="rgq-cell__sub">第 {line} 行</span>}
        </span>
      </div>
    );
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return (
      <span className="rgq-cell__text" style={{ fontVariantNumeric: 'tabular-nums', fontWeight: 500 }}>
        {String(value)}
      </span>
    );
  }
  if (typeof value === 'object') {
    let text: string;
    try {
      text = JSON.stringify(value);
    } catch {
      text = String(value);
    }
    return (
      <span className="rgq-cell__text rgq-cell__text--muted" title={text}>
        {text.length > 80 ? `${text.slice(0, 80)}…` : text}
      </span>
    );
  }
  // 纯数字键（列表下标）没有表头意义，原样输出
  return <span className={/^\d+$/.test(key) ? 'rgq-cell__text' : undefined}>{String(value)}</span>;
}

export type ResultTableProps = {
  rows: QueryRow[];
  pageSize?: number;
};

/** 表格视图：列取自结果行的键并集；节点 / 关系单元格渲染为徽章 + 名称，行可展开看原始 JSON。 */
const ResultTable: React.FC<ResultTableProps> = ({ rows, pageSize = 50 }) => {
  const { columns, tableWidth } = React.useMemo(() => {
    if (rows.length === 0) return { columns: [] as ColumnsType<QueryRow>, tableWidth: 0 };
    const keys: string[] = [];
    rows.slice(0, 200).forEach((row) => {
      if (!row || typeof row !== 'object') return;
      Object.keys(row).forEach((key) => {
        // 后端附带的 "a->b" 摘要列没有独立信息，不占一列
        if (key !== 'relationship' && !keys.includes(key)) keys.push(key);
      });
    });
    if (keys.length === 0) keys.push('value');
    const kinds = keys.map((key) => kindOfColumn(rows, key));
    const weightSum = kinds.reduce((sum, kind) => sum + COLUMN_WEIGHT[kind], 0);
    return {
      columns: keys.map<ColumnsType<QueryRow>[number]>((key, index) => ({
        title: key,
        dataIndex: key,
        key,
        width: `${((COLUMN_WEIGHT[kinds[index]] / weightSum) * 100).toFixed(3)}%`,
        render: (value: unknown) => renderCell(value, key),
      })),
      tableWidth: kinds.reduce((sum, kind) => sum + COLUMN_MIN_WIDTH[kind], 0),
    };
  }, [rows]);

  return (
    <Table<QueryRow>
      size="small"
      columns={columns}
      dataSource={rows}
      rowKey={(_, index) => String(index)}
      pagination={{ pageSize, showSizeChanger: true, pageSizeOptions: [20, 50, 100, 200], showTotal: (total) => `共 ${total} 行` }}
      // y 只是让表头固定；实际高度由 .rgq-view--table 的弹性布局接管
      scroll={{ x: Math.max(tableWidth, 240), y: '100%' }}
      expandable={{
        expandedRowRender: (row) => <pre className="rgq-json">{JSON.stringify(row, null, 2)}</pre>,
        rowExpandable: (row) => !!row && typeof row === 'object',
      }}
    />
  );
};

export default ResultTable;
