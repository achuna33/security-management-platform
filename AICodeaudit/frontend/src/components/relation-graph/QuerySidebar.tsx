import React from 'react';
import { Input, InputNumber, Select, Switch, Tooltip } from 'antd';
import {
  CaretRightOutlined,
  ClearOutlined,
  CopyOutlined,
  HistoryOutlined,
  InfoCircleOutlined,
  LoadingOutlined,
  MenuFoldOutlined,
  PlayCircleOutlined,
} from '@ant-design/icons';
import CypherEditor, { type CypherEditorHandle } from './CypherEditor';
import Segmented from './Segmented';
import { PHP_MODE_OPTIONS, type PhpGraphFormState, type PhpGraphMode, type QueryMode } from './phpGraphModes';
import './relation-graph.css';

export type QueryPreset = { name: string; query: string; description?: string };

export type QueryHistoryItem = { query: string; timestamp: number };

export type QuerySidebarProps = {
  mode: QueryMode;
  onModeChange: (next: QueryMode) => void;
  /** 仅超级管理员可执行任意 Cypher（后端接口角色限制）。 */
  canRunCypher: boolean;
  collapsed: boolean;
  onToggleCollapse: () => void;
  loading: boolean;
  onRun: () => void;
  cypher: string;
  onCypherChange: (next: string) => void;
  editorRef: React.Ref<CypherEditorHandle>;
  presets: QueryPreset[];
  onLoadPreset: (query: string) => void;
  onRunCypher: (query: string) => void;
  history: QueryHistoryItem[];
  onClearHistory: () => void;
  phpMode: PhpGraphMode;
  onPhpModeChange: (next: PhpGraphMode) => void;
  phpForm: PhpGraphFormState;
  onPhpFormChange: <K extends keyof PhpGraphFormState>(key: K, value: PhpGraphFormState[K]) => void;
  /** 侧栏底部的状态行（图数据库连接状态等）。 */
  footer?: React.ReactNode;
};

const HISTORY_MAX = 20;

function formatRelativeTime(timestamp: number): string {
  const diff = Date.now() - timestamp;
  const minute = 60 * 1000;
  const hour = 60 * minute;
  const day = 24 * hour;
  if (diff < minute) return '刚刚';
  if (diff < hour) return `${Math.floor(diff / minute)} 分钟前`;
  if (diff < day) return `${Math.floor(diff / hour)} 小时前`;
  if (diff < 7 * day) return `${Math.floor(diff / day)} 天前`;
  return new Date(timestamp).toLocaleDateString('zh-CN', { month: 'numeric', day: 'numeric' });
}

type ListProps = {
  items: Array<{ key: string; title: string; sub: string; titleAttr?: string }>;
  /** 点击整行：载入编辑器。 */
  onLoad: (key: string) => void;
  /** 悬停出现的 ▶：直接运行。 */
  onRun: (key: string) => void;
};

/** 预设 / 历史共用的行：点击载入编辑器，悬停出现 ▶ 直接运行。 */
const QueryList: React.FC<ListProps> = ({ items, onLoad, onRun }) => (
  <div className="rgq-list">
    {items.map((item) => (
      <div
        key={item.key}
        className="rgq-list__row"
        role="button"
        tabIndex={0}
        title={item.titleAttr}
        onClick={() => onLoad(item.key)}
        onKeyDown={(event) => {
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            onLoad(item.key);
          }
        }}
      >
        <div className="rgq-list__row-main">
          <div className="rgq-list__row-title">{item.title}</div>
          <div className="rgq-list__row-sub">{item.sub}</div>
        </div>
        <Tooltip title="直接运行">
          <button
            type="button"
            className="rgq-icon-btn rgq-list__row-run"
            aria-label="直接运行"
            onClick={(event) => {
              event.stopPropagation();
              onRun(item.key);
            }}
          >
            <CaretRightOutlined />
          </button>
        </Tooltip>
      </div>
    ))}
  </div>
);

const Field: React.FC<{ label: React.ReactNode; hint?: React.ReactNode; children: React.ReactNode }> = ({ label, hint, children }) => (
  <div className="rgq-field">
    <div className="rgq-field__label">
      <span>{label}</span>
      {hint && <span className="rgq-field__hint">{hint}</span>}
    </div>
    {children}
  </div>
);

const QuerySidebar: React.FC<QuerySidebarProps> = ({
  mode,
  onModeChange,
  canRunCypher,
  collapsed,
  onToggleCollapse,
  loading,
  onRun,
  cypher,
  onCypherChange,
  editorRef,
  presets,
  onLoadPreset,
  onRunCypher,
  history,
  onClearHistory,
  phpMode,
  onPhpModeChange,
  phpForm,
  onPhpFormChange,
  footer,
}) => {
  const [listTab, setListTab] = React.useState<'presets' | 'history'>('presets');
  const [copied, setCopied] = React.useState(false);

  React.useEffect(() => {
    if (!copied) return undefined;
    const timer = window.setTimeout(() => setCopied(false), 1400);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const modeOption = PHP_MODE_OPTIONS.find((option) => option.value === phpMode) ?? PHP_MODE_OPTIONS[0];
  const needsMethod = phpMode === 'entry-chains' || phpMode === 'neighborhood';
  const needsPolymorphic = phpMode === 'entry-chains' || phpMode === 'paths' || phpMode === 'neighborhood';
  const needsHops = phpMode !== 'semantic-neighborhood' && phpMode !== 'graph-diff';
  const isStats = phpMode === 'graph-stats';

  const copyCypher = async () => {
    if (!cypher) return;
    try {
      await navigator.clipboard.writeText(cypher);
      setCopied(true);
    } catch {
      /* 剪贴板不可用时忽略 */
    }
  };

  const cypherTabTitle = canRunCypher ? undefined : '仅超级管理员可执行 Cypher';

  return (
    <aside className={collapsed ? 'rgq-side is-collapsed' : 'rgq-side'}>
      <div className="rgq-side__inner" inert={collapsed}>
        <div className="rgq-side__head">
          <Segmented<QueryMode>
            value={mode}
            onChange={onModeChange}
            ariaLabel="查询方式"
            options={[
              { value: 'cypher', label: 'Cypher', disabled: !canRunCypher, title: cypherTabTitle },
              { value: 'php', label: 'PHP 图' },
            ]}
          />
          <span style={{ flex: 1 }} />
          <Tooltip title="收起查询面板">
            <button type="button" className="rgq-icon-btn" onClick={onToggleCollapse} aria-label="收起查询面板">
              <MenuFoldOutlined />
            </button>
          </Tooltip>
        </div>

        <div className="rgq-side__body">
          {mode === 'cypher' ? (
            <>
              <Field
                label="查询语句"
                hint={
                  <span>
                    <span className="rgq-kbd">⌘</span> <span className="rgq-kbd">↵</span> 运行
                  </span>
                }
              >
                <CypherEditor
                  ref={editorRef}
                  value={cypher}
                  onChange={onCypherChange}
                  placeholder={'MATCH (m:Method)-[r:CALLS]->(n:Method)\nRETURN m, r, n LIMIT 10'}
                  aria-label="Cypher 查询语句"
                />
              </Field>

              <div style={{ display: 'flex', gap: 8, margin: '2px 0 4px' }}>
                <button type="button" className="rgq-btn rgq-btn--primary rgq-btn--block" onClick={onRun} disabled={loading}>
                  {loading ? <LoadingOutlined /> : <PlayCircleOutlined />}
                  运行查询
                </button>
                <Tooltip title={copied ? '已复制' : '复制查询'}>
                  <button type="button" className="rgq-icon-btn rgq-icon-btn--bordered" onClick={copyCypher} aria-label="复制查询" disabled={!cypher}>
                    {copied ? <span style={{ color: 'var(--color-status-success)', fontSize: 12 }}>✓</span> : <CopyOutlined />}
                  </button>
                </Tooltip>
                <Tooltip title="清空">
                  <button
                    type="button"
                    className="rgq-icon-btn rgq-icon-btn--bordered"
                    onClick={() => {
                      onCypherChange('');
                      (editorRef as React.RefObject<CypherEditorHandle | null>)?.current?.focus();
                    }}
                    aria-label="清空"
                    disabled={!cypher}
                  >
                    <ClearOutlined />
                  </button>
                </Tooltip>
              </div>

              <div className="rgq-side__section">
                <div className="rgq-subtabs" role="tablist">
                  <button type="button" role="tab" aria-selected={listTab === 'presets'} className="rgq-subtabs__item" onClick={() => setListTab('presets')}>
                    预设查询
                  </button>
                  <button type="button" role="tab" aria-selected={listTab === 'history'} className="rgq-subtabs__item" onClick={() => setListTab('history')}>
                    历史
                    {history.length > 0 && (
                      <span style={{ marginLeft: 6, color: 'var(--color-text-tertiary)', fontVariantNumeric: 'tabular-nums' }}>{Math.min(history.length, HISTORY_MAX)}</span>
                    )}
                  </button>
                </div>
                {listTab === 'presets' ? (
                  <QueryList
                    items={presets.map((preset, index) => ({
                      key: String(index),
                      title: preset.name,
                      sub: preset.query,
                      titleAttr: preset.description,
                    }))}
                    onLoad={(key) => onLoadPreset(presets[Number(key)].query)}
                    onRun={(key) => onRunCypher(presets[Number(key)].query)}
                  />
                ) : history.length > 0 ? (
                  <>
                    <QueryList
                      items={history.map((item, index) => ({
                        key: String(index),
                        title: formatRelativeTime(item.timestamp),
                        sub: item.query,
                      }))}
                      onLoad={(key) => onLoadPreset(history[Number(key)].query)}
                      onRun={(key) => onRunCypher(history[Number(key)].query)}
                    />
                    <button
                      type="button"
                      className="rgq-btn rgq-btn--sm rgq-btn--danger"
                      style={{ marginTop: 8, width: '100%' }}
                      onClick={onClearHistory}
                    >
                      <ClearOutlined /> 清除历史
                    </button>
                  </>
                ) : (
                  <div className="rgq-empty-mini">
                    <HistoryOutlined style={{ display: 'block', marginBottom: 6, fontSize: 18 }} />
                    运行过的查询会出现在这里
                  </div>
                )}
              </div>
            </>
          ) : (
            <>
              <Field label="查询类型">
                <Select
                  value={phpMode}
                  onChange={onPhpModeChange}
                  options={PHP_MODE_OPTIONS.map((option) => ({ value: option.value, label: option.label }))}
                  style={{ width: '100%' }}
                  aria-label="PHP 图查询类型"
                />
              </Field>
              <p style={{ margin: '-4px 0 14px', fontSize: 12.5, lineHeight: 1.55, color: 'var(--color-text-secondary)' }}>{modeOption.description}</p>

              <Field label="项目" hint="项目 ID">
                <Input
                  value={phpForm.projectId}
                  onChange={(event) => onPhpFormChange('projectId', event.target.value)}
                  placeholder="例如 34"
                  inputMode="numeric"
                  aria-label="项目 ID"
                />
              </Field>

              {needsMethod && (
                <Field label="方法" hint="logicalId">
                  <Input
                    className="mono"
                    value={phpForm.method}
                    onChange={(event) => onPhpFormChange('method', event.target.value)}
                    placeholder="app/Http/Controllers/UserController.php#UserController::show"
                    aria-label="方法 logicalId"
                  />
                </Field>
              )}

              {phpMode === 'paths' && (
                <>
                  <Field label="起点" hint="logicalId">
                    <Input
                      className="mono"
                      value={phpForm.from}
                      onChange={(event) => onPhpFormChange('from', event.target.value)}
                      placeholder="起点方法 logicalId"
                      aria-label="起点方法 logicalId"
                    />
                  </Field>
                  <Field label="终点" hint="logicalId">
                    <Input
                      className="mono"
                      value={phpForm.to}
                      onChange={(event) => onPhpFormChange('to', event.target.value)}
                      placeholder="终点方法 logicalId"
                      aria-label="终点方法 logicalId"
                    />
                  </Field>
                </>
              )}

              {phpMode === 'semantic-neighborhood' && (
                <>
                  <Field label="节点类型">
                    <Select
                      value={phpForm.nodeType}
                      onChange={(value) => onPhpFormChange('nodeType', value)}
                      options={[
                        { value: 'Method', label: 'Method 方法' },
                        { value: 'PhpClass', label: 'PhpClass 类' },
                        { value: 'PhpRoute', label: 'PhpRoute 路由' },
                        { value: 'PhpFile', label: 'PhpFile 文件' },
                      ]}
                      style={{ width: '100%' }}
                      aria-label="节点类型"
                    />
                  </Field>
                  <Field label="节点" hint="id / logicalId">
                    <Input
                      className="mono"
                      value={phpForm.node}
                      onChange={(event) => onPhpFormChange('node', event.target.value)}
                      placeholder="输入节点 id / logicalId"
                      aria-label="节点 ID"
                    />
                  </Field>
                </>
              )}

              {phpMode === 'graph-diff' && (
                <>
                  <Field label="基准 build">
                    <Input
                      className="mono"
                      value={phpForm.fromBuild}
                      onChange={(event) => onPhpFormChange('fromBuild', event.target.value)}
                      placeholder="例如 php-sast:run-before"
                      aria-label="基准 build"
                    />
                  </Field>
                  <Field label="对比 build">
                    <Input
                      className="mono"
                      value={phpForm.toBuild}
                      onChange={(event) => onPhpFormChange('toBuild', event.target.value)}
                      placeholder="例如 php-sast:run-after"
                      aria-label="对比 build"
                    />
                  </Field>
                </>
              )}

              {needsHops && (
                <Field label={isStats ? '热点数量' : '最大跳数'} hint={`1 – ${isStats ? 50 : 8}`}>
                  <InputNumber
                    min={1}
                    max={isStats ? 50 : 8}
                    value={isStats ? phpForm.statsLimit : phpForm.maxHops}
                    onChange={(value) => onPhpFormChange(isStats ? 'statsLimit' : 'maxHops', value ?? 1)}
                    aria-label={isStats ? '热点数量' : '最大跳数'}
                  />
                </Field>
              )}

              {phpMode === 'neighborhood' && (
                <Field label="方向">
                  <Segmented<'both' | 'out' | 'in'>
                    fill
                    value={phpForm.direction}
                    onChange={(next) => onPhpFormChange('direction', next)}
                    ariaLabel="展开方向"
                    options={[
                      { value: 'both', label: '双向' },
                      { value: 'in', label: '调用方' },
                      { value: 'out', label: '被调用方' },
                    ]}
                  />
                </Field>
              )}

              {needsPolymorphic && (
                <div className="rgq-field__label" style={{ margin: '2px 0 14px' }}>
                  <span>包含 polymorphic 边</span>
                  <Switch size="small" checked={phpForm.includePolymorphic} onChange={(checked) => onPhpFormChange('includePolymorphic', checked)} aria-label="包含 polymorphic 边" />
                </div>
              )}

              <div className="rgq-note" style={{ marginBottom: 14 }}>
                <InfoCircleOutlined />
                <span>图只提供结构可达性，不替代 Worker 的值流判定。</span>
              </div>

              <button type="button" className="rgq-btn rgq-btn--primary rgq-btn--block" onClick={onRun} disabled={loading}>
                {loading ? <LoadingOutlined /> : <PlayCircleOutlined />}
                查询
              </button>
            </>
          )}
        </div>
        {footer && <div style={{ flex: 'none' }}>{footer}</div>}
      </div>
    </aside>
  );
};

export default QuerySidebar;
