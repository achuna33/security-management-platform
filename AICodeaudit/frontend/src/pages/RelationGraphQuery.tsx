import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { message, Tooltip } from 'antd';
import { CloseOutlined, ExclamationCircleFilled, MenuUnfoldOutlined, PlayCircleOutlined } from '@ant-design/icons';
import { get, post } from '../utils/api';
import { isSuperAdmin } from '../utils/authz';
import { buildPhpGraphResults } from '../utils/neo4jRelationGraphUtils';
import { buildRelationGraph, layoutRelationGraph, type LayoutDirection, type RelationEdge, type RelationNode } from '../utils/relationGraphModel';
import RelationGraphCanvas from '../components/relation-graph/RelationGraphCanvas';
import QuerySidebar, { type QueryHistoryItem, type QueryPreset } from '../components/relation-graph/QuerySidebar';
import type { PhpGraphFormState, PhpGraphMode, QueryMode } from '../components/relation-graph/phpGraphModes';
import type { CypherEditorHandle } from '../components/relation-graph/CypherEditor';
import Segmented from '../components/relation-graph/Segmented';
import ResultTable from '../components/relation-graph/ResultTable';
import GraphStatsView, { type GraphStats } from '../components/relation-graph/GraphStatsView';
import { KindIcon } from '../components/relation-graph/KindIcon';
import '../components/relation-graph/relation-graph.css';

const DEFAULT_CYPHER = 'MATCH (m:Method)-[r:CALLS]->(n:Method) RETURN m, r, n LIMIT 10';

// execute-query 只接收字面量 Cypher（无参数绑定），带占位的预设需在语句里改。
// 不提供 nodes(p)/relationships(p) 类路径预设：接口对路径数组只返回空对象，画不出图。
const PRESETS: QueryPreset[] = [
  {
    name: '查看方法调用关系',
    query: 'MATCH (m:Method)-[r:CALLS]->(n:Method) RETURN m, r, n LIMIT 10',
    description: '查询方法之间的调用关系',
  },
  {
    name: '谁调用了某个方法',
    query: "MATCH (caller:Method)-[r:CALLS]->(m:Method) WHERE m.name = 'execute' RETURN caller, r, m LIMIT 25",
    description: '把 execute 换成要查的方法名',
  },
  {
    name: '按项目ID查询',
    query: 'MATCH (m:Method) WHERE m.projectId = 1 RETURN m LIMIT 10',
    description: '把 1 换成实际项目 ID',
  },
  {
    name: '各项目方法数量',
    query: 'MATCH (m:Method) RETURN m.projectId AS projectId, count(m) AS methods ORDER BY methods DESC LIMIT 10',
    description: '表格视图，先确认有哪些项目 ID',
  },
  {
    name: '统计方法数量',
    query: 'MATCH (m:Method) RETURN count(m) AS methodCount',
    description: '统计数据库中的方法总数',
  },
];

const VIEW_LABELS = { graph: '图形', table: '表格', stats: '统计' } as const;
type ViewMode = keyof typeof VIEW_LABELS;

const HISTORY_STORAGE_KEY = 'cypherQueryHistory';
const DIRECTION_PREF_KEY = 'rgq.direction';
const SIDEBAR_PREF_KEY = 'rgq.sidebarCollapsed';
const PHP_FORM_PREF_KEY = 'rgq.phpForm';
const HISTORY_MAX = 20;
/** 查询结果行：后端返回的对象行。 */
type QueryRow = Record<string, unknown>;
const EMPTY_ROWS: unknown[] = [];

function toRows(value: unknown): QueryRow[] {
  return Array.isArray(value) ? value.filter((row): row is QueryRow => !!row && typeof row === 'object' && !Array.isArray(row)) : [];
}

function errorMessage(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

type PhpGraphResponse = {
  status?: string;
  message?: string;
  results?: unknown[];
  meta?: Record<string, unknown>;
};

type QueryOutcome = {
  source: 'cypher' | 'php';
  phpMode?: PhpGraphMode;
  /** 原始返回行（表格视图用）。 */
  rows: QueryRow[];
  /** 用来绘图的行（PHP 标量路径会先转成节点 / 关系行）。 */
  graphRows: unknown[];
  meta?: Record<string, unknown> | null;
  elapsedMs: number;
  ranAt: number;
};

type ConnectionState = { state: 'checking' | 'ok' | 'error'; latencyMs?: number; message?: string };

const cc = (...parts: Array<string | false | null | undefined>): string => parts.filter(Boolean).join(' ');

function readPref(key: string): unknown {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function writePref(key: string, value: unknown): void {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* 隐私模式下忽略 */
  }
}

function isHistoryItem(value: unknown): value is QueryHistoryItem {
  return !!value && typeof value === 'object' && typeof (value as QueryHistoryItem).query === 'string' && typeof (value as QueryHistoryItem).timestamp === 'number';
}

function initialPhpForm(): PhpGraphFormState {
  const saved = readPref(PHP_FORM_PREF_KEY) as Partial<PhpGraphFormState> | null;
  const urlProjectId = new URLSearchParams(window.location.search).get('projectId') ?? '';
  const str = (value: unknown, fallback: string) => (typeof value === 'string' ? value : fallback);
  return {
    projectId: urlProjectId || str(saved?.projectId, ''),
    method: str(saved?.method, ''),
    from: str(saved?.from, ''),
    to: str(saved?.to, ''),
    node: str(saved?.node, ''),
    fromBuild: str(saved?.fromBuild, ''),
    toBuild: str(saved?.toBuild, ''),
    nodeType: ['Method', 'PhpClass', 'PhpRoute', 'PhpFile'].includes(saved?.nodeType as string) ? (saved!.nodeType as PhpGraphFormState['nodeType']) : 'Method',
    maxHops: typeof saved?.maxHops === 'number' && saved.maxHops >= 1 ? saved.maxHops : 3,
    statsLimit: typeof saved?.statsLimit === 'number' && saved.statsLimit >= 1 ? saved.statsLimit : 10,
    direction: ['both', 'out', 'in'].includes(saved?.direction as string) ? (saved!.direction as PhpGraphFormState['direction']) : 'both',
    includePolymorphic: typeof saved?.includePolymorphic === 'boolean' ? saved.includePolymorphic : true,
  };
}

function initialDirection(): LayoutDirection {
  return readPref(DIRECTION_PREF_KEY) === 'TB' ? 'TB' : 'LR';
}

const numberInRange = (value: unknown, min: number, max: number): boolean =>
  typeof value === 'number' && Number.isFinite(value) && value >= min && value <= max;

/** 让页面正好填满 Layout 内容区以下的剩余视口高度（顶部导航是 sticky 的，按实际位置量）。 */
function useFillHeight(bottomGap: number, minHeight: number) {
  const ref = useRef<HTMLDivElement>(null);
  const [height, setHeight] = useState<number | null>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return undefined;
    const measure = () => {
      const top = el.getBoundingClientRect().top + window.scrollY;
      setHeight(Math.max(minHeight, Math.floor(window.innerHeight - top - bottomGap)));
    };
    measure();
    window.addEventListener('resize', measure);
    let ro: ResizeObserver | undefined;
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(measure);
      ro.observe(document.body);
    }
    return () => {
      window.removeEventListener('resize', measure);
      ro?.disconnect();
    };
  }, [bottomGap, minHeight]);
  return { ref, height };
}

const RelationGraphQuery: React.FC = () => {
  const canRunCypher = useMemo(() => isSuperAdmin(), []);
  const [mode, setMode] = useState<QueryMode>(() => (canRunCypher ? 'cypher' : 'php'));
  const [view, setView] = useState<ViewMode>('graph');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<QueryOutcome | null>(null);
  const [cypher, setCypher] = useState(DEFAULT_CYPHER);
  const [history, setHistory] = useState<QueryHistoryItem[]>(() => {
    const saved = readPref(HISTORY_STORAGE_KEY);
    return Array.isArray(saved) ? saved.filter(isHistoryItem).slice(0, HISTORY_MAX) : [];
  });
  const [phpMode, setPhpMode] = useState<PhpGraphMode>('entry-chains');
  const [phpForm, setPhpForm] = useState<PhpGraphFormState>(initialPhpForm);
  const [direction, setDirection] = useState<LayoutDirection>(initialDirection);
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() => {
    const saved = readPref(SIDEBAR_PREF_KEY);
    return typeof saved === 'boolean' ? saved : window.innerWidth < 900;
  });
  const [connection, setConnection] = useState<ConnectionState>({ state: 'checking' });
  const [messageApi, messageHolder] = message.useMessage();
  const editorRef = useRef<CypherEditorHandle>(null);
  const requestSeq = useRef(0);
  const { ref: rootRef, height } = useFillHeight(40, 520);

  /* 偏好持久化 */
  useEffect(() => writePref(HISTORY_STORAGE_KEY, history), [history]);
  useEffect(() => writePref(PHP_FORM_PREF_KEY, phpForm), [phpForm]);
  useEffect(() => writePref(DIRECTION_PREF_KEY, direction), [direction]);
  useEffect(() => writePref(SIDEBAR_PREF_KEY, sidebarCollapsed), [sidebarCollapsed]);

  /* 图数据库连接状态（真实探测，代替原先写死的「已连接」） */
  useEffect(() => {
    let cancelled = false;
    get<{ latencyMs?: number }>('/api/neo4j/health')
      .then((data) => {
        if (!cancelled) setConnection({ state: 'ok', latencyMs: data?.latencyMs });
      })
      .catch((err: unknown) => {
        if (!cancelled) setConnection({ state: 'error', message: errorMessage(err, '连接失败') });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const saveHistory = useCallback((query: string) => {
    setHistory((current) => [{ query, timestamp: Date.now() }, ...current.filter((item) => item.query !== query)].slice(0, HISTORY_MAX));
  }, []);

  const runCypher = useCallback(
    async (query: string) => {
      const trimmed = query.trim();
      if (!trimmed) {
        setError('请输入 Cypher 查询语句');
        editorRef.current?.focus();
        return;
      }
      const seq = ++requestSeq.current;
      setLoading(true);
      setError(null);
      saveHistory(trimmed);
      const started = performance.now();
      try {
        const data = await post<{ status?: string; message?: string; results?: unknown[] }>('/api/neo4j/execute-query', { cypher: trimmed });
        if (seq !== requestSeq.current) return;
        if (data.status !== 'ok') throw new Error(data.message || '查询执行失败');
        const rows = toRows(data.results);
        setOutcome({
          source: 'cypher',
          rows,
          graphRows: rows,
          meta: null,
          elapsedMs: Math.round(performance.now() - started),
          ranAt: Date.now(),
        });
        // 纯标量结果（如 count）画不出图，直接落到表格；空结果留在当前视图，由空态文案说明
        if (rows.length > 0 && buildRelationGraph(rows).nodes.length === 0) setView('table');
      } catch (err) {
        if (seq !== requestSeq.current) return;
        setError(errorMessage(err, '网络错误，请稍后重试'));
      } finally {
        if (seq === requestSeq.current) setLoading(false);
      }
    },
    [saveHistory],
  );

  const phpGraphValue = useCallback((key: keyof PhpGraphFormState): string => {
    const value = phpForm[key];
    return typeof value === 'string' ? value.trim() : '';
  }, [phpForm]);

  const buildPhpGraphUrl = useCallback((): string => {
    const params = new URLSearchParams();
    params.set('projectId', phpGraphValue('projectId'));
    if (phpMode === 'entry-chains') {
      params.set('method', phpGraphValue('method'));
      params.set('maxHops', String(phpForm.maxHops ?? 3));
      params.set('polymorphic', String(phpForm.includePolymorphic));
      return `/api/neo4j/php/entry-chains?${params.toString()}`;
    }
    if (phpMode === 'paths') {
      params.set('from', phpGraphValue('from'));
      params.set('to', phpGraphValue('to'));
      params.set('maxHops', String(phpForm.maxHops ?? 3));
      params.set('polymorphic', String(phpForm.includePolymorphic));
      return `/api/neo4j/php/paths?${params.toString()}`;
    }
    if (phpMode === 'neighborhood') {
      params.set('method', phpGraphValue('method'));
      params.set('hops', String(phpForm.maxHops ?? 3));
      params.set('direction', phpForm.direction);
      params.set('polymorphic', String(phpForm.includePolymorphic));
      return `/api/neo4j/php/neighborhood?${params.toString()}`;
    }
    if (phpMode === 'semantic-neighborhood') {
      params.set('nodeType', phpForm.nodeType);
      params.set('node', phpGraphValue('node'));
      return `/api/neo4j/php/semantic-neighborhood?${params.toString()}`;
    }
    if (phpMode === 'graph-stats') {
      params.set('limit', String(phpForm.statsLimit ?? 10));
      return `/api/neo4j/php/graph-stats?${params.toString()}`;
    }
    params.set('fromBuild', phpGraphValue('fromBuild'));
    params.set('toBuild', phpGraphValue('toBuild'));
    return `/api/neo4j/php/graph-diff?${params.toString()}`;
  }, [phpForm, phpGraphValue, phpMode]);

  const phpGraphInputMissing = useCallback((): string | null => {
    if (!phpGraphValue('projectId')) return '请输入项目 ID';
    // 数值框被清空时 antd 给的是 null，必须在发请求前拦下，而不是等后端报「应为 int」
    if (phpMode === 'entry-chains' || phpMode === 'paths' || phpMode === 'neighborhood') {
      if (!numberInRange(phpForm.maxHops, 1, 8)) return '请填写 1 – 8 的最大跳数';
    }
    if (phpMode === 'entry-chains' || phpMode === 'neighborhood') {
      return phpGraphValue('method') ? null : '请输入方法 logicalId';
    }
    if (phpMode === 'paths') {
      return phpGraphValue('from') && phpGraphValue('to') ? null : '请输入起点和终点 logicalId';
    }
    if (phpMode === 'semantic-neighborhood') {
      return phpGraphValue('node') ? null : `请输入 ${phpForm.nodeType} 节点 ID`;
    }
    if (phpMode === 'graph-stats') return numberInRange(phpForm.statsLimit, 1, 50) ? null : '请填写 1 – 50 的热点数量';
    return phpGraphValue('fromBuild') && phpGraphValue('toBuild') ? null : '请输入两个 graph build ID';
  }, [phpForm, phpGraphValue, phpMode]);

  const runPhp = useCallback(async () => {
    const missing = phpGraphInputMissing();
    if (missing) {
      setError(missing);
      return;
    }
    const seq = ++requestSeq.current;
    setLoading(true);
    setError(null);
    const started = performance.now();
    try {
      const data = await get<PhpGraphResponse>(buildPhpGraphUrl());
      if (seq !== requestSeq.current) return;
      if (data.status !== 'ok') throw new Error(data.message || 'PHP 图查询失败');
      const rows = toRows(data.results);
      const tabular = phpMode === 'graph-diff' || phpMode === 'graph-stats';
      setOutcome({
        source: 'php',
        phpMode,
        rows,
        graphRows: tabular ? EMPTY_ROWS : buildPhpGraphResults(rows as Parameters<typeof buildPhpGraphResults>[0], phpMode),
        meta: data.meta ?? null,
        elapsedMs: Math.round(performance.now() - started),
        ranAt: Date.now(),
      });
      setView(phpMode === 'graph-stats' ? 'stats' : tabular ? 'table' : 'graph');
      // 诚实回显：请求跳数被钳制到服务端上限时提示（入口链可能在更深处）
      const meta = data.meta;
      if (meta && meta.truncated === true && typeof meta.hopsCap === 'number') {
        messageApi.warning(`请求跳数已超出服务端上限，已按 ${meta.hopsCap} 跳执行——入口链可能存在于更深处`);
      }
    } catch (err) {
      if (seq !== requestSeq.current) return;
      setError(errorMessage(err, 'PHP 图请求失败'));
    } finally {
      if (seq === requestSeq.current) setLoading(false);
    }
  }, [buildPhpGraphUrl, messageApi, phpGraphInputMissing, phpMode]);

  const handleRun = useCallback(() => {
    if (loading) return;
    if (mode === 'cypher') runCypher(cypher);
    else runPhp();
  }, [cypher, loading, mode, runCypher, runPhp]);
  const runRef = useRef(handleRun);
  runRef.current = handleRun;

  /* ⌘/Ctrl + ↵ 随时运行当前查询 */
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key === 'Enter') {
        event.preventDefault();
        runRef.current();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const handleLoadPreset = useCallback((query: string) => {
    setCypher(query);
    setMode('cypher');
    setSidebarCollapsed(false);
    window.setTimeout(() => editorRef.current?.focus(), 80);
  }, []);

  const handleRunCypher = useCallback((query: string) => {
    setCypher(query);
    setMode('cypher');
    setSidebarCollapsed(false);
    runCypher(query);
  }, [runCypher]);

  const updatePhpGraphForm = useCallback(<K extends keyof PhpGraphFormState>(key: K, value: PhpGraphFormState[K]) => {
    setPhpForm((current) => ({ ...current, [key]: value }));
  }, []);

  /* 图模型与布局 */
  const graphRows = outcome?.graphRows ?? EMPTY_ROWS;
  const model = useMemo(() => buildRelationGraph(graphRows), [graphRows]);
  const { nodes, edges } = useMemo<{ nodes: RelationNode[]; edges: RelationEdge[] }>(
    () => ({ nodes: layoutRelationGraph(model.nodes, model.edges, direction), edges: model.edges }),
    [model, direction],
  );
  const legendKinds = useMemo(() => Array.from(model.nodeKinds.entries()), [model]);
  const legendTypes = useMemo(() => Array.from(model.edgeTypes.entries()).map(([type, info]) => ({ type, ...info })), [model]);

  const views = useMemo<ViewMode[]>(() => {
    if (!outcome) return ['graph'];
    if (outcome.source === 'php' && outcome.phpMode === 'graph-stats') return ['stats', 'table'];
    if (outcome.source === 'php' && outcome.phpMode === 'graph-diff') return ['table'];
    return ['graph', 'table'];
  }, [outcome]);

  useEffect(() => {
    if (!views.includes(view)) setView(views[0]);
  }, [views, view]);

  const statsMeta = outcome && outcome.phpMode === 'graph-stats' ? (outcome.meta as GraphStats | undefined) ?? null : null;

  /* 图例首行的结果概况 */
  const status = useMemo(() => {
    if (!outcome) return <span style={{ color: 'var(--color-text-tertiary)' }}>尚无结果</span>;
    const elapsed = (
      <span style={{ color: 'var(--color-text-tertiary)', marginLeft: 'auto', paddingLeft: 12, whiteSpace: 'nowrap' }}>{outcome.elapsedMs} ms</span>
    );
    if (nodes.length === 0) {
      return (
        <>
          返回 <b>{outcome.rows.length}</b> 行
          {elapsed}
        </>
      );
    }
    return (
      <>
        节点 <b>{nodes.length}</b>
        <span style={{ margin: '0 6px', color: 'var(--color-text-tertiary)' }}>·</span>
        关系 <b>{edges.length}</b>
        {elapsed}
      </>
    );
  }, [nodes.length, edges.length, outcome]);

  const emptyState = useMemo(() => {
    if (!outcome) {
      return {
        title: '开始探索代码关系',
        desc: mode === 'cypher' ? '在左侧编写 Cypher，或从下面的常用查询一键开始。' : '在左侧填写项目与查询条件，然后点击「查询」。',
        actions: (
          <>
            {sidebarCollapsed && (
              <button type="button" className="rgq-btn rgq-btn--primary" onClick={() => setSidebarCollapsed(false)}>
                <MenuUnfoldOutlined /> 展开查询面板
              </button>
            )}
            {mode === 'cypher' && canRunCypher && (
              <>
                {PRESETS.slice(0, 3).map((preset) => (
                  <button key={preset.name} type="button" className="rgq-chip" onClick={() => handleRunCypher(preset.query)}>
                    <PlayCircleOutlined /> {preset.name}
                  </button>
                ))}
              </>
            )}
          </>
        ),
      };
    }
    if (outcome.rows.length === 0) {
      return {
        title: '查询没有返回数据',
        desc:
          outcome.source === 'cypher'
            ? '这条语句没有匹配到任何数据，换一个条件再试试。'
            : '这组条件没有匹配到任何数据，调整项目、方法或跳数再试试。',
        actions: null,
      };
    }
    return {
      title: '这批结果画不成图',
      desc: '返回内容里没有可绘制的节点（例如标量统计，或接口只回空对象的路径数组）。表格里有完整数据。',
      actions: (
        <button type="button" className="rgq-btn rgq-btn--primary" onClick={() => setView('table')}>
          查看表格
        </button>
      ),
    };
  }, [canRunCypher, handleRunCypher, mode, outcome, sidebarCollapsed]);

  // 画布与表格共用同一套空态
  const emptyContent = (
    <>
      <div className="rgq-empty__glyph">
        <KindIcon kind="method" size={30} />
      </div>
      <div className="rgq-empty__title">{emptyState.title}</div>
      <div className="rgq-empty__desc">{emptyState.desc}</div>
      {emptyState.actions && <div className="rgq-empty__actions">{emptyState.actions}</div>}
    </>
  );

  const connectionText =
    connection.state === 'ok'
      ? `Neo4j 已连接 · ${connection.latencyMs ?? '—'} ms`
      : connection.state === 'error'
        ? 'Neo4j 连接失败'
        : '正在检查连接…';

  return (
    <div ref={rootRef} className="rgq-root" style={{ height: height ?? 'calc(100vh - 140px)' }}>
      {messageHolder}
      <QuerySidebar
        mode={mode}
        onModeChange={setMode}
        canRunCypher={canRunCypher}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
        loading={loading}
        onRun={handleRun}
        cypher={cypher}
        onCypherChange={setCypher}
        editorRef={editorRef}
        presets={PRESETS}
        onLoadPreset={handleLoadPreset}
        onRunCypher={handleRunCypher}
        history={history}
        onClearHistory={() => setHistory([])}
        phpMode={phpMode}
        onPhpModeChange={setPhpMode}
        phpForm={phpForm}
        onPhpFormChange={updatePhpGraphForm}
        footer={
          <>
            <div className="rgq-side__foot">
              <i className={cc('rgq-dot', connection.state === 'error' && 'is-error', connection.state === 'checking' && 'is-checking')} />
              <Tooltip title={connection.message || undefined}>
                <span>{connectionText}</span>
              </Tooltip>
            </div>
            <div className="rgq-side__foot rgq-side__foot--hint">
              <span className="rgq-kbd">⌘</span>
              <span className="rgq-kbd">↵</span> 运行
              <span className="rgq-hint-sep">·</span>
              <span className="rgq-kbd">F</span> 适配
              <span className="rgq-hint-sep">·</span>
              <span className="rgq-kbd">Esc</span> 取消选中
            </div>
          </>
        }
      />

      <main className="rgq-main" aria-busy={loading}>
        {view === 'graph' && (
          <RelationGraphCanvas
            nodes={nodes}
            edges={edges}
            legendKinds={legendKinds}
            legendTypes={legendTypes}
            // 还没查过时不挂状态条，避免和空态抢注意力
            status={nodes.length > 0 || outcome ? status : undefined}
            loading={loading}
            header={
              outcome ? (
                views.length > 1 ? (
                  <Segmented<ViewMode>
                    ghost
                    value={view}
                    onChange={setView}
                    ariaLabel="结果视图"
                    options={views.map((item) => ({ value: item, label: VIEW_LABELS[item] }))}
                  />
                ) : (
                  <span style={{ padding: '0 10px', fontSize: 12.5, fontWeight: 500, color: 'var(--color-text-secondary)' }}>{VIEW_LABELS[view]}</span>
                )
              ) : undefined
            }
            empty={emptyContent}
            sidebarCollapsed={sidebarCollapsed}
            onExpandSidebar={() => setSidebarCollapsed(false)}
            direction={direction}
            onDirectionChange={setDirection}
          />
        )}

        {view !== 'graph' && outcome && (
          // 表格 / 统计视图没有画布，视图切换与结果概况改由这条顶栏承载，位置与画布视图一致
          <div className="rgq-topbar">
            <div className="rgq-float rgq-float--legend">
              <div className="rgq-legend__head">
                {sidebarCollapsed && (
                  <button
                    type="button"
                    className="rgq-icon-btn"
                    onClick={() => setSidebarCollapsed(false)}
                    aria-label="展开查询面板"
                    title="展开查询面板"
                    style={{ width: 24, height: 24, marginLeft: -4 }}
                  >
                    <MenuUnfoldOutlined />
                  </button>
                )}
                <span className="rgq-legend__status">{status}</span>
              </div>
            </div>
            {views.length > 1 && (
              <div className="rgq-float rgq-float--view">
                <Segmented<ViewMode>
                  ghost
                  value={view}
                  onChange={setView}
                  ariaLabel="结果视图"
                  options={views.map((item) => ({ value: item, label: VIEW_LABELS[item] }))}
                />
              </div>
            )}
          </div>
        )}

        {view === 'table' && (
          <div className="rgq-view rgq-view--table rgq-view--below-bar">
            {outcome && outcome.rows.length > 0 ? (
              <ResultTable rows={outcome.rows} />
            ) : (
              <div className="rgq-empty">{emptyContent}</div>
            )}
          </div>
        )}

        {view === 'stats' && (
          <div className="rgq-view rgq-view--below-bar">
            {statsMeta ? (
              <GraphStatsView stats={statsMeta} />
            ) : (
              <div className="rgq-empty">
                <div className="rgq-empty__glyph">
                  <KindIcon kind="cpg" size={30} />
                </div>
                <div className="rgq-empty__title">还没有统计数据</div>
                <div className="rgq-empty__desc">在左侧把查询类型切到「图统计（规模 / 热点）」后运行。</div>
              </div>
            )}
          </div>
        )}

        {loading && <div className="rgq-progress" aria-hidden />}

        {error && (
          <div className="rgq-float rgq-float--alert rgq-alert--page" role="alert">
            <ExclamationCircleFilled />
            <span style={{ flex: 1, minWidth: 0 }}>{error}</span>
            <button type="button" className="rgq-icon-btn" onClick={() => setError(null)} aria-label="关闭错误提示">
              <CloseOutlined />
            </button>
          </div>
        )}
      </main>
    </div>
  );
};

export default RelationGraphQuery;
