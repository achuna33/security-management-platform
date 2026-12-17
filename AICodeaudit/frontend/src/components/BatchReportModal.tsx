/**
 * 批次审计报告弹窗——按钮 + 居中 Modal 一体。
 * 两段式加载：① /report?withDebrief=false 事实段（报告头/风险明细/覆盖质量，模板秒出）
 * 先行渲染；② /report/debrief 复盘段独立请求（已审集合指纹缓存：命中秒出，
 * 未命中 LLM 推理后补；批次审计收尾后台预热）。下载 Markdown 为两段拼接。
 *
 * 展示口径（与后端 BatchAuditReportService 一致）：
 * - 明细按同位置同类型去重成行，「⚠×N」标注重复条目，结论冲突行以保守口径计入待复核；
 * - 已判非漏洞的行严重度灰显（保留规则严重度供对照，不再用红色误导）；
 * - 展开行优先渲染链处置画布，无链数据时呈现逐路径证据（污点源/汇点/净化/传播路径）。
 */
import React, { useEffect, useRef, useState } from 'react';
import { Alert, Button, Modal, Spin, Table, Tag, Tooltip, Typography } from 'antd';
import HoverExpandAlert from './HoverExpandAlert';
import PatrolReportSection from './entryPatrol/PatrolReportSection';
import { FileTextOutlined, DownloadOutlined } from '@ant-design/icons';
import { get } from '../utils/api';
import { getVulnerabilityTypeLabel } from '../utils/vulnerabilityTypeDisplay';
import { aiAuditEventLabel } from '../constants/aiAuditEvents';
import { confidencePercent, confidenceGrade } from '../utils/verdictDisplay';
import { severityLabel } from '../utils/severityDisplay';
import TaintChainCanvas from './TaintChainCanvas';
import { toTaintChainModel } from '../utils/taintChain';
import type { ChainDispositionView } from '../utils/chainDispositions';
import { findUnreportedBatch, type ReportBatchLike, type UnreportedBatch } from './batchAudit/batchReportFreshness';

const { Text, Paragraph } = Typography;

/** 逐路径证据摘录（引擎落库的判定依据，展开行呈现） */
interface PathEvidence {
  pathIndex?: number;
  vulnerable?: string | null;
  sourceEvidence?: string | null;
  sinkEvidence?: string | null;
  sanitizerEvidence?: string | null;
  propagation?: string | null;
  coreRiskFile?: string | null;
  /** 利用方式（PoC 复现）：仅确认路径有值（exploitation_steps，模型产出的实证步骤） */
  exploitationSteps?: string | null;
  /** 请求模板：AI 审计产出的 HTTP/1.1 请求报文（{{host}} 占位），平台未发送、未经验证；仅 HTTP 入口确认漏洞有值 */
  pocHttpRequest?: string | null;
}

/** PoC 请求模板（后端按入口路由 + 污点参数推导；仅为确认漏洞生成） */
interface PocRequest {
  method?: string;
  path?: string | null;
  contentType?: string | null;
  params?: Record<string, string> | null;
  expected?: string | null;
  curl?: string | null;
}

interface PocTemplate {
  inferred?: boolean;
  note?: string | null;
  requests?: PocRequest[] | null;
}

interface DefectRow {
  defectId?: number;
  type?: string | null;
  severity?: string | null;
  cwe?: string | null;
  owasp?: string | null;
  confidence?: number | null;
  location?: string | null;
  conclusion?: string | null;
  decision?: string | null;
  path?: string | null;
  entryType?: string | null;
  framework?: string | null;
  recommendation?: string | null;
  paths?: PathEvidence[] | null;
  poc?: PocTemplate | null;
  duplicateIds?: number[] | null;
  duplicateCount?: number | null;
  conclusionConflict?: boolean | null;
  chainSummary?: { total?: number; CONFIRMED?: number; REFUTED?: number; INCONCLUSIVE?: number; undisposed?: number } | null;
}

interface ReportModel {
  success?: boolean;
  message?: string;
  header?: {
    verdictLine?: string;
    confirmed?: number;
    falsePositive?: number;
    needsReview?: number;
    conflictCount?: number;
    groupCount?: number;
    auditedCount?: number;
    projectTotal?: number;
    generatedAt?: string | null;
    batch?: { model?: string | null; completedAt?: string | null; startedAt?: string | null } | null;
  } | null;
  defects?: DefectRow[] | null;
  debrief?: {
    summary?: string | null;
    patterns?: Array<{ title?: string | null; severity?: string | null; analysis?: string | null; suggestion?: string | null; affectedDefectIds?: number[] | null }> | null;
    falsePositiveSuspects?: Array<{ defectId?: number | null; reason?: string | null }> | null;
  } | null;
  debriefError?: string | null;
  coverage?: {
    events?: Record<string, number> | null;
    edgeIntake?: { injected?: number; corroborated?: number; rejected?: number } | null;
    skippedRecent?: Array<{ type?: string; error?: string | null; at?: string; defectId?: number | null }> | null;
    failuresAfterBatch?: number | null;
  } | null;
  markdown?: string | null;
}

// 严重度中文化：统一走 severityLabel（严重/高危/中危/低危，含大小写与别名归一）；
// 这里只保留「空值返回 null」的报告口径，不在此手写映射。
function severityZh(v?: string | null): string | null {
  const s = (v ?? '').trim();
  if (!s) return null;
  return severityLabel(s);
}

function severityColor(v?: string | null): string {
  const s = (v || '').trim();
  if (s.includes('严重') || s.toUpperCase() === 'CRITICAL') return 'red';
  if (s.includes('高') || s.toUpperCase() === 'HIGH') return 'orange';
  if (s.includes('中') || s.toUpperCase() === 'MEDIUM') return 'orange';
  if (s.includes('低') || s.toUpperCase() === 'LOW') return 'blue';
  return 'default';
}

/** 结论三态（与后端口径一致）：确认 / 待人工复核 / 误报。 */
function conclusionBucketOf(conclusion?: string | null): 'CONFIRMED' | 'NEEDS_REVIEW' | 'FALSE_POSITIVE' | null {
  if (!conclusion?.trim()) return null;
  const c = conclusion.trim();
  if (c.includes('不是漏洞') || c.includes('误报')) return 'FALSE_POSITIVE';
  if (c.includes('人工复核') || c.includes('需要复核')) return 'NEEDS_REVIEW';
  return 'CONFIRMED';
}

function downloadMarkdown(markdown: string, projectId: string) {
  const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `batch-audit-report-p${projectId}-${new Date().toISOString().slice(0, 10)}.md`;
  a.click();
  URL.revokeObjectURL(url);
}

/** 结构化导出：完整报告模型（头部统计/明细含证据/覆盖/复盘）落 JSON，供工单系统对接。 */
function downloadReportJson(report: ReportModel, projectId: string) {
  const payload = {
    schema: 'batch-audit-report/1',
    exportedAt: new Date().toISOString(),
    ...report,
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `batch-audit-report-p${projectId}-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

export { downloadMarkdown };

/** 展开行证据面板：逐路径判定依据 + 标准映射/置信度 + 修复建议（无链画布时的证据呈现）。 */
function EvidencePanel({ record }: { record: DefectRow }) {
  const paths = record.paths ?? [];
  const recommendation = record.recommendation;
  const confidencePct = confidencePercent(record.confidence);
  const confidenceGrd = confidenceGrade(record.confidence);
  const pocRequests = record.poc?.requests ?? [];
  if (paths.length === 0 && !recommendation && !record.entryType && !record.cwe && !confidencePct && pocRequests.length === 0) {
    return <Text type="secondary" style={{ fontSize: 12 }}>该漏洞暂无链级数据与路径证据（可能为规则直报，未经路径级审计）</Text>;
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      {(record.cwe || confidencePct) && (
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', fontSize: 12 }}>
          {record.cwe && (
            <Tooltip title={record.owasp ? `OWASP Top 10 2021：${record.owasp}` : undefined}>
              <Tag color="geekblue" style={{ margin: 0 }}>{record.cwe}</Tag>
            </Tooltip>
          )}
          {record.owasp && <Tag style={{ margin: 0, fontSize: 11 }}>{record.owasp}</Tag>}
          {confidencePct && (
            <Tooltip title="引擎污点贯通评分；≥100% 贯通确认 / ≥80% 高 / ≥50% 中 / 其余低">
              <Tag color={record.confidence != null && record.confidence >= 0.8 ? 'green' : 'default'} style={{ margin: 0 }}>
                引擎置信度 {confidencePct}（{confidenceGrd}）
              </Tag>
            </Tooltip>
          )}
        </div>
      )}
      {record.entryType && (
        <div style={{ fontSize: 12 }}>
          <Text type="secondary">入口类型：</Text>
          <Tag style={{ margin: 0 }}>{record.entryType}</Tag>
          <Text type="secondary" style={{ fontSize: 11 }}>
            {record.entryType === 'controller' ? '链路入口为控制器动作（HTTP 可直达），需关注入口鉴权' : '链路入口性质见调用链首节点'}
          </Text>
        </div>
      )}
      {paths.map((p, i) => (
        <div key={i} style={{ border: '1px solid #f0f0f0', borderRadius: 8, padding: '8px 12px' }}>
          <Text strong style={{ fontSize: 12 }}>
            路径 {p.pathIndex ?? i + 1}
            {p.vulnerable && <Tag color={conclusionBucketOf(p.vulnerable) === 'FALSE_POSITIVE' ? 'default' : conclusionBucketOf(p.vulnerable) === 'CONFIRMED' ? 'red' : 'orange'} style={{ margin: '0 0 0 8px' }}>{p.vulnerable}</Tag>}
          </Text>
          {[
            ['污点源', p.sourceEvidence],
            ['到达汇点', p.sinkEvidence],
            ['净化缺失', p.sanitizerEvidence],
            ['传播路径', p.propagation],
          ].map(([label, value], j) =>
            value ? (
              <div key={j} style={{ fontSize: 12, marginTop: 4 }}>
                <Text type="secondary">{label}：</Text>
                <Text style={{ color: '#595959' }}>{value}</Text>
              </div>
            ) : null
          )}
          {p.pocHttpRequest ? (
            <div
              style={{
                fontSize: 12,
                marginTop: 6,
                borderRadius: 8,
                padding: '8px 10px',
                background: '#f6ffed',
                border: '1px solid #b7eb8f',
              }}
            >
              <Text strong style={{ display: 'block', marginBottom: 4 }}>
                📡 请求模板（未验证；{'{{host}}'} 为目标占位，平台未发送请求）
              </Text>
              <pre
                style={{
                  margin: 0,
                  fontSize: 12,
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-word',
                  fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
                }}
              >
                {p.pocHttpRequest.replace(/\\n/g, '\n')}
              </pre>
            </div>
          ) : null}
          {p.exploitationSteps ? (
            <div
              style={{
                fontSize: 12,
                marginTop: 6,
                borderRadius: 8,
                padding: '8px 10px',
                background: '#fff7e6',
                border: '1px solid #ffd591',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
              }}
            >
              <Text strong style={{ display: 'block', marginBottom: 4 }}>
                🎯 利用方式（PoC 复现）
              </Text>
              <Text style={{ color: '#595959' }}>{p.exploitationSteps}</Text>
            </div>
          ) : null}
        </div>
      ))}
      {recommendation && (
        <div style={{ fontSize: 12 }}>
          <Text type="secondary">修复建议：</Text>
          <Text style={{ color: '#595959' }}>{recommendation}</Text>
        </div>
      )}
      {pocRequests.length > 0 && (
        <div style={{ border: '1px solid #ffe7ba', background: '#fffbe6', borderRadius: 8, padding: '8px 12px' }}>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <Text strong style={{ fontSize: 12 }}>🧪 PoC 复现模板</Text>
            <Tag color="warning" style={{ margin: 0, fontSize: 11 }}>推断路由 · 仅限已授权测试</Tag>
          </div>
          {pocRequests.map((r, i) => (
            <div key={i} style={{ marginTop: 6, fontSize: 12 }}>
              <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                <Tag color="blue" style={{ margin: 0 }}>{r.method ?? 'POST'}</Tag>
                <Text code>{r.path ?? '（入口路由待确认，以实际路由为准）'}</Text>
                {r.contentType && <Text type="secondary" style={{ fontSize: 11 }}>{r.contentType}</Text>}
              </div>
              {r.params && Object.keys(r.params).length > 0 && (
                <div style={{ marginTop: 4, display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                  {Object.entries(r.params).map(([k, v]) => (
                    <Text key={k} code style={{ fontSize: 11 }}>{k}={v}</Text>
                  ))}
                </div>
              )}
              {r.expected && (
                <div style={{ marginTop: 4 }}>
                  <Text type="secondary">预期效果：</Text>
                  <Text style={{ color: '#595959' }}>{r.expected}</Text>
                </div>
              )}
              {r.curl && (
                <Paragraph
                  style={{ marginTop: 6, marginBottom: 0, fontSize: 11 }}
                  copyable={{ text: r.curl, tooltips: ['复制 curl', '已复制'] }}
                >
                  <Text code style={{ fontSize: 11, wordBreak: 'break-all' }}>{r.curl}</Text>
                </Paragraph>
              )}
            </div>
          ))}
          {record.poc?.note && (
            <Text type="secondary" style={{ display: 'block', marginTop: 6, fontSize: 11 }}>{record.poc.note}</Text>
          )}
        </div>
      )}
    </div>
  );
}

const BATCH_STATUS_ZH: Record<string, string> = {
  success: '已完成', partial: '部分完成', cancelled: '已取消', paused: '已暂停', failed: '失败',
};

export interface BatchReportModalProps {
  projectId: string | null;
  size?: 'small' | 'middle' | 'large';
  /** 受控模式：隐藏内置按钮，由外部通过 open 控制弹窗 */
  hideTrigger?: boolean;
  open?: boolean;
  onClose?: () => void;
}

const BatchReportModal: React.FC<BatchReportModalProps> = ({
  projectId,
  size = 'small',
  hideTrigger = false,
  open,
  onClose,
}) => {
  const [internalOpen, setInternalOpen] = useState(false);
  const actualOpen = open ?? internalOpen;
  // 受控模式没有内置按钮：外部把 open 置真时在这里取报告（内置按钮的入口在自己的 onClick 里取）
  const autoFetchedRef = useRef(false);
  useEffect(() => {
    if (!hideTrigger || !open || autoFetchedRef.current) return;
    autoFetchedRef.current = true;
    fetchReport();
    return () => {
      autoFetchedRef.current = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hideTrigger, open]);
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<ReportModel | null>(null);
  const [error, setError] = useState<string | null>(null);
  /** 报告基于的批次之后又跑过、但没进报告的批次（H1：报告口径与批次列表口径不同，可能落后） */
  const [newerBatch, setNewerBatch] = useState<UnreportedBatch | null>(null);
  // 两段式加载：事实段秒出，复盘段独立请求（指纹缓存命中秒出，否则 LLM 推理后补）
  const [debriefLoading, setDebriefLoading] = useState(false);
  const [debriefSnippet, setDebriefSnippet] = useState<string | null>(null);
  const [debriefCached, setDebriefCached] = useState<boolean | null>(null);

  const fetchReport = () => {
    if (!projectId) return;
    setLoading(true);
    setError(null);
    setReport(null);
    setDebriefSnippet(null);
    setDebriefCached(null);
    setNewerBatch(null);
    get<ReportModel>(`/api/ai-audit/projects/${projectId}/report?withDebrief=false`)
      .then((data) => {
        if (data?.success === false) {
          setError(data.message ?? '报告组装失败');
        } else {
          setReport(data);
          fetchDebrief(false);
          // 对照最新批次：报告完成后又跑过的批次没进报告时要说明（取不到批次列表就不提示）
          get<{ batches?: ReportBatchLike[] }>(`/api/ai-audit/projects/${projectId}/batch-jobs?limit=3`)
            .then((jobs) => setNewerBatch(findUnreportedBatch(data.header?.batch?.completedAt, jobs?.batches ?? null)))
            .catch(() => setNewerBatch(null));
        }
      })
      .catch((e) => setError(String(e?.message ?? e)))
      .finally(() => setLoading(false));
  };

  const fetchDebrief = (force: boolean) => {
    if (!projectId) return;
    setDebriefLoading(true);
    get<{
      success?: boolean;
      message?: string;
      cached?: boolean;
      markdownSnippet?: string | null;
      debrief?: ReportModel['debrief'];
    }>(`/api/ai-audit/projects/${projectId}/report/debrief?force=${force}`)
      .then((sec) => {
        if (sec?.success === false) {
          setReport((prev) => (prev ? { ...prev, debriefError: sec.message ?? '复盘段生成失败' } : prev));
        } else {
          setDebriefCached(Boolean(sec?.cached));
          setDebriefSnippet(sec?.markdownSnippet ?? null);
          setReport((prev) => (prev ? { ...prev, debrief: sec?.debrief ?? null, debriefError: undefined } : prev));
        }
      })
      .catch((e) => setReport((prev) => (prev ? { ...prev, debriefError: String(e?.message ?? e) } : prev)))
      .finally(() => setDebriefLoading(false));
  };

  // 受控模式：外部 open 置 true 时拉取报告
  React.useEffect(() => {
    if (open === true) {
      fetchReport();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, projectId]);

  const defects = report?.defects ?? [];
  // 13-污点链画布：展开行懒加载该缺陷的链处置
  const [canvasChains, setCanvasChains] = useState<Record<number, ChainDispositionView[]>>({});
  const loadChains = (defectId?: number) => {
    if (defectId == null || canvasChains[defectId]) return;
    get<{ chains?: ChainDispositionView[] | null }>(`/api/ai-audit/defects/${defectId}/chains`)
      .then((d) => setCanvasChains((prev) => ({ ...prev, [defectId]: d?.chains ?? [] })))
      .catch(() => setCanvasChains((prev) => ({ ...prev, [defectId]: [] })));
  };
  const patterns = report?.debrief?.patterns ?? [];
  const suspects = report?.debrief?.falsePositiveSuspects ?? [];
  const events = report?.coverage?.events ?? {};
  const edge = report?.coverage?.edgeIntake;
  const skipped = report?.coverage?.skippedRecent ?? [];
  const failuresAfterBatch = report?.coverage?.failuresAfterBatch ?? 0;
  // 链契约三个计数全零时不展示（避免全零指标噪音）
  const contractTotal = (events['CHAIN_CONTRACT_PASSED'] ?? 0)
    + (events['CHAIN_CONTRACT_REPAIRED'] ?? 0)
    + (events['CHAIN_CONTRACT_VIOLATION'] ?? 0);
  // 疑似误报标注：缺陷号 → 当前明细结论（含去重组合并的条目号）
  const conclusionById = new Map<number, string>();
  defects.forEach((d) => {
    const conclusion = d.conclusionConflict
      ? `${d.conclusion ?? '—'}（同点冲突）`
      : (d.conclusion ?? '—');
    if (d.defectId != null) conclusionById.set(d.defectId, conclusion);
    (d.duplicateIds ?? []).forEach((id) => conclusionById.set(id, conclusion));
  });
  // 下载内容：事实段 + 复盘片段（复盘后补到达后自动包含）
  const fullMarkdown = report?.markdown && debriefSnippet
    ? `${report.markdown}\n${debriefSnippet}`
    : report?.markdown;

  const columns = [
    { title: '#', dataIndex: 'defectId', width: 70, render: (v?: number) => v ?? '—' },
    {
      title: '类型',
      dataIndex: 'type',
      width: 130,
      render: (v?: string | null, record?: DefectRow) =>
        v ? (
          <Tooltip title={record?.cwe ? `${v}\n标准映射：${record.cwe}${record.owasp ? ' · ' + record.owasp : ''}` : v}>
            <div>
              <div>{getVulnerabilityTypeLabel(v)}</div>
              <Text type="secondary" style={{ fontSize: 11 }}>
                {v}
              </Text>
              {record?.cwe && (
                <Text type="secondary" style={{ fontSize: 10, display: 'block', color: '#2f54eb' }}>
                  {record.cwe}
                </Text>
              )}
            </div>
          </Tooltip>
        ) : (
          '—'
        ),
    },
    {
      title: '严重度',
      dataIndex: 'severity',
      width: 90,
      render: (v?: string | null, record?: DefectRow) => {
        const zh = severityZh(v);
        if (!zh) return '—';
        // 已判非漏洞：灰显规则严重度，避免红色高危误导排期
        if (conclusionBucketOf(record?.conclusion) === 'FALSE_POSITIVE') {
          return (
            <Tooltip title="规则严重度（AI 判定非漏洞，仅作对照保留）">
              <Tag color="default" style={{ margin: 0, color: '#8c8c8c' }}>{zh}</Tag>
            </Tooltip>
          );
        }
        return <Tag color={severityColor(v)} style={{ margin: 0 }}>{zh}</Tag>;
      },
    },
    {
      title: '位置',
      dataIndex: 'location',
      ellipsis: true,
      render: (v?: string | null, record?: DefectRow) => (
        <span>
          <Text code style={{ fontSize: 11 }}>{v ?? '—'}</Text>
          {(record?.duplicateCount ?? 0) > 1 && (
            <Tooltip title={`同位置同类型重复上报 ${record?.duplicateCount} 条：#${(record?.duplicateIds ?? []).join('、#')}（已合并为一行）`}>
              <Tag color={record?.conclusionConflict ? 'volcano' : 'default'} style={{ margin: '0 0 0 6px', fontSize: 11 }}>
                ⚠×{record?.duplicateCount}{record?.conclusionConflict ? ' 冲突' : ''}
              </Tag>
            </Tooltip>
          )}
        </span>
      ),
    },
    {
      title: '结论',
      dataIndex: 'conclusion',
      width: 140,
      ellipsis: true,
      render: (v?: string | null, record?: DefectRow) => (
        <span>
          <Text
            delete={conclusionBucketOf(record?.conclusion) === 'FALSE_POSITIVE'}
            type={conclusionBucketOf(record?.conclusion) === 'FALSE_POSITIVE' ? 'secondary' : undefined}
          >
            {v ?? '—'}
          </Text>
          {record?.conclusionConflict && (
            <Tooltip title="同一位置的重复上报结论不一致（如一条判误报、一条待复核），已按保守口径计入待人工复核，建议合并复核">
              <Tag color="volcano" style={{ margin: '0 0 0 6px', fontSize: 11 }}>结论冲突</Tag>
            </Tooltip>
          )}
        </span>
      ),
    },
    { title: '判定', dataIndex: 'decision', width: 130, ellipsis: true },
    {
      title: '调用链',
      dataIndex: 'path',
      ellipsis: true,
      render: (v?: string | null) => v ? <Text style={{ fontSize: 11 }}>{v}</Text> : '—',
    },
    {
      title: '链处置',
      dataIndex: 'chainSummary',
      width: 170,
      render: (s?: DefectRow['chainSummary']) =>
        s ? (
          <Text style={{ fontSize: 11 }}>
            确认 {s.CONFIRMED ?? 0} / 已否决 {s.REFUTED ?? 0} / 存疑 {s.INCONCLUSIVE ?? 0}
            {(s.undisposed ?? 0) > 0 && <Text type="secondary"> / AI 未判定 {s.undisposed}</Text>}
          </Text>
        ) : (
          '—'
        ),
    },
  ];

  return (
    <>
      {!hideTrigger && (
        <Tooltip title="本次扫描的批次审计报告（风险明细 / 系统性发现 / 覆盖与质量）">
          <Button size={size} icon={<FileTextOutlined />} onClick={() => { setInternalOpen(true); fetchReport(); }}>
            批次报告
          </Button>
        </Tooltip>
      )}

      <Modal
        title={
          <span>
            📄 批次审计报告
            {report?.header?.batch?.model && (
              <span style={{ marginLeft: 12, fontSize: 13, color: '#8c8c8c' }}>
                · 执行模型 {report.header.batch.model}
              </span>
            )}
          </span>
        }
        open={actualOpen}
        onCancel={() => (onClose ? onClose() : setInternalOpen(false))}
        width={1020}
        centered
        footer={
          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <Button loading={debriefLoading} onClick={() => fetchDebrief(true)}>
              重新推理复盘
            </Button>
            <Button
              disabled={!report}
              onClick={() => report && downloadReportJson(report, projectId ?? '')}
            >
              下载 JSON
            </Button>
            <Button
              icon={<DownloadOutlined />}
              disabled={!fullMarkdown}
              onClick={() => fullMarkdown && downloadMarkdown(fullMarkdown, projectId ?? '')}
            >
              下载 Markdown
            </Button>
          </div>
        }
        styles={{ body: { paddingTop: 12, maxHeight: '72vh', overflowY: 'auto' } }}
      >
        {loading && (
          <div style={{ textAlign: 'center', padding: '48px 0' }}>
            <Spin size="large" />
            <div style={{ marginTop: 16, color: '#8c8c8c', fontSize: 13 }}>正在组装报告…</div>
          </div>
        )}

        {!loading && error && <Alert type="error" showIcon message="报告生成失败" description={error} />}

        {!loading && report && (
          <div>
            {/* 一、报告头 */}
            {report.header && (
              <Paragraph style={{ marginBottom: 14 }}>
                <Text strong style={{ fontSize: 14 }}>{report.header.verdictLine}</Text>
                <Text type="secondary" style={{ display: 'block', fontSize: 12, marginTop: 4 }}>
                  {report.header.batch?.completedAt && <>批次完成于 {String(report.header.batch.completedAt).replace('T', ' ').slice(0, 19)} · </>}
                  {report.header.generatedAt && <>报告生成于 {String(report.header.generatedAt).replace('T', ' ').slice(0, 19)} · </>}
                  已审 {report.header.auditedCount ?? '—'} / 项目发现 {report.header.projectTotal ?? '—'} 条
                  {report.header.conflictCount ? ` · 含同点结论冲突 ${report.header.conflictCount} 组` : ''}
                </Text>
                {newerBatch && (
                  <Alert
                    type="warning"
                    showIcon
                    style={{ marginTop: 8 }}
                    data-testid="batch-report-stale"
                    message={newerBatch.running
                      ? `批次 #${newerBatch.jobId} 正在进行，本报告不包含它的结果`
                      : `报告基于 ${String(report.header.batch?.completedAt ?? '').replace('T', ' ').slice(0, 16)} 完成的批次；之后又跑了批次 #${newerBatch.jobId}（${BATCH_STATUS_ZH[newerBatch.status ?? ''] ?? newerBatch.status ?? '已结束'}），其结果未计入本报告`}
                  />
                )}
                {(failuresAfterBatch ?? 0) > 0 && (
                  <Alert
                    type="warning"
                    showIcon
                    style={{ marginTop: 8 }}
                    message={`批次完成后又有 ${failuresAfterBatch} 次审计失败，本报告未包含其结果——结论可能滞后于最新代码，建议处理失败后重跑批次`}
                  />
                )}
              </Paragraph>
            )}

            {/* 二、风险明细 */}
            {defects.length > 0 ? (
              <>
                <Text strong style={{ display: 'block', margin: '8px 0 4px' }}>风险明细（去重后 {defects.length} 项）</Text>
                <Text type="secondary" style={{ display: 'block', fontSize: 11, marginBottom: 8 }}>
                  结论三态：存在漏洞 / 需要人工复核 / 不是漏洞。「⚠×N」= 同位置同类型重复上报（结论冲突时保守计入待人工复核）；灰显删除线 = 已判非漏洞（严重度仅作规则对照）；展开行查看逐路径证据与链处置。
                </Text>
                <Table
                  size="small"
                  rowKey="defectId"
                  dataSource={defects}
                  columns={columns}
                  /* 评审 P2-2：大项目明细数百行全量渲染卡顿——小数据保持单页，>50 行启用分页 */
                  pagination={defects.length > 50 ? {
                    pageSize: 50,
                    showSizeChanger: false,
                    showTotal: (t) => `共 ${t} 项`,
                  } : false}
                  scroll={{ x: 960 }}
                  expandable={{
                    onExpand: (expanded, record) => {
                      if (expanded) loadChains(record.defectId ?? undefined);
                    },
                    expandedRowRender: (record) => {
                      const chains = canvasChains[record.defectId ?? 0];
                      if (chains === undefined) return <Spin size="small" />;
                      const hasChains = chains.length > 0;
                      const hasEvidence = (record.paths?.length ?? 0) > 0
                        || !!record.recommendation || !!record.entryType
                        || !!record.cwe || record.confidence != null
                        || (record.poc?.requests?.length ?? 0) > 0;
                      if (!hasChains && !hasEvidence) {
                        return <Text type="secondary" style={{ fontSize: 12 }}>该漏洞暂无链级数据与路径证据</Text>;
                      }
                      return (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                          {hasChains && (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                              {chains.slice(0, 3).map((c) => (
                                <TaintChainCanvas key={c.chainId} chain={toTaintChainModel(c)} />
                              ))}
                              {chains.length > 3 && (
                                <Text type="secondary" style={{ fontSize: 11 }}>另有 {chains.length - 3} 条链，详见审计抽屉</Text>
                              )}
                            </div>
                          )}
                          {hasEvidence && <EvidencePanel record={record} />}
                        </div>
                      );
                    },
                  }}
                />
                <Text type="secondary" style={{ display: 'block', fontSize: 11, marginTop: 4 }}>
                  「位置」列的行号是扫描记录的原始源码行号。仅上传 class / jar 制品的项目，审计页代码面板展示的是反编译文本，行号不逐行对应，请以审计页代码面板的高亮位置为准。
                </Text>
              </>
            ) : newerBatch ? (
              /* 有更新批次未计入时，「暂无已审计的漏洞」是误导——顶部已说明原因 */
              null
            ) : (
              <Alert type="info" showIcon message="暂无已审计的漏洞" style={{ marginBottom: 12 }} />
            )}

            {/* 二.五、入口巡检段（PR-H4）：漏斗 + 同形态聚类 + 逐入口结果（复杂漏洞载体） */}
            {projectId ? <PatrolReportSection projectId={projectId} /> : null}

            {/* 三、系统性发现（两段式：事实段先行渲染，复盘段推理到达后插入） */}
            {debriefLoading && !report.debrief && (
              <div style={{ textAlign: 'center', padding: '28px 0' }}>
                <Spin />
                <div style={{ marginTop: 10, color: '#8c8c8c', fontSize: 12 }}>
                  复盘推理中（首次约 20-40 秒，审计数据不变时下次直接复用）…
                </div>
              </div>
            )}
            {!debriefLoading && !report.debrief && !report.debriefError && defects.length > 0 && (
              <div style={{ padding: '20px 0', color: '#8c8c8c', fontSize: 12, textAlign: 'center' }}>
                复盘段未加载——可点右下角「重新推理复盘」生成
              </div>
            )}
            {report.debrief && (
              <>
                <Text strong style={{ display: 'block', margin: '16px 0 8px' }}>
                  系统性发现
                  {debriefCached && (
                    <Text type="secondary" style={{ marginLeft: 8, fontSize: 11, fontWeight: 'normal' }}>
                      （审计数据未变化，沿用上次复盘结论）
                    </Text>
                  )}
                </Text>
                <Text type="secondary" italic style={{ fontSize: 11, display: 'block', marginBottom: 8 }}>
                  以下由复盘模型生成，供参考；「疑似误报」仅为模型意见，最终以明细行结论为准
                </Text>
                {report.debrief.summary && (
                  <Paragraph style={{ fontSize: 12 }}>{report.debrief.summary}</Paragraph>
                )}
                {patterns.map((p, i) => (
                  <div key={i} style={{ border: '1px solid #f0f0f0', borderRadius: 8, padding: '8px 12px', marginBottom: 8 }}>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                      <Text strong style={{ fontSize: 12 }}>{p.title}</Text>
                      {p.severity && <Tag color={severityColor(p.severity)} style={{ margin: 0 }}>{severityZh(p.severity)}</Tag>}
                    </div>
                    {p.analysis && <Text style={{ fontSize: 12, color: '#595959', display: 'block' }}>{p.analysis}</Text>}
                    {(p.affectedDefectIds?.length ?? 0) > 0 && (
                      <div style={{ marginTop: 4, display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                        {p.affectedDefectIds!.map((id) => <Tag key={id} style={{ margin: 0, fontSize: 11 }}>#{id}</Tag>)}
                      </div>
                    )}
                  </div>
                ))}
                {suspects.length > 0 && (
                  <div>
                    <Text strong style={{ fontSize: 12, display: 'block', marginBottom: 4 }}>
                      ⚠ 复盘疑似误报候选（{suspects.length}，最终以明细行结论为准）
                    </Text>
                    {suspects.map((s, i) => (
                      <div key={i} style={{ fontSize: 12, color: '#595959' }}>
                        <Text code>#{s.defectId}</Text>
                        {s.defectId != null && conclusionById.has(s.defectId) && (
                          <Text type="secondary" style={{ fontSize: 11 }}>（当前判定：{conclusionById.get(s.defectId)}）</Text>
                        )}
                        {' '}{s.reason}
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}
            {report.debriefError && (
              <HoverExpandAlert type="warning" message="复盘段生成失败" description={report.debriefError} style={{ marginTop: 12 }} />
            )}

            {/* 四、覆盖与质量 */}
            {(Object.keys(events).length > 0 || edge || skipped.length > 0) && (
              <>
                <Text strong style={{ display: 'block', margin: '16px 0 8px' }}>覆盖与质量</Text>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
                  {contractTotal > 0 && (
                    <Tag>链契约 通过 {events['CHAIN_CONTRACT_PASSED'] ?? 0} · 修复 {events['CHAIN_CONTRACT_REPAIRED'] ?? 0} · 违规 {events['CHAIN_CONTRACT_VIOLATION'] ?? 0}</Tag>
                  )}
                  {edge && <Tag>边守门 入图 {edge.injected ?? 0} · 已证 {edge.corroborated ?? 0} · 拒绝 {edge.rejected ?? 0}</Tag>}
                  <Tag>跳过 {events['DEFECT_AUDIT_SKIPPED'] ?? 0} · 失败 {events['DEFECT_AUDIT_FAILED'] ?? 0}</Tag>
                </div>
                {skipped.length > 0 && (
                  <div style={{ fontSize: 12, color: '#8c8c8c' }}>
                    {skipped.map((s, i) => (
                      <div key={i}>
                        · {aiAuditEventLabel(s.type)}
                        {s.defectId != null && <Text code> #{s.defectId}</Text>}
                        {' '}@ {String(s.at ?? '').replace('T', ' ').slice(0, 19)} {s.error}
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </Modal>
    </>
  );
};

export default BatchReportModal;
