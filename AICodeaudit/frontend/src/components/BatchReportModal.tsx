/**
 * 批次审计报告弹窗——按钮 + 居中 Modal 一体。
 * 两段式加载：① /report?withDebrief=false 事实段（报告头/风险明细/覆盖质量，模板秒出）
 * 先行渲染；② /report/debrief 复盘段独立请求（已审集合指纹缓存：命中秒出，
 * 未命中 LLM 推理后补；批次审计收尾后台预热）。下载 Markdown 为两段拼接。
 */
import React, { useState } from 'react';
import { Alert, Button, Modal, Spin, Table, Tag, Tooltip, Typography } from 'antd';
import HoverExpandAlert from './HoverExpandAlert';
import { FileTextOutlined, DownloadOutlined } from '@ant-design/icons';
import { get } from '../utils/api';
import TaintChainCanvas from './TaintChainCanvas';
import { toTaintChainModel } from '../utils/taintChain';
import type { ChainDispositionView } from '../utils/chainDispositions';

const { Text, Paragraph } = Typography;

interface DefectRow {
  defectId?: number;
  type?: string | null;
  severity?: string | null;
  location?: string | null;
  conclusion?: string | null;
  decision?: string | null;
  path?: string | null;
  chainSummary?: { total?: number; CONFIRMED?: number; REFUTED?: number; INCONCLUSIVE?: number } | null;
}

interface ReportModel {
  success?: boolean;
  message?: string;
  header?: {
    verdictLine?: string;
    confirmed?: number;
    falsePositive?: number;
    needsReview?: number;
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
    skippedRecent?: Array<{ type?: string; error?: string | null; at?: string }> | null;
  } | null;
  markdown?: string | null;
}

const SEVERITY_COLOR: Record<string, string> = { 高: 'red', 中: 'orange', 低: 'blue' };

function downloadMarkdown(markdown: string, projectId: string) {
  const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `batch-audit-report-p${projectId}-${new Date().toISOString().slice(0, 10)}.md`;
  a.click();
  URL.revokeObjectURL(url);
}

export { downloadMarkdown };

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
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<ReportModel | null>(null);
  const [error, setError] = useState<string | null>(null);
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
    get<ReportModel>(`/api/ai-audit/projects/${projectId}/report?withDebrief=false`)
      .then((data) => {
        if (data?.success === false) {
          setError(data.message ?? '报告组装失败');
        } else {
          setReport(data);
          fetchDebrief(false);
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
  // 下载内容：事实段 + 复盘片段（复盘后补到达后自动包含）
  const fullMarkdown = report?.markdown && debriefSnippet
    ? `${report.markdown}\n${debriefSnippet}`
    : report?.markdown;

  const columns = [
    { title: '#', dataIndex: 'defectId', width: 70, render: (v?: number) => v ?? '—' },
    { title: '类型', dataIndex: 'type', width: 120, ellipsis: true },
    {
      title: '严重度',
      dataIndex: 'severity',
      width: 80,
      render: (v?: string | null) =>
        v ? <Tag color={SEVERITY_COLOR[v] ?? 'default'} style={{ margin: 0 }}>{v}</Tag> : '—',
    },
    {
      title: '位置',
      dataIndex: 'location',
      ellipsis: true,
      render: (v?: string | null) => <Text code style={{ fontSize: 11 }}>{v ?? '—'}</Text>,
    },
    { title: '结论', dataIndex: 'conclusion', width: 120, ellipsis: true },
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
      width: 150,
      render: (s?: DefectRow['chainSummary']) =>
        s ? (
          <Text style={{ fontSize: 11 }}>
            确认 {s.CONFIRMED ?? 0} / 否决 {s.REFUTED ?? 0} / 存疑 {s.INCONCLUSIVE ?? 0}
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
                {report.header.batch.model}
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
                {report.header.batch?.completedAt && (
                  <Text type="secondary" style={{ display: 'block', fontSize: 12, marginTop: 4 }}>
                    批次完成于 {String(report.header.batch.completedAt).replace('T', ' ').slice(0, 19)}
                  </Text>
                )}
              </Paragraph>
            )}

            {/* 二、风险明细 */}
            {defects.length > 0 ? (
              <>
                <Text strong style={{ display: 'block', margin: '8px 0 8px' }}>风险明细（{defects.length}）</Text>
                <Table
                  size="small"
                  rowKey="defectId"
                  dataSource={defects}
                  columns={columns}
                  pagination={false}
                  scroll={{ x: 940 }}
                  expandable={{
                    onExpand: (expanded, record) => {
                      if (expanded) loadChains(record.defectId ?? undefined);
                    },
                    expandedRowRender: (record) => {
                      const chains = canvasChains[record.defectId ?? 0];
                      if (chains === undefined) return <Spin size="small" />;
                      if (!chains.length) return <Text type="secondary" style={{ fontSize: 12 }}>该缺陷暂无链级数据</Text>;
                      return (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                          {chains.slice(0, 3).map((c) => (
                            <TaintChainCanvas key={c.chainId} chain={toTaintChainModel(c)} />
                          ))}
                          {chains.length > 3 && (
                            <Text type="secondary" style={{ fontSize: 11 }}>另有 {chains.length - 3} 条链，详见审计抽屉</Text>
                          )}
                        </div>
                      );
                    },
                  }}
                />
              </>
            ) : (
              <Alert type="info" showIcon message="暂无已审缺陷" style={{ marginBottom: 12 }} />
            )}

            {/* 三、系统性发现（两段式：事实段先行渲染，复盘段推理到达后插入） */}
            {debriefLoading && !report.debrief && (
              <div style={{ textAlign: 'center', padding: '28px 0' }}>
                <Spin />
                <div style={{ marginTop: 10, color: '#8c8c8c', fontSize: 12 }}>
                  复盘推理中（首次约 20-40 秒，审计数据不变时下次缓存秒出）…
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
                    <Tag color="green" style={{ margin: '0 0 0 8px', fontSize: 11 }}>缓存命中</Tag>
                  )}
                </Text>
                <Text type="secondary" italic style={{ fontSize: 11, display: 'block', marginBottom: 8 }}>
                  以下由复盘模型生成，供参考
                </Text>
                {report.debrief.summary && (
                  <Paragraph style={{ fontSize: 12 }}>{report.debrief.summary}</Paragraph>
                )}
                {patterns.map((p, i) => (
                  <div key={i} style={{ border: '1px solid #f0f0f0', borderRadius: 8, padding: '8px 12px', marginBottom: 8 }}>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                      <Text strong style={{ fontSize: 12 }}>{p.title}</Text>
                      {p.severity && <Tag style={{ margin: 0 }}>{p.severity}</Tag>}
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
                      ⚠ 疑似误报（{suspects.length}）
                    </Text>
                    {suspects.map((s, i) => (
                      <div key={i} style={{ fontSize: 12, color: '#595959' }}>
                        <Text code>#{s.defectId}</Text> {s.reason}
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
                  <Tag>链契约 通过 {events['CHAIN_CONTRACT_PASSED'] ?? 0} · 修复 {events['CHAIN_CONTRACT_REPAIRED'] ?? 0} · 违规 {events['CHAIN_CONTRACT_VIOLATION'] ?? 0}</Tag>
                  {edge && <Tag>边守门 入图 {edge.injected ?? 0} · 已证 {edge.corroborated ?? 0} · 拒绝 {edge.rejected ?? 0}</Tag>}
                  <Tag>跳过 {events['DEFECT_AUDIT_SKIPPED'] ?? 0} · 失败 {events['DEFECT_AUDIT_FAILED'] ?? 0}</Tag>
                </div>
                {skipped.length > 0 && (
                  <div style={{ fontSize: 12, color: '#8c8c8c' }}>
                    {skipped.map((s, i) => (
                      <div key={i}>· {s.type} @ {String(s.at ?? '').replace('T', ' ').slice(0, 19)} {s.error}</div>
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
