import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Alert, Button, Empty, Input, Modal, Select, Space, Spin, Table, Tag, Tooltip, Typography, message } from 'antd';
import {
  BugOutlined, EyeOutlined, FunnelPlotOutlined, MinusOutlined, RadarChartOutlined, ReloadOutlined,
  SafetyCertificateOutlined, WarningOutlined,
} from '@ant-design/icons';
import {
  adoptPatrolResult, getEntryInventory, getLatestPatrolResults, getPatrolJobResults, getPatrolJobs,
  rejectPatrolResult, resumePatrolJob,
} from './api';
import {
  PATROL_DISPOSITION_PERMISSION, REJECT_REASON_MAX, describePatrolDispositionError,
  dispositionFromServerStatus, validateRejectReason, type PatrolDisposition,
} from './patrolDisposition';
import { patrolJobStatusLabel } from './patrolJobStatus';
import { entryPathHints } from './patrolLiveProgress';
import ControlArgumentCard, { entryLabel } from './ControlArgumentCard';
import AuditPlanV2Panel from './AuditPlanV2Panel';
import PatrolCoverageNotice from './PatrolCoverageNotice';
import {
  CATEGORY_ZH, CIRCUIT_BREAK_STATE, TOKEN_BUDGET_CIRCUIT_BREAK, parsePatrolSummary,
  type EntryInventoryRow, type PatrolJobBrief, type PatrolResultRow,
  type PatrolVerdict,
} from './types';
import { hasPermission } from '../../utils/authz';

/**
 * 入口巡检覆盖视图（呈现设计 §4.3/§7.3）——master-detail：
 * 批次选择 + 覆盖漏斗（分段过滤）+ 同形态聚类横幅 + 入口表 + 控制论证卡。
 * 挂漏洞审计页「入口巡检」tab；数据 = entry_inventory × entry_patrol_results。
 * 论证卡接入「采信 / 驳回」：采信走二次确认，驳回走理由必填弹窗；处置徽标以服务端回显
 * 的 dispositionStatus 为准（成功后先同步本行），离开页面再进来徽标不丢。
 */

const VERDICT_TAG: Record<PatrolVerdict, { color: string; label: string; icon: React.ReactNode }> = {
  confirmed: { color: 'red', label: 'Agent 确认', icon: <BugOutlined /> },
  rejected: { color: 'green', label: '控制完备', icon: <SafetyCertificateOutlined /> },
  review: { color: 'orange', label: '需人工复核', icon: <EyeOutlined /> },
  skipped: { color: 'default', label: '跳过', icon: <MinusOutlined /> },
  failed: { color: 'default', label: '失败', icon: <WarningOutlined /> },
};

/** 入口表里的处置徽标 */
const DISPOSITION_TAG: Record<PatrolDisposition, { color: string; label: string }> = {
  adopted: { color: 'green', label: '已采信' },
  rejected: { color: 'default', label: '已驳回' },
};

/** 发布模式 → 用户可读名称（批次状态词表在 patrolJobStatus 共享模块） */
const PUBLICATION_MODE_LABEL: Record<string, string> = {
  LEGACY: '历史口径',
  SHADOW_V2: '影子评估',
  ENFORCE_V2: '正式发布',
};

/** 深链 verdict 白名单（initialVerdict 非法取值静默回落 all） */
const PATROL_VERDICTS: ReadonlyArray<PatrolVerdict> = ['confirmed', 'rejected', 'review', 'skipped', 'failed'];

type Props = {
  projectId: number | string;
  /** 深链预选入口（扫描漏洞页 LLM 行跳入） */
  initialLogicalId?: string | null;
  /** 深链预置结论过滤（AI 审计页「需人工复核 → 去处理」跳入；取值须为 PatrolVerdict，非法忽略） */
  initialVerdict?: string | null;
};

const EntryPatrolCoveragePanel: React.FC<Props> = ({ projectId, initialLogicalId, initialVerdict }) => {
  const [jobs, setJobs] = useState<PatrolJobBrief[]>([]);
  const [selectedJobId, setSelectedJobId] = useState<number | null>(null);
  const [rows, setRows] = useState<PatrolResultRow[] | null>(null);
  const [inventory, setInventory] = useState<EntryInventoryRow[]>([]);
  const [patternGroups, setPatternGroups] = useState<{}[] | null>(null);
  /** 结果接口请求失败（区别于「无结果行」）：网络 / 服务异常 → 错误提示 + 重试 */
  const [resultsError, setResultsError] = useState(false);
  /** 重试计数：变化即重挂结果加载 effect */
  const [resultsRetryKey, setResultsRetryKey] = useState(0);
  const [filter, setFilter] = useState<'all' | PatrolVerdict>(() => (
    PATROL_VERDICTS.includes(initialVerdict as PatrolVerdict) ? (initialVerdict as PatrolVerdict) : 'all'
  ));
  const [selectedLogicalId, setSelectedLogicalId] = useState<string | null>(initialLogicalId ?? null);
  /** 表格里点选的行（按行 id）：逻辑键相同的两个入口——如 admin 与 api 模块里的同名类——要能分开选 */
  const [selectedRowId, setSelectedRowId] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  /** 续跑后刷新批次列表（TODO-228 / W4-2） */
  const [reloadKey, setReloadKey] = useState(0);
  const [resuming, setResuming] = useState(false);

  // ── 采信 / 驳回（处置）──────────────────────────────────────────────
  /** 处置权限：没有权限时按钮禁用并提示 */
  const canDispose = hasPermission(PATROL_DISPOSITION_PERMISSION);
  const [adopting, setAdopting] = useState(false);
  const [rejectTarget, setRejectTarget] = useState<PatrolResultRow | null>(null);
  const [rejectReason, setRejectReason] = useState('');
  const [rejectError, setRejectError] = useState('');
  const [rejecting, setRejecting] = useState(false);

  // 批次列表 → 默认选最新
  useEffect(() => {
    let alive = true;
    setLoading(true);
    setLoadError('');
    void (async () => {
      try {
        const [jobList, inv] = await Promise.all([
          getPatrolJobs(projectId, 5),
          getEntryInventory(projectId).catch(() => [] as EntryInventoryRow[]),
        ]);
        if (!alive) return;
        setJobs(jobList);
        setInventory(inv);
        if (jobList.length > 0) {
          setSelectedJobId(jobList[0].jobId);
        } else {
          setSelectedJobId(null);
          setRows([]);
          setPatternGroups([]);
        }
      } catch (e) {
        if (alive) setLoadError(e instanceof Error ? e.message : '加载巡检批次失败');
      } finally {
        if (alive) setLoading(false);
      }
    })();
    return () => { alive = false; };
  }, [projectId, reloadKey]);

  // 选中批次 → 结果全集（含聚类）。请求失败是明确错误（错误提示 + 重试），
  // 与「批次无逐入口结果行」的空态分开呈现，不再都降级成空结果
  useEffect(() => {
    if (selectedJobId == null) return;
    const selected = jobs.find((job) => job.jobId === selectedJobId);
    if (selected?.contractVersion === 2 && selected.publicationMode !== 'SHADOW_V2') {
      setRows([]);
      setPatternGroups([]);
      setResultsError(false);
      return;
    }
    let alive = true;
    void (async () => {
      try {
        const data = selectedJobId != null
          ? await getPatrolJobResults(selectedJobId)
          : await getLatestPatrolResults(projectId);
        if (!alive) return;
        setRows(data.results ?? []);
        setPatternGroups((data.patternGroups ?? []) as {}[]);
        setResultsError(false);
      } catch {
        if (alive) {
          // 请求失败：清掉旧批次的残留行，交给错误态呈现（不伪装成「无结果行」）
          setRows([]);
          setPatternGroups([]);
          setResultsError(true);
        }
      }
    })();
    return () => { alive = false; };
  }, [selectedJobId, projectId, jobs, resultsRetryKey]);

  const counts = useMemo(() => {
    const base: Record<string, number> = { confirmed: 0, rejected: 0, review: 0, skipped: 0, failed: 0 };
    (rows ?? []).forEach((r) => {
      if (base[r.verdict] != null) base[r.verdict] += 1;
    });
    return base;
  }, [rows]);

  const filtered = useMemo(() => {
    const list = rows ?? [];
    return filter === 'all' ? list : list.filter((r) => r.verdict === filter);
  }, [rows, filter]);

  /** 选中批次摘要（熔断 Tag 侧注数据源；旧批次 resultSummary 非 JSON 时降级为 null） */
  const selectedJob = useMemo(
    () => jobs.find((j) => j.jobId === selectedJobId) ?? null,
    [jobs, selectedJobId],
  );
  const selectedSummary = useMemo(
    () => parsePatrolSummary(selectedJob?.resultSummary),
    [selectedJob],
  );
  const circuitBroken = selectedSummary?.state === CIRCUIT_BREAK_STATE;
  /** TODO-228 / W4-2：供应商配额耗尽而暂停的批次（可续跑） */
  const quotaPaused = selectedJob?.status === 'paused';
  const handleResume = async () => {
    if (selectedJobId == null) return;
    setResuming(true);
    try {
      const resumed = await resumePatrolJob(selectedJobId);
      message.success(`已续跑为新批次 #${resumed.jobId}（原批次已有终态结论的入口不重审）`);
      setReloadKey((key) => key + 1);
    } catch (e) {
      message.error(`续跑失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setResuming(false);
    }
  };
  const budgetLimit = selectedJob?.tokenBudget ?? selectedSummary?.budgetLimit ?? null;

  /**
   * 本条结果行的处置徽标：以服务端回显为准（dispositionStatus 由后端按关联台账/快照行的
   * 当前状态补充）。采信 / 驳回成功后同步更新本行，重新拉取结果后同样来自服务端——
   * 离开页面再回来徽标不再丢失（此前记在本地 state，刷新即失效）。
   */
  const dispositionOf = (r: PatrolResultRow): PatrolDisposition | null =>
    dispositionFromServerStatus(r.dispositionStatus);

  /** 采信 / 驳回成功后把台账侧状态同步到本行（服务端已落库，下次拉取以服务端为准） */
  const markRowDisposition = (resultId: number, status: 'confirmed' | 'false_positive') => {
    setRows((prev) => (prev ?? []).map((row) => (row.id === resultId ? { ...row, dispositionStatus: status } : row)));
  };

  /** 采信：二次确认后调用 adopt；成功后本行记为已采信（台账状态 confirmed） */
  const handleAdopt = (row: PatrolResultRow) => {
    if (!canDispose) {
      message.warning('没有处置权限');
      return;
    }
    Modal.confirm({
      title: '采信 Agent 论证',
      content: '采信 Agent 论证：把这条入口巡检发现确认为漏洞（处理状态改为已确认），并记入处置流水。',
      okText: '确认采信',
      cancelText: '取消',
      onOk: async () => {
        setAdopting(true);
        try {
          await adoptPatrolResult(row.id);
          markRowDisposition(row.id, 'confirmed');
          message.success('已采信：这条入口巡检发现已确认为漏洞');
        } catch (e) {
          message.error(describePatrolDispositionError(e));
        } finally {
          setAdopting(false);
        }
      },
    });
  };

  /** 驳回：理由必填（≤500 字），通过后调用 reject；成功后本行记为已驳回（台账状态误报） */
  const openReject = (row: PatrolResultRow) => {
    if (!canDispose) {
      message.warning('没有处置权限');
      return;
    }
    setRejectReason('');
    setRejectError('');
    setRejectTarget(row);
  };
  const handleReject = async () => {
    if (!rejectTarget) return;
    const check = validateRejectReason(rejectReason);
    if (!check.valid) {
      setRejectError(check.error);
      return;
    }
    setRejecting(true);
    try {
      await rejectPatrolResult(rejectTarget.id, rejectReason.trim());
      markRowDisposition(rejectTarget.id, 'false_positive');
      message.success('已驳回：这条入口巡检发现已按误报处理');
      setRejectTarget(null);
    } catch (e) {
      message.error(describePatrolDispositionError(e));
    } finally {
      setRejecting(false);
    }
  };

  /** 入口覆盖（设计 §3.2）：已判定 X/总 Y · 跳过 Z · 熔断 W（W = 熔断跳过行，Z 的子集） */
  const coverage = useMemo(() => {
    const list = rows ?? [];
    const judged = list.filter((r) => r.verdict === 'confirmed' || r.verdict === 'review' || r.verdict === 'rejected').length;
    const skippedRows = list.filter((r) => r.verdict === 'skipped');
    const circuitSkipped = skippedRows.filter(
      (r) => (r.detail ?? '').startsWith(TOKEN_BUDGET_CIRCUIT_BREAK),
    ).length;
    return {
      judged,
      total: selectedJob?.totalCount ?? list.length,
      skipped: skippedRows.length,
      circuit: circuitSkipped,
    };
  }, [rows, selectedJob]);

  const selectedRow = useMemo(() => {
    const list = rows ?? [];
    if (selectedRowId != null) {
      const hit = list.find((r) => r.id === selectedRowId);
      if (hit) return hit;
    }
    if (selectedLogicalId != null) {
      const hit = list.find((r) => r.logicalId === selectedLogicalId);
      if (hit) return hit;
    }
    // 默认选首条非「控制完备」行（确认优先，其次需人工复核）
    return list.find((r) => r.verdict === 'confirmed')
      ?? list.find((r) => r.verdict === 'review')
      ?? list[0]
      ?? null;
  }, [rows, selectedLogicalId, selectedRowId]);

  /** 「入口」列的短路径：同名入口（类#方法相同）加长到能区分模块为止 */
  const pathHints = useMemo(() => entryPathHints(rows ?? []), [rows]);

  const funnelSegments = useCallback(() => {
    const segs: Array<{ key: PatrolVerdict; label: string; n: number; color: string }> = [
      { key: 'confirmed', label: '确认', n: counts.confirmed, color: '#cf1322' },
      { key: 'review', label: '需人工复核', n: counts.review, color: '#d46b08' },
      { key: 'rejected', label: '控制完备', n: counts.rejected, color: '#389e0d' },
    ];
    return segs;
  }, [counts]);

  if (loading) {
    return <div style={{ padding: 40, textAlign: 'center' }}><Spin tip="加载巡检覆盖…" /></div>;
  }

  if (loadError) {
    return <Alert type="error" showIcon message={`加载巡检覆盖失败：${loadError}`} style={{ margin: 16 }} />;
  }

  if (jobs.length === 0) {
    return (
      <Empty
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        description={(
          <span>
            该项目还没有入口巡检批次<br />
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              在 AI 审计页「批量审计」勾选「同时发起入口巡检」，或开启项目配置的扫描后自动巡检
            </Typography.Text>
          </span>
        )}
        style={{ marginTop: 48 }}
      />
    );
  }

  const totalAudited = (rows ?? []).length;
  const groups = (patternGroups ?? []) as Array<{
    patternKey: string; category: string; entryCount: number;
    entries: Array<{ logicalId: string; methodName?: string | null; verdict: string }>;
  }>;

  const rejectModal = (
    <Modal
      title="驳回这条入口巡检发现"
      open={rejectTarget != null}
      onCancel={() => { if (!rejecting) setRejectTarget(null); }}
      onOk={() => void handleReject()}
      okText="确认驳回"
      okButtonProps={{ danger: true, loading: rejecting }}
      cancelText="取消"
      destroyOnHidden
      width={560}
    >
      <Typography.Paragraph type="secondary" style={{ fontSize: 12 }}>
        驳回后，这条入口巡检发现将按误报处理（处理状态改为误报），并记入处置流水。
        {rejectTarget ? ` 入口：${entryLabel(rejectTarget)}` : ''}
      </Typography.Paragraph>
      <Input.TextArea
        rows={4}
        maxLength={REJECT_REASON_MAX}
        showCount
        autoFocus
        value={rejectReason}
        status={rejectError ? 'error' : undefined}
        onChange={(e) => { setRejectReason(e.target.value); if (rejectError) setRejectError(''); }}
        placeholder="请填写驳回理由（必填）：为什么认为这里不构成漏洞"
      />
      {rejectError && (
        <Typography.Text type="danger" style={{ fontSize: 12, display: 'block', marginTop: 4 }}>{rejectError}</Typography.Text>
      )}
    </Modal>
  );

  if (selectedJob?.contractVersion === 2 && selectedJob.publicationMode !== 'SHADOW_V2') {
    return (
      <Space orientation="vertical" style={{ width: '100%', padding: '12px 4px' }}>
        <Select
          aria-label="巡检批次"
          value={selectedJobId ?? undefined}
          style={{ minWidth: 280 }}
          onChange={(value) => setSelectedJobId(Number(value))}
          options={jobs.map((job) => ({
            value: job.jobId,
            label: `#${job.jobId} · ${PUBLICATION_MODE_LABEL[job.publicationMode ?? ''] ?? job.publicationMode ?? '历史口径'}`
              + (job.status ? ` · ${patrolJobStatusLabel(job.status)}` : ''),
          }))}
        />
        {selectedJob.contractState !== 'READY' || selectedJob.planId == null
          ? <Alert type="warning" showIcon title="运行契约未完成或损坏；不能回退为无问题结果" />
          : <AuditPlanV2Panel key={selectedJob.planId} planId={selectedJob.planId} />}
        {rejectModal}
      </Space>
    );
  }

  return (
    <div style={{ padding: '12px 4px', display: 'flex', flexDirection: 'column', gap: 12 }}>
      {selectedJob?.publicationMode === 'SHADOW_V2' && selectedJob.planId != null && (
        <>
          <Alert type="info" title="影子评估：不发布、不替代下方 v1 权威结果，额外预算单独记账" />
          <AuditPlanV2Panel key={selectedJob.planId} planId={selectedJob.planId} />
        </>
      )}
      {/* 批次选择 */}
      <Space>
        <RadarChartOutlined />
        <Typography.Text strong>巡检批次</Typography.Text>
        <Select
          size="small"
          value={selectedJobId ?? undefined}
          style={{ minWidth: 220 }}
          onChange={(v) => { setSelectedJobId(Number(v)); setFilter('all'); }}
          options={jobs.map((j) => ({
            value: j.jobId,
            label: `#${j.jobId} · ${j.status ? patrolJobStatusLabel(j.status) : ''} · 确认 ${j.confirmedCount ?? 0} / 需人工复核 ${j.reviewCount ?? 0} / 共 ${j.totalCount ?? 0}`
              // 后端给的是 ISO 时间（2026-10-30T08:28:…）：取「月-日 时:分」，不要把中间的 T 原样露出来
              + (j.createdAt ? ` · ${String(j.createdAt).slice(5, 16).replace('T', ' ')}` : ''),
          }))}
        />
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          入口清单 {inventory.length} · 已巡检 {totalAudited}
        </Typography.Text>
        {quotaPaused && (
          <Space size={6} wrap>
            <Tag icon={<WarningOutlined />} color="warning" style={{ marginInlineEnd: 0 }}>
              {`配额暂停：${selectedSummary?.pauseReason ?? '供应商配额耗尽'}${selectedSummary?.deferred ? ` · 缓审 ${selectedSummary.deferred}` : ''}`}
            </Tag>
            <Button size="small" type="primary" loading={resuming} onClick={() => void handleResume()}>
              续跑批次
            </Button>
          </Space>
        )}
        {circuitBroken && (
          <Tooltip title={`累计 token 达预算上限，任务熔断收尾；剩余入口标记跳过（${TOKEN_BUDGET_CIRCUIT_BREAK}）`}>
            <span>
              <Tag icon={<WarningOutlined />} color="volcano" style={{ marginInlineEnd: 0 }}>
                熔断收尾
              </Tag>
              <Typography.Text type="secondary" style={{ fontSize: 12, marginLeft: 6 }}>
                预算 {((selectedJob?.tokenUsed ?? selectedSummary?.budgetUsed) ?? 0).toLocaleString()}
                {budgetLimit != null ? `/${budgetLimit.toLocaleString()}` : '（旧批次未快照阈值）'}
              </Typography.Text>
            </span>
          </Tooltip>
        )}
      </Space>

      {/* 入口覆盖（设计 §3.2）：已判定 X/总 Y · 跳过 Z · 熔断 W（token 部分仅新批次有快照） */}
      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
        入口覆盖：已判定 {coverage.judged}/总 {coverage.total}
        {' · '}跳过 {coverage.skipped}
        {coverage.circuit > 0 ? ` · 熔断 ${coverage.circuit}` : ''}
        {selectedJob?.tokenBudget != null
          ? ` · token ${(selectedJob.tokenUsed ?? 0).toLocaleString()}/${selectedJob.tokenBudget.toLocaleString()}`
          : (selectedJob?.tokenBudget === null && !circuitBroken && (selectedJob?.tokenUsed ?? 0) > 0
            ? ` · token ${(selectedJob?.tokenUsed ?? 0).toLocaleString()}/不限量`
            : '')}
        {/* TODO-227 / W1：未纳入（门槛 / 上限 / 预算…）有数量、有原因、有清单——旧批次摘要无此字段时不显示 */}
        <PatrolCoverageNotice coverage={selectedSummary?.coverage} />
      </Typography.Text>

      {/* 覆盖漏斗 */}
      <div>
        <Typography.Title level={5} style={{ marginBottom: 6 }}>
          <FunnelPlotOutlined style={{ marginRight: 6 }} />覆盖漏斗
        </Typography.Title>
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
          <Tag.CheckableTag
            checked={filter === 'all'}
            onChange={() => setFilter('all')}
          >
            全部 {totalAudited}
          </Tag.CheckableTag>
          {funnelSegments().map((s) => (
            <Tag.CheckableTag
              key={s.key}
              checked={filter === s.key}
              onChange={() => setFilter(filter === s.key ? 'all' : s.key)}
            >
              {s.label} {s.n}
            </Tag.CheckableTag>
          ))}
          <Tag.CheckableTag
            checked={filter === 'skipped'}
            onChange={() => setFilter(filter === 'skipped' ? 'all' : 'skipped')}
          >
            跳过 {counts.skipped}
          </Tag.CheckableTag>
          <Tag.CheckableTag
            checked={filter === 'failed'}
            onChange={() => setFilter(filter === 'failed' ? 'all' : 'failed')}
          >
            失败 {counts.failed}
          </Tag.CheckableTag>
        </div>
        {resultsError ? (
          <Alert
            type="error"
            showIcon
            style={{ marginTop: 8 }}
            message="逐入口结论加载失败"
            description="结果接口请求失败（网络或服务异常）。这与「批次无结果行」不同，重试后仍失败请查看运维监控。"
            action={(
              <Button
                size="small"
                icon={<ReloadOutlined />}
                onClick={() => setResultsRetryKey((key) => key + 1)}
              >
                重试
              </Button>
            )}
          />
        ) : totalAudited === 0 && (
          <Alert
            type="info"
            showIcon
            style={{ marginTop: 8 }}
            message="该批次没有逐入口结果行（旧版本批次）——重新发起巡检后可查看覆盖视图"
          />
        )}
      </div>

      {/* 同形态跨入口聚类横幅（§9.3）——每个聚类独立一行，可点击入口直达 */}
      {groups.length > 0 && (
        <Alert
          type="warning"
          showIcon
          message={(
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              {groups.map((g) => (
                <div key={g.patternKey} style={{ fontSize: 12 }}>
                  同形态 <b>{CATEGORY_ZH[g.category] ?? g.category}</b> ×{g.entryCount} 入口
                  （{g.entries.slice(0, 3).map((e, i) => (
                    <a
                      key={`${e.logicalId}-${i}`}
                      onClick={() => setSelectedLogicalId(e.logicalId)}
                      style={{ marginInline: 2 }}
                    >
                      {e.methodName || e.logicalId}
                    </a>
                  ))}
                  {g.entries.length > 3 ? ' 等' : ''}）——一处修复多处生效
                </div>
              ))}
            </div>
          )}
        />
      )}

      {/* master-detail */}
      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(360px, 44%) minmax(0, 1fr)', gap: 12, alignItems: 'start' }}>
        <Table<PatrolResultRow>
          size="small"
          rowKey="id"
          dataSource={filtered}
          tableLayout="fixed"
          scroll={{ x: 500 }}
          pagination={{ pageSize: 20, size: 'small', showSizeChanger: false, hideOnSinglePage: true }}
          onRow={(r) => ({
            onClick: () => setSelectedRowId(r.id),
            style: {
              cursor: 'pointer',
              background: selectedRow?.id === r.id ? 'rgba(22,119,255,0.08)' : undefined,
              boxShadow: selectedRow?.id === r.id ? 'inset 3px 0 0 #1677ff' : undefined,
            },
          })}
          columns={[
            {
              title: '入口',
              dataIndex: 'methodName',
              render: (_, r) => {
                const pathShort = pathHints.get(r.id) ?? '';
                const secondary = [pathShort, r.route].filter(Boolean).join(' · ');
                return (
                  <Tooltip
                    placement="topLeft"
                    title={(
                      <div style={{ fontSize: 12 }}>
                        <div style={{ fontFamily: 'monospace' }}>{entryLabel(r)}</div>
                        {r.filePath && <div style={{ fontFamily: 'monospace' }}>{r.filePath}{r.line != null ? `:${r.line}` : ''}</div>}
                        {r.route && <div>{[r.httpMethod, r.route].filter(Boolean).join(' ')}</div>}
                      </div>
                    )}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div
                        style={{
                          fontFamily: 'monospace',
                          fontSize: 12,
                          fontWeight: 500,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {entryLabel(r)}
                      </div>
                      {secondary && (
                        <div
                          style={{
                            fontSize: 11,
                            color: 'rgba(0,0,0,0.45)',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                        >
                          {secondary}
                        </div>
                      )}
                    </div>
                  </Tooltip>
                );
              },
            },
            {
              title: '画像',
              width: 96,
              render: (_, r) => (
                <Space size={2} wrap>
                  {r.adminFlavored ? <Tag style={{ fontSize: 10, lineHeight: '16px' }}>admin</Tag> : null}
                  {r.takesExternalId ? <Tag style={{ fontSize: 10, lineHeight: '16px' }}>外部ID</Tag> : null}
                  {r.writeOperation ? <Tag style={{ fontSize: 10, lineHeight: '16px' }}>写</Tag> : null}
                  {!r.adminFlavored && !r.takesExternalId && !r.writeOperation
                    ? <Typography.Text type="secondary" style={{ fontSize: 11 }}>—</Typography.Text> : null}
                </Space>
              ),
            },
            {
              title: '结论',
              width: 156,
              dataIndex: 'verdict',
              filters: [
                { text: '确认', value: 'confirmed' },
                { text: '需人工复核', value: 'review' },
                { text: '控制完备', value: 'rejected' },
              ],
              onFilter: (v, r) => r.verdict === v,
              render: (v: PatrolVerdict, r) => {
                const meta = VERDICT_TAG[v] ?? { color: 'default', label: v, icon: null };
                const disposition = dispositionOf(r);
                return (
                  <Space size={4} wrap>
                    <Tag
                      color={meta.color}
                      icon={meta.icon}
                      style={{ marginInlineEnd: 0, whiteSpace: 'nowrap' }}
                    >
                      {meta.label}
                    </Tag>
                    {disposition && (
                      <Tag color={DISPOSITION_TAG[disposition].color} style={{ marginInlineEnd: 0 }}>
                        {DISPOSITION_TAG[disposition].label}
                      </Tag>
                    )}
                  </Space>
                );
              },
            },
          ]}
        />

        <div
          style={{
            border: '1px solid rgba(128,128,128,0.25)',
            borderRadius: 10,
            padding: 14,
            minHeight: 220,
            position: 'sticky',
            top: 8,
            maxHeight: 'calc(100vh - 24px)',
            overflowY: 'auto',
          }}
        >
          {selectedRow ? (
            <ControlArgumentCard
              row={selectedRow}
              onAdopt={handleAdopt}
              onReject={openReject}
              disposition={dispositionOf(selectedRow)}
              dispositionDisabled={!canDispose}
              dispositionBusy={adopting}
            />
          ) : (
            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="选择左侧入口查看控制论证" style={{ marginTop: 40 }} />
          )}
        </div>
      </div>
      {rejectModal}
    </div>
  );
};

export default EntryPatrolCoveragePanel;
