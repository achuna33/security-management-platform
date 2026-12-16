/**
 * 批量审计发起确认弹窗（TODO-125 会话化改造）——只承载「发起前确认 + 未扫描项目自动补扫」。
 * 发起成功即交棒：调用 onStarted(jobId, sessionId)，由 AI 审计工作台切换到「批量审计会话」
 * （BatchAuditSessionView）实时展示进度/思考流/工具调用；批次执行态展示与断线恢复全部在会话侧。
 * 已有进行中的批次时不再允许叠加发起（对齐旧弹窗的恢复保护语义），提示前往会话列表查看。
 */
import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Alert, Button, Checkbox, Modal, Space, Tag, Typography, message } from 'antd';
import { PlayCircleOutlined } from '@ant-design/icons';
import HoverExpandAlert from './HoverExpandAlert';
import { get, post } from '../utils/api';
import {
  createScanTask,
  fetchScanTaskDefaults,
  formatScanStatusLabel,
  pollScanTaskUntilDone,
} from '../utils/scanTaskProgress';

const { Text } = Typography;

interface JobBrief {
  jobId: number;
  status?: string | null;
  progressPercent?: number;
}

/** 前置 SAST 扫描状态（入口保底：未扫描项目先自动补扫，再进入审计批次） */
interface PreScanState {
  taskId?: number;
  label?: string;
  error?: string | null;
}

// 2026-12 暂停续跑：paused 同为非执行态（挂起批次不占用「进行中」互斥提示）
const isTerminal = (s?: string | null) =>
  s === 'success' || s === 'failed' || s === 'cancelled' || s === 'paused';

export interface BatchExecutionPanelProps {
  open: boolean;
  projectId: number | null;
  projectName?: string;
  onClose: () => void;
  /** 发起成功交棒：工作台刷新会话列表并切换到该批次会话 */
  onStarted?: (jobId: number, sessionId: number | null) => void;
}

const BatchExecutionPanel: React.FC<BatchExecutionPanelProps> = ({
  open, projectId, projectName, onClose, onStarted,
}) => {
  // 执行模式不由用户选择：跟随项目配置「默认扫描模式」；并发由后端按系统配置自动分配
  const [configMode, setConfigMode] = useState<'full' | 'incremental' | null>(null);
  const [launching, setLaunching] = useState(false);
  const [preScan, setPreScan] = useState<PreScanState | null>(null);
  const [runningBatch, setRunningBatch] = useState<JobBrief | null>(null);
  const [checking, setChecking] = useState(false);
  /** 从未扫描（true 时发起即自动补扫，「先重扫」勾选无意义，不展示） */
  const [neverScanned, setNeverScanned] = useState(false);
  /** 代码已更新场景的显式重扫：先重新扫描最新制品再进审计批次 */
  const [rescanFirst, setRescanFirst] = useState(false);
  /** TODO-191 双轨道：批量审计发起后并行发起「入口巡检」（Agent 自主发现权限/越权/逻辑类） */
  const [alsoPatrol, setAlsoPatrol] = useState(true);
  /** 最近一次并行发起的巡检批次 id（到达链路 ②：运行态卡片给「查看巡检覆盖」入口） */
  const [patrolJobId, setPatrolJobId] = useState<number | null>(null);
  const navigate = useNavigate();

  // 打开时检查进行中的批次（防重复发起；进行中的批次在会话列表里有实时会话）
  useEffect(() => {
    if (!open || projectId == null) { setRunningBatch(null); setRescanFirst(false); return; }
    let active = true;
    setChecking(true);
    get<{ batches?: JobBrief[] }>(`/api/ai-audit/projects/${projectId}/batch-jobs?limit=5`)
      .then((data) => {
        if (!active) return;
        const running = (data?.batches ?? []).find((b) => b.jobId != null && !isTerminal(b.status));
        setRunningBatch(running ?? null);
      })
      .catch(() => { if (active) setRunningBatch(null); })
      .finally(() => { if (active) setChecking(false); });
    return () => { active = false; };
  }, [open, projectId]);

  // 只读展示项目配置的默认扫描模式（发起时后端按同一配置解析，此处仅提示）
  useEffect(() => {
    if (projectId == null) { setConfigMode(null); setNeverScanned(false); return; }
    let active = true;
    fetchScanTaskDefaults(projectId)
      .then((d) => {
        if (!active) return;
        setConfigMode(d.defaultScanMode === 'full' ? 'full' : 'incremental');
        setNeverScanned(d.firstScan === true);
      })
      .catch(() => {});
    return () => { active = false; };
  }, [projectId]);

  const startBatchJob = useCallback(async () => {
    if (projectId == null) return null;
    // 不传模式与并发：模式由后端按项目配置「默认扫描模式」解析，并发取系统配置（默认 4）。
    // attachIfActive：项目已有进行中批次时不新建（attached=true），返回该批次——双击、或扫描后
    // 自动派发与本弹窗并发时不再出现重复批次/重复会话
    const res = await post<{
      jobId?: number; sessionId?: number | null; mode?: string; attached?: boolean;
    }>(
      `/api/ai-audit/hit-defects/jobs?projectId=${projectId}&attachIfActive=true`,
      {}
    );
    if (res?.jobId) {
      if (alsoPatrol) {
        // TODO-191：入口巡检轨道并行发起——后端未开巡检开关/无入口清单时 400，toast 提示不阻断
        post<{ jobId?: number; attached?: boolean }>(
          `/api/ai-audit/entry-patrol/jobs?projectId=${projectId}&attachIfActive=true`, {})
          .then((patrol) => {
            if (patrol?.jobId) {
              setPatrolJobId(patrol.jobId);
              message.info({
                content: (
                  <span>
                    {patrol.attached
                      ? `入口巡检批次 #${patrol.jobId} 已在进行中，未重复发起`
                      : `入口巡检批次 #${patrol.jobId} 已并行发起`}
                    <Button
                      size="small"
                      type="link"
                      style={{ padding: 0, marginLeft: 6 }}
                      onClick={() => navigate(`/defect-audit?projectId=${projectId}&tab=entry-patrol`)}
                    >
                      查看巡检覆盖 →
                    </Button>
                  </span>
                ),
                duration: 6,
              });
            }
          })
          .catch((err) => {
            message.warning(`入口巡检未发起：${err instanceof Error ? err.message : '后端未开启或无入口清单'}`);
          });
      }
      if (res.attached) {
        message.info(
          res.sessionId != null
            ? `项目已有进行中的审计批次 #${res.jobId}，已切换到该批次会话`
            : `项目已有进行中的审计批次 #${res.jobId}，未重复发起`,
        );
      }
      if (onStarted) {
        onStarted(res.jobId, res.sessionId ?? null);
      } else if (!res.attached) {
        message.success('批量审计已开始，进度见左侧会话列表的批次会话');
      }
      return res.jobId;
    }
    return null;
  }, [projectId, onStarted, alsoPatrol, navigate]);

  const handleLaunch = async () => {
    if (projectId == null) return;
    setLaunching(true);
    try {
      // 入口保底：从未扫描的项目没有 SAST 命中缺陷，AI 审计会得到 0 条候选的空批次；
      // 先自动发起全量 SAST 扫描并等待完成，再进入审计批次（SAST 底座语义）。
      // 勾选「先重扫」（代码已更新）走同一前置，但不传 force：扫描任务幂等键含制品 sha256——
      // 制品未变时后端直接复用最近成功任务（秒回），已更新时才真实重扫
      let firstScan = false;
      try {
        const defaults = await fetchScanTaskDefaults(projectId);
        firstScan = defaults?.firstScan === true;
      } catch { /* 检查失败不阻断：按现状直接发起，空批次提示兜底 */ }
      if (firstScan || rescanFirst) {
        const task = await createScanTask({
          projectId,
          revision: 'latest',
          force: firstScan,
          triggerSource: 'ai-audit-prescan',
          scanMode: firstScan ? 'full' : undefined,
        });
        setPreScan({ taskId: task.id });
        const final = await pollScanTaskUntilDone(
          task.id,
          (p) => setPreScan((prev) => (prev
            ? { ...prev, label: formatScanStatusLabel(p.stage, 'sast', p.progressPercent, p.message) }
            : prev)),
          { maxWaitMs: 30 * 60 * 1000 }
        );
        if (String(final.status || '').toLowerCase() !== 'success') {
          setPreScan({ taskId: task.id, error: final.errorMessage || `扫描未成功结束（${final.status}）` });
          setLaunching(false);
          return;
        }
        setPreScan({ taskId: task.id, label: 'SAST 扫描完成，正在发起审计批次…' });
      }
      await startBatchJob();
    } catch (e) {
      message.error('发起失败：' + (e instanceof Error ? e.message : String(e)));
    } finally {
      setLaunching(false);
    }
  };

  const titleSuffix = projectName ? ` · ${projectName}` : '';

  // 进行中的批次：不提供叠加发起（对齐旧弹窗恢复保护语义）
  if (runningBatch != null) {
    return (
      <Modal
        open={open}
        onCancel={onClose}
        footer={<Button key="close" type="primary" onClick={onClose}>知道了</Button>}
        width={520}
        title={`批量审计${titleSuffix}`}
      >
        <Alert
          type="info"
          showIcon
          message={`已有进行中的审计批次 #${runningBatch.jobId}`}
          description={(
            <div>
              <div>当前进度 {runningBatch.progressPercent ?? 0}%，任务后台持久化运行中。</div>
              <div style={{ marginTop: 6 }}>
                实时进度、思考过程与工具调用见左侧会话列表中的「批量审计会话」；完成后可再次发起新批次。
              </div>
              {patrolJobId != null && (
                <div style={{ marginTop: 6 }}>
                  并行巡检批次 #{patrolJobId}：
                  <Button
                    size="small"
                    type="link"
                    style={{ padding: 0, marginLeft: 4 }}
                    onClick={() => navigate(`/defect-audit?projectId=${projectId}&tab=entry-patrol`)}
                  >
                    查看巡检覆盖 →
                  </Button>
                </div>
              )}
            </div>
          )}
        />
      </Modal>
    );
  }

  return (
    <Modal
      open={open}
      onCancel={onClose}
      footer={[
        <Button key="cancel" onClick={onClose}>取消</Button>,
        <Button
          key="launch"
          type="primary"
          icon={<PlayCircleOutlined />}
          loading={launching || checking}
          disabled={projectId == null || checking}
          onClick={handleLaunch}
        >
          开始审计
        </Button>,
      ]}
      width={520}
      title={`发起批量审计${titleSuffix}`}
      styles={{ body: { paddingTop: 16 } }}
    >
      <div>
        <Text style={{ fontSize: 14, display: 'block' }}>
          将对该项目的全部 SAST 命中漏洞执行 AI 批量审计。
        </Text>
        <Space size={8} wrap style={{ marginTop: 12 }}>
          <Tag style={{ margin: 0 }}>
            {configMode === 'full' ? '全量重审' : '增量（跳过已审计）'}
          </Tag>
          <Text type="secondary" style={{ fontSize: 12 }}>
            模式跟随项目配置 · 并发由系统自动分配
          </Text>
        </Space>
        {!neverScanned && !preScan && (
          <div style={{ marginTop: 12 }}>
            <Checkbox
              checked={rescanFirst}
              disabled={launching}
              onChange={(e) => setRescanFirst(e.target.checked)}
            >
              代码已更新——先重新扫描最新制品再审计
            </Checkbox>
            <Text type="secondary" style={{ fontSize: 12, display: 'block', marginLeft: 24 }}>
              制品未变化时自动复用最近一次扫描结果，不会重复扫描
            </Text>
          </div>
        )}
        <div style={{ marginTop: 12 }}>
          <Checkbox
            checked={alsoPatrol}
            disabled={launching}
            onChange={(e) => setAlsoPatrol(e.target.checked)}
          >
            同时发起入口巡检
          </Checkbox>
          <Text type="secondary" style={{ fontSize: 12, display: 'block', marginLeft: 24 }}>
            Agent 以入口清单为单元自主发现权限绕过/越权/逻辑类漏洞；发现与 SAST 命中自动合并
          </Text>
        </div>
        <Text type="secondary" style={{ fontSize: 12, display: 'block', marginTop: 8 }}>
          发起后将自动创建「批量审计会话」：实时展示百分比进度、每条漏洞的 AI 思考过程与工具调用，
          全程可切换会话或离开页面，任务后台持久化。
        </Text>
        {preScan?.error ? (
          <Alert
            type="warning"
            showIcon
            style={{ marginTop: 12 }}
            message="前置 SAST 扫描未完成，审计批次未发起"
            description={preScan.error}
            action={(
              <Space direction="vertical" size={4}>
                <Button size="small" type="primary" onClick={() => { setPreScan(null); handleLaunch(); }}>
                  重试扫描
                </Button>
                <Button
                  size="small"
                  onClick={() => {
                    setPreScan(null);
                    startBatchJob().catch((err) => message.error(
                      '发起失败：' + (err instanceof Error ? err.message : String(err))
                    ));
                  }}
                >
                  跳过扫描直接审计
                </Button>
              </Space>
            )}
          />
        ) : preScan ? (
          <Alert
            type="info"
            showIcon
            style={{ marginTop: 12 }}
            message="正在执行前置 SAST 扫描（AI 审计以 SAST 命中漏洞为输入）"
            description={preScan.label || '正在创建扫描任务…'}
          />
        ) : null}
        {!preScan && (
          <HoverExpandAlert
            type="info"
            style={{ marginTop: 12, marginBottom: 0 }}
            message="AI 审计只处理「命中且含调用链」的漏洞"
            description="若本批次没有待审计漏洞：项目可能尚无 SAST 命中漏洞，或增量模式下均已有审计结论。可将项目配置的「默认扫描模式」改为全量后重新发起。"
          />
        )}
      </div>
    </Modal>
  );
};

export default BatchExecutionPanel;
