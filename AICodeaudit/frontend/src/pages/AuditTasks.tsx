import React, { useState, useEffect, useCallback, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Card,
  Typography,
  Button,
  Input,
  Popconfirm,
  Select,
  Progress,
  Spin,
  List,
  Tag,
  Space,
  Tooltip,
  message,
  Empty,
} from 'antd';
import {
  UploadOutlined,
  PlayCircleOutlined,
  RobotOutlined,
  ReloadOutlined,
  FileTextOutlined,
  StopOutlined,
} from '@ant-design/icons';
import HoverExpandAlert from '../components/HoverExpandAlert';
import { get, post, patch } from '../utils/api';
import WorkerLogDrawer from '../components/WorkerLogDrawer';
import { canViewAgentRecords } from '../utils/authz';
import { checkUploadSize, loadUploadLimitBytes, readUploadErrorMessage } from '../utils/scanUpload';
import { agentRecordsUrl } from '../utils/agentRecords';
import WorkbenchPageHeader from '../components/WorkbenchPageHeader';
import '../themes/scanWorkspace.css';
import {
  formatStageForTaskList,
  formatTaskStatusLabel,
  isTerminalScanStatus,
} from '../utils/scanTaskProgress';
import { describeUnresolvedItem } from '../utils/auditCoverageCopy';
import { humanizeTechnicalText } from '../utils/humanizeTechnicalText';

/** 非终态任务的轮询间隔（只拉 progress，不再整份重拉列表） */
const POLL_INTERVAL_MS = 3000;

/** 任务列表的客户端分页：数据仍在内存，不改变排序 */
const TASK_PAGE_SIZE = 20;

/** GET /api/audit-tasks/{id}/progress 的返回字段（只列页面用到的） */
interface TaskProgress {
  status?: string;
  progressPercent?: number;
  stage?: string;
  engine?: string;
  errorMessage?: string;
  auditSummary?: AuditCoverageSummary;
  analysisRunId?: string;
}

interface ResultSummary {
  totalVulnerabilities?: number;
  ruleGroupCount?: number;
  completeness?: 'COMPLETE' | 'PARTIAL' | 'FAILED';
  warnings?: Array<{
    code?: string;
    message?: string;
    stage?: string;
    count?: number;
  }>;
  analysis?: {
    analysisRunId?: string;
    engine?: string;
    requestedEngine?: string;
    effectiveEngine?: string;
    degradedReason?: string;
    auditSummary?: AuditCoverageSummary;
    metrics?: {
      candidateFindingCount?: number;
      persistedFindingCount?: number;
      failedFileCount?: number;
      failedRuleCount?: number;
      persistenceFailureCount?: number;
      /** §15.1 语言级统计（PHP worker 填充；其它引擎可选） */
      stageMetrics?: {
        framework?: string;
        phpFileCount?: number;
        parseErrorCount?: number;
        suppressedCount?: number;
        highConfidenceCount?: number;
        lowConfidenceCount?: number;
        verdictProven?: number;
        verdictSanitized?: number;
        verdictNotReachable?: number;
        analyzedSinkCount?: number;
        unanalyzedSinkCount?: number;
        analyzedPathCount?: number;
        unanalyzedPathCount?: number;
        truncatedResultCount?: number;
      };
    };
  };
  componentScan?: {
    totalComponents?: number;
    totalComponentVulns?: number;
    vulnerableComponents?: number;
    status?: string;
  };
}

interface AuditCoverageSummary {
  status?: 'COMPLETE' | 'PARTIAL';
  /** TODO-160：覆盖声明界——PARTIAL 必带（引擎预算绑定器写入；budgetForced=预算触顶压过模型自报 COMPLETE） */
  bound?: {
    reason?: 'BUDGET_FILES' | 'BUDGET_TURNS' | 'BUDGET_TOKENS' | 'BUDGET_TIME' | 'MODEL_SELF_PARTIAL' | string;
    limit?: number;
    used?: number;
    filesConsidered?: number;
    filesRead?: number;
    filesSkipped?: number;
    passesClosed?: number;
    passesTotal?: number;
    budgetForced?: boolean;
    note?: string;
  };
  inventory?: {
    filesDiscovered?: number;
    filesReviewed?: number;
    filesPartial?: number;
    filesSkipped?: number;
    filesUnread?: number;
    artifactsDiscovered?: number;
    services?: number;
  };
  coverage?: {
    entriesDiscovered?: number;
    entriesReviewed?: number;
    callablesReviewed?: number;
    branchesDiscovered?: number;
    branchesReviewed?: number;
    sinksDiscovered?: number;
    sinksReviewed?: number;
    callersReconciled?: number;
  };
  unresolved?: Array<{ kind?: string; id?: string; reason?: string; nextAction?: string }>;
  limitations?: string[];
  reviewPasses?: string[];
  passLedger?: Array<{
    passId?: string;
    status?: 'COMPLETE' | 'PARTIAL';
    scopeStatus?: 'DECLARED' | 'INCOMPLETE' | 'MISSING';
    scopeDimensions?: string[];
    receiptIds?: string[];
    paths?: string[];
    operations?: number;
    receipts?: Array<{ receiptId?: string; operation?: string; path?: string; complete?: boolean; detail?: string }>;
    observed?: { receiptCount?: number; pathCount?: number; readOperations?: number; grepOperations?: number; findOperations?: number };
  }>;
  semanticCoverage?: {
    status?: 'CLOSED' | 'OPEN';
    files?: string[];
    observed?: {
      findingCount?: number;
      locationCount?: number;
      coveredLocationCount?: number;
      evidenceStepCount?: number;
      coveredEvidenceStepCount?: number;
      filesRead?: number;
      locationsRead?: number;
    };
    unresolved?: Array<{ kind?: string; id?: string; reason?: string; nextAction?: string }>;
  };
  shardProgress?: {
    version?: number;
    mode?: 'ONE_SHOT';
    resumable?: boolean;
    completed?: number;
    total?: number;
    nextOffset?: number;
    totalCandidates?: number;
    hasMore?: boolean;
    failedShard?: number;
    status?: 'RUNNING' | 'FAILED' | 'COMPLETE';
    failure?: string;
    inventoryFingerprint?: string;
    artifactSha256?: string;
  };
}

interface AuditTask {
  id: number;
  projectId: number;
  projectName: string;
  name: string;
  startTime: string | null;
  endTime: string | null;
  status: string;
  scanType: string;
  filePath: string;
  progressPercent?: number;
  progressStage?: string;
  engine?: string;
  errorMessage?: string;
  resultSummary?: ResultSummary;
  /** SCAN 正式扫描 / CHAT_SNAPSHOT 对话技能快照（TODO-114） */
  taskKind?: string;
}

interface SecurityAgentRun {
  id: number;
  projectId: number;
  auditTaskId: number;
  modules: string;
  runMode: string;
  status: 'pending' | 'running' | 'success' | 'partial_success' | 'failed';
  progressPercent?: number;
  findingCount?: number;
  staticCandidateCount?: number;
  reviewedCandidateCount?: number;
  rejectedCandidateCount?: number;
  failedModuleCount?: number;
  analysisSnapshotJson?: string;
  errorMessage?: string;
  completedAt?: string;
  createdAt?: string;
}

/** TODO-160：bound.reason 中文口径（覆盖卡徽标；与后端 AuditSummaryBudgetBinder 枚举一一对应）。 */
const coverageBoundReasonLabel = (reason?: string): string => {
  switch (reason) {
    case 'BUDGET_FILES':
      return '文件预算触顶';
    case 'BUDGET_TURNS':
      return '轮次预算触顶';
    case 'BUDGET_TOKENS':
      return 'Token 预算触顶';
    case 'BUDGET_TIME':
      return '时间预算触顶';
    case 'MODEL_SELF_PARTIAL':
      return '模型自报未完成';
    default:
      return reason || '部分覆盖';
  }
};

const AuditTasks: React.FC = () => {
  const navigate = useNavigate();
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [taskName, setTaskName] = useState<string>('');
  const [scanType, setScanType] = useState<string>('full');
  const [uploadProgress, setUploadProgress] = useState<number>(0);
  const [isUploading, setIsUploading] = useState<boolean>(false);
  const [uploadStatus, setUploadStatus] = useState<string>('');
  const [auditTasks, setAuditTasks] = useState<AuditTask[]>([]);
  const [agentRunsByTaskId, setAgentRunsByTaskId] = useState<Record<number, SecurityAgentRun>>({});
  const [isLoadingTasks, setIsLoadingTasks] = useState<boolean>(false);
  const [agentActionTaskId, setAgentActionTaskId] = useState<number | null>(null);
  const [workerLogTaskId, setWorkerLogTaskId] = useState<number | null>(null);

  const handleFileChange = (event: React.ChangeEvent<HTMLInputElement>) => {
    if (event.target.files && event.target.files.length > 0) {
      const file = event.target.files[0];
      const sizeError = checkUploadSize(file);
      if (!file.name.endsWith('.jar')) {
        setUploadStatus('请选择有效的JAR文件');
        setSelectedFile(null);
      } else if (sizeError) {
        // 超限的包不进待上传态：省掉整包上传后被后端 413 拒掉
        setUploadStatus(sizeError);
        setSelectedFile(null);
      } else {
        setSelectedFile(file);
        setTaskName(file.name.replace('.jar', ''));
        setUploadStatus('');
      }
    }
  };

  const loadAgentRunsForTasks = useCallback(async (tasks: AuditTask[]) => {
    const projectIds = Array.from(new Set(
      tasks.map((task) => task.projectId).filter((projectId): projectId is number => Boolean(projectId))
    ));
    if (projectIds.length === 0) {
      setAgentRunsByTaskId({});
      return;
    }
    try {
      const runsByProject = await Promise.all(
        projectIds.map((projectId) =>
          get<SecurityAgentRun[]>(`/api/projects/${projectId}/security-agent/runs`)
            .then((runs) => ({ projectId, runs }))
        )
      );
      const next: Record<number, SecurityAgentRun> = {};
      runsByProject.forEach(({ runs }) => {
        (runs || []).forEach((run) => {
          if (!next[run.auditTaskId]) {
            next[run.auditTaskId] = run;
          }
        });
      });
      setAgentRunsByTaskId(next);
    } catch (error) {
      console.error('Error loading Security Agent runs:', error);
    }
  }, []);

  const loadAuditTasks = useCallback(async () => {
    try {
      setIsLoadingTasks(true);
      const tasks = await get<AuditTask[]>('/api/audit-tasks');
      setAuditTasks(tasks);
      await loadAgentRunsForTasks(tasks);
    } catch (error) {
      console.error('Error loading audit tasks:', error);
    } finally {
      setIsLoadingTasks(false);
    }
  }, [loadAgentRunsForTasks]);

  /** 运行期把 progress 里的公开覆盖摘要并入任务（终态摘要只在任务结束时才写入） */
  const hydrateTaskFromProgress = useCallback((task: AuditTask, progress: TaskProgress): AuditTask => {
    const resultSummary = { ...(task.resultSummary || {}) };
    const analysis = { ...(resultSummary.analysis || {}) };
    if (progress.auditSummary) analysis.auditSummary = progress.auditSummary;
    if (progress.analysisRunId) analysis.analysisRunId = progress.analysisRunId;
    resultSummary.analysis = analysis;
    return {
      ...task,
      resultSummary,
      progressPercent: progress.progressPercent ?? task.progressPercent,
      progressStage: progress.stage ?? task.progressStage,
    };
  }, []);

  useEffect(() => {
    loadAuditTasks();
  }, [loadAuditTasks]);

  // 轮询：挂载时全量拉一次（上面的 loadAuditTasks）；之后只对非终态任务每 3 秒拉一次 progress，
  // 不再每 2 秒重拉整份列表。任务从非终态变为终态时，再调一次 GET /api/audit-tasks/{id} 取完整
  // 摘要回填；全部终态后下面的 effect 不再设定时器。
  const activeTaskKey = auditTasks
    .filter((task) => !isTerminalScanStatus(task.status))
    .map((task) => task.id)
    .sort((x, y) => x - y)
    .join(',');
  // 轮询回调里读取最新列表用（避免把整个列表塞进 effect 依赖）
  const auditTasksRef = useRef<AuditTask[]>(auditTasks);
  useEffect(() => {
    auditTasksRef.current = auditTasks;
  }, [auditTasks]);
  const agentRunsRef = useRef<Record<number, SecurityAgentRun>>(agentRunsByTaskId);
  useEffect(() => {
    agentRunsRef.current = agentRunsByTaskId;
  }, [agentRunsByTaskId]);

  useEffect(() => {
    if (!activeTaskKey) {
      return;
    }
    const activeIds = activeTaskKey.split(',').map(Number);
    let cancelled = false;
    let inFlight = false;

    const pollOnce = async () => {
      if (inFlight || cancelled) {
        return;
      }
      inFlight = true;
      try {
        const progresses = new Map<number, TaskProgress>();
        const finishedIds: number[] = [];
        await Promise.all(activeIds.map(async (id) => {
          try {
            const progress = await get<TaskProgress>(`/api/audit-tasks/${id}/progress`);
            if (cancelled) return;
            progresses.set(id, progress);
            if (isTerminalScanStatus(progress.status ?? '')) {
              finishedIds.push(id);
            }
          } catch {
            // 任务可能刚好结束，或登录会话已过期：留到下一轮 / 由登录跳转处理，不影响其它任务的轮询
          }
        }));
        if (cancelled) return;

        if (progresses.size > 0) {
          setAuditTasks((prev) => prev.map((task) => {
            const progress = progresses.get(task.id);
            return progress ? hydrateTaskFromProgress(task, progress) : task;
          }));
        }

        if (finishedIds.length > 0) {
          // 终态摘要只在结束时写入：逐个取完整任务回填。取不到时至少用 progress 里的终态收尾，
          // 否则这一行会一直被轮询。
          const finished = new Map<number, AuditTask>();
          await Promise.all(finishedIds.map(async (id) => {
            try {
              const full = await get<AuditTask>(`/api/audit-tasks/${id}`);
              if (!cancelled) finished.set(id, full);
            } catch (error) {
              console.error(`Error reloading finished audit task ${id}:`, error);
            }
          }));
          if (cancelled) return;
          setAuditTasks((prev) => prev.map((task) => {
            if (finished.has(task.id)) return finished.get(task.id)!;
            if (!finishedIds.includes(task.id)) return task;
            const progress = progresses.get(task.id);
            const terminalStatus = (progress?.status ?? '').toLowerCase();
            return {
              ...task,
              status: terminalStatus || 'failed',
              errorMessage: progress?.errorMessage ?? task.errorMessage,
            };
          }));
          // 刚结束的任务可能带出新的 Security Agent 运行记录：刷新一次运行记录
          void loadAgentRunsForTasks(auditTasksRef.current);
        }

        // Security Agent 运行记录不随扫描任务逐轮轮询；只在有 Agent 任务排队 / 运行时顺带刷新，避免进度卡住
        if (Object.values(agentRunsRef.current).some((run) => run.status === 'pending' || run.status === 'running')) {
          void loadAgentRunsForTasks(auditTasksRef.current);
        }
      } finally {
        inFlight = false;
      }
    };

    pollOnce();
    const timer = window.setInterval(pollOnce, POLL_INTERVAL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeTaskKey, hydrateTaskFromProgress, loadAgentRunsForTasks]);

  const handleUpload = async () => {
    if (!selectedFile) {
      setUploadStatus('请选择文件');
      return;
    }

    // 选文件时的预检只能用同步缓存的平台上限；真正上传前按最新值再核一次
    const sizeError = checkUploadSize(selectedFile, await loadUploadLimitBytes());
    if (sizeError) {
      setUploadStatus(sizeError);
      setSelectedFile(null);
      return;
    }

    setIsUploading(true);
    setUploadProgress(0);

    try {
      const formData = new FormData();
      formData.append('file', selectedFile);
      formData.append('name', taskName);
      formData.append('scanType', scanType);
      formData.append('projectId', '1');

      const progressInterval = setInterval(() => {
        setUploadProgress((prev) => {
          if (prev >= 90) {
            clearInterval(progressInterval);
            return prev;
          }
          return prev + 10;
        });
      }, 500);

      const response = await fetch('/api/audit-tasks/upload', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${localStorage.getItem('token') || ''}`,
        },
        body: formData,
        credentials: 'include',
      });

      clearInterval(progressInterval);
      setUploadProgress(100);

      if (response.ok) {
        const task = await response.json();
        setUploadStatus('文件上传成功，扫描任务已启动');
        setAuditTasks((prev) => [task, ...prev]);
        setSelectedFile(null);
        setTaskName('');
      } else {
        setUploadStatus(`上传失败: ${await readUploadErrorMessage(response)}`);
      }
    } catch (error) {
      setUploadStatus('网络错误，请稍后重试');
      console.error('Upload error:', error);
    } finally {
      setIsUploading(false);
      setTimeout(() => setUploadStatus(''), 3000);
      setTimeout(() => setUploadProgress(0), 1000);
    }
  };

  const handleExecuteTask = async (taskId: number) => {
    try {
      setAuditTasks((prev) =>
        prev.map((task) =>
          task.id === taskId ? { ...task, status: 'running' } : task
        )
      );

      const updatedTask = await post<AuditTask>(`/api/audit-tasks/${taskId}/execute`, {});
      setAuditTasks((prev) =>
        prev.map((task) => (task.id === taskId ? updatedTask : task))
      );
    } catch (error) {
      setAuditTasks((prev) =>
        prev.map((task) =>
          task.id === taskId ? { ...task, status: 'failed' } : task
        )
      );
      console.error('Execute task error:', error);
    }
  };

  /** 终止扫描中任务：置取消标记并中断流水线线程，任务通常数秒内转 cancelled */
  const handleCancelTask = async (taskId: number) => {
    try {
      await patch<void>(`/api/audit-tasks/${taskId}/cancel`, undefined);
      setAuditTasks((prev) =>
        prev.map((task) =>
          task.id === taskId ? { ...task, status: 'cancelled' } : task
        )
      );
      message.info(`已请求终止任务 #${taskId}，正在停止…`);
    } catch (error) {
      message.error(error instanceof Error ? error.message : '终止请求失败');
    }
  };

  const handleRunSecurityAgent = async (task: AuditTask, force = false) => {
    setAgentActionTaskId(task.id);
    try {
      const run = await post<SecurityAgentRun>(
        `/api/projects/${task.projectId}/security-agent/runs?auditTaskId=${task.id}&force=${force}`,
        {}
      );
      setAgentRunsByTaskId((prev) => ({ ...prev, [task.id]: run }));
      message.success(force ? 'Security Agent 已重新提交' : 'Security Agent 已提交');
    } catch (error) {
      message.error(error instanceof Error ? error.message : 'Security Agent 提交失败');
    } finally {
      setAgentActionTaskId(null);
    }
  };

  const agentStatusMeta = (run?: SecurityAgentRun): { label: string; color: string } => {
    const retained = run?.findingCount ?? 0;
    const total = run?.staticCandidateCount ?? retained;
    switch (run?.status) {
      case 'success':
        return { label: `完成 ${retained}/${total}`, color: 'success' };
      case 'partial_success':
        return { label: `部分完成 ${retained}/${total}`, color: 'warning' };
      case 'failed':
        return { label: '失败', color: 'error' };
      case 'running':
        return { label: `运行中 ${run.progressPercent ?? 0}%`, color: 'processing' };
      case 'pending':
        return { label: '排队中', color: 'default' };
      default:
        return { label: '未运行', color: 'default' };
    }
  };

  const agentRunTooltip = (run?: SecurityAgentRun): string => {
    if (!run) return '尚未运行 Security Agent';
    if (run.errorMessage) return run.errorMessage;
    const retained = run.findingCount ?? 0;
    const total = run.staticCandidateCount ?? retained;
    const reviewed = run.reviewedCandidateCount ?? 0;
    const rejected = run.rejectedCandidateCount ?? 0;
    return [
      `模块: ${run.modules || '-'}`,
      `静态候选: ${total}`,
      `已复核: ${reviewed}`,
      `AI 驳回: ${rejected}`,
      `最终保留: ${retained}`,
    ].join('；');
  };

  const { Text } = Typography;
  const { Option } = Select;

  return (
    <div className="workbench-page scan-history-page">
      <WorkbenchPageHeader
        eyebrow="SCAN HISTORY"
        title="扫描任务"
        description="跟踪扫描进度，查看失败原因，并从任务进入漏洞结果与 Agent 复核。"
        actions={<Button type="primary" icon={<UploadOutlined />} onClick={() => navigate('/system-management')}>上传代码扫描</Button>}
      />
      <div className="scan-history-overview">
        <div><span>全部任务</span><strong>{isLoadingTasks ? '—' : auditTasks.length}</strong><small>已创建的扫描</small></div>
        <div><span>正在处理</span><strong>{isLoadingTasks ? '—' : auditTasks.filter((task) => task.status === 'running' || task.status === 'pending').length}</strong><small>排队与执行中</small></div>
        <div><span>执行成功</span><strong>{isLoadingTasks ? '—' : auditTasks.filter((task) => task.status === 'success').length}</strong><small>可查看对应结果</small></div>
      </div>

      <Card className="scan-history-card scan-upload-card" style={{ marginBottom: '24px' }}>
        <div className="scan-section-heading">
          <span className="scan-step-number">01</span>
          <div><h2>上传新审计任务</h2><p>选择 JAR 制品后，填写任务信息并启动扫描。</p></div>
        </div>

        <Space direction="vertical" style={{ width: '100%', marginBottom: '16px' }}>
          <Space wrap size="middle">
            <Input
              placeholder="任务名称"
              value={taskName}
              onChange={(e) => setTaskName(e.target.value)}
              style={{ minWidth: 200 }}
            />

            <Select
              value={scanType}
              placeholder="扫描类型"
              onChange={setScanType}
              style={{ minWidth: 150 }}
            >
              <Option value="full">全量扫描</Option>
              <Option value="incremental">增量扫描</Option>
            </Select>

            <Button
              type="primary"
              icon={<UploadOutlined />}
              disabled={isUploading}
              onClick={() => document.getElementById('file-upload')?.click()}
            >
              选择文件
            </Button>
            <input
              id="file-upload"
              type="file"
              accept=".jar"
              style={{ display: 'none' }}
              onChange={handleFileChange}
            />

            {selectedFile && (
              <Text style={{ minWidth: 200 }}>已选择: {selectedFile.name}</Text>
            )}

            <Button
              type="primary"
              onClick={handleUpload}
              disabled={!selectedFile || isUploading}
            >
              {isUploading ? '上传中...' : '上传并开始审计'}
            </Button>
          </Space>

          {isUploading && uploadProgress > 0 && (
            <div style={{ marginTop: '8px' }}>
              <Progress percent={uploadProgress} size={8} />
              <Text type="secondary" style={{ display: 'block', textAlign: 'center', marginTop: '8px' }}>
                上传进度: {uploadProgress}%
              </Text>
            </div>
          )}

          {uploadStatus && (
            <Text type={uploadStatus.includes('成功') ? 'success' : 'danger'}>
              {uploadStatus}
            </Text>
          )}
        </Space>
      </Card>

      <Card className="scan-history-card" style={{ flex: 1, overflow: 'auto' }}>
        <div className="scan-history-heading"><h2>任务记录</h2><Text type="secondary">运行中的扫描会自动更新进度</Text></div>

        {isLoadingTasks ? (
          <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: 200 }}>
            <Spin size="large" />
          </div>
        ) : auditTasks.length === 0 ? (
          <Empty className="scan-history-empty" description={<><strong>还没有扫描任务</strong><p>上传项目代码并启动审计后，可以在这里跟踪进度和查看扫描结果。</p></>} />
        ) : (
          <List
            dataSource={auditTasks}
            pagination={{
              pageSize: TASK_PAGE_SIZE,
              size: 'small',
              showSizeChanger: false,
              hideOnSinglePage: true,
              showTotal: (total, range) => `第 ${range[0]}-${range[1]} 条，共 ${total} 条`,
            }}
            renderItem={(task) => (
              (() => {
                const agentRun = agentRunsByTaskId[task.id];
                const agentMeta = agentStatusMeta(agentRun);
                const canRunAgent = task.status === 'success';
                return (
              <List.Item
                key={task.id}
                className={`scan-task-row scan-task-row--${task.status}`}
                style={{ marginBottom: 8 }}
              >
                <List.Item.Meta
                  title={<div className="scan-task-title"><div><span className="scan-task-id">#{task.id}</span><strong>{task.name}</strong>{task.taskKind === 'CHAT_SNAPSHOT' && <Tag style={{ marginInlineStart: 8 }}>对话快照</Tag>}</div><Tag color={task.status === 'success' ? 'success' : task.status === 'running' ? 'processing' : task.status === 'pending' ? 'default' : 'error'}>{formatTaskStatusLabel(task.status)}</Tag></div>}
                  description={
                    <div className="scan-task-metadata">
                      <div>
                        <Text type="secondary">项目: {task.projectName}</Text>
                      </div>
                      <div>
                        <Text type="secondary">
                          状态: {formatTaskStatusLabel(task.status)}
                        </Text>
                      </div>
                      <div>
                        <Text type="secondary">扫描类型: {task.scanType}</Text>
                      </div>
                      {(task.status === 'running' || task.status === 'pending') && (
                        <div>
                          <Text type="secondary">
                            阶段: {formatStageForTaskList(task.progressStage, task.engine)} (
                            {task.progressPercent ?? 0}%)
                          </Text>
                        </div>
                      )}
                      {task.startTime && (
                        <div>
                          <Text type="secondary">
                            开始时间: {new Date(task.startTime).toLocaleString()}
                          </Text>
                        </div>
                      )}
                      {task.endTime && (
                        <div>
                          <Text type="secondary">
                            结束时间: {new Date(task.endTime).toLocaleString()}
                          </Text>
                        </div>
                      )}
                      {task.errorMessage && isTerminalScanStatus(task.status) && task.status !== 'success' && (
                        <div>
                          <Text type="danger">{task.errorMessage}</Text>
                        </div>
                      )}
                      <div className="scan-task-agent">
                        <Space size={6} wrap>
                          <Text type="secondary">Security Agent:</Text>
                          <Tooltip title={agentRunTooltip(agentRun)}>
                            <Tag icon={<RobotOutlined />} color={agentMeta.color} style={{ margin: 0 }}>
                              {agentMeta.label}
                            </Tag>
                          </Tooltip>
                          {agentRun?.completedAt && (
                            <Text type="secondary">
                              {new Date(agentRun.completedAt).toLocaleString()}
                            </Text>
                          )}
                        </Space>
                      </div>
                    </div>
                  }
                />
                <div className="scan-task-details">
                  <div className="scan-task-actions">
                  {task.projectId && (
                    <Button onClick={() => navigate(`/defect-audit?projectId=${task.projectId}&taskId=${task.id}`)}>查看扫描结果</Button>
                  )}
                  {task.projectId && canViewAgentRecords() && (
                    <Button onClick={() => navigate(agentRecordsUrl({ projectId: task.projectId, taskId: task.id }))}>Agent 记录</Button>
                  )}
                  {(task.status === 'pending' || task.status === 'running') && (
                    <Popconfirm
                      title="终止该扫描任务？"
                      description="终止后本次扫描作废，可重新发起。"
                      okText="终止"
                      cancelText="取消"
                      okButtonProps={{ danger: true }}
                      onConfirm={() => handleCancelTask(task.id)}
                    >
                      <Tooltip title="终止扫描">
                        <Button type="text" danger icon={<StopOutlined />} />
                      </Tooltip>
                    </Popconfirm>
                  )}
                  {task.status === 'pending' && (
                    <Button
                      type="text"
                      icon={<PlayCircleOutlined />}
                      onClick={() => handleExecuteTask(task.id)}
                    />
                  )}
                  {task.status === 'running' && (
                    <div className="scan-task-progress">
                      <Progress
                        percent={task.progressPercent ?? 0}
                        size="small"
                        status="active"
                      />
                    </div>
                  )}
                  <Tooltip title="查看引擎日志与阶段时间线">
                    <Button
                      type="text"
                      icon={<FileTextOutlined />}
                      onClick={() => setWorkerLogTaskId(task.id)}
                    />
                  </Tooltip>
                  </div>
                  {canRunAgent && (
                    <Space style={{ marginTop: 8 }}>
                      <Button
                        size="small"
                        icon={<RobotOutlined />}
                        loading={agentActionTaskId === task.id && !agentRun}
                        disabled={agentRun?.status === 'running' || agentRun?.status === 'pending'}
                        onClick={() => handleRunSecurityAgent(task, false)}
                      >
                        {agentRun ? '查看/复用 Agent' : '运行 Agent'}
                      </Button>
                      {agentRun && (
                        <Tooltip title="强制重新运行 Security Agent">
                          <Button
                            size="small"
                            icon={<ReloadOutlined />}
                            loading={agentActionTaskId === task.id}
                            disabled={agentRun.status === 'running' || agentRun.status === 'pending'}
                            onClick={() => handleRunSecurityAgent(task, true)}
                          />
                        </Tooltip>
                      )}
                    </Space>
                  )}
                  {task.resultSummary && task.status === 'success' && (
                    <div className="scan-task-summary"
                      style={{
                        marginTop: '8px',
                        padding: '8px',
                        background: 'rgba(0, 0, 0, 0.2)',
                        borderRadius: '4px',
                      }}
                    >
                      <Text type="secondary" style={{ fontWeight: 600, display: 'block', marginBottom: '4px' }}>
                        扫描结果：
                      </Text>
                      <Text type="secondary">
                        规则 {task.resultSummary.ruleGroupCount ?? '—'} 组 · 漏洞{' '}
                        {task.resultSummary.totalVulnerabilities ?? 0} 条
                        {task.resultSummary.analysis?.metrics?.candidateFindingCount != null && (
                          <>
                            {' '}
                            · 引擎报出 {task.resultSummary.analysis.metrics.candidateFindingCount} 条，入库{' '}
                            {task.resultSummary.analysis.metrics.persistedFindingCount ?? 0} 条
                          </>
                        )}
                        {(() => {
                          // §15.1 语言级统计：框架/文件数/解析失败/置信分档（PHP worker 填充，其它引擎缺省不渲染）
                          const stage = task.resultSummary?.analysis?.metrics?.stageMetrics;
                          if (!stage) return null;
                          const parts: string[] = [];
                          if (stage.framework) parts.push(`框架 ${stage.framework}`);
                          if (stage.phpFileCount != null) parts.push(`PHP 文件 ${stage.phpFileCount} 个`);
                          if (stage.parseErrorCount != null && stage.parseErrorCount > 0) {
                            parts.push(`解析失败 ${stage.parseErrorCount} 个`);
                          }
                          if (stage.suppressedCount != null && stage.suppressedCount > 0) {
                            parts.push(`与上次相同、已略过 ${stage.suppressedCount} 条`);
                          }
                          if (stage.highConfidenceCount != null) {
                            parts.push(`高置信 ${stage.highConfidenceCount} / 中低置信 ${stage.lowConfidenceCount ?? 0} 条`);
                          }
                          return parts.length > 0 ? <> · {parts.join(' · ')}</> : null;
                        })()}
                        {task.resultSummary.componentScan?.totalComponents != null && (
                          <>
                            {' '}
                            · 组件 {task.resultSummary.componentScan.totalComponents} 个
                            {task.resultSummary.componentScan.totalComponentVulns != null && (
                              <> / 组件漏洞 {task.resultSummary.componentScan.totalComponentVulns} 条</>
                            )}
                          </>
                        )}
                      </Text>
                      {task.resultSummary.analysis?.auditSummary && (
                        <div className="scan-task-coverage" style={{ marginTop: 10 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                            <Text type="secondary" style={{ fontWeight: 600 }}>AI 审计覆盖</Text>
                            <Tag color={task.resultSummary.analysis.auditSummary.status === 'COMPLETE' ? 'success' : 'warning'}>
                              {task.resultSummary.analysis.auditSummary.status === 'COMPLETE' ? '覆盖完成' : '部分覆盖'}
                            </Tag>
                            {task.resultSummary.analysis.auditSummary.bound?.reason && (
                              <Tag
                                color={task.resultSummary.analysis.auditSummary.bound.budgetForced ? 'error' : 'default'}
                                style={{ fontSize: 10, padding: '0 5px', margin: 0 }}
                                title={
                                  task.resultSummary.analysis.auditSummary.bound.budgetForced
                                    ? '运行预算触顶，覆盖结论已按实际情况下调为部分完成'
                                    : '部分覆盖的具体原因'
                                }
                              >
                                {coverageBoundReasonLabel(task.resultSummary.analysis.auditSummary.bound.reason)}
                              </Tag>
                            )}
                            {task.resultSummary.analysis.auditSummary.passLedger && (
                              <Text type="secondary">
                                第 {task.resultSummary.analysis.auditSummary.passLedger.filter((item) => item.status === 'COMPLETE').length} 轮（共 8 轮）
                              </Text>
                            )}
                            {task.resultSummary.analysis.auditSummary.passLedger && (
                              <Text type="secondary">
                                语义单元 {task.resultSummary.analysis.auditSummary.passLedger.filter((item) => item.scopeStatus === 'DECLARED').length}/5
                              </Text>
                            )}
                          </div>
                          {task.resultSummary.analysis.auditSummary.bound && (
                            <Text type="secondary" style={{ display: 'block', marginTop: 2 }}>
                              边界 {(() => {
                                const bound = task.resultSummary.analysis.auditSummary.bound;
                                const parts: string[] = [];
                                if (bound?.limit != null && bound?.used != null) {
                                  parts.push(`${bound.used}/${bound.limit}`);
                                }
                                if (bound?.filesRead != null && bound?.filesConsidered != null) {
                                  parts.push(`读取 ${bound.filesRead}/${bound.filesConsidered} 文件`);
                                }
                                if (task.resultSummary.analysis.auditSummary.inventory?.filesUnread != null
                                  && (task.resultSummary.analysis.auditSummary.inventory.filesUnread ?? 0) > 0) {
                                  parts.push(`未读取 ${task.resultSummary.analysis.auditSummary.inventory.filesUnread} 个文件`);
                                }
                                if (bound?.budgetForced) {
                                  parts.push('预算触顶（模型自报）');
                                }
                                return parts.length > 0 ? parts.join(' · ') : '未量化';
                              })()}
                              {' · '}未覆盖部分不代表无漏洞
                            </Text>
                          )}
                          <Text type="secondary">
                            文件 {task.resultSummary.analysis.auditSummary.inventory?.filesReviewed ?? 0}/
                            {task.resultSummary.analysis.auditSummary.inventory?.filesDiscovered ?? 0}
                            {' · '}入口 {task.resultSummary.analysis.auditSummary.coverage?.entriesReviewed ?? 0}/
                            {task.resultSummary.analysis.auditSummary.coverage?.entriesDiscovered ?? 0}
                            {' · '}分支 {task.resultSummary.analysis.auditSummary.coverage?.branchesReviewed ?? 0}/
                            {task.resultSummary.analysis.auditSummary.coverage?.branchesDiscovered ?? 0}
                            {' · '}危险操作 {task.resultSummary.analysis.auditSummary.coverage?.sinksReviewed ?? 0}/
                            {task.resultSummary.analysis.auditSummary.coverage?.sinksDiscovered ?? 0}
                            {' · '}调用方 {task.resultSummary.analysis.auditSummary.coverage?.callersReconciled ?? 0}
                          </Text>
                          {task.resultSummary.analysis.auditSummary.semanticCoverage && (
                            <Text type="secondary" style={{ display: 'block', marginTop: 4 }}>
                              证据定位 {task.resultSummary.analysis.auditSummary.semanticCoverage.observed?.coveredLocationCount ?? 0}/
                              {task.resultSummary.analysis.auditSummary.semanticCoverage.observed?.locationCount ?? 0}
                              {' · '}{task.resultSummary.analysis.auditSummary.semanticCoverage.status === 'CLOSED' ? '已关联源码读取' : '存在未读取证据'}
                            </Text>
                          )}
                          {task.resultSummary.analysis.auditSummary.shardProgress && (
                            <Text type="secondary" style={{ display: 'block', marginTop: 4 }}>
                              批次 {task.resultSummary.analysis.auditSummary.shardProgress.completed ?? 0}/
                              {task.resultSummary.analysis.auditSummary.shardProgress.total ?? 0}
                              {task.resultSummary.analysis.auditSummary.shardProgress.hasMore
                                ? ` · 另有 ${Math.max(0, (task.resultSummary.analysis.auditSummary.shardProgress.totalCandidates ?? 0)
                                  - (task.resultSummary.analysis.auditSummary.shardProgress.nextOffset ?? 0))} 项待审计`
                                : ''}
                              {' · '}
                              {task.resultSummary.analysis.auditSummary.shardProgress.failedShard
                                ? `第 ${task.resultSummary.analysis.auditSummary.shardProgress.failedShard} 批失败`
                                : task.resultSummary.analysis.auditSummary.shardProgress.status === 'COMPLETE'
                                  ? '批次已遍历，跨批次的调用链仍需工具审计'
                                  : '正在按批次审计'}
                            </Text>
                          )}
                          {((task.resultSummary.analysis.auditSummary.unresolved?.length ?? 0) > 0
                            || (task.resultSummary.analysis.auditSummary.limitations?.length ?? 0) > 0) && (
                            <HoverExpandAlert
                              style={{ marginTop: 6 }}
                              type="warning"
                              message="仍有未覆盖到的范围"
                              description={
                                <>
                                  {(task.resultSummary.analysis.auditSummary.unresolved || []).slice(0, 3)
                                    .map((item, index) => {
                                      const copy = describeUnresolvedItem(item);
                                      return (
                                        <div key={`unresolved-${index}`}>
                                          {/* 类别码没有中文映射时降为次要颜色；未覆盖提示本身不丢 */}
                                          <span style={copy.mapped ? undefined : { color: 'var(--ant-color-text-tertiary, #8c8c8c)' }}>
                                            {copy.kindLabel}
                                          </span>
                                          ：{humanizeTechnicalText(copy.detail)}
                                        </div>
                                      );
                                    })}
                                  {(task.resultSummary.analysis.auditSummary.limitations || []).slice(0, 2)
                                    .map((text, index) => <div key={`limitation-${index}`}>{humanizeTechnicalText(text)}</div>)}
                                </>
                              }
                            />
                          )}
                        </div>
                      )}
                      {!task.resultSummary.analysis?.auditSummary && task.status === 'success' && (
                        // TODO-160 出口强制：成功任务无覆盖声明（早于协议的历史数据）——
                        // 显示「该任务早于覆盖统计功能上线」，不得当作覆盖完成
                        <div style={{ marginTop: 10 }}>
                          <Tag color="default" title="本任务早于覆盖声明机制上线，不代表已完整覆盖">
                            该任务早于覆盖统计功能上线
                          </Tag>
                        </div>
                      )}
                      {task.resultSummary.analysis?.degradedReason
                        && task.resultSummary.analysis?.effectiveEngine
                        && task.resultSummary.analysis.effectiveEngine !== task.resultSummary.analysis.requestedEngine && (
                        <HoverExpandAlert
                          style={{ marginTop: 8 }}
                          type="warning"
                          message="引擎降级"
                          description={humanizeTechnicalText(`请求 ${task.resultSummary.analysis.requestedEngine}，实际 ${task.resultSummary.analysis.effectiveEngine}：${task.resultSummary.analysis.degradedReason}`)}
                        />
                      )}
                      {task.resultSummary.completeness === 'PARTIAL' && (
                        <HoverExpandAlert
                          style={{ marginTop: 8 }}
                          type="warning"
                          message={
                            (task.resultSummary.totalVulnerabilities ?? 0) === 0
                              ? '扫描不完整，未分析完的范围不能当作零漏洞'
                              : '扫描部分完成'
                          }
                          description={
                            <>
                              {(() => {
                                const stage = task.resultSummary?.analysis?.metrics?.stageMetrics;
                                const unreadSinks = stage?.unanalyzedSinkCount ?? 0;
                                const unreadPaths = stage?.unanalyzedPathCount ?? 0;
                                if (unreadSinks > 0 || unreadPaths > 0) {
                                  return (
                                    <div>
                                      已分析危险操作 {stage?.analyzedSinkCount ?? 0}，未分析危险操作 {unreadSinks}
                                      ；已分析路径 {stage?.analyzedPathCount ?? 0}，未分析路径 {unreadPaths}
                                    </div>
                                  );
                                }
                                return null;
                              })()}
                              {task.resultSummary.warnings?.slice(0, 3).map((warning, index) => (
                                <div key={`${warning.code || 'warning'}-${index}`}>
                                  {/* 后端告警原文可能带内部词（sink / 分片 / INV-1 等），过一遍替换表 */}
                                  {humanizeTechnicalText(warning.message) || warning.code || '未知分析告警'}
                                  {warning.count && warning.count > 1 ? `（${warning.count} 项）` : ''}
                                </div>
                              ))}
                            </>
                          }
                        />
                      )}
                    </div>
                  )}
                </div>
              </List.Item>
                );
              })()
            )}
          />
        )}
      </Card>
      <WorkerLogDrawer
        taskId={workerLogTaskId}
        open={workerLogTaskId != null}
        onClose={() => setWorkerLogTaskId(null)}
      />
    </div>
  );
};

export default AuditTasks;
