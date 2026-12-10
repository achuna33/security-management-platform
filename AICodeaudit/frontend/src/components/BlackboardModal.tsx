/**
 * 自包含执行过程弹窗——按钮 + 居中 Modal + 轮询 + 画布流程一体化。
 * 使用方式：在任意页面放 <BlackboardModal projectId={projectId} />。
 * 按钮自动出现在其所在位置，点击弹出居中悬浮窗（不覆盖整个页面）。
 * 面向用户的文案用「执行过程」，不出现「黑板」等内部叫法；工具步骤名走中文映射。
 */
import React, { useEffect, useState } from 'react';
import { Button, Modal, Tooltip } from 'antd';
import { FundViewOutlined, LinkOutlined } from '@ant-design/icons';
import { get } from '../utils/api';
import ExecutionBlackboard from './ExecutionBlackboard';
import BlackboardSummaryBadge from './BlackboardSummaryBadge';
import { PHASE_LABELS, PHASE_META, type ExecutionStep } from '../utils/executionSteps';
import { stepKeyLabel } from '../utils/toolNameLabels';

export interface BlackboardModalProps {
  projectId: string | null;
  /** 按钮尺寸 */
  size?: 'small' | 'middle' | 'large';
  /** 按钮文字（默认「执行过程」） */
  buttonText?: string;
  /** 受控模式：隐藏内置按钮，由外部通过 open 控制弹窗（批次卡片上下文入口用，评审 P1-4b） */
  hideTrigger?: boolean;
  open?: boolean;
  onClose?: () => void;
}

interface ExecApiResponse {
  steps?: Array<{
    key: string;
    status: string;
    durationMs?: number;
    detail?: string;
  }>;
  stats?: {
    totalDefects?: number;
    completedDefects?: number;
    failedDefects?: number;
    skippedDefects?: number;
    llmCalls?: number;
    toolCalls?: number;
    durationMs?: number;
    tokensIn?: number;
    tokensOut?: number;
    chainContractPassed?: number;
    chainContractViolations?: number;
    chainContractRepaired?: number;
  };
}

const BlackboardModal: React.FC<BlackboardModalProps> = ({
  projectId,
  size = 'small',
  buttonText = '执行过程',
  hideTrigger = false,
  open: controlledOpen,
  onClose,
}) => {
  const [internalOpen, setInternalOpen] = useState(false);
  const open = controlledOpen ?? internalOpen;
  const requestClose = () => {
    setInternalOpen(false);
    onClose?.();
  };
  const [steps, setSteps] = useState<ExecutionStep[]>([]);
  const [stats, setStats] = useState<ExecApiResponse['stats'] | null>(null);

  useEffect(() => {
    if (!open || !projectId) {
      setSteps([]);
      setStats(null);
      return;
    }
    let cancelled = false;
    const fetch = () => {
      get<ExecApiResponse>(`/api/ai-audit/projects/${projectId}/execution`)
        .then((data) => {
          if (cancelled || !data?.steps) return;
          setSteps(
            data.steps.map((s) => {
              // 工具步骤名翻成中文；没映射的原样显示并标记，渲染时降为次要颜色
              const display = stepKeyLabel(s.key, PHASE_LABELS);
              return {
                key: s.key,
                label: display.label,
                unmappedLabel: !display.mapped,
                status: s.status as ExecutionStep['status'],
                durationMs: s.durationMs,
                detail: s.detail,
                icon: PHASE_META[s.key]?.icon ?? 'tool',
                description: PHASE_META[s.key]?.description,
              };
            }),
          );
          setStats(data.stats ?? null);
        })
        .catch(() => {});
    };
    fetch();
    const timer = setInterval(fetch, 3000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [open, projectId]);

  return (
    <>
      {!hideTrigger && (
        <Tooltip title="弹窗查看 Agent 执行过程（步骤、工具调用、耗时与 token）">
          <Button
            size={size}
            icon={<FundViewOutlined />}
            onClick={() => setInternalOpen(true)}
            type={open ? 'primary' : 'default'}
            ghost={open}
          >
            {buttonText}
          </Button>
        </Tooltip>
      )}

      <Modal
        title={
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
            <span>项目执行过程</span>
            {stats && stats.totalDefects != null && stats.totalDefects > 0 && (
              <span style={{ fontSize: 13, color: '#8c8c8c' }}>
                {stats.completedDefects ?? 0}/{stats.totalDefects} 条漏洞
                {(stats.failedDefects ?? 0) > 0 && ` · 失败 ${stats.failedDefects}`}
                {(stats.skippedDefects ?? 0) > 0 && ` · 跳过 ${stats.skippedDefects}`}
              </span>
            )}
            {/* TODO-095：调用图摘要（悬停展开构成分布） */}
            <BlackboardSummaryBadge compact />
          </span>
        }
        open={open}
        onCancel={requestClose}
        footer={null}
        width={1060}
        centered
        styles={{ body: { paddingTop: 12 } }}
      >
        {steps.length > 0 ? (
          <>
            <ExecutionBlackboard
              steps={steps}
              stats={
                stats
                  ? {
                      llmCalls: stats.llmCalls,
                      toolCalls: stats.toolCalls,
                      durationMs: stats.durationMs,
                      tokensIn: stats.tokensIn,
                      tokensOut: stats.tokensOut,
                    }
                  : undefined
              }
            />
            {stats && (stats.chainContractPassed ?? 0) + (stats.chainContractViolations ?? 0) > 0 && (
              <div
                style={{
                  marginTop: 12,
                  padding: '8px 12px',
                  background: '#fafafa',
                  borderRadius: 6,
                  fontSize: 12,
                }}
              >
                <div>
                  <LinkOutlined /> 调用链完整性校验：通过 {stats.chainContractPassed}
                  {(stats.chainContractViolations ?? 0) > 0 &&
                    ` · 漏链 ${stats.chainContractViolations}`}
                  {(stats.chainContractRepaired ?? 0) > 0 &&
                    ` · 已补齐 ${stats.chainContractRepaired}`}
                </div>
              </div>
            )}
          </>
        ) : (
          <div
            style={{
              textAlign: 'center',
              padding: '40px 0',
              color: '#8c8c8c',
              fontSize: 13,
            }}
          >
            {projectId
              ? '暂无执行事件——发起扫描或审计后此处实时展示进度'
              : '请先选择项目'}
          </div>
        )}
      </Modal>
    </>
  );
};

export default BlackboardModal;
