/**
 * 自包含执行黑板 Drawer——按钮 + Drawer + 轮询 + 黑板渲染一体化。
 * 使用方式：在任意页面放 <BlackboardDrawer projectId={projectId} />。
 * 按钮自动出现在其所在位置，点击弹出项目级执行过程黑板。
 */
import React, { useEffect, useState } from 'react';
import { Button, Drawer, Tooltip } from 'antd';
import { FundViewOutlined } from '@ant-design/icons';
import { get } from '../utils/api';
import ExecutionBlackboard from './ExecutionBlackboard';
import { PHASE_META, type ExecutionStep } from '../utils/executionSteps';

export interface BlackboardDrawerProps {
  projectId: string | null;
  /** 按钮尺寸 */
  size?: 'small' | 'middle' | 'large';
  /** 按钮文字（默认「执行黑板」） */
  buttonText?: string;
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

const BlackboardDrawer: React.FC<BlackboardDrawerProps> = ({
  projectId,
  size = 'small',
  buttonText = '执行黑板',
}) => {
  const [open, setOpen] = useState(false);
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
            data.steps.map((s) => ({
              key: s.key,
              label: s.key.startsWith('tool:')
                ? s.key.replace('tool:', '')
                : PHASE_META[s.key]?.label ?? s.key,
              status: s.status as ExecutionStep['status'],
              durationMs: s.durationMs,
              detail: s.detail,
              icon: s.key.startsWith('tool:') ? '🔧' : PHASE_META[s.key]?.icon ?? '⚙️',
              description: PHASE_META[s.key]?.description,
            })),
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
      <Tooltip title="查看 Agent 执行过程的实时黑板（步骤/工具/时延/token）">
        <Button
          size={size}
          icon={<FundViewOutlined />}
          onClick={() => setOpen(true)}
          type={open ? 'primary' : 'default'}
          ghost={open}
        >
          {buttonText}
        </Button>
      </Tooltip>

      <Drawer
        title={
          <span>
            📋 项目执行黑板
            {stats && stats.totalDefects != null && stats.totalDefects > 0 && (
              <span style={{ marginLeft: 12, fontSize: 13, color: '#8c8c8c' }}>
                {stats.completedDefects ?? 0}/{stats.totalDefects} 缺陷
              </span>
            )}
          </span>
        }
        open={open}
        onClose={() => setOpen(false)}
        width={640}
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
            {stats && (stats.chainContractPassed ?? 0) > 0 && (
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
                  🔗 链契约：通过 {stats.chainContractPassed}
                  {(stats.chainContractViolations ?? 0) > 0 &&
                    ` · 漏链 ${stats.chainContractViolations}`}
                  {(stats.chainContractRepaired ?? 0) > 0 &&
                    ` · 修复 ${stats.chainContractRepaired}`}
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
      </Drawer>
    </>
  );
};

export default BlackboardDrawer;
