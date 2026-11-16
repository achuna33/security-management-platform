import { useCallback, useEffect, useState } from 'react';
import { Alert, Button, Drawer, Space, Spin, Tag, Timeline, Typography, message } from 'antd';
import { CopyOutlined, ReloadOutlined } from '@ant-design/icons';
import { get } from '../utils/api';
import { formatStageForTaskList, formatStageEventDuration, type StageEvent, type TaskProgressWithEvents } from '../utils/scanTaskProgress';

const { Text } = Typography;

export interface WorkerLogView {
  taskId: number;
  available: boolean;
  content: string;
  truncated: boolean;
  lineCount: number;
  missingReason?: string | null;
}

const TAIL_LINES = 1000;

function stageEventLabel(event: StageEvent): string {
  return formatStageForTaskList(event.stage) || event.stage;
}

interface WorkerLogDrawerProps {
  taskId: number | null;
  open: boolean;
  onClose: () => void;
}

/**
 * 任务维度 worker 日志抽屉（通道契约读取端 UI）：
 * 上半为阶段时间线（各阶段起止+耗时，标注卡点），下半为 worker 日志尾部；
 * 无日志时显式说明原因（未接入通道 / 已按保留期清理）。
 */
export default function WorkerLogDrawer({ taskId, open, onClose }: WorkerLogDrawerProps) {
  const [loading, setLoading] = useState(false);
  const [logView, setLogView] = useState<WorkerLogView | null>(null);
  const [stageEvents, setStageEvents] = useState<StageEvent[]>([]);

  const load = useCallback(async (id: number) => {
    setLoading(true);
    try {
      const [view, progress] = await Promise.all([
        get<WorkerLogView>(`/api/audit-tasks/${id}/worker-logs?tail=${TAIL_LINES}`),
        get<TaskProgressWithEvents>(`/api/audit-tasks/${id}/progress`),
      ]);
      setLogView(view);
      setStageEvents(Array.isArray(progress?.stageEvents) ? progress.stageEvents : []);
    } catch {
      setLogView(null);
      setStageEvents([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (open && taskId != null) {
      load(taskId);
    }
    if (!open) {
      setLogView(null);
      setStageEvents([]);
    }
  }, [open, taskId, load]);

  return (
    <Drawer
      title={`任务 #${taskId ?? ''} · worker 日志`}
      open={open}
      onClose={onClose}
      width={720}
      destroyOnClose
      extra={
        <Space>
          <Button
            size="small"
            icon={<ReloadOutlined />}
            onClick={() => taskId != null && load(taskId)}
          >
            刷新
          </Button>
          {logView?.available && (
            <Button
              size="small"
              icon={<CopyOutlined />}
              onClick={() => {
                navigator.clipboard
                  .writeText(logView.content)
                  .then(() => message.success('日志已复制，可粘贴给 AI 继续诊断'))
                  .catch(() => message.error('复制失败，请手动选择文本'));
              }}
            >
              复制日志
            </Button>
          )}
        </Space>
      }
    >
      {loading ? (
        <div style={{ display: 'flex', justifyContent: 'center', padding: 48 }}>
          <Spin size="large" />
        </div>
      ) : (
        <>
          <Text type="secondary" style={{ display: 'block', marginBottom: 8 }}>
            阶段时间线
          </Text>
          {stageEvents.length === 0 ? (
            <Text type="secondary">暂无阶段事件（旧任务或任务尚未开始）</Text>
          ) : (
            <Timeline
              style={{ marginTop: 8 }}
              items={stageEvents.map((event) => ({
                color: event.terminal ? (event.stage === 'COMPLETED' ? 'green' : 'red') : 'blue',
                children: (
                  <div>
                    <Text strong>{stageEventLabel(event)}</Text>
                    {event.percent != null && (
                      <Tag style={{ marginLeft: 8 }}>{event.percent}%</Tag>
                    )}
                    <div>
                      <Text type="secondary">
                        {event.startedAt ? new Date(event.startedAt).toLocaleString() : ''}
                        {formatStageEventDuration(event) ? ` · 耗时 ${formatStageEventDuration(event)}` : ''}
                      </Text>
                    </div>
                    {event.detail && (
                      <Text type="secondary" style={{ fontSize: 12 }}>
                        {event.detail}
                      </Text>
                    )}
                  </div>
                ),
              }))}
            />
          )}

          <Text type="secondary" style={{ display: 'block', margin: '16px 0 8px' }}>
            worker 日志尾部（最近 {TAIL_LINES} 行）
          </Text>
          {logView == null ? (
            <Alert type="error" showIcon message="日志读取失败，请稍后重试" />
          ) : !logView.available ? (
            <Alert type="info" showIcon message={logView.missingReason || '该任务无 worker 日志'} />
          ) : (
            <>
              {logView.truncated && (
                <Alert
                  type="warning"
                  showIcon
                  style={{ marginBottom: 8 }}
                  message="日志超出保留窗口已截断（保留最近段），完整过程请参考 error_message 尾部"
                />
              )}
              <pre
                style={{
                  margin: 0,
                  padding: 12,
                  background: 'rgba(0, 0, 0, 0.03)',
                  borderRadius: 4,
                  fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
                  fontSize: 12,
                  lineHeight: 1.6,
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-all',
                  maxHeight: 420,
                  overflow: 'auto',
                }}
              >
                {logView.content}
              </pre>
            </>
          )}
        </>
      )}
    </Drawer>
  );
}
