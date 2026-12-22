import React, { useCallback, useEffect, useState } from 'react';
import { Button, Card, DatePicker, Input, Select, Space, Spin, Typography, message } from 'antd';
import dayjs from 'dayjs';
import type { Dayjs } from 'dayjs';
import { createAuthHeaders } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';

const { useMessage } = message;
const { Text } = Typography;

type LogType = 'error' | 'audit' | 'info' | 'codeql' | 'scan' | 'vulnintel' | 'ai';

type LineCount = 100 | 500 | 1000 | 5000;

interface SystemLogView {
  content: string;
  resolvedFiles: string[];
  message?: string | null;
  source?: string | null;
}

interface LogQuery {
  type: LogType;
  date: Dayjs;
  lines: LineCount;
}

const DEFAULT_LOG_TYPE: LogType = 'error';
const DEFAULT_LINE_COUNT: LineCount = 500;

const LOG_TYPE_OPTIONS = [
  { label: 'error.log', value: 'error' },
  { label: 'info.log（system.log）', value: 'info' },
  { label: 'audit.log', value: 'audit' },
  { label: 'ai.log', value: 'ai' },
  { label: 'codeql.log', value: 'codeql' },
  { label: 'scan.log', value: 'scan' },
  { label: 'vulnintel.log', value: 'vulnintel' },
];

const LINE_COUNT_OPTIONS: { label: string; value: LineCount }[] = [
  { label: '100', value: 100 },
  { label: '500', value: 500 },
  { label: '1000', value: 1000 },
  { label: '5000', value: 5000 },
];

/**
 * 系统日志查看器：按类型 / 日期读取日志文件尾部。
 * 原在「平台设置 → 日志与维护」下，日志属于观测数据而非设置项，现挂在「运维监控」标签页内。
 * 组件挂载即按默认条件读取一次；筛选条件变更后由「刷新」触发（避免每选一下就打一次接口）。
 */
const SystemLogViewerPanel: React.FC = () => {
  const tokens = useThemeTokens();
  const [messageApi, messageHolder] = useMessage();
  const [logType, setLogType] = useState<LogType>(DEFAULT_LOG_TYPE);
  const [logDate, setLogDate] = useState<Dayjs>(() => dayjs());
  const [lineCount, setLineCount] = useState<LineCount>(DEFAULT_LINE_COUNT);
  const [logContent, setLogContent] = useState('');
  const [resolvedLogFiles, setResolvedLogFiles] = useState<string[]>([]);
  const [logSource, setLogSource] = useState<string | null>(null);
  const [logLoading, setLogLoading] = useState(false);

  const fetchLogs = useCallback(
    async (query: LogQuery) => {
      setLogLoading(true);
      try {
        const params = new URLSearchParams({
          type: query.type,
          date: query.date.format('YYYY-MM-DD'),
          lines: String(query.lines),
        });
        const res = await fetch(`/api/system/logs?${params.toString()}`, {
          headers: createAuthHeaders(),
        });
        const data = (await res.json()) as SystemLogView;
        if (!res.ok) {
          messageApi.error(data.message || `请求失败 (${res.status})`);
          setLogContent('');
          setResolvedLogFiles([]);
          setLogSource(data.source ?? null);
          return;
        }
        if (data.message) {
          messageApi.error(data.message);
          setLogContent('');
          setResolvedLogFiles([]);
          setLogSource(data.source ?? null);
          return;
        }
        setLogContent(data.content ?? '');
        setResolvedLogFiles(data.resolvedFiles ?? []);
        setLogSource(data.source ?? null);
      } catch {
        messageApi.error('加载日志失败');
        setLogContent('');
        setResolvedLogFiles([]);
        setLogSource(null);
      } finally {
        setLogLoading(false);
      }
    },
    [messageApi],
  );

  useEffect(() => {
    void fetchLogs({ type: DEFAULT_LOG_TYPE, date: dayjs(), lines: DEFAULT_LINE_COUNT });
  }, [fetchLogs]);

  return (
    <Card hoverable style={{ borderRadius: '8px' }} title={<Text strong>系统日志</Text>}>
      {/* useMessage 的提示挂载点：不渲染它，加载失败时就没有任何提示 */}
      {messageHolder}
      <Typography.Paragraph type="secondary" style={{ marginBottom: 16 }}>
        按类型与日期查看日志尾部。「info.log」对应实际文件 <Text code>system.log</Text>。
        error / info / audit / ai 来自平台核心；scan / codeql / vulnintel 在配置了扫描编排地址时从编排服务读取，否则仍读本机。
        Docker 部署下平台核心默认启用 JSON 结构化日志（每行一条 JSON，含{' '}
        <Text code>@timestamp</Text>、<Text code>level</Text>、<Text code>requestId</Text> 等字段）。
      </Typography.Paragraph>
      <Space wrap align="center" style={{ marginBottom: 16 }}>
        <span>
          <Text>类型</Text>
          <Select<LogType>
            aria-label="日志类型"
            style={{ width: 220, marginLeft: 8 }}
            value={logType}
            onChange={setLogType}
            options={LOG_TYPE_OPTIONS}
          />
        </span>
        <span>
          <Text>日期</Text>
          <DatePicker
            aria-label="日志日期"
            style={{ marginLeft: 8 }}
            value={logDate}
            onChange={(d) => setLogDate(d || dayjs())}
            format="YYYY-MM-DD"
            allowClear={false}
          />
        </span>
        <span>
          <Text>行数</Text>
          <Select<LineCount>
            aria-label="日志行数"
            style={{ width: 100, marginLeft: 8 }}
            value={lineCount}
            onChange={setLineCount}
            options={LINE_COUNT_OPTIONS}
          />
        </span>
        <Button type="primary" onClick={() => void fetchLogs({ type: logType, date: logDate, lines: lineCount })} loading={logLoading}>
          刷新
        </Button>
      </Space>
      {(logSource || resolvedLogFiles.length > 0) && (
        <Typography.Paragraph type="secondary" style={{ marginBottom: 8, fontSize: 12 }}>
          {logSource ? `来源：${logSource === 'scan-orch' ? '扫描编排' : '平台核心'}` : null}
          {logSource && resolvedLogFiles.length > 0 ? '　' : null}
          {resolvedLogFiles.length > 0 ? `已读文件：${resolvedLogFiles.join(', ')}` : null}
        </Typography.Paragraph>
      )}
      <Spin spinning={logLoading}>
        <Input.TextArea
          readOnly
          aria-label="日志内容"
          value={logContent}
          placeholder={logLoading ? '加载中…' : '暂无内容'}
          style={{
            fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
            fontSize: 12,
            lineHeight: 1.5,
            minHeight: 'min(70vh, 600px)',
            background: tokens.code.bg,
            color: tokens.color.text.primary,
            resize: 'vertical',
          }}
        />
      </Spin>
    </Card>
  );
};

export default SystemLogViewerPanel;
