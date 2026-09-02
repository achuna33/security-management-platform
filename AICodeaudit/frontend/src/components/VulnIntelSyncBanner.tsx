import React from 'react';
import { Alert, Progress, Space, Typography } from 'antd';
import { CloudSyncOutlined } from '@ant-design/icons';
import { stageLabel, useVulnIntelSync, vulnIntelProgressProps } from '../contexts/VulnIntelSyncContext';

const { Text } = Typography;

const VulnIntelSyncBanner: React.FC = () => {
  const { status, syncing } = useVulnIntelSync();

  if (!syncing || !status?.activeRun) {
    return null;
  }

  const run = status.activeRun;
  const percent = status.progressPercent ?? run.progressPercent ?? 0;
  const entries = run.entriesUpserted ?? 0;
  const progressProps = vulnIntelProgressProps(run, percent);

  return (
    <Alert
      type="info"
      showIcon
      icon={<CloudSyncOutlined spin />}
      style={{ marginBottom: 16 }}
      message={
        <Space direction="vertical" size={8} style={{ width: '100%' }}>
          <Text strong>{stageLabel(run)}</Text>
          <Progress
            percent={progressProps.percent}
            status="active"
            strokeColor={{ from: '#108ee9', to: '#87d068' }}
            format={progressProps.format}
          />
          <Text type="secondary" style={{ fontSize: 12 }}>
            已写入 {entries.toLocaleString()} 条漏洞记录 · 任务在后台运行，可切换页面
          </Text>
        </Space>
      }
    />
  );
};

export default VulnIntelSyncBanner;
