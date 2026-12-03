import React, { useCallback, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Space, Switch, Tag, Typography } from 'antd';
import WorkbenchPageHeader from '../components/WorkbenchPageHeader';
import GlobalLedgerQueue from '../components/finding/queue/GlobalLedgerQueue';
import VulnerabilitySnapshotTable from './VulnerabilitySnapshotTable';

const { Text } = Typography;

/** 「按检测行查看」的会话记忆：只在当前浏览器会话内生效（关闭标签页即还原）。 */
const SNAPSHOT_VIEW_SESSION_KEY = 'vulnerabilities_view_snapshot_rows';

const readSnapshotView = (): boolean => {
  try {
    return sessionStorage.getItem(SNAPSHOT_VIEW_SESSION_KEY) === '1';
  } catch {
    return false;
  }
};

/**
 * 扫描漏洞（全部项目，设计 v2 §6.1 P0-1 收口）。
 *
 * - 默认视图是跨项目台账队列（GlobalLedgerQueue）：五个头数 + 队列表格 + 统一处置弹窗；
 * - 右上角次要开关「按检测行查看」展开原快照行表格（专家出口，保留展开论证卡 /
 *   HYBRID 双证据卡 / AI 结论卡 / 源码查看 / 筛选模板 / 互证冲突），再点切回；
 * - 路由 /vulnerabilities、menuKey= vulnerabilities、页头与侧栏同名「扫描漏洞」均不变。
 */
const Vulnerabilities: React.FC = () => {
  const [searchParams] = useSearchParams();
  const severityParam = searchParams.get('severity');
  const [showSnapshotRows, setShowSnapshotRows] = useState<boolean>(readSnapshotView);

  const toggleSnapshotRows = useCallback((next: boolean): void => {
    setShowSnapshotRows(next);
    try {
      sessionStorage.setItem(SNAPSHOT_VIEW_SESSION_KEY, next ? '1' : '0');
    } catch {
      // 会话存储不可用时只影响记忆，不影响切换
    }
  }, []);

  return (
    <div className="workbench-page vulnerabilities-workbench">
      <WorkbenchPageHeader
        eyebrow="VULNERABILITY FINDINGS"
        title="扫描漏洞"
        description="全部项目的漏洞台账：未关闭、逾期与确认之后该做什么，先看这里；处理状态变更需要理由并留痕。"
        actions={
          <Space size="small">
            <Tag color="blue" style={{ margin: 0 }}>范围：全部项目</Tag>
            <Text type="secondary" style={{ fontSize: 12 }}>按检测行查看</Text>
            <Switch
              aria-label="按检测行查看"
              checked={showSnapshotRows}
              onChange={toggleSnapshotRows}
              size="small"
            />
          </Space>
        }
      />
      {showSnapshotRows ? <VulnerabilitySnapshotTable initialSeverity={severityParam} /> : <GlobalLedgerQueue />}
    </div>
  );
};

export default Vulnerabilities;
