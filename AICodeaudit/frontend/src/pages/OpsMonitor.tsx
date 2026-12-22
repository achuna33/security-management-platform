import React, { useMemo } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Tooltip } from 'antd';
import {
  ApiOutlined,
  AuditOutlined,
  ClusterOutlined,
  DesktopOutlined,
  FileTextOutlined,
  FundOutlined,
  ProfileOutlined,
  RadarChartOutlined,
} from '@ant-design/icons';
import TaskMonitor from './TaskMonitor';
import ResourceMonitor from './ResourceMonitor';
import HostResourceMonitor from './HostResourceMonitor';
import ConnectionStatusMonitor from './ConnectionStatusMonitor';
import EngineStatusMonitor from './EngineStatusMonitor';
import AlertPanel from './AlertPanel';
import TokenUsagePanel from './TokenUsagePanel';
import AiAuditLogsPanel from './settings/AiAuditLogsPanel';
import SystemLogViewerPanel from './settings/SystemLogViewerPanel';
import { canViewAiAuditLogs, canViewSystemLogs, hasMenu } from '../utils/authz';

const OPS_TAB_KEYS = ['tasks', 'service', 'host', 'links', 'engines', 'tokens', 'logs', 'ai-logs'] as const;
export type OpsTabKey = (typeof OPS_TAB_KEYS)[number];

const OPS_TABS: {
  key: OpsTabKey;
  index: string;
  label: string;
  menuKey: string;
  hint: string;
  icon: React.ReactNode;
  /** 通道级可见性（缺省按 menuKey / system_monitor）；两个日志通道沿用各自的日志查看权限 */
  visible?: () => boolean;
}[] = [
  { key: 'tasks', index: '01', label: '任务', menuKey: 'system_monitor_task', hint: '扫描队列', icon: <AuditOutlined /> },
  { key: 'service', index: '02', label: '服务', menuKey: 'system_monitor_resource', hint: '并发与阶段', icon: <ClusterOutlined /> },
  { key: 'host', index: '03', label: '主机', menuKey: 'system_monitor_host', hint: 'CPU / 内存', icon: <DesktopOutlined /> },
  { key: 'links', index: '04', label: '连接', menuKey: 'system_monitor_connection', hint: '依赖探活', icon: <ApiOutlined /> },
  { key: 'engines', index: '05', label: '扫描引擎', menuKey: 'system_monitor_connection', hint: '心跳存活', icon: <RadarChartOutlined /> },
  { key: 'tokens', index: '06', label: 'Token 用量', menuKey: 'system_monitor_resource', hint: 'AI 调用消耗', icon: <FundOutlined /> },
  // 设置页重构：日志是观测数据不是设置项，系统日志查看器从「平台设置 → 日志与维护」迁到这里（?tab=logs）
  { key: 'logs', index: '07', label: '系统日志', menuKey: 'system_monitor', hint: '日志文件尾部', icon: <ProfileOutlined />, visible: canViewSystemLogs },
  // 2026-12-17 工作台整改 D4：AI 审计事件轨迹从 AI 审计工作台顶栏移到运维监控（排障用途）
  { key: 'ai-logs', index: '08', label: 'AI 审计日志', menuKey: 'system_monitor', hint: '技能命中 / 模型解析 / 审计事件', icon: <FileTextOutlined />, visible: canViewAiAuditLogs },
];

const isTabVisible = (tab: (typeof OPS_TABS)[number]): boolean =>
  tab.visible ? tab.visible() : hasMenu(tab.menuKey) || hasMenu('system_monitor');

/**
 * 运维监控 — 遥测工作台。
 * 侧栏一个入口；通道轨切换任务 / 服务 / 主机 / 连接 / 扫描引擎 / Token / 日志。
 */
const OpsMonitor: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();

  const visibleTabs = useMemo(
    () => OPS_TABS.filter(isTabVisible),
    []
  );

  const tabFromUrl = searchParams.get('tab');
  const urlTab = OPS_TAB_KEYS.includes(tabFromUrl as OpsTabKey)
    ? (tabFromUrl as OpsTabKey)
    : null;

  const activeTab = useMemo(() => {
    if (urlTab && visibleTabs.some((tab) => tab.key === urlTab)) return urlTab;
    return visibleTabs[0]?.key ?? 'tasks';
  }, [urlTab, visibleTabs]);

  if (visibleTabs.length === 0) return null;

  const selectTab = (nextTab: OpsTabKey) => {
    // 保留 projectId 等既有参数：AI 审计日志通道按项目过滤时，来回切换通道不丢项目
    const next = new URLSearchParams(searchParams);
    if (nextTab === visibleTabs[0]?.key) next.delete('tab'); else next.set('tab', nextTab);
    setSearchParams(next, { replace: true });
  };

  const onTabListKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    const keys = visibleTabs.map((tab) => tab.key);
    const index = keys.indexOf(activeTab);
    if (index < 0) return;

    let next = index;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
      next = (index + 1) % keys.length;
    } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
      next = (index - 1 + keys.length) % keys.length;
    } else if (event.key === 'Home') {
      next = 0;
    } else if (event.key === 'End') {
      next = keys.length - 1;
    } else {
      return;
    }

    event.preventDefault();
    const nextKey = keys[next];
    selectTab(nextKey);
    window.requestAnimationFrame(() => {
      document.getElementById(`ops-tab-${nextKey}`)?.focus();
    });
  };

  // 通道超过 7 个（加入系统日志后共 8 个）时单行放不下四字标签，折成等宽的两行；7 个及以内保持单行
  const channelCount = visibleTabs.length;
  const channelCols = channelCount > 7 ? Math.ceil(channelCount / 2) : channelCount;
  const rowFlags = (index: number) => ({
    rowEnd: (index + 1) % channelCols === 0 || index === channelCount - 1,
    rowBelow: index + channelCols < channelCount,
  });

  return (
    <div className="ops-monitor">
      <header className="ops-monitor__head">
        <div className="ops-monitor__title-row">
          <span className="ops-monitor__eyebrow">TELEMETRY</span>
          <h1 className="ops-monitor__title">运维监控</h1>
          <Tooltip title="本页数据由各面板按固定周期自动刷新（任务 / 服务 / 主机 5 秒，引擎与告警 10 秒，Token 用量 60 秒），不是实时推送；每个面板右上角标有最近一次成功更新的时间。">
            <span className="ops-live">
              <span className="ops-live-dot" aria-hidden />
              LIVE
            </span>
          </Tooltip>
        </div>
        <p className="ops-monitor__lede">扫描队列、服务并发、主机负载、依赖探活、扫描引擎存活、AI 用量、系统日志与 AI 审计日志</p>
      </header>

      <AlertPanel />

      <div className="ops-monitor__frame">
        <div
          role="tablist"
          aria-label="运维监控通道"
          className="ops-channels"
          style={{ '--ops-channel-count': channelCount, '--ops-channel-cols': channelCols } as React.CSSProperties}
          onKeyDown={onTabListKeyDown}
        >
          {visibleTabs.map((tab, index) => {
            const active = tab.key === activeTab;
            const { rowEnd, rowBelow } = rowFlags(index);
            return (
              <button
                key={tab.key}
                id={`ops-tab-${tab.key}`}
                type="button"
                role="tab"
                aria-selected={active}
                aria-controls={`ops-panel-${tab.key}`}
                tabIndex={active ? 0 : -1}
                onClick={() => selectTab(tab.key)}
                className={[
                  'ops-channel',
                  active ? 'is-active' : '',
                  rowEnd ? 'ops-channel--row-end' : '',
                  rowBelow ? 'ops-channel--row-below' : '',
                ]
                  .filter(Boolean)
                  .join(' ')}
              >
                <span className="ops-channel__index">{tab.index}</span>
                <span className="ops-channel__body">
                  <span className="ops-channel__label">
                    <span className="ops-channel__icon" aria-hidden>
                      {tab.icon}
                    </span>
                    {tab.label}
                  </span>
                  <span className="ops-channel__hint">{tab.hint}</span>
                </span>
              </button>
            );
          })}
        </div>

        <div
          id={`ops-panel-${activeTab}`}
          role="tabpanel"
          aria-labelledby={`ops-tab-${activeTab}`}
          className="ops-panel scope-grid"
        >
          {activeTab === 'tasks' && <TaskMonitor embedded />}
          {activeTab === 'service' && <ResourceMonitor embedded />}
          {activeTab === 'host' && <HostResourceMonitor embedded />}
          {activeTab === 'links' && <ConnectionStatusMonitor embedded />}
          {activeTab === 'engines' && <EngineStatusMonitor embedded />}
          {activeTab === 'tokens' && <TokenUsagePanel embedded />}
          {activeTab === 'logs' && <SystemLogViewerPanel />}
          {activeTab === 'ai-logs' && <AiAuditLogsPanel />}
        </div>
      </div>
    </div>
  );
};

export default OpsMonitor;
