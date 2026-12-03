import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Alert, Button, Card, Col, Empty, Row, Select, Space, Table, Tag, Tooltip, Typography } from 'antd';
import { ReloadOutlined, RightOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { get } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';
import { usePageStyles } from '../../hooks/usePageStyles';
import {
  aiAgreementText,
  aiAgreementTip,
  countText,
  diffText,
  firstConclusionMedianHoursText,
  HIGH_OPEN_LABEL,
  HIGH_OPEN_TIP,
  scanCompleteness,
  sortSystems,
  type GovernanceResponse,
  type GovernanceSystem,
} from './governanceModel';

const { Text } = Typography;

/**
 * 治理视角：管理层一屏答出"高危未关闭 N、超期 M、集中在哪些系统"。
 * 全部按台账口径计数；取不到的数字显示「—」并说明原因，不显示无说明的 0。
 */
const GovernancePanel: React.FC = () => {
  const tokens = useThemeTokens();
  const ps = usePageStyles();
  const navigate = useNavigate();
  const [data, setData] = useState<GovernanceResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [businessLineId, setBusinessLineId] = useState<string>('');

  const load = useCallback(async (lineId: string) => {
    setLoading(true);
    setError(null);
    try {
      const query = lineId ? `?businessLineId=${encodeURIComponent(lineId)}` : '';
      setData(await get<GovernanceResponse>(`/api/dashboard/governance${query}`));
    } catch (err) {
      const status = (err as { status?: number })?.status;
      setError(status === 404
        ? '后端尚未提供治理视角接口，当前只能查看下方的历史累计统计。'
        : err instanceof Error ? err.message : '治理视角数据加载失败');
      setData(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load(businessLineId);
  }, [businessLineId, load]);

  const systems = useMemo(() => sortSystems(data?.systems ?? []), [data]);
  const totals = data?.totals;

  const kpis: Array<{ key: string; label: string; value?: number | null; text?: string; danger?: boolean; tip: string }> = totals
    ? [
        { key: 'critical', label: '严重未关闭', value: totals.criticalOpen, danger: true, tip: HIGH_OPEN_TIP },
        { key: 'high', label: HIGH_OPEN_LABEL, value: totals.highOpen, danger: true, tip: HIGH_OPEN_TIP },
        { key: 'overdue', label: '已逾期', value: totals.overdue, danger: true, tip: '有截止日期且已过期，处理状态为待处理或已确认' },
        { key: 'due', label: '7 日内到期', value: totals.dueWithin7Days, tip: '有截止日期且在 7 天内到期' },
        { key: 'added', label: '较上次新增', value: totals.newSincePrevious, tip: data?.diffAvailable === false ? '部分项目没有可对比的上一次扫描，未计入' : '各项目最近一次成功扫描相对上一次的新增之和' },
        { key: 'incomplete', label: '扫描不完整的系统', value: totals.incompleteScans, danger: true, tip: '最近一次成功扫描报告了未完成的分析范围。未分析的范围不能当作没有漏洞' },
        // 管理视角四指标（v2 设计 §6.5）：后端缺失时一律「—」，不显示无说明的 0
        { key: 'first-conclusion', label: '首次结论时延中位数', value: totals.firstConclusionMedianHours, text: firstConclusionMedianHoursText(totals.firstConclusionMedianHours), tip: '漏洞首次出现到第一条人工结论的中位数（小时）' },
        { key: 'pending-notify', label: '待通报', value: totals.pendingNotify, tip: '已确认且本项目能通报到漏洞运营、但还没有通报出去的漏洞' },
        { key: 'pending-retest', label: '待复测', value: totals.pendingRetest, tip: '已确认、发起过复测、之后还没有完成正式扫描的漏洞' },
        { key: 'ai-agreement', label: 'AI 一致率', value: undefined, text: aiAgreementText(totals.aiAgreement), tip: aiAgreementTip(totals.aiAgreement) },
      ]
    : [];

  const columns = [
    {
      title: '系统',
      dataIndex: 'systemName',
      key: 'systemName',
      render: (_: unknown, row: GovernanceSystem) => (
        <Space size={6} wrap>
          <Text strong>{row.systemName || `系统 #${row.systemId}`}</Text>
          {row.businessLineName && <Tag style={{ margin: 0, fontSize: 11 }}>{row.businessLineName}</Tag>}
          {row.projectCount != null && (
            <Text type="secondary" style={{ fontSize: 11 }}>{row.projectCount} 个项目</Text>
          )}
        </Space>
      ),
    },
    {
      title: '严重未关闭',
      dataIndex: 'criticalOpen',
      key: 'criticalOpen',
      width: 100,
      align: 'right' as const,
      render: (value: number | null) => (
        <Text className="data-mono" style={{ color: value ? tokens.color.risk.critical.fg : undefined }}>{countText(value)}</Text>
      ),
    },
    {
      title: HIGH_OPEN_LABEL,
      dataIndex: 'highOpen',
      key: 'highOpen',
      width: 100,
      align: 'right' as const,
      render: (value: number | null) => (
        <Text className="data-mono" style={{ color: value ? tokens.color.risk.high.fg : undefined }}>{countText(value)}</Text>
      ),
    },
    {
      title: '已逾期',
      dataIndex: 'overdue',
      key: 'overdue',
      width: 84,
      align: 'right' as const,
      render: (value: number | null) => (
        <Text className="data-mono" style={{ color: value ? tokens.color.status.error : undefined }}>{countText(value)}</Text>
          ),
    },
    {
      title: '7 日内到期',
      dataIndex: 'dueWithin7Days',
      key: 'dueWithin7Days',
      width: 96,
      align: 'right' as const,
      render: (value: number | null) => <Text className="data-mono">{countText(value)}</Text>,
    },
    {
      title: '待复核修复',
      dataIndex: 'pendingReverify',
      key: 'pendingReverify',
      width: 96,
      align: 'right' as const,
      render: (value: number | null) => <Text className="data-mono">{countText(value)}</Text>,
    },
    {
      title: '风险接受',
      dataIndex: 'riskAccepted',
      key: 'riskAccepted',
      width: 84,
      align: 'right' as const,
      render: (value: number | null) => <Text className="data-mono">{countText(value)}</Text>,
    },
    {
      title: '较上次',
      dataIndex: 'diffFromPrevious',
      key: 'diffFromPrevious',
      width: 190,
      render: (_: unknown, row: GovernanceSystem) => (
        <Text className="data-mono" style={{ fontSize: 12 }}>
          {diffText(row, data?.diffAvailable)}
        </Text>
      ),
    },
    {
      title: '最近扫描',
      dataIndex: 'lastScanAt',
      key: 'lastScanAt',
      width: 200,
      render: (_: unknown, row: GovernanceSystem) => {
        const completeness = scanCompleteness(row);
        const color = completeness.level === 'warn' ? 'warning' : completeness.level === 'ok' ? 'default' : 'default';
        return (
          <Space size={6} wrap>
            <Text className="data-mono" style={{ fontSize: 12 }}>
              {row.lastScanAt ? row.lastScanAt.replace('T', ' ').slice(0, 16) : '—'}
            </Text>
            <Tooltip title={completeness.tip}>
              <Tag color={color} style={{ margin: 0, fontSize: 11 }}>{completeness.text}</Tag>
            </Tooltip>
          </Space>
        );
      },
    },
    {
      title: '',
      key: 'action',
      width: 72,
      render: (_: unknown, row: GovernanceSystem) => (
        <Button
          type="link"
          size="small"
          style={{ fontSize: 12, padding: 0, height: 'auto' }}
          disabled={row.systemId == null}
          onClick={() => row.systemId != null && navigate(`/system/${row.systemId}`)}
        >
          查看 <RightOutlined style={{ fontSize: 10 }} />
        </Button>
      ),
    },
  ];

  return (
    <Card
      style={{ ...ps.card, marginBottom: 16 }}
      styles={{ body: { padding: 20 } }}
      title={<span style={{ fontSize: 14, fontWeight: 600 }}>治理视角（按漏洞台账统计）</span>}
      extra={
        <Space size={8}>
          <Select
            size="small"
            style={{ minWidth: 160 }}
            value={businessLineId}
            onChange={setBusinessLineId}
            options={[
              { value: '', label: '全部业务线' },
              ...(data?.businessLines ?? []).map((line) => ({
                value: String(line.businessLineId ?? ''),
                label: line.businessLineName || `业务线 #${line.businessLineId}`,
              })),
            ]}
          />
          <Button size="small" icon={<ReloadOutlined />} onClick={() => void load(businessLineId)} loading={loading}>
            刷新
          </Button>
        </Space>
      }
    >
      {error && (
        <Alert
          type="warning"
          showIcon
          message={error}
          style={{ marginBottom: 16 }}
          action={<Button size="small" onClick={() => void load(businessLineId)}>重试</Button>}
        />
      )}

      <Row gutter={[12, 12]} style={{ marginBottom: 16 }}>
        {kpis.map((kpi) => (
          <Col xs={12} md={8} lg={4} key={kpi.key}>
            <Tooltip title={kpi.tip}>
              <div style={{ padding: '10px 12px', border: `1px solid ${tokens.color.border.default}`, borderRadius: 8, height: '100%' }}>
                <Text style={{ fontSize: 12, color: tokens.color.text.secondary }}>{kpi.label}</Text>
                <div
                  className="data-mono"
                  style={{
                    fontSize: 24,
                    lineHeight: 1.3,
                    color: kpi.danger && (kpi.value ?? 0) > 0 ? tokens.color.risk.high.fg : tokens.color.text.primary,
                  }}
                >
                  {kpi.text ?? countText(kpi.value)}
                </div>
              </div>
            </Tooltip>
          </Col>
        ))}
      </Row>

      {loading && !data ? (
        <Table rowKey={(row) => String(row.systemId ?? row.systemName)} size="small" loading dataSource={[]} columns={columns} pagination={false} />
      ) : systems.length === 0 ? (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={businessLineId ? '所选业务线下没有系统' : '还没有系统'}
        />
      ) : (
        <Table
          rowKey={(row) => String(row.systemId ?? row.systemName)}
          size="small"
          loading={loading}
          dataSource={systems}
          columns={columns}
          pagination={{ pageSize: 10, showSizeChanger: false, showTotal: (total) => `共 ${total} 个系统` }}
          scroll={{ x: 980 }}
        />
      )}

      <Text type="secondary" style={{ fontSize: 12 }}>
        口径：未关闭 = 处理状态为待处理、已确认或疑似已修复；高危未关闭 = 未关闭且严重程度为严重或高危。
        「较上次新增」只统计有可比基线的项目。
      </Text>
    </Card>
  );
};

export default GovernancePanel;
