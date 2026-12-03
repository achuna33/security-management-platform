/**
 * S6/TODO-074：审计计划页——范围定义权移交后的可视化（方案 06 §4.4）。
 * 计划概览（模式/来源分布环图/必检项计数/截断标注）+ 单元表（来源/状态/深度/优先级）
 * + 必检项缺口告警 + 信任边界配置入口。空计划/开关关闭显示引导空态。
 */
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Descriptions,
  Drawer,
  Empty,
  Progress,
  Row,
  Space,
  Spin,
  Table,
  Tabs,
  Tag,
  Typography,
  message,
} from 'antd';
import { SafetyOutlined, SettingOutlined } from '@ant-design/icons';
import { useSearchParams } from 'react-router-dom';
import { get } from '../utils/api';
import AuditPlanV2Panel from '../components/entryPatrol/AuditPlanV2Panel';
import {
  allCaliberRate,
  coverageText,
  deepCaliberRate,
  formatDuration,
  skipReasonLabel,
  mandatoryGapText,
  originLabel,
  originPieData,
  unitStatusColor,
  unitStatusLabel,
  PLAN_ORIGIN_META,
} from '../utils/auditPlan';
import type { AuditPlanSummary, AuditPlanUnitView, CoverageReport, PlansResponse, PlanUnitsResponse } from '../utils/auditPlan';

const { Text, Title } = Typography;

/** 来源分布简化环图（不引入 echarts——Tag 权重替代，与图例风格一致） */
const OriginDistribution: React.FC<{ dist?: Record<string, number> | null }> = ({ dist }) => {
  const data = originPieData(dist);
  if (data.length === 0) return null;
  const max = Math.max(...data.map((d) => d.value));
  return (
    <Space wrap size={4}>
      {data.map((item) => {
        const originKey = Object.keys(PLAN_ORIGIN_META).find(
          (k) => PLAN_ORIGIN_META[k].label === item.name,
        );
        const color = originKey ? PLAN_ORIGIN_META[originKey]?.color : 'default';
        return (
          <Tag key={item.name} color={color} style={{ margin: 0 }}>
            {item.name} <Text strong>{item.value}</Text>
            {item.value === max && <Text type="secondary"> ·max</Text>}
          </Tag>
        );
      })}
    </Space>
  );
};

const AuditPlan: React.FC = () => {
  const [searchParams] = useSearchParams();
  const projectId = searchParams.get('projectId');
  const [plans, setPlans] = useState<AuditPlanSummary[] | null>(null);
  const [selectedPlanId, setSelectedPlanId] = useState<number | null>(null);
  const [units, setUnits] = useState<AuditPlanUnitView[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [unitsLoading, setUnitsLoading] = useState(false);
  const [originFilter, setOriginFilter] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<string | null>(null);
  const [coverageData, setCoverageData] = useState<CoverageReport | null>(null);
  const [coverageLoading, setCoverageLoading] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);

  const fetchPlans = useCallback(async () => {
    if (!projectId) return;
    setLoading(true);
    try {
      const data = await get<PlansResponse>(`/api/ai-audit/projects/${projectId}/plans`);
      setPlans(data?.plans?.length ? data.plans : []);
    } catch {
      setPlans([]);
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    void fetchPlans();
  }, [fetchPlans]);

  const fetchUnits = useCallback(async (planId: number) => {
    setUnitsLoading(true);
    setSelectedPlanId(planId);
    if (plans?.find((plan) => plan.id === planId)?.contractVersion === 2) {
      setUnits(null);
      setCoverageData(null);
      setUnitsLoading(false);
      return;
    }
    try {
      const data = await get<PlanUnitsResponse>(`/api/ai-audit/plans/${planId}/units`);
      setUnits(data?.units?.length ? data.units : []);
    } catch {
      setUnits([]);
    } finally {
      setUnitsLoading(false);
    }
    // S7：同时拉覆盖台账
    setCoverageLoading(true);
    try {
      const cov = await get<CoverageReport>(`/api/ai-audit/plans/${planId}/coverage`);
      setCoverageData(cov);
    } catch {
      setCoverageData(null);
    } finally {
      setCoverageLoading(false);
    }
  }, [plans]);

  useEffect(() => {
    if (plans && plans.length > 0 && plans[0]?.id != null && selectedPlanId == null) {
      void fetchUnits(plans[0].id);
    }
  }, [plans, selectedPlanId, fetchUnits]);

  const filteredUnits = useMemo(() => {
    if (!units) return [];
    return units.filter((unit) => {
      if (originFilter && !unit.origins.includes(originFilter)) return false;
      if (statusFilter && unit.status !== statusFilter) return false;
      return true;
    });
  }, [units, originFilter, statusFilter]);

  const allOrigins = useMemo(() => {
    const set = new Set<string>();
    (units || []).forEach((u) => u.origins.forEach((o) => set.add(o)));
    return Array.from(set);
  }, [units]);

  const allStatuses = useMemo(() => {
    const set = new Set<string>();
    (units || []).forEach((u) => u.status && set.add(u.status));
    return Array.from(set);
  }, [units]);

  if (!projectId) {
    return (
      <Card>
        <Empty description="缺少 projectId 参数——请从项目详情页进入审计计划" />
      </Card>
    );
  }

  if (loading) {
    return (
      <Card>
        <Spin tip="加载审计计划…" />
      </Card>
    );
  }

  if (!plans || plans.length === 0) {
    return (
      <Card>
        <Empty
          description={
            <span>
              本项目暂无审计计划
              <br />
              <Text type="secondary" style={{ fontSize: 12 }}>
                计划在批量审计启动时自动生成（ai.audit.plan-enabled=true）
              </Text>
            </span>
          }
        />
      </Card>
    );
  }

  const latestPlan = plans.find((plan) => plan.id === selectedPlanId) ?? plans[0];
  const gapText = mandatoryGapText(latestPlan?.mandatoryMissing ?? 0);

  const uncoveredCount = coverageData?.uncoveredUnits?.length ?? 0;
  const coveragePercent = Math.round((coverageData?.coverageRate ?? 0) * 100);

  return (
    <div style={{ padding: '0 4px' }}>
      {/* 必检项缺口告警 */}
      {latestPlan.contractVersion !== 2 && gapText && (
        <Alert
          type="error"
          showIcon
          icon={<SafetyOutlined />}
          message="审计计划的必检项未全部完成"
          description={gapText}
          style={{ marginBottom: 12 }}
        />
      )}

      {/* 计划概览 */}
      <Card size="small" style={{ marginBottom: 12 }}>
        <Title level={5} style={{ marginTop: 0, marginBottom: 12 }}>审计计划概览</Title>
        <Row gutter={[12, 12]}>
          {(plans || []).slice(0, 3).map((plan) => (
            <Col key={plan.id} xs={24} md={8}>
              <Card
                size="small"
                hoverable
                onClick={() => void fetchUnits(plan.id)}
                style={{
                  border: selectedPlanId === plan.id ? '2px solid #1677ff' : undefined,
                }}
              >
                <Descriptions column={1} size="small">
                  <Descriptions.Item label="计划 ID">{plan.id}</Descriptions.Item>
                  <Descriptions.Item label="模式">
                    <Tag color={plan.mode === 'STRUCTURED' ? 'blue' : 'default'}>
                      {plan.mode === 'STRUCTURED' ? '多源合成' : 'SAST 兼容'}
                    </Tag>
                  </Descriptions.Item>
                  <Descriptions.Item label="状态">
                    <Tag color={plan.status === 'COMPLETED' ? 'success' : 'processing'}>
                      {plan.status === 'COMPLETED' ? '已完结' : '进行中'}
                    </Tag>
                  </Descriptions.Item>
                  <Descriptions.Item label="单元数">
                    {plan.unitCount ?? '--'}
                    {plan.truncated && (
                      <Tag color="orange" style={{ marginLeft: 6 }}>已截断</Tag>
                    )}
                  </Descriptions.Item>
                  <Descriptions.Item label="必检项">
                    <Text strong>{plan.mandatoryCount ?? 0}</Text>
                    {plan.mandatoryMissing != null && plan.mandatoryMissing > 0 && (
                      <Tag color="red" style={{ marginLeft: 6 }}>未完成 {plan.mandatoryMissing}</Tag>
                    )}
                  </Descriptions.Item>
                  <Descriptions.Item label="必检项完成率">
                    {coverageText(plan.mandatoryDispositionRate)}
                  </Descriptions.Item>
                </Descriptions>
                <div style={{ marginTop: 8 }}>
                  <OriginDistribution dist={plan.originDist} />
                </div>
              </Card>
            </Col>
          ))}
        </Row>
      </Card>

      {latestPlan.contractVersion === 2 ? (
        <AuditPlanV2Panel key={latestPlan.id} planId={latestPlan.id} />
      ) : <>
      {/* 单元表 */}
      <Card size="small">
        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
          <Title level={5} style={{ margin: 0 }}>计划单元明细</Title>
          <Space>
            <Button
              size="small"
              type={originFilter ? 'primary' : 'default'}
              onClick={() => {
                const next = allOrigins[(allOrigins.indexOf(originFilter ?? '') + 1) % (allOrigins.length + 1)];
                setOriginFilter(next ?? null);
              }}
            >
              来源：{originFilter ? originLabel(originFilter) : '全部'}
            </Button>
            <Button
              size="small"
              type={statusFilter ? 'primary' : 'default'}
              onClick={() => {
                const next =
                  allStatuses[(allStatuses.indexOf(statusFilter ?? '') + 1) % (allStatuses.length + 1)];
                setStatusFilter(next ?? null);
              }}
            >
              状态：{statusFilter ? unitStatusLabel(statusFilter) : '全部'}
            </Button>
            <Button size="small" icon={<SettingOutlined />} onClick={() => message.info('信任边界配置入口：项目配置 → 信任边界')}>
              信任边界
            </Button>
          </Space>
        </div>
        {unitsLoading ? (
          <Spin tip="加载单元…" />
        ) : (
          <Table<AuditPlanUnitView>
            size="small"
            dataSource={filteredUnits}
            rowKey="unitKey"
            pagination={{ pageSize: 20, showSizeChanger: false }}
            columns={[
              {
                title: '单元',
                dataIndex: 'unitKey',
                key: 'unitKey',
                ellipsis: true,
                width: '30%',
                render: (key: string, unit) => (
                  <Space>
                    {unit.mandatory && <Tag color="red" style={{ margin: 0 }} title="必检项">★</Tag>}
                    <Text code style={{ fontSize: 11 }}>{key}</Text>
                  </Space>
                ),
              },
              {
                title: '来源',
                dataIndex: 'origins',
                key: 'origins',
                width: '20%',
                render: (origins: string[]) => (
                  <Space wrap size={2}>
                    {origins.map((o) => (
                      <Tag key={o} color={PLAN_ORIGIN_META[o]?.color ?? 'default'} style={{ margin: 0 }}>
                        {originLabel(o)}
                      </Tag>
                    ))}
                  </Space>
                ),
              },
              {
                title: '深度',
                dataIndex: 'depth',
                key: 'depth',
                width: '10%',
                render: (depth: string | null) => {
                  if (!depth) return '--';
                  const label = depth === 'DEEP' ? '深审' : depth === 'SAMPLE' ? '抽样' : '增量';
                  const color = depth === 'DEEP' ? 'red' : depth === 'SAMPLE' ? 'orange' : 'green';
                  return <Tag color={color}>{label}</Tag>;
                },
              },
              {
                title: '状态',
                dataIndex: 'status',
                key: 'status',
                width: '12%',
                render: (status: string | null) => (
                  <Tag color={unitStatusColor(status)}>{unitStatusLabel(status)}</Tag>
                ),
              },
              {
                title: '优先级',
                dataIndex: 'priority',
                key: 'priority',
                width: '10%',
                render: (p: number | null) =>
                  p != null ? <Text>{(p * 100).toFixed(0)}</Text> : '--',
              },
            ]}
          />
        )}
      </Card>

      {/* S7：执行台账（叠加在计划页同一视图） */}
      <Card size="small" style={{ marginTop: 12 }}>
        <Tabs
          items={[
            {
              key: 'ledger',
              label: '执行台账',
              children: (
                <div>
                  {coverageLoading ? (
                    <Spin tip="加载台账…" />
                  ) : coverageData ? (
                    <Row gutter={[12, 12]}>
                      <Col xs={24} md={6}>
                        {/* 覆盖率进度环 */}
                        <div style={{ textAlign: 'center', padding: '12px 0' }}>
                          <Progress
                            type="circle"
                            percent={coveragePercent}
                            size={80}
                            strokeColor={coveragePercent >= 80 ? '#52c41a' : coveragePercent >= 50 ? '#faad14' : '#ff4d4f'}
                          />
                          <div style={{ marginTop: 4 }}>
                            <Text type="secondary" style={{ fontSize: 12 }}>
                              全口径（含跳过）：{coverageData.audited ?? 0}/{coverageData.totalUnits ?? 0}
                            </Text>
                          </div>
                          {(() => {
                            const deepRate = deepCaliberRate(coverageData.depthDist);
                            if (deepRate == null) return null;
                            const deepPercent = Math.round(deepRate * 100);
                            return (
                              <>
                                <Progress
                                  type="circle"
                                  percent={deepPercent}
                                  size={56}
                                  strokeColor="#1677ff"
                                  style={{ marginLeft: 8 }}
                                />
                                <div style={{ marginTop: 2 }}>
                                  <Text type="secondary" style={{ fontSize: 11, color: '#1677ff' }}>
                                    DEEP 口径：{coverageData.depthDist?.DEEP?.audited ?? 0}/{coverageData.depthDist?.DEEP?.total ?? 0}
                                  </Text>
                                </div>
                              </>
                            );
                          })()}
                        </div>
                      </Col>
                      <Col xs={24} md={6}>
                        {/* 跳过原因分布 */}
                        <Text strong style={{ fontSize: 12 }}>跳过原因分布</Text>
                        <div style={{ marginTop: 8 }}>
                          {coverageData.skipReasons && Object.keys(coverageData.skipReasons).length > 0 ? (
                            Object.entries(coverageData.skipReasons).map(([reason, count]) => (
                              <Tag key={reason} color="warning" style={{ margin: 4 }}>
                                {skipReasonLabel(reason)}: {count}
                              </Tag>
                            ))
                          ) : (
                            <Text type="secondary" style={{ fontSize: 12 }}>无跳过</Text>
                          )}
                        </div>
                      </Col>
                      <Col xs={24} md={6}>
                        {/* 成本汇总 */}
                        <Text strong style={{ fontSize: 12 }}>成本汇总</Text>
                        <Descriptions column={1} size="small" style={{ marginTop: 8 }}>
                          <Descriptions.Item label="LLM 调用">
                            {coverageData.cost?.llmCalls ?? 0} 次
                          </Descriptions.Item>
                          <Descriptions.Item label="累计时延">
                            {formatDuration(coverageData.cost?.durationMs)}
                          </Descriptions.Item>
                        </Descriptions>
                      </Col>
                      <Col xs={24} md={6}>
                        {/* 未覆盖单元入口 */}
                        <Text strong style={{ fontSize: 12 }}>未覆盖单元</Text>
                        <div style={{ marginTop: 8 }}>
                          <Button
                            type={uncoveredCount > 0 ? 'primary' : 'default'}
                            danger={uncoveredCount > 0}
                            size="small"
                            onClick={() => setDrawerOpen(true)}
                          >
                            {uncoveredCount > 0 ? `${uncoveredCount} 项未覆盖` : '全部覆盖'}
                          </Button>
                        </div>
                      </Col>
                    </Row>
                  ) : (
                    <Empty description="暂无台账数据（开关未开启或批次未启用计划）" />
                  )}
                </div>
              ),
            },
          ]}
        />
      </Card>

      </>}
      {/* S7：未覆盖单元清单抽屉（响亮失败的前端形态） */}
      <Drawer
        title={`未覆盖单元（${uncoveredCount} 项）——响亮失败`}
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        width={520}
      >
        {coverageData?.uncoveredUnits && coverageData.uncoveredUnits.length > 0 ? (
          <Table
            size="small"
            dataSource={coverageData.uncoveredUnits}
            rowKey="unitKey"
            pagination={false}
            columns={[
              {
                title: '单元',
                dataIndex: 'unitKey',
                key: 'unitKey',
                ellipsis: true,
                render: (key: string, unit) => (
                  <Space>
                    {unit.mandatory && <Tag color="red" style={{ margin: 0 }} title="必检项">*</Tag>}
                    <Text code style={{ fontSize: 11 }}>{key}</Text>
                  </Space>
                ),
              },
              { title: '状态', dataIndex: 'status', key: 'status', width: 80 },
            ]}
          />
        ) : (
          <Empty description="全部单元已处置" />
        )}
      </Drawer>
    </div>
  );
};

export default AuditPlan;
