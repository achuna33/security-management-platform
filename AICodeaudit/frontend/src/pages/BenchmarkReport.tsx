/**
 * S8/TODO-076：基准报告页——双模式对比表 + 四组指标展示（方案 08 §4.4-4）。
 * 数据源 GET /api/ai-audit/benchmark/latest（harness 未跑时渲染引导空态）。
 * G5 结论数字：召回增量（正/负均如实展示——负结果也收口）。
 */
import React, { useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Descriptions,
  Empty,
  Progress,
  Row,
  Space,
  Spin,
  Statistic,
  Table,
  Tag,
  Typography,
} from 'antd';
import { DownloadOutlined, ExperimentOutlined, InfoCircleOutlined } from '@ant-design/icons';
import { get } from '../utils/api';
import type { BenchmarkReport, BenchmarkSummary } from '../utils/benchmarkReport';
import { deltaColor, deltaText, modeLabel, percent } from '../utils/benchmarkReport';

const { Text, Title } = Typography;

interface MetricRow {
  key: string;
  metric: string;
  gatekeeper: string;
  planRoam: string;
  delta: string;
  deltaColor: string;
}

const BenchmarkReportPage: React.FC = () => {
  const [data, setData] = useState<BenchmarkReport | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    get<BenchmarkReport>('/api/ai-audit/benchmark/latest')
      .then((result) => {
        if (!cancelled) setData(result);
      })
      .catch(() => {
        if (!cancelled) setData({ available: false, message: 'API 不可达' });
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  if (loading) {
    return (
      <Card>
        <Spin tip="加载基准报告…" />
      </Card>
    );
  }

  if (!data?.available || !data?.report) {
    return (
      <Card>
        <Empty
          image={<ExperimentOutlined style={{ fontSize: 48, color: '#8c8c8c' }} />}
          description={
            <span>
              暂无基准报告
              <br />
              <Text type="secondary" style={{ fontSize: 12 }}>
                {data?.message ?? '运行基准 harness 后此处展示双模式对比结果'}
                <br />
                种子语料（含 SAST 规则外类别）→ GATEKEEPER vs PLAN_ROAM × N 遍 → 四组指标
              </Text>
            </span>
          }
        />
      </Card>
    );
  }

  const report = data.report;
  const gk = report.gatekeeper;
  const pr = report.planRoam;

  // 四组指标对比行
  const metricRows: MetricRow[] = [
    {
      key: 'overallRecall',
      metric: '总体召回率',
      gatekeeper: percent(gk?.overallRecall),
      planRoam: percent(pr?.overallRecall),
      delta: deltaText((pr?.overallRecall ?? 0) - (gk?.overallRecall ?? 0)),
      deltaColor: deltaColor((pr?.overallRecall ?? 0) - (gk?.overallRecall ?? 0)),
    },
    {
      key: 'beyondRuleRecall',
      metric: 'SAST 规则外召回率（G5 核心）',
      gatekeeper: percent(gk?.beyondRuleRecall),
      planRoam: percent(pr?.beyondRuleRecall),
      delta: deltaText((pr?.beyondRuleRecall ?? 0) - (gk?.beyondRuleRecall ?? 0)),
      deltaColor: deltaColor((pr?.beyondRuleRecall ?? 0) - (gk?.beyondRuleRecall ?? 0)),
    },
    {
      key: 'fpr',
      metric: '误报率',
      gatekeeper: percent(gk?.falsePositiveRate),
      planRoam: percent(pr?.falsePositiveRate),
      delta: deltaText((gk?.falsePositiveRate ?? 0) - (pr?.falsePositiveRate ?? 0)),
      deltaColor: deltaColor((gk?.falsePositiveRate ?? 0) - (pr?.falsePositiveRate ?? 0)),
    },
    {
      key: 'superset',
      metric: '链路超集合规率',
      gatekeeper: percent(gk?.supersetComplianceRate),
      planRoam: percent(pr?.supersetComplianceRate),
      delta: deltaText((pr?.supersetComplianceRate ?? 0) - (gk?.supersetComplianceRate ?? 0)),
      deltaColor: deltaColor((pr?.supersetComplianceRate ?? 0) - (gk?.supersetComplianceRate ?? 0)),
    },
    {
      key: 'cost',
      metric: '总 token 消耗',
      gatekeeper: gk?.tokens?.toLocaleString() ?? '--',
      planRoam: pr?.tokens?.toLocaleString() ?? '--',
      delta: `${gk?.tokens ? Math.round(((pr?.tokens ?? 0) / gk.tokens - 1) * 100) : 0}%`,
      deltaColor: (pr?.tokens ?? 0) > (gk?.tokens ?? 0) ? '#ff4d4f' : '#52c41a',
    },
  ];

  return (
    <div style={{ padding: '0 4px' }}>
      {/* TODO-162/A4：覆盖口径声明（A2 出口强制——UNDECLARED 如实展示，不宣称 COMPLETE） */}
      {data.scope && (
        <Alert
          style={{ marginBottom: 12 }}
          type={data.scope.declared ? 'success' : 'warning'}
          showIcon
          icon={<InfoCircleOutlined />}
          message={
            <Space size={8} wrap>
              <Tag color={data.scope.declared ? 'green' : 'orange'}>
                覆盖口径：{data.scope.displayStatus ?? 'UNDECLARED'}
              </Tag>
              {data.scope.note && (
                <Text type="secondary" style={{ fontSize: 12 }}>
                  {data.scope.note}
                </Text>
              )}
              {data.bySource && (
                <Text type="secondary" style={{ fontSize: 12 }}>
                  按来源：{Object.entries(data.bySource)
                    .map(([source, v]) => `${source}（${v.sampleScope ?? '--'}）`)
                    .join(' · ')}
                </Text>
              )}
            </Space>
          }
        />
      )}

      {/* G5 召回增量（结论数字——正/负均展示） */}
      <Card size="small" style={{ marginBottom: 12 }}>
        <Row gutter={[16, 12]} align="middle">
          <Col xs={24} md={8}>
            <Statistic
              title="G5 召回增量（总体）"
              value={deltaText(report.recallDelta)}
              valueStyle={{ color: deltaColor(report.recallDelta ?? 0), fontSize: 32 }}
              prefix={report.recallDelta != null && report.recallDelta > 0 ? '↑' : report.recallDelta != null && report.recallDelta < 0 ? '↓' : ''}
            />
          </Col>
          <Col xs={24} md={8}>
            <Statistic
              title="G5 召回增量（SAST 规则外）"
              value={deltaText(report.beyondRuleRecallDelta)}
              valueStyle={{ color: deltaColor(report.beyondRuleRecallDelta ?? 0), fontSize: 32 }}
            />
          </Col>
          <Col xs={24} md={8}>
            <Descriptions column={1} size="small">
              <Descriptions.Item label="种子数">{report.seedCount ?? '--'}</Descriptions.Item>
              <Descriptions.Item label="每模式跑批">{report.runsPerMode ?? '--'} 遍</Descriptions.Item>
              <Descriptions.Item label="模型快照">{report.modelSnapshot ?? '--'}</Descriptions.Item>
              {/* TODO-162/A4：样本版本（manifest 哈希等——数字可追溯） */}
              <Descriptions.Item label="样本版本">
                {report.sampleVersion ? (
                  <Text code style={{ fontSize: 11 }}>{report.sampleVersion}</Text>
                ) : (
                  '--'
                )}
              </Descriptions.Item>
            </Descriptions>
          </Col>
        </Row>
      </Card>

      {/* 双模式对比表 + JSON 导出（A4：对外材料只能引用报告页数字，导出同源同值） */}
      <Card size="small" style={{ marginBottom: 12 }}>
        <Space style={{ marginBottom: 12, justifyContent: 'space-between', width: '100%' }}>
          <Title level={5} style={{ margin: 0 }}>双模式对比</Title>
          <Button
            size="small"
            icon={<DownloadOutlined />}
            onClick={() => {
              window.open('/api/ai-audit/benchmark/latest/export', '_blank');
            }}
          >
            导出 JSON
          </Button>
        </Space>
        <Table<MetricRow>
          size="small"
          dataSource={metricRows}
          rowKey="key"
          pagination={false}
          columns={[
            { title: '指标', dataIndex: 'metric', key: 'metric', width: '28%' },
            {
              title: modeLabel(gk?.mode),
              dataIndex: 'gatekeeper',
              key: 'gatekeeper',
              width: '22%',
              render: (v: string) => <Text strong>{v}</Text>,
            },
            {
              title: modeLabel(pr?.mode),
              dataIndex: 'planRoam',
              key: 'planRoam',
              width: '22%',
              render: (v: string) => <Text strong>{v}</Text>,
            },
            {
              title: '增量',
              dataIndex: 'delta',
              key: 'delta',
              width: '14%',
              render: (v: string, row: MetricRow) => (
                <Text style={{ color: row.deltaColor, fontWeight: 600 }}>{v}</Text>
              ),
            },
          ]}
        />
      </Card>

      {/* 双模式进度环 */}
      <Row gutter={[12, 12]}>
        {gk && (
          <Col xs={24} md={12}>
            <Card size="small">
              <div style={{ textAlign: 'center' }}>
                <Text strong>{modeLabel(gk.mode)}</Text>
                <Progress
                  type="circle"
                  percent={Math.round(gk.overallRecall * 100)}
                  size={80}
                  style={{ marginTop: 8 }}
                />
                <div>
                  <Tag color="orange">规则外 {percent(gk.beyondRuleRecall)}</Tag>
                  <Tag>误报 {percent(gk.falsePositiveRate)}</Tag>
                </div>
              </div>
            </Card>
          </Col>
        )}
        {pr && (
          <Col xs={24} md={12}>
            <Card size="small">
              <div style={{ textAlign: 'center' }}>
                <Text strong>{modeLabel(pr.mode)}</Text>
                <Progress
                  type="circle"
                  percent={Math.round(pr.overallRecall * 100)}
                  size={80}
                  strokeColor="#1677ff"
                  style={{ marginTop: 8 }}
                />
                <div>
                  <Tag color="blue">规则外 {percent(pr.beyondRuleRecall)}</Tag>
                  <Tag>误报 {percent(pr.falsePositiveRate)}</Tag>
                </div>
              </div>
            </Card>
          </Col>
        )}
      </Row>

      {/* 可复现性 */}
      {report.configFingerprint && (
        <Card size="small" style={{ marginTop: 12 }}>
          <Text type="secondary" style={{ fontSize: 12 }}>
            配置指纹：<Text code>{report.configFingerprint}</Text>——同指纹可复现。
            文件：{data.fileName}
            {data.generatedAt != null && ` · 生成于 ${new Date(data.generatedAt).toLocaleString()}`}
          </Text>
        </Card>
      )}
    </div>
  );
};

export default BenchmarkReportPage;
