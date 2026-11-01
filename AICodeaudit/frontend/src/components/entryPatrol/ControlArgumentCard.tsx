import React from 'react';
import { Alert, Button, Descriptions, Space, Tag, Tooltip, Typography } from 'antd';
import {
  BlockOutlined, CheckCircleOutlined, CloseCircleOutlined, CodeOutlined, MinusOutlined,
  SafetyOutlined, WarningOutlined,
} from '@ant-design/icons';
import {
  CATEGORY_ZH, OWASP_OF, type EvidenceRef, type PatrolResultRow,
} from './types';

/**
 * 控制论证卡（呈现设计 §4.1/§9.2）——控制存在性范式发现的详情面：
 * 缺陷构成（复合缺陷）→ 防线层级论证 → 论证三元组 → 代码/检索证据 → 修复建议 → safe 对照。
 * `discoverySource=LLM` 的行渲染本卡，SAST 行保持污点卡。
 */

const LADDER_GROUPS: Array<{ label: string; members: string[] }> = [
  { label: '网关/部署配置', members: ['GATEWAY_CONFIG', 'SERVLET_CONFIG'] },
  { label: '过滤器', members: ['FILTER'] },
  { label: '拦截器', members: ['INTERCEPTOR'] },
  { label: '注解', members: ['CLASS_ANNOTATION', 'METHOD_ANNOTATION'] },
  { label: '框架默认', members: ['FRAMEWORK_DEFAULT'] },
];

type LadderState = 'ok' | 'flaw' | 'miss' | 'na';

const LADDER_META: Record<LadderState, { text: string; color: string; icon: React.ReactNode }> = {
  ok: { text: '存在', color: 'success', icon: <CheckCircleOutlined /> },
  flaw: { text: '存在但缺陷', color: 'warning', icon: <WarningOutlined /> },
  miss: { text: '未发现', color: 'error', icon: <CloseCircleOutlined /> },
  na: { text: '未检索到', color: 'default', icon: <MinusOutlined /> },
};

function ladderState(row: PatrolResultRow, members: string[]): LadderState {
  const layers = row.layers ?? [];
  const present = members.some((m) => layers.includes(m));
  if (present) {
    // 层存在但判定为漏洞 → 该层防线有缺陷（头存在性≠校验）；safe/review 行按存在展示
    return row.verdict === 'confirmed' && row.authzPresent === '否' ? 'flaw' : 'ok';
  }
  if (layers.includes('NOT_FOUND')) {
    return 'miss';
  }
  return 'na';
}

const SEVERITY_COLOR: Record<string, string> = {
  CRITICAL: 'red', HIGH: 'red', MEDIUM: 'orange', LOW: 'blue',
};

const VERDICT_COLOR: Record<string, string> = {
  confirmed: 'error', rejected: 'success', review: 'warning', skipped: 'default', failed: 'default',
};

const EVIDENCE_KIND_ZH: Record<string, string> = {
  code_ref: '代码',
  config_ref: '配置',
  contrast_ref: '对照',
  call_chain: '调用链',
  http_packet: '请求包',
  tool_trace: '检索',
};

type Props = {
  row: PatrolResultRow;
  /** 紧凑版（扫描漏洞页展开行）：隐藏头部动作区与部分次要段 */
  compact?: boolean;
  onViewSource?: (row: PatrolResultRow) => void;
  onAdopt?: (row: PatrolResultRow) => void;
  onReject?: (row: PatrolResultRow) => void;
};

const ControlArgumentCard: React.FC<Props> = ({
  row, compact = false, onViewSource, onAdopt, onReject,
}) => {
  const components = row.defectComponents ?? [];
  const evidenceRefs = row.evidenceRefs ?? [];
  const contrastRefs: EvidenceRef[] = evidenceRefs.filter((e) => e.kind === 'contrast_ref');
  const otherRefs = evidenceRefs.filter((e) => e.kind !== 'contrast_ref');

  const renderLadder = () => {
    const layers = row.layers ?? [];
    if (layers.length === 0) {
      return (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          智能体未产出层级证据（非鉴权族类目或 safe 结论）
        </Typography.Text>
      );
    }
    return (
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        {LADDER_GROUPS.map((g) => {
          const st = ladderState(row, g.members);
          const meta = LADDER_META[st];
          return (
            <Tooltip key={g.label} title={meta.text} placement="top">
              <Tag
                color={meta.color}
                icon={meta.icon}
                style={{ marginInlineEnd: 0, cursor: 'default' }}
              >
                {g.label} · {meta.text}
              </Tag>
            </Tooltip>
          );
        })}
      </div>
    );
  };

  const tri = (label: string, value?: string | null, dangerWhen?: string) => {
    const v = value || '未知';
    const isDanger = dangerWhen != null && v === dangerWhen;
    return (
      <Descriptions.Item key={label} label={<span style={{ fontSize: 12 }}>{label}</span>}>
        <span style={{ color: isDanger ? '#cf1322' : undefined, fontWeight: isDanger ? 500 : 400 }}>
          {v}
        </span>
      </Descriptions.Item>
    );
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {/* 头部：入口 + 类别 + 判定 */}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <Typography.Text code style={{ fontSize: 13 }}>
          {row.methodName || '未知方法'}()
        </Typography.Text>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {[row.httpMethod, row.route].filter(Boolean).join(' ') || row.filePath || '（无显式路由）'}
        </Typography.Text>
        {row.severity ? <Tag color={SEVERITY_COLOR[row.severity] ?? 'default'}>{row.severity}</Tag> : null}
        {row.category ? (
          <Tooltip title={OWASP_OF[row.category] ?? ''}>
            <Tag>{CATEGORY_ZH[row.category] ?? row.category}</Tag>
          </Tooltip>
        ) : null}
        <Tag color={VERDICT_COLOR[row.verdict] ?? 'default'}>{row.verdict}</Tag>
        {!compact && (
          <Space style={{ marginLeft: 'auto' }}>
            {onViewSource && (
              <Button size="small" icon={<CodeOutlined />} onClick={() => onViewSource(row)}>
                查看源码
              </Button>
            )}
            {onAdopt && row.verdict === 'confirmed' && (
              <Button size="small" type="primary" onClick={() => onAdopt(row)}>采信 Agent 论证</Button>
            )}
            {onReject && (row.verdict === 'confirmed' || row.verdict === 'review') && (
              <Button size="small" onClick={() => onReject(row)}>驳回</Button>
            )}
          </Space>
        )}
      </div>

      {/* 缺陷构成（§9.2 复合缺陷） */}
      {components.length > 0 && (
        <div>
          <Typography.Title level={5} style={{ marginBottom: 6 }}>
            <BlockOutlined style={{ marginRight: 6 }} />
            缺陷构成{components.length > 1 ? `（复合缺陷 ${components.length} 组件）` : ''}
          </Typography.Title>
          <Space direction="vertical" style={{ width: '100%' }} size={6}>
            {components.map((c, i) => (
              <div
                key={i}
                style={{
                  border: '1px solid rgba(128,128,128,0.25)', borderRadius: 8,
                  padding: '6px 10px', background: 'rgba(128,128,128,0.06)',
                }}
              >
                <div style={{ display: 'flex', gap: 8, alignItems: 'baseline' }}>
                  <Tag color="red" style={{ marginInlineEnd: 0 }}>{i + 1}</Tag>
                  <span style={{ fontWeight: 500 }}>{c.title || '未命名组件'}</span>
                  {c.codeRef && <Typography.Text code style={{ fontSize: 11 }}>{c.codeRef}</Typography.Text>}
                </div>
                {c.why && (
                  <div style={{ fontSize: 12, color: 'rgba(128,128,128,1)', marginTop: 2 }}>{c.why}</div>
                )}
              </div>
            ))}
            {components.length > 1 && (
              <Alert
                type="warning"
                showIcon
                message="复合缺陷：单独修复任一组件仍存在另一通路，须一并处置"
                style={{ padding: '4px 10px', fontSize: 12 }}
              />
            )}
          </Space>
        </div>
      )}

      {/* 防线层级论证 */}
      <div>
        <Typography.Title level={5} style={{ marginBottom: 6 }}>防线层级论证</Typography.Title>
        {renderLadder()}
        {row.authzDetail && (
          <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 0, marginTop: 6 }}>
            检索明细：{row.authzDetail}
          </Typography.Paragraph>
        )}
      </div>

      {/* 论证三元组 */}
      <Descriptions
        size="small"
        column={compact ? 1 : 3}
        bordered
        style={{ background: 'transparent' }}
      >
        {tri('鉴权存在性', row.authzPresent, '否')}
        {tri('属主绑定', row.ownershipBinding === '是' ? '缺失（是）' : row.ownershipBinding, '缺失（是）')}
        {tri('客户端信任', row.clientTrustViolation, '是')}
      </Descriptions>

      {/* 代码/检索证据 */}
      {otherRefs.length > 0 && (
        <div>
          <Typography.Title level={5} style={{ marginBottom: 6 }}>证据引用</Typography.Title>
          <Space direction="vertical" style={{ width: '100%' }} size={4}>
            {otherRefs.map((e, i) => (
              <div key={i} style={{ fontSize: 12, display: 'flex', gap: 8, alignItems: 'baseline' }}>
                <Tag style={{ marginInlineEnd: 0, flexShrink: 0 }}>
                  {EVIDENCE_KIND_ZH[e.kind ?? 'code_ref'] ?? e.kind}
                </Tag>
                <Typography.Text code style={{ fontSize: 11 }}>{e.ref}</Typography.Text>
                <span style={{ color: 'rgba(128,128,128,1)' }}>
                  {e.quote || e.note || ''}
                </span>
              </div>
            ))}
          </Space>
        </div>
      )}

      {/* 风险论证（摘要串） */}
      {row.riskEvidence && (
        <Typography.Paragraph style={{ marginBottom: 0, fontSize: 13 }}>
          {row.riskEvidence}
        </Typography.Paragraph>
      )}

      {/* 修复建议 */}
      {row.fixSuggestions && (
        <Alert type="info" showIcon message={(
          <span style={{ fontSize: 12 }}><b>修复建议：</b>{row.fixSuggestions}</span>
        )} />
      )}

      {/* safe 对照（§二 原则 4：对照即证据） */}
      {contrastRefs.length > 0 && (
        <Alert
          type="success"
          icon={<SafetyOutlined />}
          showIcon
          message={(
            <span style={{ fontSize: 12 }}>
              <b>对照证据：</b>
              {contrastRefs.map((e, i) => (
                <span key={i}>
                  {i > 0 && '；'}
                  {e.ref}
                  {e.note ? `（${e.note}）` : ''}
                </span>
              ))}
              ——同项目内控制完备的入口，是本结论的旁证
            </span>
          )}
        />
      )}

      {compact && onViewSource && (
        <Button size="small" type="link" icon={<CodeOutlined />} onClick={() => onViewSource(row)} style={{ alignSelf: 'flex-start', padding: 0 }}>
          查看源码
        </Button>
      )}
    </div>
  );
};

export default ControlArgumentCard;
