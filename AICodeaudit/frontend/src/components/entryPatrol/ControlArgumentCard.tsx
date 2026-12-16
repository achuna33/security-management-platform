import React from 'react';
import { Alert, Button, Descriptions, Space, Tag, Tooltip, Typography } from 'antd';
import {
  BlockOutlined, CheckCircleOutlined, CloseCircleOutlined, CodeOutlined, MinusOutlined,
  SafetyOutlined, WarningOutlined,
} from '@ant-design/icons';
import {
  CATEGORY_ZH, OWASP_OF, VERDICT_LABEL, type EvidenceRef, type PatrolResultRow,
} from './types';
import type { PatrolDisposition } from './patrolDisposition';
import { severityLabel } from '../../utils/severityDisplay';

/**
 * 控制论证卡（呈现设计 §4.1/§9.2）——控制存在性范式发现的详情面：
 * 问题构成（复合问题）→ 防线层级论证 → 论证三元组 → 代码/检索证据 → 修复建议 → 控制完备对照。
 * `discoverySource=LLM` 的行渲染本卡，SAST 行保持污点卡。
 * 采信 / 驳回：传入 onAdopt / onReject 才渲染按钮；覆盖视图传入，扫描漏洞页的紧凑版保持只读。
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
  flaw: { text: '存在但无效', color: 'warning', icon: <WarningOutlined /> },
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

/** 类短名：org.jeecg.modules.x.JimReportConfiguration → JimReportConfiguration */
export function classShort(className?: string | null): string {
  if (!className) return '';
  return className.split(/[.$]/).filter(Boolean).pop() ?? className;
}

/** 入口显示名：JimReportConfiguration#a()；无类名时退化为 method() */
export function entryLabel(row: Pick<PatrolResultRow, 'className' | 'methodName'>): string {
  const cls = classShort(row.className);
  const method = row.methodName || '未知方法';
  return cls ? `${cls}#${method}()` : `${method}()`;
}

type Props = {
  row: PatrolResultRow;
  /** 紧凑版（扫描漏洞页展开行）：隐藏头部动作区与部分次要段 */
  compact?: boolean;
  onViewSource?: (row: PatrolResultRow) => void;
  /** 采信 Agent 论证（仅覆盖视图传入；传入才渲染按钮） */
  onAdopt?: (row: PatrolResultRow) => void;
  /** 驳回（仅覆盖视图传入；传入才渲染按钮） */
  onReject?: (row: PatrolResultRow) => void;
  /** 本条已做的处置：有值时显示「已采信 / 已驳回」徽标并收起处置按钮 */
  disposition?: PatrolDisposition | null;
  /** 没有处置权限：按钮禁用并提示 */
  dispositionDisabled?: boolean;
  /** 处置请求进行中 */
  dispositionBusy?: boolean;
};

const DISPOSITION_BADGE: Record<PatrolDisposition, { text: string; color: string; tip: string }> = {
  adopted: {
    text: '已采信',
    color: 'green',
    tip: '已采信 Agent 论证：这条入口巡检发现已确认为漏洞（处理状态：已确认），并记入处置流水',
  },
  rejected: {
    text: '已驳回',
    color: 'default',
    tip: '已驳回：这条入口巡检发现已按误报处理（处理状态：误报），并记入处置流水',
  },
};

const ControlArgumentCard: React.FC<Props> = ({
  row, compact = false, onViewSource, onAdopt, onReject,
  disposition = null, dispositionDisabled = false, dispositionBusy = false,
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
          智能体未产出层级证据（非鉴权类类目，或结论为控制完备）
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
      {/* 头部：入口 + 类别 + 判定（两行——标题行绑定入口，次行给完整定位） */}
      <div style={{ borderBottom: '1px solid rgba(128,128,128,0.2)', paddingBottom: 10 }}>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          <Tooltip title={row.className || row.filePath || undefined}>
            <Typography.Text code style={{ fontSize: 13, fontWeight: 600 }}>
              {entryLabel(row)}
            </Typography.Text>
          </Tooltip>
          {/* 严重程度用统一词表：此前直接显示 HIGH / MEDIUM 等英文枚举 */}
          {row.severity ? (
            <Tag color={SEVERITY_COLOR[row.severity] ?? 'default'}>{severityLabel(row.severity)}</Tag>
          ) : null}
          {row.category ? (
            <Tooltip title={OWASP_OF[row.category] ?? ''}>
              <Tag>{CATEGORY_ZH[row.category] ?? row.category}</Tag>
            </Tooltip>
          ) : null}
          {row.ruleCode ? (
            // 合成规则码是内部标识：正文只说「这是巡检规则」，码本身放进悬浮提示备查
            <Tooltip title={`规则码 ${row.ruleCode}（与漏洞台账 slink 同构，非 SAST 规则中心编号）`}>
              <Tag>巡检规则</Tag>
            </Tooltip>
          ) : null}
          <Tag color={VERDICT_COLOR[row.verdict] ?? 'default'}>{VERDICT_LABEL[row.verdict] ?? row.verdict}</Tag>
          {disposition && (
            <Tooltip title={DISPOSITION_BADGE[disposition].tip}>
              <Tag color={DISPOSITION_BADGE[disposition].color} style={{ marginInlineEnd: 0 }}>
                {DISPOSITION_BADGE[disposition].text}
              </Tag>
            </Tooltip>
          )}
          {!compact && (
            <Space style={{ marginLeft: 'auto' }}>
              {onViewSource && (
                <Button size="small" icon={<CodeOutlined />} onClick={() => onViewSource(row)}>
                  查看源码
                </Button>
              )}
              {/* 已处置过的行只显示徽标，不再给处置按钮 */}
              {!disposition && onAdopt && row.verdict === 'confirmed' && (
                <Tooltip title={dispositionDisabled ? '没有处置权限' : undefined}>
                  <Button
                    size="small"
                    type="primary"
                    disabled={dispositionDisabled}
                    loading={dispositionBusy}
                    onClick={() => onAdopt(row)}
                  >
                    采信 Agent 论证
                  </Button>
                </Tooltip>
              )}
              {!disposition && onReject && (row.verdict === 'confirmed' || row.verdict === 'review') && (
                <Tooltip title={dispositionDisabled ? '没有处置权限' : undefined}>
                  <Button
                    size="small"
                    disabled={dispositionDisabled}
                    loading={dispositionBusy}
                    onClick={() => onReject(row)}
                  >
                    驳回
                  </Button>
                </Tooltip>
              )}
              {/* 无权限时按钮禁用：除悬停提示外，也给一行常显说明（触屏 / 键盘用户悬停不到） */}
              {dispositionDisabled && !disposition
                && ((onAdopt && row.verdict === 'confirmed') || (onReject && (row.verdict === 'confirmed' || row.verdict === 'review'))) && (
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>没有处置权限</Typography.Text>
                )}
            </Space>
          )}
        </div>
        <div
          style={{
            marginTop: 4,
            fontSize: 11,
            color: 'rgba(128,128,128,1)',
            fontFamily: 'monospace',
            display: 'flex',
            gap: 10,
            flexWrap: 'wrap',
            wordBreak: 'break-all',
          }}
        >
          {row.filePath && (
            <span>
              {row.filePath}{row.line != null ? `:${row.line}` : ''}
            </span>
          )}
          {(row.httpMethod || row.route) && (
            <span>
              {[row.httpMethod, row.route].filter(Boolean).join(' ')}
            </span>
          )}
          {row.framework && <span>{row.framework}</span>}
          {!row.filePath && !row.route && !row.httpMethod && <span>（无显式路由）</span>}
        </div>
      </div>

      {/* 问题构成（§9.2 复合问题） */}
      {components.length > 0 && (
        <div>
          <Typography.Title level={5} style={{ marginBottom: 6 }}>
            <BlockOutlined style={{ marginRight: 6 }} />
            问题构成{components.length > 1 ? `（复合问题，${components.length} 个组件）` : ''}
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
                message="复合问题：单独修复任一个组件，另一条通路仍然存在，须一并处置"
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
          <Space direction="vertical" style={{ width: '100%' }} size={6}>
            {otherRefs.map((e, i) => (
              <div
                key={i}
                style={{
                  fontSize: 12,
                  borderLeft: '2px solid rgba(22,119,255,0.35)',
                  paddingLeft: 8,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 2,
                  minWidth: 0,
                }}
              >
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', minWidth: 0 }}>
                  <Tag style={{ marginInlineEnd: 0, flexShrink: 0 }}>
                    {EVIDENCE_KIND_ZH[e.kind ?? 'code_ref'] ?? e.kind}
                  </Tag>
                  <Typography.Text
                    code
                    style={{ fontSize: 11, wordBreak: 'break-all', minWidth: 0, whiteSpace: 'normal' }}
                  >
                    {e.ref}
                  </Typography.Text>
                </div>
                {(e.quote || e.note) && (
                  <div style={{ color: 'rgba(128,128,128,1)', wordBreak: 'break-word', lineHeight: 1.6 }}>
                    {e.quote || e.note}
                  </div>
                )}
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
