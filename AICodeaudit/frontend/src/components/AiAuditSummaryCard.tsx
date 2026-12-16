import React, { useMemo } from 'react';
import { Button, Collapse, Empty, Tag, Tooltip, Typography, message } from 'antd';
import {
  AimOutlined,
  ApiOutlined,
  CheckCircleFilled,
  CloseCircleFilled,
  CopyOutlined,
  QuestionCircleFilled,
  RightOutlined,
} from '@ant-design/icons';
import { parseAiAuditResult } from '../utils/aiAuditContent';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { describeReviewReason } from '../utils/reviewReasonDisplay';

const { Text } = Typography;

/** 单条调用链路径行（聚合结果 pathResults[] 元素） */
type PathRow = Record<string, unknown>;

type TriadValue = 'yes' | 'no' | 'unknown';

const TRIAD_FIELDS: Array<{ key: string; label: string }> = [
  { key: 'taint_source_ok', label: '污点源可控' },
  { key: 'reaches_sink_ok', label: '可达危险操作' },
  { key: 'no_effective_sanitizer_ok', label: '无有效净化' },
];

const EVIDENCE_FIELDS: Array<{ key: string; label: string }> = [
  { key: 'taint_source_evidence', label: '污点源证据' },
  { key: 'reaches_sink_evidence', label: '危险操作可达证据' },
  { key: 'sanitizer_evidence', label: '净化分析' },
];

/** 聚合 decision 枚举 → 面向安全人员的口径说明 */
const DECISION_LABELS: Record<string, string> = {
  ANY_PATH_VULNERABLE: '任一路径存在漏洞，即判定为漏洞',
  ALL_PATHS_NOT_VULNERABLE: '全部路径均不构成漏洞',
  PATH_REVIEW_REQUIRED: '存在失败/跳过/截断或模型未决的路径，保守归为需人工复核',
  ALL_PATHS_EXEMPT: '全部路径为第三方资产豁免，不在审计范围',
  WAITING_FOR_PATHS: '部分路径尚未完成，聚合结论未定',
};

/** 文本兜底解析出的平铺字段中文标签（仅展示有决策价值的字段，其余进「原始数据」） */
const TEXT_FIELD_LABELS: Record<string, string> = {
  reason: '原因',
  evidence: '证据',
  recommendation: '处置建议',
  fix_suggestions: '修复建议',
  exploitation_steps: '利用方式（PoC）',
  poc_http_request: '可利用数据包（HTTP 请求）',
  severity: '严重程度',
  propagation_path: '传播路径',
  core_risk_file: '核心风险文件',
};

function asRecord(value: unknown): Record<string, unknown> | null {
  return value != null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asString(value: unknown): string | null {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed || null;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  return null;
}

function asTriad(value: unknown): TriadValue | null {
  const text = asString(value);
  if (text == null) return null;
  if (text === '是' || text.toLowerCase() === 'true') return 'yes';
  if (text === '否' || text.toLowerCase() === 'false') return 'no';
  if (text.includes('未知') || text.toLowerCase() === 'unknown') return 'unknown';
  return null;
}

function baseName(path: string): string {
  const parts = path.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] || path;
}

/** 传播路径可能是纯文本，也可能是 JSON 字符串/数组；统一渲染为分步列表 */
function renderPropagationPath(value: unknown, monoStyle: React.CSSProperties): React.ReactNode {
  let steps: string[] = [];
  const text = asString(value);
  if (text && (/^[[{]/.test(text) || Array.isArray(value))) {
    try {
      const parsed: unknown = Array.isArray(value) ? value : JSON.parse(text);
      if (Array.isArray(parsed)) {
        steps = parsed.map((item) =>
          typeof item === 'string' ? item : JSON.stringify(item)
        );
      } else if (parsed != null && typeof parsed === 'object') {
        steps = [JSON.stringify(parsed, null, 2)];
      }
    } catch {
      steps = [];
    }
  }
  if (steps.length === 0) {
    const direct = Array.isArray(value)
      ? value.map((item) => (typeof item === 'string' ? item : JSON.stringify(item)))
      : [text];
    steps = (direct.filter(Boolean) as string[]);
  }
  if (steps.length === 0) return null;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
      {steps.map((step, idx) => (
        <div key={idx} style={{ display: 'flex', gap: 6, alignItems: 'flex-start' }}>
          {steps.length > 1 ? (
            <RightOutlined style={{ fontSize: 10, color: '#8c8c8c', lineHeight: '20px' }} />
          ) : null}
          <span style={{ ...monoStyle, wordBreak: 'break-all' }}>{step}</span>
        </div>
      ))}
    </div>
  );
}

const AiAuditSummaryCard: React.FC<{ aiAuditResult?: string | null }> = ({ aiAuditResult }) => {
  const tokens = useThemeTokens();
  const parsed = useMemo(() => parseAiAuditResult(aiAuditResult), [aiAuditResult]);
  const json = parsed?.parsedJson;
  const rawJsonText = useMemo(
    () => (json ? JSON.stringify(json, null, 2) : null),
    [json]
  );

  const labelStyle: React.CSSProperties = {
    fontSize: 12,
    color: tokens.color.text.tertiary,
    fontWeight: 500,
    display: 'block',
    marginBottom: 6,
  };
  const monoStyle: React.CSSProperties = {
    fontFamily: 'monospace',
    fontSize: 12,
    color: tokens.color.text.primary,
  };
  const boxStyle: React.CSSProperties = {
    borderRadius: 8,
    padding: '10px 12px',
    background: tokens.color.bg.muted,
    border: `1px solid ${tokens.color.border.default}`,
    whiteSpace: 'pre-wrap',
    wordBreak: 'break-word',
  };
  const preStyle: React.CSSProperties = {
    margin: 0,
    fontSize: 12,
    whiteSpace: 'pre-wrap',
    wordBreak: 'break-word',
    maxHeight: 320,
    overflow: 'auto',
    color: tokens.color.text.primary,
  };
  const sectionGap: React.CSSProperties = { marginBottom: 12 };

  if (!parsed) {
    return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无审计内容" />;
  }

  /** 单路径结果的三项判定 + 位置 + 传播路径 + 证据折叠 */
  const renderPathDetail = (record: Record<string, unknown>) => {
    const triad = TRIAD_FIELDS.map((field) => ({
      ...field,
      value: asTriad(record[field.key]),
    })).filter((item) => item.value != null);
    const coreRiskFile = asString(record.core_risk_file);
    const propagationPath =
      record.propagation_path != null ? record.propagation_path : null;
    const fixSuggestions = asString(record.fix_suggestions);
    const exploitationSteps = asString(record.exploitation_steps);
    const pocHttpRequest = asString(record.poc_http_request);
    const needMoreInfo = record.need_more_information === true;
    const infoRequestReason = asString(record.information_request_reason);
    const callStackDetails = Array.isArray(record.call_stack_details)
      ? (record.call_stack_details.map(asRecord).filter(Boolean) as Record<string, unknown>[])
      : [];
    const evidenceItems = EVIDENCE_FIELDS.map((field) => ({ ...field, text: asString(record[field.key]) })).filter(
      (item) => item.text
    );

    return (
      <div>
        {triad.length > 0 && (
          <div style={{ ...sectionGap, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {triad.map((item) => {
              const icon =
                item.value === 'yes' ? (
                  <CheckCircleFilled />
                ) : item.value === 'no' ? (
                  <CloseCircleFilled />
                ) : (
                  <QuestionCircleFilled />
                );
              return (
                <Tag
                  key={item.key}
                  icon={icon}
                  color={item.value === 'yes' ? 'success' : item.value === 'no' ? 'error' : 'default'}
                  style={{ margin: 0 }}
                >
                  {item.label} {item.value === 'yes' ? '是' : item.value === 'no' ? '否' : '未知'}
                </Tag>
              );
            })}
          </div>
        )}

        {needMoreInfo && (
          <div
            style={{
              ...sectionGap,
              padding: '7px 10px',
              background: tokens.mode === 'dark' ? 'rgba(250, 173, 20, 0.12)' : '#fffbe6',
              borderLeft: `3px solid ${tokens.color.status.warning}`,
              borderRadius: 6,
              fontSize: 12,
              color: tokens.color.text.primary,
            }}
          >
            本轮审计需要补充代码{infoRequestReason ? `：${infoRequestReason}` : ''}
          </div>
        )}

        {coreRiskFile && (
          <div style={sectionGap}>
            <span style={labelStyle}>核心风险位置</span>
            <div style={boxStyle}>
              <span style={monoStyle} title={coreRiskFile}>
                {coreRiskFile}
              </span>
            </div>
          </div>
        )}

        {propagationPath != null && (
          <div style={sectionGap}>
            <span style={labelStyle}>污点传播路径</span>
            <div style={boxStyle}>{renderPropagationPath(propagationPath, monoStyle)}</div>
          </div>
        )}

        {callStackDetails.length > 0 && (
          <div style={sectionGap}>
            <span style={labelStyle}>调用栈证据（逐帧 · 含源码片段）</span>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {callStackDetails.map((detail, idx) => {
                const filePath = asString(detail.file_path);
                const functionName = asString(detail.function_name);
                const snippet = asString(detail.code_snippet);
                const description = asString(detail.issue_description);
                return (
                  <div
                    key={idx}
                    style={{
                      ...boxStyle,
                      borderTopLeftRadius: 0,
                      borderLeft: `3px solid ${idx === 0 ? tokens.color.status.info : tokens.color.border.default}`,
                    }}
                  >
                    <div style={{ display: 'flex', gap: 8, alignItems: 'baseline', flexWrap: 'wrap', marginBottom: 4 }}>
                      <Text strong style={{ fontSize: 12 }}>帧 {idx + 1}</Text>
                      <span style={{ ...monoStyle, wordBreak: 'break-all' }} title={functionName ?? filePath ?? undefined}>
                        {filePath ?? ''}
                        {functionName ? `${filePath ? ' · ' : ''}${functionName}` : ''}
                      </span>
                    </div>
                    {description && (
                      <div style={{ fontSize: 12, color: tokens.color.text.secondary, marginBottom: 4 }}>
                        {description}
                      </div>
                    )}
                    {snippet && <pre style={preStyle}>{snippet}</pre>}
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {pocHttpRequest && (
          <div style={sectionGap}>
            {/* 未验证表述：平台没有发送过这个请求，静态证据不得写成「可利用 / 可直接重放」 */}
            <span style={labelStyle}>
              <ApiOutlined style={{ marginRight: 4 }} />
              请求模板（未验证；{'{{host}}'} 为目标占位，平台未发送请求）
            </span>
            <div
              style={{
                ...boxStyle,
                position: 'relative',
                background: tokens.mode === 'dark' ? 'rgba(82, 196, 26, 0.10)' : '#f6ffed',
                borderLeft: `3px solid ${tokens.color.status.success}`,
              }}
            >
              <Button
                size="small"
                style={{ position: 'absolute', top: 6, right: 6 }}
                onClick={() => {
                  navigator.clipboard?.writeText(pocHttpRequest.replace(/\\n/g, '\n')).then(
                    () => message.success('数据包已复制'),
                    () => message.error('复制失败'),
                  );
                }}
              >
                复制报文
              </Button>
              <pre style={{ ...preStyle, margin: 0, whiteSpace: 'pre-wrap' }}>
                {pocHttpRequest.replace(/\\n/g, '\n')}
              </pre>
            </div>
          </div>
        )}

        {exploitationSteps && (
          <div style={sectionGap}>
            <span style={labelStyle}>
              <AimOutlined style={{ marginRight: 4 }} />
              利用方式（PoC 复现）
            </span>
            <div
              style={{
                ...boxStyle,
                fontFamily: 'inherit',
                fontSize: 13,
                background: tokens.mode === 'dark' ? 'rgba(250, 173, 20, 0.10)' : '#fffbe6',
                borderLeft: `3px solid ${tokens.color.status.warning}`,
              }}
            >
              {exploitationSteps}
            </div>
          </div>
        )}

        {fixSuggestions && (
          <div style={sectionGap}>
            <span style={labelStyle}>修复建议</span>
            <div style={{ ...boxStyle, fontFamily: 'inherit', fontSize: 13 }}>{fixSuggestions}</div>
          </div>
        )}

        {evidenceItems.length > 0 && (
          <Collapse
            size="small"
            items={evidenceItems.map((item) => ({
              key: item.key,
              label: (
                <Text type="secondary" style={{ fontSize: 12 }}>
                  {item.label}
                </Text>
              ),
              children: <pre style={preStyle}>{item.text}</pre>,
            }))}
          />
        )}
      </div>
    );
  };

  /** 兜底：文本型结构化字段（reason/evidence 等）精简展示，原文折叠 */
  const renderTextFieldFallback = (record: Record<string, unknown>) => {
    const entries = Object.entries(record).filter(
      ([key, value]) => TEXT_FIELD_LABELS[key] && asString(value)
    ) as Array<[string, string]>;
    if (entries.length === 0) return null;
    return (
      <div style={sectionGap}>
        {entries.map(([key, value]) => (
          <div key={key} style={{ marginBottom: 10 }}>
            <span style={labelStyle}>{TEXT_FIELD_LABELS[key]}</span>
            <div style={{ ...boxStyle, fontFamily: 'inherit', fontSize: 13 }}>{value}</div>
          </div>
        ))}
      </div>
    );
  };

  const handleCopyRaw = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      message.success('已复制到剪贴板');
    } catch {
      message.error('复制失败');
    }
  };

  const rawCollapse = rawJsonText ? (
    <Collapse
      size="small"
      items={[
        {
          key: 'raw',
          label: (
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
              <Text type="secondary" style={{ fontSize: 12 }}>
                原始数据（JSON，供外部工具分析）
              </Text>
              <Button
                type="link"
                size="small"
                icon={<CopyOutlined />}
                style={{ padding: 0, height: 'auto', fontSize: 12 }}
                onClick={(e) => {
                  e.stopPropagation();
                  void handleCopyRaw(rawJsonText);
                }}
              >
                复制 JSON
              </Button>
            </span>
          ),
          children: <pre style={preStyle}>{rawJsonText}</pre>,
        },
      ]}
    />
  ) : parsed.displayText ? (
    <Collapse
      size="small"
      items={[
        {
          key: 'raw-text',
          label: (
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
              <Text type="secondary" style={{ fontSize: 12 }}>
                结论原文
              </Text>
              <Button
                type="link"
                size="small"
                icon={<CopyOutlined />}
                style={{ padding: 0, height: 'auto', fontSize: 12 }}
                onClick={(e) => {
                  e.stopPropagation();
                  void handleCopyRaw(parsed.displayText as string);
                }}
              >
                复制原文
              </Button>
            </span>
          ),
          children: <pre style={preStyle}>{parsed.displayText}</pre>,
        },
      ]}
    />
  ) : null;

  // ── 聚合视图：pathResults 存在时按路径逐条展示结论与判定 ──
  const pathRows = Array.isArray(json?.pathResults)
    ? (json.pathResults.map(asRecord).filter(Boolean) as PathRow[])
    : null;

  if (pathRows) {
    const pathCount = asString(json?.pathCount);
    const decision = asString(json?.decision);
    const reviewReason = describeReviewReason(asString(json?.review_reason));
    return (
      <div>
        <div style={{ ...sectionGap, fontSize: 12, color: tokens.color.text.secondary }}>
          共 {pathCount ?? pathRows.length} 条调用链路径
          {decision ? (
            <>
              {' · '}
              {DECISION_LABELS[decision] ?? (
                // 码表没覆盖的聚合结论：原样显示但降为次要颜色，不冒充已知口径
                <span style={{ color: tokens.color.text.tertiary }}>{decision}</span>
              )}
            </>
          ) : ''}
        </div>
        {reviewReason && (
          <Tooltip title={`原因代码：${reviewReason.rawCode}`}>
            <div
              style={{
                ...sectionGap,
                padding: '7px 10px',
                background: tokens.mode === 'dark' ? 'rgba(250, 173, 20, 0.12)' : '#fffbe6',
                borderLeft: `3px solid ${tokens.color.status.warning}`,
                borderRadius: 6,
                fontSize: 12,
                color: tokens.color.text.primary,
                cursor: 'help',
              }}
            >
              需人工复核归因：<Text strong>{reviewReason.bucketLabel}</Text>｜
              {reviewReason.segments.map((segment, idx) => (
                <span
                  key={idx}
                  style={segment.isCode ? { color: tokens.color.text.tertiary } : undefined}
                >
                  {segment.text}
                </span>
              ))}
            </div>
          </Tooltip>
        )}
        <Collapse
          size="small"
          style={{ ...sectionGap }}
          items={pathRows.map((row, idx) => {
            const nested = parseAiAuditResult(asString(row.aiAuditResult));
            const nestedJson = nested?.parsedJson ?? null;
            const conclusion =
              asString(row.aiAuditConclusion) ?? asString(nestedJson?.is_vulnerable) ?? null;
            const coreRiskFile =
              asString(nestedJson?.core_risk_file) ?? asString(json?.core_risk_file);
            const status = asString(row.status);
            const errorMessage = asString(row.lastErrorMessage);
            const exempt = asString(row.lastErrorCode) === 'EXEMPT';
            const conclusionLabel = conclusion
              ? conclusion.replace(/[！!]/g, '')
              : status === 'failed'
                ? '审计失败'
                : status === 'skipped'
                  ? exempt
                    ? '第三方豁免'
                    : '已跳过'
                  : status === 'paused'
                    ? '预算熔断挂起（未审计）'
                    : '未出结论';
            const conclusionColor = conclusion
              ? conclusion.includes('存在漏洞')
                ? 'error'
                : conclusion.includes('不是漏洞')
                  ? 'default'
                  : 'warning'
              : status === 'failed'
                ? 'error'
                : 'default';
            return {
              key: String(asString(row.pathId) ?? idx),
              label: (
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', minWidth: 0 }}>
                  <span style={{ fontSize: 12, color: tokens.color.text.primary }}>路径 {idx + 1}</span>
                  <Tag color={conclusionColor} style={{ margin: 0 }}>
                    {conclusionLabel}
                  </Tag>
                  {coreRiskFile && (
                    <span style={{ ...monoStyle, color: tokens.color.text.secondary }} title={coreRiskFile}>
                      {baseName(coreRiskFile)}
                    </span>
                  )}
                </div>
              ),
              children: (
                <div>
                  {status === 'failed' || status === 'skipped' ? (
                    <div style={{ ...sectionGap, fontSize: 12, color: tokens.color.text.secondary }}>
                      {status === 'failed' ? '该路径审计失败' : exempt ? '该路径为第三方资产豁免' : '该路径被跳过'}
                      {errorMessage ? `：${errorMessage}` : ''}
                    </div>
                  ) : null}
                  {(() => {
                    if (!nestedJson) {
                      return (
                        <Text type="secondary" style={{ fontSize: 12 }}>
                          该路径无结构化审计内容
                        </Text>
                      );
                    }
                    const structured =
                      TRIAD_FIELDS.some((field) => nestedJson[field.key] != null) ||
                      nestedJson.core_risk_file != null ||
                      nestedJson.propagation_path != null ||
                      nestedJson.call_stack_details != null;
                    if (structured) return renderPathDetail(nestedJson);
                    return (
                      renderTextFieldFallback(nestedJson) ?? (
                        <Text type="secondary" style={{ fontSize: 12 }}>
                          该路径无结构化审计内容
                        </Text>
                      )
                    );
                  })()}
                </div>
              ),
            };
          })}
        />
        {rawCollapse}
      </div>
    );
  }

  // ── 单路径视图：直接渲染判定/位置/路径/证据 ──
  if (json) {
    const hasStructured =
      TRIAD_FIELDS.some((field) => json[field.key] != null) ||
      json.core_risk_file != null ||
      json.propagation_path != null ||
      json.call_stack_details != null;
    return (
      <div>
        {hasStructured ? (
          renderPathDetail(json)
        ) : (
          renderTextFieldFallback(json) ?? null
        )}
        {rawCollapse}
      </div>
    );
  }

  // ── 纯文本评审 ──
  return (
    <div>
      {renderTextFieldFallback({}) ?? null}
      {rawCollapse}
    </div>
  );
};

export default AiAuditSummaryCard;
