/**
 * 规则详情抽屉：统一查看任一语言规则的完整配置——全部 pattern 字段、
 * JavaDeep 高级配置、CodeQL 查询全文与元信息，并可跳转编辑/试跑。
 */
import React from 'react';
import { Button, Descriptions, Drawer, Input, Space, Tag, Typography } from 'antd';
import { EditOutlined } from '@ant-design/icons';
import { useThemeTokens } from '../../hooks/useThemeTokens';
import type { CodeQlRule, SastRule, UnifiedRuleRow } from '../../types/sastRule';
import {
  GO_RULE_KEYS,
  RULE_LANGUAGE_META,
  formatRuleTime,
  goRuleTypeLabel,
  isEngineSeedLanguage,
  phpRuleTypeLabel,
  phpVulnTypeLabel,
  seedEngineSourceLabel,
  severityMeta,
} from './constants';

const { Text, Paragraph } = Typography;
const { TextArea } = Input;

interface RuleDetailDrawerProps {
  open: boolean;
  row: UnifiedRuleRow | null;
  onClose: () => void;
  onEdit: (row: UnifiedRuleRow) => void;
}

const RuleDetailDrawer: React.FC<RuleDetailDrawerProps> = ({ open, row, onClose, onEdit }) => {
  const tokens = useThemeTokens();

  if (!row) {
    return <Drawer open={open} onClose={onClose} width={640} />;
  }

  const sastRule = row.kind === 'sast' ? (row.rule as SastRule) : null;
  const codeQlRule = row.kind === 'codeql' ? (row.rule as CodeQlRule) : null;
  const severity = severityMeta(row.severity);
  const languageMeta = RULE_LANGUAGE_META[row.language];

  const ruleSource =
    row.kind === 'codeql'
      ? 'CodeQL 查询'
      : row.language === 'go'
        ? GO_RULE_KEYS.some((item) => item.value === sastRule?.pattern)
          ? 'Go 内置检测器'
          : 'Go 自定义污点规则'
        : isEngineSeedLanguage(row.language)
          ? seedEngineSourceLabel(row.language)
          : 'Java 规则（默认引擎 / JavaDeep）';

  const ruleTypeText =
    row.ruleType == null || String(row.ruleType).trim() === ''
      ? '未设置'
      : row.language === 'go'
        ? goRuleTypeLabel(row.ruleType)
        : isEngineSeedLanguage(row.language)
          ? phpVulnTypeLabel(row.ruleType) || phpRuleTypeLabel(String(row.ruleType).toUpperCase())
          : row.ruleType;

  /**
   * 引擎规则种类仅在后端台账仍存遗留值（TAINT/PATTERN）时展示；
   * 台账回填为漏洞类型码后该语义保留在种子描述里，此处不再重复。
   */
  const phpEngineKind = (() => {
    if (row.language !== 'php') {
      return null;
    }
    const kind = String((row.rule as SastRule).ruleType || '').toUpperCase();
    return kind === 'TAINT' || kind === 'PATTERN' ? phpRuleTypeLabel(kind) : null;
  })();

  const patternBlock = (label: string, value?: string | null) => {
    if (value == null || String(value).trim() === '') {
      return null;
    }
    return (
      <div style={{ marginBottom: 14 }}>
        <Text type="secondary" style={{ fontSize: 12 }}>
          {label}
        </Text>
        <pre
          style={{
            margin: '4px 0 0',
            padding: '10px 12px',
            borderRadius: 8,
            border: `1px solid ${tokens.color.border.default}`,
            background: tokens.color.bg.muted,
            overflowX: 'auto',
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-all',
            fontFamily: 'var(--font-mono)',
            fontSize: 12,
            lineHeight: 1.6,
          }}
        >
          {value}
        </pre>
      </div>
    );
  };

  return (
    <Drawer
      open={open}
      onClose={onClose}
      width={640}
      title={
        <Space>
          <span>{row.ruleName}</span>
          {row.enabled ? (
            <Text type="success" style={{ fontSize: 12 }}>
              启用中
            </Text>
          ) : (
            <Text type="secondary" style={{ fontSize: 12 }}>
              已停用
            </Text>
          )}
        </Space>
      }
      footer={
        <Space>
          <Button
            type="primary"
            icon={<EditOutlined />}
            onClick={() => {
              onEdit(row);
              onClose();
            }}
          >
            {isEngineSeedLanguage(row.language) ? '维护规则' : '编辑并试跑'}
          </Button>
          <Button onClick={onClose}>关闭</Button>
        </Space>
      }
    >
      <Descriptions
        size="small"
        column={1}
        style={{ marginBottom: 20 }}
        items={[
          {
            key: 'language',
            label: '语言',
            children: languageMeta ? (
              <Tag color={languageMeta.tag}>{languageMeta.label}</Tag>
            ) : (
              <Text>{row.language}</Text>
            ),
          },
          { key: 'source', label: '规则来源', children: <Text>{ruleSource}</Text> },
          { key: 'ruleType', label: '规则类型', children: <Text>{ruleTypeText}</Text> },
          ...(phpEngineKind
            ? [{ key: 'engineKind', label: '引擎规则种类', children: <Text>{phpEngineKind}</Text> }]
            : []),
          {
            key: 'severity',
            label: '严重级别',
            children: severity ? (
              <Tag color={severity.color}>{severity.label}</Tag>
            ) : (
              <Text>未设置</Text>
            ),
          },
          ...(sastRule
            ? [
                {
                  key: 'schema',
                  label: '规则 Schema 版本',
                  children: <Text>{sastRule.ruleSchemaVersion ?? '-'}</Text>,
                },
                {
                  key: 'callChainLimit',
                  label: '调用链上限',
                  children: (
                    <Text>
                      {sastRule.callChainLimit != null ? sastRule.callChainLimit : '全局默认'}
                    </Text>
                  ),
                },
              ]
            : []),
          { key: 'createTime', label: '创建时间', children: <Text>{formatRuleTime(row.rule.createTime)}</Text> },
          { key: 'updateTime', label: '更新时间', children: <Text>{formatRuleTime(row.updateTime)}</Text> },
        ]}
      />

      {row.ruleDescription && (
        <Paragraph type="secondary" style={{ marginBottom: 20 }}>
          {row.ruleDescription}
        </Paragraph>
      )}

      {codeQlRule && (
        <div style={{ marginBottom: 14 }}>
          <Text type="secondary" style={{ fontSize: 12 }}>
            CodeQL 查询全文（QL/QLS）
          </Text>
          <TextArea
            value={codeQlRule.codeqlQuery || ''}
            autoSize={{ minRows: 14, maxRows: 28 }}
            readOnly
            style={{ marginTop: 4, fontFamily: 'var(--font-mono)', fontSize: 12 }}
          />
        </div>
      )}

      {sastRule && (
        <>
          {patternBlock('Method Sink 正则', sastRule.methodSinkPattern)}
          {patternBlock('Source 正则', sastRule.sourcePattern)}
          {patternBlock('Sanitizer 正则', sastRule.sanitizerPattern)}
          {patternBlock('源码文本正则', sastRule.sourceCodePattern)}
          {patternBlock(
            row.language === 'go' ? 'Go 检测器规则键' : 'Pattern 兼容列',
            sastRule.pattern
          )}
          {patternBlock('引擎默认 Sink（未显式配置时生效）', sastRule.defaultSinkPattern)}
          {patternBlock('JavaDeep Source patterns', sastRule.javaDeepSourcePatterns)}
          {patternBlock('JavaDeep Sink patterns', sastRule.javaDeepSinkPatterns)}
          {patternBlock('JavaDeep Sanitizer patterns', sastRule.javaDeepSanitizerPatterns)}
          {patternBlock('JavaDeep Options JSON', sastRule.javaDeepOptionsJson)}
        </>
      )}
    </Drawer>
  );
};

export default RuleDetailDrawer;
