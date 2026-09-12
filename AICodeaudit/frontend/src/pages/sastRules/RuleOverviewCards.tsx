/**
 * 规则中心总览统计卡：按语言分布（点击联动语言筛选）+ 启用率 + 严重级别分布。
 * 数据由已加载规则行前端计算，不产生额外请求。
 */
import React from 'react';
import { Card, Col, Row, Tag, Typography } from 'antd';
import { usePageStyles } from '../../hooks/usePageStyles';
import { useThemeTokens } from '../../hooks/useThemeTokens';
import type { RuleLanguageCode, UnifiedRuleRow } from '../../types/sastRule';
import {
  RULE_LANGUAGE_META,
  RULE_LANGUAGE_ORDER,
  SEVERITY_LEVELS,
  normalizeSeverity,
} from './constants';

const { Text } = Typography;

interface RuleOverviewCardsProps {
  rows: UnifiedRuleRow[];
  activeLanguage: '' | RuleLanguageCode;
  onLanguageClick: (language: '' | RuleLanguageCode) => void;
}

const RuleOverviewCards: React.FC<RuleOverviewCardsProps> = ({
  rows,
  activeLanguage,
  onLanguageClick,
}) => {
  const ps = usePageStyles();
  const tokens = useThemeTokens();

  const languageCards = RULE_LANGUAGE_ORDER.map((language) => {
    const items = rows.filter((row) => row.language === language);
    const enabledCount = items.filter((row) => row.enabled).length;
    return { language, total: items.length, enabledCount };
  });

  const total = rows.length;
  const enabledTotal = rows.filter((row) => row.enabled).length;
  const severityCounts = SEVERITY_LEVELS.map((level) => ({
    level,
    count: rows.filter((row) => normalizeSeverity(row.severity) === level.value).length,
  }));

  return (
    <Card style={{ ...ps.card, marginBottom: 16 }}>
      <Row gutter={[12, 12]}>
        {languageCards.map(({ language, total: langTotal, enabledCount }) => {
          const meta = RULE_LANGUAGE_META[language];
          const active = activeLanguage === language;
          return (
            <Col xs={12} md={6} key={language}>
              <div
                onClick={() => onLanguageClick(active ? '' : language)}
                style={{
                  ...ps.statCard('primary'),
                  padding: '14px 16px',
                  cursor: 'pointer',
                  borderColor: active ? tokens.color.primary : undefined,
                }}
              >
                <Text type="secondary" style={{ fontSize: 13 }}>
                  {meta.label} 规则
                </Text>
                <div style={ps.statValue}>{langTotal}</div>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  启用 {enabledCount} · 停用 {langTotal - enabledCount}
                </Text>
              </div>
            </Col>
          );
        })}
      </Row>
      <div
        style={{
          marginTop: 14,
          display: 'flex',
          flexWrap: 'wrap',
          gap: 8,
          alignItems: 'center',
        }}
      >
        <Text type="secondary">
          共 {total} 条规则 · 启用 {enabledTotal} · 停用 {total - enabledTotal}
        </Text>
        <span style={{ flex: 1 }} />
        {severityCounts.map(({ level, count }) => (
          <Tag key={level.value} color={level.color}>
            {level.label} {count}
          </Tag>
        ))}
      </div>
    </Card>
  );
};

export default RuleOverviewCards;
