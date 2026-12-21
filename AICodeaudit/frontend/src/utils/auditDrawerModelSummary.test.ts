import { describe, expect, it } from 'vitest';
import { auditDrawerModelSummary, auditModelsUsedOnPaths } from './auditDrawerModelSummary';

/**
 * AI 审计抽屉「模型设置」折叠行（工作台整改第 30 条）：2026-12-21 现网 #162692 的抽屉写
 * 「模型设置 glm-4.5 · RAG：glm-5.3（默认跟随扫描配置…）」，而这次审计实际用的是 glm-5.3——
 * 折叠行只写了「重新审计会用哪个」，没写「这次用的是哪个」。现在两个都写。
 */
describe('auditDrawerModelSummary', () => {
  it('本次用的和重新审计默认的不是同一个模型：两个都写', () => {
    expect(auditDrawerModelSummary({
      usedAuditModel: 'glm-5.3', defaultAuditModel: 'glm-4.5', defaultRagModel: 'glm-5.3',
    })).toBe('本次审计使用 glm-5.3 · 重新审计默认 glm-4.5 · RAG：glm-5.3（可临时改选）');
  });

  it('两个是同一个模型：不重复写模型名', () => {
    expect(auditDrawerModelSummary({ usedAuditModel: 'glm-4.5', defaultAuditModel: 'glm-4.5' }))
      .toBe('本次审计使用 glm-4.5（重新审计默认同一模型，可临时改选）');
  });

  it('本次用的模型带供应商时原样显示', () => {
    expect(auditDrawerModelSummary({
      usedAuditModel: 'glm-5.3 (zhipuai)', defaultAuditModel: 'glm-4.5',
    })).toBe('本次审计使用 glm-5.3 (zhipuai) · 重新审计默认 glm-4.5（可临时改选）');
  });

  it('本次审计另外记了 RAG 模型时带上', () => {
    expect(auditDrawerModelSummary({
      usedAuditModel: 'glm-5.3', usedRagModel: 'glm-4.5', defaultAuditModel: 'glm-4.5',
    })).toBe('本次审计使用 glm-5.3 · RAG：glm-4.5 · 重新审计默认 glm-4.5（可临时改选）');
  });

  it('没有审计结果或老结果没记模型：保持原来的写法，只说默认值', () => {
    expect(auditDrawerModelSummary({ defaultAuditModel: 'glm-4.5', defaultRagModel: 'glm-5.3' }))
      .toBe('glm-4.5 · RAG：glm-5.3（默认跟随扫描配置，此处仅本次审计临时改选）');
    expect(auditDrawerModelSummary({ usedAuditModel: '   ', defaultAuditModel: 'glm-4.5' }))
      .toBe('glm-4.5（默认跟随扫描配置，此处仅本次审计临时改选）');
  });

  it('默认模型没选时写「未选择审计模型」，前后空白不算', () => {
    expect(auditDrawerModelSummary({ usedAuditModel: 'glm-5.3', defaultAuditModel: '  ' }))
      .toBe('本次审计使用 glm-5.3 · 重新审计默认 未选择审计模型（可临时改选）');
    expect(auditDrawerModelSummary({ usedAuditModel: ' glm-4.5 ', defaultAuditModel: 'glm-4.5 ' }))
      .toBe('本次审计使用 glm-4.5（重新审计默认同一模型，可临时改选）');
  });

  it('从台账行打开抽屉时模型只在各路径的结果里：按路径顺序去重，各路径不同就都列出', () => {
    const paths: Array<{ aiAuditModelAudit?: string | null; aiAuditModelAuditProvider?: string | null; aiAuditModelRag?: string | null }> = [
      { aiAuditModelAudit: 'glm-5.3', aiAuditModelAuditProvider: null },
      { aiAuditModelAudit: 'glm-5.3', aiAuditModelAuditProvider: 'zhipuai' },
      { aiAuditModelAudit: ' glm-4.5 ' },
      { aiAuditModelAudit: null },
    ];
    expect(auditModelsUsedOnPaths(paths, (p) => p.aiAuditModelAudit, (p) => p.aiAuditModelAuditProvider))
      .toBe('glm-5.3 / glm-5.3 (zhipuai) / glm-4.5');
    expect(auditModelsUsedOnPaths([], (p) => p.aiAuditModelAudit)).toBe('');
    expect(auditModelsUsedOnPaths(paths, (p) => p.aiAuditModelRag)).toBe('');
  });
});
