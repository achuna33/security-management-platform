import { describe, expect, it } from 'vitest';
import { getAiConclusionTagProps } from './useHitDefectsAudit';

describe('AI 结论标签颜色', () => {
  it('识别不了的结论用中性色，不兜底成绿色', () => {
    expect(getAiConclusionTagProps('无法解析的结论文本').color).toBe('default');
    expect(getAiConclusionTagProps('不适用（代码豁免）').color).toBe('default');
  });

  it('三类已知结论各用各的颜色', () => {
    expect(getAiConclusionTagProps('存在漏洞！').color).toBe('red');
    expect(getAiConclusionTagProps('不是漏洞！').color).toBe('default');
    expect(getAiConclusionTagProps('需要人工复核').color).toBe('orange');
  });

  it('没有结论显示未审计', () => {
    expect(getAiConclusionTagProps('')).toEqual({ color: 'default', label: '未审计' });
  });
});
