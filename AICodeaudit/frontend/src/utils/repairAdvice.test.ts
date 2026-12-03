import { describe, expect, it } from 'vitest';
import { parseAiAuditResult } from './aiAuditContent';
import { hasRepairAdvice, pickRepairAdvice } from './repairAdvice';

const RULE_NAMES = new Set(['CRLF注入检测', '开放重定向检测', 'XPath注入检测']);

describe('修复建议是否值得显示', () => {
  it('空建议不显示', () => {
    expect(hasRepairAdvice({ recommendation: undefined })).toBe(false);
    expect(hasRepairAdvice({ recommendation: '' })).toBe(false);
    expect(hasRepairAdvice({ recommendation: '   ' })).toBe(false);
  });

  it('建议等于规则名或漏洞标题时不显示——那是规则名，不是建议', () => {
    expect(
      hasRepairAdvice({ recommendation: 'XPath注入检测', title: 'XPath注入检测', name: 'XPath注入检测' })
    ).toBe(false);
    expect(hasRepairAdvice({ recommendation: '命令注入检测', name: '命令注入检测' })).toBe(false);
    expect(hasRepairAdvice({ recommendation: ' 查询检测 ', ruleName: '查询检测' })).toBe(false);
  });

  it('建议是规则名、但标题是自动生成的「类.方法:行.规则类型」时，靠规则名集合识别', () => {
    // 实机数据：name = CachePoisoningController.getCacheControl:L34.CRLF_INJECTION
    const record = {
      recommendation: 'CRLF注入检测',
      title: 'CachePoisoningController.getCacheControl:L34.CRLF_INJECTION',
      name: 'CachePoisoningController.getCacheControl:L34.CRLF_INJECTION',
    };
    expect(hasRepairAdvice(record, RULE_NAMES)).toBe(false);
    expect(hasRepairAdvice({ recommendation: '开放重定向检测' }, RULE_NAMES)).toBe(false);
  });

  it('没有规则名集合时只能和记录自身比对，这种情况会漏判（实机发现的缺口）', () => {
    expect(hasRepairAdvice({ recommendation: 'CRLF注入检测', name: 'A.b:L1.CRLF_INJECTION' })).toBe(true);
  });

  it('真实的修复建议照常显示，不受规则名集合影响', () => {
    const realAdvice = '在MyBatis中优先使用 `#{}` 参数绑定；对排序字段、表名、列名等结构化输入必须做白名单校验。';
    expect(hasRepairAdvice({ recommendation: realAdvice, title: '注入漏洞 / SQL注入漏洞' }, RULE_NAMES)).toBe(true);
  });
});

describe('后端的 4 句占位句都不显示', () => {
  it('查看证据链并修复 Sink', () => {
    expect(hasRepairAdvice({ recommendation: '查看证据链并修复 Sink' })).toBe(false);
  });

  it('根据值流证据修复 Source 到 Sink 的传播路径', () => {
    expect(hasRepairAdvice({ recommendation: '根据值流证据修复 Source 到 Sink 的传播路径' })).toBe(false);
  });

  it('参见规则描述中的修复建议。', () => {
    expect(hasRepairAdvice({ recommendation: '参见规则描述中的修复建议。' })).toBe(false);
  });

  it('按 playbook 核对入口、鉴权、对象范围与副作用后修复。', () => {
    expect(hasRepairAdvice({ recommendation: '按 playbook 核对入口、鉴权、对象范围与副作用后修复。' })).toBe(false);
  });

  it('占位句忽略首尾空白再比较', () => {
    expect(hasRepairAdvice({ recommendation: '  参见规则描述中的修复建议。 \n' })).toBe(false);
    expect(hasRepairAdvice({ recommendation: '\t查看证据链并修复 Sink  ' })).toBe(false);
  });
});

describe('修复建议的取值：规则建议优先，其次回填 AI 的修复建议', () => {
  const aiJson = JSON.stringify({
    is_vulnerable: '存在漏洞',
    reason: '文件名未校验即进入摘要',
    fix_suggestions: '改用 SHA-256，并对文件名做白名单校验。',
  });

  it('规则建议有效时用规则的，来源标 rule', () => {
    expect(
      pickRepairAdvice({ recommendation: '使用安全的摘要算法。', title: 'x' }, parseAiAuditResult(aiJson), RULE_NAMES)
    ).toEqual({ text: '使用安全的摘要算法。', source: 'rule' });
  });

  it('规则建议是占位句时，回填 AI 审计结果里的 fix_suggestions，来源标 ai', () => {
    const picked = pickRepairAdvice(
      { recommendation: '查看证据链并修复 Sink', title: 'MD5Util.digest:L16' },
      parseAiAuditResult(aiJson),
      RULE_NAMES
    );
    expect(picked).toEqual({ text: '改用 SHA-256，并对文件名做白名单校验。', source: 'ai' });
  });

  it('规则建议是规则名时同样回填 AI 的', () => {
    const picked = pickRepairAdvice(
      { recommendation: 'CRLF注入检测' },
      parseAiAuditResult(JSON.stringify({ fix_suggestions: '对响应头做 CRLF 过滤' })),
      RULE_NAMES
    );
    expect(picked).toEqual({ text: '对响应头做 CRLF 过滤', source: 'ai' });
  });

  it('AI 的字段名是中文别名「修复建议」时也能取到', () => {
    const parsed = parseAiAuditResult('```json\n{"修复建议": "对路径做规范化后再拼接"}\n```');
    expect(pickRepairAdvice({ recommendation: '' }, parsed)).toEqual({
      text: '对路径做规范化后再拼接',
      source: 'ai',
    });
  });

  it('fix_suggestions 是数组时合并成一段', () => {
    const parsed = parseAiAuditResult(
      JSON.stringify({ fix_suggestions: ['校验文件名', { file: 'A.java', suggestion: '限制读取目录' }] })
    );
    expect(pickRepairAdvice({ recommendation: '' }, parsed)).toEqual({
      text: '校验文件名；限制读取目录',
      source: 'ai',
    });
  });

  it('聚合结果（pathResults）取代表路径的修复建议', () => {
    const aggregated = JSON.stringify({
      is_vulnerable: '存在漏洞',
      decision: 'ANY_PATH_VULNERABLE',
      representativePathId: 21,
      pathResults: [
        {
          pathId: 20,
          aiAuditResult: JSON.stringify({ is_vulnerable: '不是漏洞', fix_suggestions: '路径 20 的建议' }),
        },
        {
          pathId: 21,
          aiAuditResult: JSON.stringify({ is_vulnerable: '存在漏洞', fix_suggestions: '路径 21 的建议' }),
        },
      ],
    });
    expect(pickRepairAdvice({ recommendation: '' }, parseAiAuditResult(aggregated))).toEqual({
      text: '路径 21 的建议',
      source: 'ai',
    });
  });

  it('AI 的修复建议本身是占位句或规则名时不算建议', () => {
    expect(
      pickRepairAdvice(
        { recommendation: '' },
        parseAiAuditResult(JSON.stringify({ fix_suggestions: '查看证据链并修复 Sink' })),
        RULE_NAMES
      )
    ).toBeNull();
    expect(
      pickRepairAdvice(
        { recommendation: '' },
        parseAiAuditResult(JSON.stringify({ fix_suggestions: 'CRLF注入检测' })),
        RULE_NAMES
      )
    ).toBeNull();
  });

  it('规则与 AI 都没有修复建议时返回 null', () => {
    const aiWithoutFix = parseAiAuditResult(
      JSON.stringify({ is_vulnerable: '存在漏洞', reason: '文件名未校验即进入摘要' })
    );
    expect(pickRepairAdvice({ recommendation: '查看证据链并修复 Sink' }, aiWithoutFix)).toBeNull();
    expect(pickRepairAdvice({ recommendation: '' }, null)).toBeNull();
    expect(pickRepairAdvice({ recommendation: '' }, parseAiAuditResult('不是 JSON，也没有结构化字段'))).toBeNull();
    expect(
      pickRepairAdvice({ recommendation: '参见规则描述中的修复建议。' }, parseAiAuditResult(''), RULE_NAMES)
    ).toBeNull();
  });
});
