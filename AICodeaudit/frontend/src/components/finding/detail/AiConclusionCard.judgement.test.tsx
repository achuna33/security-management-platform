import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { ThemeProvider } from '../../../contexts/ThemeContext';
import type { DefectAuditRecord } from '../../../types/defectAudit';
import { resolveNextStep } from '../../../utils/nextStep';
import AiConclusionCard from './AiConclusionCard';
import { buildAiCardModel } from './aiConclusionModel';

/**
 * 证据抽屉里的「判断」段（整改待办第 13 条）：2026-12-17 现网项目 64 的 #162692——模型的结构化回答里
 * 没有 reason / 原因字段，但污点源证据、Sink 可达证据、净化分析三段都在，卡片却写「AI 未给出判断依据」。
 */
const record = (overrides: Partial<DefectAuditRecord>): DefectAuditRecord => ({ id: 162692, status: 'open', proofStatus: 'PROVEN', ...overrides });

/** #162692 的回答形态（节选）：没有判断段，有传播路径和三段证据 */
const buildadminRecord = () => record({
  aiAuditResult: JSON.stringify({
    is_vulnerable: '存在漏洞！',
    taint_source_evidence: '本类型按秘密存在性三问判定：config/buildadmin.php:45 为出厂默认密钥',
    reaches_sink_evidence: '该 key 被用作认证凭证体系的加密密钥',
    sanitizer_evidence: '第3问 exposure_context=成立：值随公开开源仓库发布',
    propagation_path: "config/buildadmin.php:45 → app/common/library/Token.php:103 Config::get('buildadmin.token.key')",
    fix_suggestions: '移除仓库内出厂默认密钥',
  }),
});

const sectionOf = (label: string): HTMLElement => {
  const head = screen.getByText(label, { selector: 'span' });
  return head.parentElement as HTMLElement;
};

const renderCard = (target: DefectAuditRecord, compact = false) => render(
  <ThemeProvider>
    <AiConclusionCard
      model={buildAiCardModel({ record: target, step: resolveNextStep(target) })}
      aiAuditResult={target.aiAuditResult}
      compact={compact}
    />
  </ThemeProvider>,
);

describe('AiConclusionCard「判断」段', () => {
  afterEach(cleanup);

  it('没有判断段但有传播路径：列传播路径并说明，不再写「AI 未给出判断依据」', () => {
    renderCard(buildadminRecord());

    const judgement = sectionOf('判断');
    expect(judgement).toHaveTextContent('回答里没有单独的「判断」段，这里列出模型给出的传播路径；依据见下方证据');
    expect(judgement).toHaveTextContent('config/buildadmin.php:45 → app/common/library/Token.php:103');
    expect(screen.queryByText('AI 未给出判断依据')).toBeNull();
    // 三段证据照常在下面
    const evidence = sectionOf('证据');
    expect(evidence).toHaveTextContent('污点源证据：本类型按秘密存在性三问判定');
    expect(evidence).toHaveTextContent('Sink 可达证据：该 key 被用作认证凭证体系的加密密钥');
    expect(evidence).toHaveTextContent('净化分析：第3问 exposure_context=成立');
  });

  it('只有证据：「判断」指向证据段', () => {
    renderCard(record({
      aiAuditResult: JSON.stringify({ is_vulnerable: '存在漏洞', taint_source_evidence: '源在请求参数', sanitizer_evidence: '无净化' }),
    }));

    expect(sectionOf('判断')).toHaveTextContent('回答里没有单独的「判断」段，依据写在下方证据里（污点源证据 / 净化分析）');
    expect(screen.queryByText('AI 未给出判断依据')).toBeNull();
  });

  it('紧凑形态的一行摘要：没有判断段时给传播路径', () => {
    renderCard(buildadminRecord(), true);

    expect(screen.getByTitle('点击展开 AI 结论卡')).toHaveTextContent(
      'config/buildadmin.php:45 → app/common/library/Token.php:103 Config::get(\'buildadmin.token.key\')',
    );
    expect(screen.queryByText('AI 未给出判断依据')).toBeNull();
  });

  it('判断、传播路径、证据一样都没有：才如实写没给', () => {
    renderCard(record({ aiAuditResult: JSON.stringify({ is_vulnerable: '存在漏洞' }) }));

    expect(sectionOf('判断')).toHaveTextContent('AI 未给出判断依据');
  });
});
