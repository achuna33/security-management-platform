import { describe, expect, it } from 'vitest';
import {
  CHAIN_VIOLATION_KIND_LABELS,
  chainDispositionSummaryText,
  summarizeChainDispositions,
  type ChainDispositionView,
} from './chainDispositions';

const chain = (chainId: string, nodeKeys: string[], verdict?: ChainDispositionView['verdict']): ChainDispositionView => ({
  chainId,
  nodeKeys,
  verdict: verdict ?? null,
});

// 16736 的形态：8 条链里只有 4 条的节点序列对得上界面列出的路径
const chains = [
  chain('k1', ['A.a', 'B.b'], 'REFUTED'),
  chain('k2', ['A.a', 'C.c'], 'REFUTED'),
  chain('k3', ['D.d', 'E.e'], 'REFUTED'),
  chain('k4', ['F.f', 'G.g'], 'REFUTED'),
  chain('k5', ['H.h', 'I.i'], 'REFUTED'),
  chain('k6', ['J.j', 'K.k'], 'REFUTED'),
  chain('k7', ['L.l', 'M.m'], 'REFUTED'),
  chain('k8', ['N.n', 'O.o'], 'REFUTED'),
];

describe('链处置汇总（summarizeChainDispositions）', () => {
  it('按链逐条计数；给了路径清单时数出对应得上的链数', () => {
    const summary = summarizeChainDispositions(chains, [
      { nodeKeys: ['A.a', 'B.b'] },
      { nodeKeys: ['A.a', 'C.c'] },
      { nodeKeys: ['D.d', 'E.e'] },
      { nodeKeys: ['F.f', 'G.g'] },
      { nodeKeys: ['X.x', 'Y.y'] },
    ]);
    expect(summary).toEqual({ total: 8, CONFIRMED: 0, REFUTED: 8, INCONCLUSIVE: 0, undisposed: 0, matched: 4 });
  });

  it('没给路径清单 / 清单为空：matched 为 0，不影响计数', () => {
    expect(summarizeChainDispositions(chains).matched).toBe(0);
    expect(summarizeChainDispositions(chains, []).matched).toBe(0);
    expect(summarizeChainDispositions(null, [{ nodeKeys: ['A.a'] }])).toEqual({
      total: 0, CONFIRMED: 0, REFUTED: 0, INCONCLUSIVE: 0, undisposed: 0, matched: 0,
    });
  });

  it('未处置与未知判定归「AI 未判定」；节点序列顺序不同不算对应', () => {
    const summary = summarizeChainDispositions(
      [chain('p', ['A.a', 'B.b']), chain('q', ['A.a', 'B.b'], 'INCONCLUSIVE'), chain('r', ['B.b', 'A.a'], 'CONFIRMED')],
      [{ nodeKeys: ['A.a', 'B.b'] }],
    );
    expect(summary).toMatchObject({ total: 3, INCONCLUSIVE: 1, CONFIRMED: 1, undisposed: 1, matched: 2 });
  });
});

describe('链处置汇总文案（chainDispositionSummaryText）', () => {
  it('四个状态都写全，括号里给链总数与对应得上的条数', () => {
    const summary = summarizeChainDispositions(chains, [{ nodeKeys: ['A.a', 'B.b'] }, { nodeKeys: ['A.a', 'C.c'] }]);
    expect(chainDispositionSummaryText(summary, '审计页路径')).toBe(
      '链处置：确认 0 · 已否决 8 · 存疑 0 · AI 未判定 0（共 8 条链，其中 2 条对应审计页路径）'
    );
  });

  it('不给路径名词时只写总数', () => {
    expect(chainDispositionSummaryText(summarizeChainDispositions(chains.slice(0, 3)), null)).toBe(
      '链处置：确认 0 · 已否决 3 · 存疑 0 · AI 未判定 0（共 3 条链）'
    );
  });
});

describe('用词统一：链级状态一律写「已否决」', () => {
  it('违规计数项名称里不出现裸「否决」', () => {
    expect(CHAIN_VIOLATION_KIND_LABELS.refutedNoEvidence).toBe('已否决缺少证据');
    Object.values(CHAIN_VIOLATION_KIND_LABELS).forEach((label) => {
      expect(label).not.toMatch(/(?<!已)否决/);
    });
  });
});
