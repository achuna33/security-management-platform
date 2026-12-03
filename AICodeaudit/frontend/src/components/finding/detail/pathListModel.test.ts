import { describe, expect, it } from 'vitest';
import { buildPathList, engineOverallText, summarizePathList } from './pathListModel';
import { describeCallGraphPathCoverage } from '../../../utils/callGraphPaths';

const path = (relationship: string, nodes: Record<string, [string, string]>) => {
  const graph: Record<string, unknown> = { relationship };
  Object.entries(nodes).forEach(([key, [className, name]]) => {
    graph[key] = { properties: { className, name, logicalId: `${className}.${name}` } };
  });
  return graph;
};

const MAIN = ['com.x.Upload.upload', 'com.x.Mid.save', 'com.x.MD5Util.digest'];
const SIBLING = ['com.x.Export.export', 'com.x.MD5Util.digest'];

// 主链 upload→save→digest（最长）；同级链 export→digest
const callGraph = JSON.stringify({
  ...path('a->m->b', { a: ['com.x.Upload', 'upload'], m: ['com.x.Mid', 'save'], b: ['com.x.MD5Util', 'digest'] }),
  mapperCallerGraph: {
    chains: [path('c->b', { c: ['com.x.Export', 'export'], b: ['com.x.MD5Util', 'digest'] })],
  },
});

const chains = [
  { chainId: 'c1', nodeKeys: MAIN, verdict: 'REFUTED' },
  { chainId: 'c2', nodeKeys: SIBLING, verdict: null },
  { chainId: 'c3', nodeKeys: ['com.x.Other.other', 'com.x.MD5Util.digest'], verdict: 'CONFIRMED' },
];

const taintMain = { pathKey: 'x', nodes: MAIN, fullyPropagated: true };
const taintSibling = { pathKey: 'y', nodes: SIBLING, sinkConfirmed: true };

describe('调用图路径清单（pathListModel）', () => {
  it('每条路径带节点键序列（logicalId 优先）：主链在前，节点数即「N 节点」', () => {
    const items = buildPathList(callGraph);
    expect(items.map((item) => item.compactLabel)).toEqual(['upload→save→digest', 'export→digest']);
    expect(items.map((item) => item.hopCount)).toEqual([3, 2]);
    expect(items[0].nodeKeys).toEqual(MAIN);
    expect(items[1].nodeKeys).toEqual(SIBLING);
    expect(items.every((item) => item.chainMatched === false)).toBe(true);
  });

  it('链处置匹配：节点序列一致的路径带 AI 结论；对得上但未处置与根本对不上分开记', () => {
    const items = buildPathList(callGraph, null, chains);
    expect(items[0].aiLabel).toBe('已否决');
    expect(items[0].chainMatched).toBe(true);
    // 对应的链还没有结论：待处理，但知道它对得上
    expect(items[1].chainMatched).toBe(true);
    expect(items[1].aiVerdict).toBeNull();
    // 节点序列顺序不同不匹配（不强猜）
    const reversed = buildPathList(callGraph, null, [
      { chainId: 'c9', nodeKeys: [...MAIN].reverse(), verdict: 'CONFIRMED' },
    ]);
    expect(reversed[0].chainMatched).toBe(false);
    expect(reversed[0].aiVerdict).toBeNull();
  });
});

describe('引擎整体判定文案（与页头引擎标签同口径）', () => {
  it('判定名 + 置信度百分比', () => {
    expect(engineOverallText('SANITIZED', 0.4)).toBe('已净化 40%');
    expect(engineOverallText('NOT_REACHABLE', null)).toBe('不可达');
    expect(engineOverallText('proven', 1)).toBe('已证明 100%');
    expect(engineOverallText('CANDIDATE')).toBe('候选');
  });

  it('没给判定就是 null，不编', () => {
    expect(engineOverallText(null)).toBeNull();
    expect(engineOverallText('')).toBeNull();
    expect(engineOverallText('NONE')).toBeNull();
  });
});

describe('路径清单汇总（summarizePathList）', () => {
  const withEvidence = buildPathList(callGraph, [taintMain, taintSibling]);

  it('有逐链证据且都走通：「调用图路径 2 条 · 走通 2」', () => {
    const summary = summarizePathList(withEvidence);
    expect(summary.note).toBe('调用图路径 2 条 · 走通 2');
    expect(summary).toMatchObject({ total: 2, walked: 2, withTaint: 2, truncated: false, engineOverall: null });
  });

  it('部分路径有证据：走通数后面注明几条没有逐链证据', () => {
    const partial = buildPathList(callGraph, [taintMain]);
    expect(summarizePathList(partial, { pathTotal: 9 }).note).toBe('调用图路径 2 条 · 走通 1（1 条无逐链证据）');
  });

  it('没有逐链证据：不再按行上的 pathTotal / pathCompleted 写「走通 N」', () => {
    // 16618 / 16559 的形态：页头写「路径 1 条 · 走通 1」而行上标「无逐链证据」
    const legacyStats = { pathTotal: 2, pathCompleted: 2 };
    const summary = summarizePathList(buildPathList(callGraph), legacyStats);
    expect(summary.note).toBe('调用图路径 2 条');
    expect(summary.walked).toBe(0);
    expect(summary.engineOverall).toBeNull();
  });

  it('没有逐链证据时如实写引擎整体结论，并注明未分解到单条路径', () => {
    // 16650：页头「引擎 已净化 40%」
    expect(summarizePathList(buildPathList(callGraph), { engineOverall: engineOverallText('SANITIZED', 0.4) }).note)
      .toBe('调用图路径 2 条 · 引擎整体结论：已净化 40%（未分解到单条路径）');
    // 16749：引擎 NOT_REACHABLE，界面上原先没有「不可达」字样
    expect(summarizePathList(buildPathList(callGraph), { engineOverall: engineOverallText('NOT_REACHABLE') }).note)
      .toBe('调用图路径 2 条 · 引擎整体结论：不可达（未分解到单条路径）');
    // 16559：引擎已证明
    expect(summarizePathList(buildPathList(callGraph), { engineOverall: engineOverallText('PROVEN') }).note)
      .toBe('调用图路径 2 条 · 引擎整体结论：已证明（未分解到单条路径）');
  });

  it('有逐链证据时不写引擎整体结论（两个口径不混在一起）', () => {
    const summary = summarizePathList(withEvidence, { engineOverall: '已净化 40%' });
    expect(summary.note).toBe('调用图路径 2 条 · 走通 2');
    expect(summary.engineOverall).toBeNull();
  });

  it('清单被截断：条数写成「N+ 条」，带上接口给的链路行总数', () => {
    // 16654：同漏洞编号 68 条链路行，同级链只返回 20 条
    const many = Array.from({ length: 21 }, (_, i) => ({ ...buildPathList(callGraph)[0], key: `k${i}` }));
    expect(summarizePathList(many, { truncated: true, totalAvailable: 68 })).toMatchObject({
      truncated: true,
      totalAvailable: 68,
      note: '调用图路径 21+ 条',
    });
    // 接口没给总数：如实写「还有」，不编数字
    expect(summarizePathList(many, { truncated: true }).totalAvailable).toBeNull();
  });

  it('没被截断时不带截断信息；清单为空时退回行上的污点路径总数', () => {
    expect(summarizePathList(withEvidence, { totalAvailable: 68 })).toMatchObject({ truncated: false, totalAvailable: null });
    expect(summarizePathList([], { pathTotal: 14 })).toMatchObject({ total: 14, note: '调用图路径 14 条' });
    expect(summarizePathList([]).total).toBe(0);
  });
});

describe('路径清单的截断事实（describeCallGraphPathCoverage）', () => {
  it('只认接口的 truncated 标志', () => {
    const truncatedGraph = JSON.stringify({
      ...path('a->b', { a: ['com.x.A', 'a'], b: ['com.x.B', 'b'] }),
      mapperCallerGraph: { truncated: true, total: 68 },
    });
    expect(describeCallGraphPathCoverage(truncatedGraph, 21)).toEqual({ shown: 21, truncated: true, total: 68 });
    const fullGraph = JSON.stringify({
      ...path('a->b', { a: ['com.x.A', 'a'], b: ['com.x.B', 'b'] }),
      mapperCallerGraph: { truncated: false, total: 2 },
    });
    // 16653 的形态：2 条链路行去重后只剩 1 条路径——不是截断
    expect(describeCallGraphPathCoverage(fullGraph, 1)).toEqual({ shown: 1, truncated: false, total: 2 });
  });

  it('没有同级链信封 / JSON 损坏：没有可说的（null）', () => {
    expect(describeCallGraphPathCoverage(JSON.stringify(path('a->b', { a: ['com.x.A', 'a'], b: ['com.x.B', 'b'] })), 1)).toBeNull();
    expect(describeCallGraphPathCoverage('not json', 1)).toBeNull();
    expect(describeCallGraphPathCoverage(null, 0)).toBeNull();
    // total 不是正整数时当作未知
    expect(describeCallGraphPathCoverage(JSON.stringify({ relationship: 'a', mapperCallerGraph: { truncated: true, total: 0 } }), 1).total).toBeNull();
  });
});
