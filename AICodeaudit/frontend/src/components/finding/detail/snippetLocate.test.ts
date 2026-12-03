import { describe, expect, it } from 'vitest';
import { findSnippetLine } from './snippetLocate';
import { buildPathList, summarizePathList } from './pathListModel';

describe('AI 证据片段定位', () => {
  const code = [
    'package com.x;',
    '',
    'public class MD5Util {',
    '  public static byte[] digest(byte[] data) throws Exception {',
    '    MessageDigest md = MessageDigest.getInstance("MD5");',
    '    return md.digest(data);',
    '  }',
    '}',
  ].join('\n');

  it('整段匹配到首个出现的位置（空白归一，忽略片段里的空行）', () => {
    expect(
      findSnippetLine(code, '  MessageDigest   md = MessageDigest.getInstance("MD5");\n\n   return md.digest(data);')
    ).toBe(5);
  });

  it('整段匹配不到时按片段首个有效行匹配', () => {
    expect(findSnippetLine(code, 'MessageDigest.getInstance("MD5");\n    int unrelated = 1;')).toBe(5);
    // 匹配起点落在行首（最常见情形）：不能差一行
    expect(findSnippetLine(code, 'return md.digest(data);')).toBe(6);
  });

  it('短行、空片段、空源码都不定位', () => {
    expect(findSnippetLine(code, '}')).toBe(0);
    expect(findSnippetLine(code, 'return')).toBe(0);
    expect(findSnippetLine(code, '')).toBe(0);
    expect(findSnippetLine(code, null)).toBe(0);
    expect(findSnippetLine('', 'MessageDigest.getInstance("MD5")')).toBe(0);
  });

  it('匹配不到返回 0', () => {
    expect(findSnippetLine(code, 'NoSuchClass.neverExists(1)')).toBe(0);
  });
});

describe('路径清单', () => {
  const callGraph = JSON.stringify({
    relationship: 'a->b',
    a: { properties: { className: 'com.x.Upload', name: 'upload', logicalId: 'L1' } },
    b: { properties: { className: 'com.x.MD5Util', name: 'digest', logicalId: 'L2' } },
    mapperCallerGraph: {
      chains: [
        {
          relationship: 'c->b',
          c: { properties: { className: 'com.x.Export', name: 'export', logicalId: 'L3' } },
          b: { properties: { className: 'com.x.MD5Util', name: 'digest', logicalId: 'L2' } },
        },
      ],
    },
  });

  it('每条路径一行：逐跳方法名、跳数、最长链在前；没有证据时两个通道都不猜', () => {
    const items = buildPathList(callGraph);
    expect(items.map((item) => item.compactLabel)).toEqual(['upload→digest', 'export→digest']);
    expect(items.map((item) => item.isLongest)).toEqual([true, false]);
    expect(items.every((item) => item.taintStatus === null && item.aiVerdict === null)).toBe(true);
  });

  it('引擎通道取逐链证据，AI 通道取链级处置——「已否决」与「被净化切断」各归各', () => {
    const items = buildPathList(
      callGraph,
      [{ pathKey: 'x', nodes: ['L1', 'L2'], verdict: 'SANITIZED', brokenHopIndex: 1, totalHops: 2 }],
      [{ chainId: 'c1', nodeKeys: ['L1', 'L2'], verdict: 'REFUTED' }]
    );
    expect(items[0].taintStatus?.text).toBe('已净化切断');
    expect(items[0].aiLabel).toBe('已否决');
    expect(items[1].taintStatus).toBeNull();
    expect(items[1].aiLabel).toBeNull();
  });

  it('汇总：有逐链证据才写走通数；没有时不按行上的路径统计写「走通」，改写引擎整体结论', () => {
    const walked = buildPathList(callGraph, [
      { pathKey: 'x', nodes: ['L1', 'L2'], fullyPropagated: true },
      { pathKey: 'y', nodes: ['L3', 'L2'], fullyPropagated: true },
    ]);
    expect(summarizePathList(walked).note).toBe('调用图路径 2 条 · 走通 2');
    const legacyStats = { pathTotal: 3, pathCompleted: 2 };
    expect(summarizePathList(buildPathList(callGraph), legacyStats).note).toBe('调用图路径 2 条');
    expect(summarizePathList(buildPathList(callGraph), { pathTotal: 3, engineOverall: '已证明' }).note)
      .toBe('调用图路径 2 条 · 引擎整体结论：已证明（未分解到单条路径）');
    expect(buildPathList('not json')).toEqual([]);
  });
});
