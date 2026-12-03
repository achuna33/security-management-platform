import assert from 'node:assert/strict';
import {
  chainDispositionSummaryText,
  foldChainDispositions, 
  chainEvidenceText,
  hasSupersetViolationMarker,
  matchChainDisposition,
  parseViolationMarker,
  summarizeChainDispositions,
  CHAIN_VERDICT_META,
  REFUTE_REASON_LABELS,
} from './chainDispositions.ts';

// 词表完备：三判定 + 四否决原因（与后端契约对齐）
assert.deepEqual(Object.keys(CHAIN_VERDICT_META).sort(), ['CONFIRMED', 'INCONCLUSIVE', 'REFUTED']);
assert.deepEqual(Object.keys(REFUTE_REASON_LABELS).sort(), [
  'OTHER',
  'SANITIZER_ON_ALL_PATHS',
  'TAINT_LOSS',
  'UNREACHABLE_ENTRY',
]);

// 证据文案
assert.equal(chainEvidenceText({ file: 'src/B.java', lineStart: 3 }), 'src/B.java:3');
assert.equal(chainEvidenceText({ file: 'src/B.java', lineStart: 3, lineEnd: 9 }), 'src/B.java:3-9');
assert.equal(chainEvidenceText({ file: null }), '');

// 违规标记：检测与计数解析
const marked = '结论 JSON...\n\n<!--CHAIN_CONTRACT:CHAIN_SUPERSET_VIOLATION missing=2 refutedNoEvidence=1 malformed=0 unknownVerdict=0-->';
assert.equal(hasSupersetViolationMarker(marked), true);
assert.equal(hasSupersetViolationMarker('普通答案'), false);
assert.deepEqual(parseViolationMarker(marked), {
  missing: 2,
  refutedNoEvidence: 1,
  malformed: 0,
  unknownVerdict: 0,
});
assert.equal(parseViolationMarker('普通答案'), null);

// 路径 ↔ 链 匹配：节点序列一致（空白/反斜杠归一），键形态不同不匹配（不强猜）
const chains = [
  { chainId: 'a', nodeKeys: ['com.foo.A.a()V', 'com.foo.B.b()V'], verdict: 'CONFIRMED' },
  { chainId: 'b', nodeKeys: [' com.foo.C.c()V ', 'com.foo.D.d()V '], verdict: 'REFUTED' },
];
assert.equal(matchChainDisposition(['com.foo.A.a()V', 'com.foo.B.b()V'], chains)?.chainId, 'a');
assert.equal(matchChainDisposition(['com.foo.C.c()V', 'com.foo.D.d()V'], chains)?.chainId, 'b');
assert.equal(matchChainDisposition(['com.foo.B.b()V', 'com.foo.A.a()V'], chains), null); // 顺序不同
assert.equal(matchChainDisposition(['com/foo/A.a()V', 'com/foo/B.b()V'], chains), null); // 键形态不同
assert.equal(matchChainDisposition(['com.foo.X.x()V'], chains), null);
assert.equal(matchChainDisposition([], chains), null);
assert.equal(matchChainDisposition(['com.foo.A.a()V'], []), null);
assert.equal(matchChainDisposition(['com.foo.A.a()V'], null), null);

// 汇总计数（含未处置；没给路径清单时不数「对应得上」的链）
const summary = summarizeChainDispositions([
  { chainId: 'a', verdict: 'CONFIRMED' },
  { chainId: 'b', verdict: 'REFUTED' },
  { chainId: 'c', verdict: 'INCONCLUSIVE' },
  { chainId: 'd', verdict: null },
  { chainId: 'e', verdict: 'WEIRD' },
]);
assert.deepEqual(summary, { total: 5, CONFIRMED: 1, REFUTED: 1, INCONCLUSIVE: 1, undisposed: 2, matched: 0 });
assert.deepEqual(summarizeChainDispositions(null), {
  total: 0,
  CONFIRMED: 0,
  REFUTED: 0,
  INCONCLUSIVE: 0,
  undisposed: 0,
  matched: 0,
});

// 汇总 + 路径清单：数出节点序列与某条路径一致的链（与 matchChainDisposition 同一比较口径）
const matched = summarizeChainDispositions(chains, [
  { nodeKeys: ['com.foo.A.a()V', 'com.foo.B.b()V'] },
  { nodeKeys: ['com.foo.X.x()V'] },
  { nodeKeys: null },
]);
assert.equal(matched.total, 2);
assert.equal(matched.matched, 1, '只有链 a 对得上');
assert.equal(summarizeChainDispositions(chains, []).matched, 0);
assert.equal(
  chainDispositionSummaryText({ ...matched, undisposed: 0 }, '左侧路径'),
  '链处置：确认 1 · 已否决 1 · 存疑 0 · 待处理 0（共 2 条链，其中 1 条对应左侧路径）',
);
assert.equal(
  chainDispositionSummaryText(summary),
  '链处置：确认 1 · 已否决 1 · 存疑 1 · 待处理 2（共 5 条链）',
);

// 折叠分组：同 eqClassKey 归类，无键各自成类，有判定者优先当代表元
const foldable = [
  { chainId: 'a', eqClassKey: 'eq-1', verdict: null },
  { chainId: 'b', eqClassKey: 'eq-1', verdict: 'CONFIRMED' },
  { chainId: 'c', eqClassKey: null, verdict: 'REFUTED' },
  { chainId: 'd', eqClassKey: null, verdict: null },
];
const folded = foldChainDispositions(foldable);
assert.equal(folded.length, 3);
assert.equal(folded[0].eqClassKey, 'eq-1');
assert.equal(folded[0].members.length, 2);
assert.equal(folded[0].representative.chainId, 'b'); // 有判定者优先
assert.equal(folded[1].eqClassKey, 'c');
assert.equal(folded[2].eqClassKey, 'd');
assert.equal(foldChainDispositions(null).length, 0);

console.log('chainDispositions.test.mjs: all assertions passed');
