import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  buildVerdictMatrix,
  compareBySuggestedOrder,
  explainRank,
  isOverdue,
  matrixCellKey,
  notifyStatusShown,
  resolveNextStep,
  type NextStepInput,
} from './nextStep';

/**
 * 「下一步」判定的测试向量与后端 NextStepResolver 共用同一份 JSON：
 * 改规则先改 contracts/finding-registry-v1/fixtures/next-step.vectors.json，两端测试一起红。
 */
const here = dirname(fileURLToPath(import.meta.url));
const vectorFile = resolve(here, '../../../contracts/finding-registry-v1/fixtures/next-step.vectors.json');

type Vector = {
  name: string;
  input: NextStepInput;
  expect: {
    step: string;
    engine: string;
    ai: string;
    reasonBucket: string;
    divergent: boolean;
    unverifiedFix: boolean;
    note?: string;
  };
};

const loadVectors = (): Vector[] => {
  const parsed = JSON.parse(readFileSync(vectorFile, 'utf-8')) as { vectors: Vector[] };
  return parsed.vectors;
};

describe('下一步判定：与后端共用的测试向量', () => {
  const vectors = loadVectors();

  it('向量文件存在且覆盖每个分组', () => {
    const steps = new Set(vectors.map((vector) => vector.expect.step));
    expect([...steps].sort()).toEqual(
      [
        'disposed',
        'divergent',
        'follow_up',
        'needs_human',
        'pending_ai',
        'pending_notify',
        'pending_retest',
        'pending_reverify',
        'priority_confirm',
        'suspected_fp',
      ].sort()
    );
  });

  for (const vector of vectors) {
    it(vector.name, () => {
      const result = resolveNextStep({ aiAuditEnabled: true, ...vector.input });
      expect({
        step: result.step,
        engine: result.engine,
        ai: result.ai,
        reasonBucket: result.reasonBucket,
        divergent: result.divergent,
        unverifiedFix: result.unverifiedFix,
      }).toEqual({
        step: vector.expect.step,
        engine: vector.expect.engine,
        ai: vector.expect.ai,
        reasonBucket: vector.expect.reasonBucket,
        divergent: vector.expect.divergent,
        unverifiedFix: vector.expect.unverifiedFix,
      });
      if (vector.expect.note != null) {
        expect(result.note).toBe(vector.expect.note);
      }
    });
  }
});

describe('建议顺序', () => {
  const base: NextStepInput = { status: 'open', aiAuditConclusion: '存在漏洞！', proofStatus: 'PROVEN' };

  it('分组先于严重程度：疑似误报里的严重排在优先确认里的低危之后', () => {
    const priority = { ...base, severity: 'LOW' };
    const suspected = { ...base, severity: 'CRITICAL', aiAuditConclusion: '不是漏洞！', proofStatus: 'SANITIZED' };
    expect(compareBySuggestedOrder(priority, suspected)).toBeLessThan(0);
  });

  it('同组内逾期优先，其次严重程度，再其次 Web 输入源', () => {
    const overdue = { ...base, severity: 'LOW', dueDate: '2000-01-01' };
    const notOverdue = { ...base, severity: 'CRITICAL' };
    expect(compareBySuggestedOrder(overdue, notOverdue)).toBeLessThan(0);
    const web = { ...base, severity: 'HIGH', inputSourceMark: 'WEB' };
    const unknown = { ...base, severity: 'HIGH', inputSourceMark: null };
    expect(compareBySuggestedOrder(web, unknown)).toBeLessThan(0);
  });

  it('同组、同级、同可达时修复点大的在前', () => {
    const big = { ...base, clusterSize: 9 };
    const small = { ...base, clusterSize: 1 };
    expect(compareBySuggestedOrder(big, small)).toBeLessThan(0);
  });

  it('逾期只对待处理和已确认生效', () => {
    expect(isOverdue({ dueDate: '2000-01-01', status: 'confirmed' })).toBe(true);
    expect(isOverdue({ dueDate: '2000-01-01', status: 'fixed' })).toBe(false);
    expect(isOverdue({ dueDate: '2999-01-01', status: 'open' })).toBe(false);
    expect(isOverdue({ dueDate: null, status: 'open' })).toBe(false);
  });

  it('「为什么排在这」只列命中的项', () => {
    const row = { ...base, severity: 'HIGH', inputSourceMark: 'WEB', confidenceScore: 0.92, clusterSize: 3 };
    expect(explainRank(row, resolveNextStep(row))).toEqual([
      '优先确认',
      '高危',
      '外部可达',
      '引擎已证明 92%',
      'AI 存在漏洞',
      '同一修复点 3 条',
    ]);
  });
});

describe('判定矩阵', () => {
  it('聚合与枚举同源：矩阵各格之和等于条数', () => {
    const rows: NextStepInput[] = [
      { status: 'open', aiAuditConclusion: '存在漏洞！', proofStatus: 'PROVEN' },
      { status: 'open', aiAuditConclusion: '存在漏洞！', proofStatus: 'PROVEN' },
      { status: 'open', aiAuditConclusion: '不是漏洞！', proofStatus: 'SANITIZED' },
    ];
    const matrix = buildVerdictMatrix(rows.map((row) => ({ step: resolveNextStep(row) })));
    expect(matrix.reduce((sum, cell) => sum + cell.count, 0)).toBe(rows.length);
    expect(matrixCellKey('vulnerable', 'PROVEN')).toBe('vulnerable|PROVEN');
    expect(matrix.filter((cell) => cell.ai === 'vulnerable' && cell.engine === 'PROVEN')[0].count).toBe(2);
  });
});

describe('通报状态要不要显示', () => {
  it('项目能通报：一律显示；不能通报：只显示真实发生过的同步结果', () => {
    expect(notifyStatusShown({ notifyApplicable: true, vulnOpsSyncStatus: null })).toBe(true);
    expect(notifyStatusShown({ notifyApplicable: true, vulnOpsSyncStatus: 'pending' })).toBe(true);
    // 不能通报的项目里台账列缺省就是 pending：照原样渲染会永远挂着「待通报」
    expect(notifyStatusShown({ notifyApplicable: false, vulnOpsSyncStatus: 'pending' })).toBe(false);
    expect(notifyStatusShown({ notifyApplicable: false, vulnOpsSyncStatus: ' PENDING ' })).toBe(false);
    expect(notifyStatusShown({ notifyApplicable: false, vulnOpsSyncStatus: null })).toBe(false);
    expect(notifyStatusShown({ notifyApplicable: false, vulnOpsSyncStatus: 'synced' })).toBe(true);
    expect(notifyStatusShown({ notifyApplicable: false, vulnOpsSyncStatus: 'partial' })).toBe(true);
    expect(notifyStatusShown({ notifyApplicable: false, vulnOpsSyncStatus: 'failed' })).toBe(true);
    // 不知道能不能通报：按不能处理，与「待通报」分组的缺省口径一致
    expect(notifyStatusShown({ vulnOpsSyncStatus: 'pending' })).toBe(false);
  });
});
