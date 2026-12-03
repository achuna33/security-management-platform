import { describe, expect, it } from 'vitest';
import { compareDefectsByPriority, sortByPriority, type PrioritySortable } from './defectSort';

type Row = PrioritySortable & { id: string };

describe('漏洞默认排序：严重程度降序，同级内 Web 输入源优先', () => {
  it('严重程度决定先后：严重 > 高危 > 中危 > 低危', () => {
    const rows: Row[] = [
      { id: 'low', severity: 'LOW' },
      { id: 'critical', severity: 'CRITICAL' },
      { id: 'medium', severity: 'MEDIUM' },
      { id: 'high', severity: 'HIGH' },
    ];
    expect(sortByPriority(rows).map((row) => row.id)).toEqual(['critical', 'high', 'medium', 'low']);
  });

  it('严重程度相同（含大小写混写）时，Web 输入源排在其他输入源与未知之前', () => {
    const rows: Row[] = [
      { id: 'unknown', severity: 'high', inputSourceMark: null },
      { id: 'other', severity: 'HIGH', inputSourceMark: 'OTHER_SOURCE' },
      { id: 'web', severity: 'high', inputSourceMark: 'WEB' },
    ];
    expect(sortByPriority(rows).map((row) => row.id)).toEqual(['web', 'other', 'unknown']);
  });

  it('同档保持传入顺序', () => {
    const rows: Row[] = [
      { id: '3', severity: 'HIGH', inputSourceMark: 'WEB' },
      { id: '1', severity: 'HIGH', inputSourceMark: 'WEB' },
      { id: '2', severity: 'HIGH', inputSourceMark: 'WEB' },
    ];
    expect(sortByPriority(rows).map((row) => row.id)).toEqual(['3', '1', '2']);
  });

  it('无法识别的严重程度排在已知的之后，而不是混进低危', () => {
    expect(compareDefectsByPriority({ severity: 'LOW' }, { severity: 'WEIRD' })).toBeLessThan(0);
    expect(compareDefectsByPriority({ severity: undefined }, { severity: 'LOW' })).toBeGreaterThan(0);
  });
});
