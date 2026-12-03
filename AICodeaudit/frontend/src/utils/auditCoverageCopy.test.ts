import { describe, expect, it } from 'vitest';
import {
  UNRESOLVED_KIND_LABELS,
  describeUnresolvedItem,
  unresolvedKindLabel,
} from './auditCoverageCopy';

describe('未覆盖项类别的中文映射', () => {
  it('后端白名单里的 8 个类别都有中文名，且没有任何一项是英文内部码', () => {
    expect(Object.keys(UNRESOLVED_KIND_LABELS).sort()).toEqual(
      ['archive', 'branch', 'dependency', 'dispatch', 'entry', 'file', 'runtime', 'sink'],
    );
    for (const label of Object.values(UNRESOLVED_KIND_LABELS)) {
      expect(label).toMatch(/[\u4e00-\u9fa5]/);
    }
  });

  it('大小写不敏感', () => {
    expect(unresolvedKindLabel('SINK')).toEqual({ label: '未分析的危险操作', mapped: true });
    expect(unresolvedKindLabel(' sink ')).toEqual({ label: '未分析的危险操作', mapped: true });
  });

  it('没映射的新类别：原样返回并标记未映射（渲染方降为次要颜色）', () => {
    expect(unresolvedKindLabel('SOME_NEW_KIND')).toEqual({ label: 'SOME_NEW_KIND', mapped: false });
  });

  it('类别缺失：按「未覆盖的范围」处理，不丢提示', () => {
    expect(unresolvedKindLabel(undefined)).toEqual({ label: '未覆盖的范围', mapped: true });
    expect(unresolvedKindLabel('')).toEqual({ label: '未覆盖的范围', mapped: true });
  });
});

describe('未覆盖项文案', () => {
  it('「类别：原因」——原因优先于标识', () => {
    expect(describeUnresolvedItem({ kind: 'file', id: 'A.java', reason: '超出单文件读取上限' })).toEqual({
      kindLabel: '未读完的文件',
      detail: '超出单文件读取上限',
      mapped: true,
    });
  });

  it('没有原因时用标识，两者都没有时写「未说明」（不再是 unknown）', () => {
    expect(describeUnresolvedItem({ kind: 'entry', id: 'Cart#list' }).detail).toBe('Cart#list');
    expect(describeUnresolvedItem({ kind: 'branch' }).detail).toBe('未说明');
    expect(describeUnresolvedItem(undefined).detail).toBe('未说明');
  });
});
