import { describe, expect, it } from 'vitest';
import { resolveLanding, scanEntryPath } from './defectAuditLanding';

const land = (query: string) => resolveLanding(new URLSearchParams(query));

describe('漏洞审计页落点（地址 → 页签 + 面板）', () => {
  it('什么都不带：落概览，不开面板', () => {
    expect(land('projectId=63')).toEqual({ view: 'overview', tab: 'overview' });
  });

  it('现在的两个页签键', () => {
    expect(land('tab=overview')).toEqual({ view: 'overview', tab: 'overview', panel: undefined });
    expect(land('tab=queue')).toEqual({ view: 'queue', tab: 'queue', panel: undefined });
    expect(land('tab=code')).toEqual({ view: 'code', tab: 'overview' });
  });

  it('面板开着时地址带 panel：不带 tab 也要能原样打开（刷新、转发链接）', () => {
    expect(land('panel=components')).toEqual({ view: 'overview', tab: 'overview', panel: 'components' });
    expect(land('panel=patrol')).toEqual({ view: 'overview', tab: 'overview', panel: 'patrol' });
    expect(land('panel=scan&fileUuid=a.zip')).toEqual({ view: 'overview', tab: 'overview', panel: 'scan' });
    // 证据面板跟着「漏洞」页走
    expect(land('panel=evidence&findingId=9')).toEqual({ view: 'queue', tab: 'queue', panel: 'evidence' });
  });

  it('带 tab 时 panel 照常生效；tab 与证据面板不一致以面板为准', () => {
    expect(land('tab=overview&panel=components')).toEqual({ view: 'overview', tab: 'overview', panel: 'components' });
    expect(land('tab=overview&panel=evidence')).toEqual({ view: 'queue', tab: 'queue', panel: 'evidence' });
    expect(land('tab=queue&panel=evidence')).toEqual({ view: 'queue', tab: 'queue', panel: 'evidence' });
  });

  it('只带 findingId / snapshotId：直接进「漏洞」页并打开这条的证据', () => {
    expect(land('findingId=16679')).toEqual({ view: 'queue', tab: 'queue', panel: 'evidence' });
    expect(land('snapshotId=121050&panel=components')).toEqual({ view: 'queue', tab: 'queue', panel: 'evidence' });
  });

  it('六种旧页签键都有落点（不断旧链接）', () => {
    // 「漏洞审计」工作台 →「漏洞」列表；证据是抽屉，没有指定某条时不弹空抽屉
    expect(land('tab=defect')).toEqual({ view: 'queue', tab: 'queue' });
    expect(land('tab=project-vulns')).toEqual({ view: 'queue', tab: 'queue', scope: 'task' });
    expect(land('tab=ops-board')).toEqual({ view: 'queue', tab: 'queue', scope: 'all' });
    expect(land('tab=component-vulns')).toEqual({ view: 'overview', tab: 'overview', panel: 'components' });
    expect(land('tab=entry-patrol')).toEqual({ view: 'overview', tab: 'overview', panel: 'patrol' });
    // 「代码扫描」只剩地址可达的开发入口
    expect(land('tab=code')).toEqual({ view: 'code', tab: 'overview' });
  });

  it('指定了某条漏洞时，落「漏洞」页并直接开证据', () => {
    expect(land('tab=defect&findingId=16679')).toEqual({ view: 'queue', tab: 'queue', panel: 'evidence' });
    expect(land('tab=ops-board&snapshotId=121050')).toEqual({ view: 'queue', tab: 'queue', scope: 'all', panel: 'evidence' });
    expect(land('tab=queue&findingId=16679')).toEqual({ view: 'queue', tab: 'queue', panel: 'evidence' });
  });

  it('认不出来的 tab / panel 不报错，落概览', () => {
    expect(land('tab=whatever')).toEqual({ view: 'overview', tab: 'overview' });
    expect(land('panel=nope')).toEqual({ view: 'overview', tab: 'overview' });
    expect(land('tab=whatever&panel=patrol')).toEqual({ view: 'overview', tab: 'overview', panel: 'patrol' });
  });
});

describe('应用列表「上传扫描」的落点', () => {
  it('有漏洞审计权限：去漏洞审计页的扫描抽屉，不进完整的代码扫描页（C19）', () => {
    const path = scanEntryPath(250, true);
    expect(path).toBe('/defect-audit?projectId=250&panel=scan');
    // 落点能被页面原样打开
    expect(resolveLanding(new URLSearchParams(path.split('?')[1]))).toEqual({ view: 'overview', tab: 'overview', panel: 'scan' });
  });

  it('没有漏洞审计权限：保留原来的代码扫描页（唯一的上传入口）', () => {
    expect(scanEntryPath(250, false)).toBe('/file-upload?projectId=250');
  });
});
