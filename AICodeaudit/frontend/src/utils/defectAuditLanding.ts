/**
 * 漏洞审计页的落点：地址里的 tab / panel（含旧页签键）→ 进页面时落在哪个页签、打开哪个面板。
 * 页面壳（pages/DefectAudit.tsx）每次渲染按地址算页签；面板在进入页面时按地址打开。
 */

/**
 * 结果页的页签键：只剩「概览」「漏洞」两个（默认落点是概览）。
 * 原来的代码扫描 / 漏洞审计 / 组件风险 / 入口巡检四个页签，收成从需要它的地方打开的面板：
 * 扫描（上传 / 发起 / 进度）、证据（代码 / 调用链 / AI 结论）、组件清单、巡检覆盖。
 */
export type AuditTabKey = 'overview' | 'queue';
const AUDIT_TAB_KEYS: AuditTabKey[] = ['overview', 'queue'];
/** 仅地址可达的开发入口（?tab=code）：完整的代码扫描页（源码工作区、AST、调用图检视），不在导航里 */
export const DEV_VIEW_CODE = 'code';
export type AuditViewKey = AuditTabKey | typeof DEV_VIEW_CODE;
export type PanelKey = 'scan' | 'evidence' | 'components' | 'patrol';
const PANEL_KEYS: PanelKey[] = ['scan', 'evidence', 'components', 'patrol'];
export type Landing = { tab: AuditTabKey; panel?: PanelKey; scope?: 'task' | 'all' };
/**
 * 旧页签键 → 现在的落点（旧链接不断）：defect / project-vulns / ops-board →「漏洞」
 * （看板视图已下线，统一落列表；证据改成了抽屉，要带 findingId 才开）；
 * component-vulns → 概览 + 组件清单；entry-patrol → 概览 + 巡检覆盖。
 */
export const TAB_ALIASES: Record<string, Landing> = {
  'project-vulns': { tab: 'queue', scope: 'task' },
  'ops-board': { tab: 'queue', scope: 'all' },
  defect: { tab: 'queue' },
  'component-vulns': { tab: 'overview', panel: 'components' },
  'entry-patrol': { tab: 'overview', panel: 'patrol' },
};

export const readLocationParams = (): URLSearchParams =>
  (typeof window !== 'undefined' ? new URLSearchParams(window.location.search) : new URLSearchParams());

const panelOf = (params: URLSearchParams): PanelKey | undefined => {
  const raw = params.get('panel');
  return raw && PANEL_KEYS.includes(raw as PanelKey) ? (raw as PanelKey) : undefined;
};

/** 链接里指定了某条漏洞（台账 id 或快照行 id） */
const locating = (params: URLSearchParams): boolean => Boolean(params.get('findingId') || params.get('snapshotId'));

export const resolveLanding = (params: URLSearchParams): Landing & { view: AuditViewKey } => {
  const raw = params.get('tab');
  if (raw) {
    const alias = TAB_ALIASES[raw];
    if (alias) {
      return alias.tab === 'queue' && locating(params)
        ? { view: 'queue', ...alias, panel: 'evidence' }
        : { view: alias.tab, ...alias };
    }
    if (raw === DEV_VIEW_CODE) return { view: DEV_VIEW_CODE, tab: 'overview' };
    if ((AUDIT_TAB_KEYS as string[]).includes(raw)) {
      // 证据面板跟着「漏洞」页走：地址里 tab 与 panel 不一致时以面板为准；指定了某条漏洞也直接开证据
      const panel = panelOf(params) ?? (raw === 'queue' && locating(params) ? 'evidence' : undefined);
      const tab: AuditTabKey = panel === 'evidence' ? 'queue' : (raw as AuditTabKey);
      return { view: tab, tab, panel };
    }
  }
  // 不带 tab（或 tab 认不出来）：默认落概览
  const panel = panelOf(params);
  // 带 ?findingId= / ?snapshotId= 的链接直接进「漏洞」页并打开这条漏洞的证据
  if (locating(params)) return { view: 'queue', tab: 'queue', panel: 'evidence' };
  // 面板开着时地址会带 panel：从概览打开的面板（扫描、组件清单、巡检覆盖）不带 tab，刷新、转发链接也要能原样打开
  if (panel) return panel === 'evidence' ? { view: 'queue', tab: 'queue', panel } : { view: 'overview', tab: 'overview', panel };
  return { view: 'overview', tab: 'overview' };
};

/**
 * 应用列表「上传扫描」的落点：有漏洞审计权限的去漏洞审计页的扫描抽屉（上传 / 发起 / 进度 / 终止都在里面）。
 * 完整的代码扫描页是仅地址可达的开发入口，界面上不再把人带过去；没有漏洞审计权限的人只有这一个上传入口，保留原落点。
 */
export const scanEntryPath = (projectId: number | string, canAudit: boolean): string =>
  canAudit ? `/defect-audit?projectId=${projectId}&panel=scan` : `/file-upload?projectId=${projectId}`;
