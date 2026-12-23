import type { AuditSkillSection } from './AuditSkillHubPanel';

export type SettingsNavIconKey =
  | 'InfoCircleOutlined'
  | 'BgColorsOutlined'
  | 'LockOutlined'
  | 'CloudUploadOutlined'
  | 'CodeOutlined'
  | 'AppstoreOutlined'
  | 'DatabaseOutlined'
  | 'StopOutlined'
  | 'RobotOutlined'
  | 'ThunderboltOutlined'
  | 'SlidersOutlined'
  | 'GithubOutlined'
  | 'BellOutlined'
  | 'ApiOutlined'
  | 'CloudServerOutlined'
  | 'DeleteOutlined';

// 平台设置：设置项按用户任务分组挂在左侧导航，?tab=<key> 深链保持兼容。
// 组织原则只有一条——设置页只放"改了会让行为变化"的东西：看状态的归运维监控（系统日志、AI 日志），
// 危险操作单独沉底（数据清理）。原「AI 模型配置」页与「安全智能体模型」页已收敛进「AI 模型」，深链经别名跳转。
export const SETTINGS_TAB_KEYS = [
  'license',
  'system-info',
  'auth-security',
  'upload-limit',
  'sast',
  'sca',
  'vuln-intel',
  'component-ignore',
  'ai-providers',
  'audit-skills',
  'ai-patrol',
  'credentials',
  'webhooks',
  'vuln-ops',
  'code-store',
  'neo4j',
] as const;

export type SettingsTabKey = (typeof SETTINGS_TAB_KEYS)[number];

// 进设置页先想知道的是"什么版本、授权还有多久"，所以默认落在「关于与授权」
export const DEFAULT_SETTINGS_TAB: SettingsTabKey = 'license';

/** 合并 / 改名前的旧标签页：老书签、文档链接自动跳到收敛后的位置 */
export const LEGACY_TAB_ALIASES: Record<string, SettingsTabKey> = {
  'security-agent-model': 'ai-providers',
  'ai-model': 'ai-providers',
  'ai-config-overview': 'ai-providers',
  appearance: 'system-info',
  'ai-mem-docs': 'audit-skills',
  'skill-engine': 'ai-patrol',
  codeql: 'sast',
};

/** 已迁到运维监控的标签页（日志是观测数据，不是设置项）：深链跨页跳转，值为运维监控的 tab */
export const MOVED_TO_OPS_MONITOR: Record<string, string> = {
  'ai-logs': 'ai-logs',
  logs: 'logs',
};

/** 「审计技能」页的内嵌子页：巡检文档沿用旧 key 作深链，链接可以直接分享 */
export const AUDIT_SKILL_SECTION_TAB: Record<AuditSkillSection, string> = {
  skills: 'audit-skills',
  docs: 'ai-mem-docs',
};

/** 地址栏里的 tab 解析为当前标签页；未知值返回 null（由调用方落回默认页） */
export const resolveTabKey = (value: string | null): SettingsTabKey | null => {
  if (!value) return null;
  const aliased = LEGACY_TAB_ALIASES[value] ?? value;
  return SETTINGS_TAB_KEYS.includes(aliased as SettingsTabKey) ? (aliased as SettingsTabKey) : null;
};

/** 地址栏里的 tab 对应「审计技能」页的哪个子页 */
export const resolveSkillSection = (value: string | null): AuditSkillSection =>
  value === 'ai-mem-docs' ? 'docs' : 'skills';

export interface SettingsNavItem {
  key: SettingsTabKey;
  label: string;
  /** 图标 key，由 Settings.tsx 映射成图标组件（与侧栏菜单 appMenuConfig 的做法一致） */
  icon: SettingsNavIconKey;
  /** 危险区：导航项用错误色标出，与其他设置项区分 */
  danger?: boolean;
}

export const SETTINGS_NAV_GROUPS: { label: string; children: SettingsNavItem[] }[] = [
  {
    label: '通用',
    children: [
      { key: 'license', label: '关于与授权', icon: 'InfoCircleOutlined' },
      { key: 'system-info', label: '外观与品牌', icon: 'BgColorsOutlined' },
      { key: 'auth-security', label: '登录会话', icon: 'LockOutlined' },
    ],
  },
  {
    label: '扫描',
    children: [
      { key: 'upload-limit', label: '上传限制', icon: 'CloudUploadOutlined' },
      { key: 'sast', label: 'SAST 设置', icon: 'CodeOutlined' },
      { key: 'sca', label: 'SCA 设置', icon: 'AppstoreOutlined' },
      { key: 'vuln-intel', label: '漏洞情报库', icon: 'DatabaseOutlined' },
      { key: 'component-ignore', label: '组件忽略名单', icon: 'StopOutlined' },
    ],
  },
  {
    label: 'AI 审计',
    children: [
      { key: 'ai-providers', label: 'AI 模型', icon: 'RobotOutlined' },
      { key: 'audit-skills', label: '审计技能', icon: 'ThunderboltOutlined' },
      { key: 'ai-patrol', label: '运行参数', icon: 'SlidersOutlined' },
    ],
  },
  {
    label: '集成',
    children: [
      { key: 'credentials', label: '仓库凭证', icon: 'GithubOutlined' },
      { key: 'webhooks', label: 'Webhook 通知', icon: 'BellOutlined' },
      { key: 'vuln-ops', label: '漏洞运营集成', icon: 'ApiOutlined' },
      { key: 'code-store', label: '对象存储', icon: 'CloudServerOutlined' },
    ],
  },
  {
    label: '维护',
    children: [{ key: 'neo4j', label: '数据清理', icon: 'DeleteOutlined', danger: true }],
  },
];

/** 没有数据清理权限时整项隐藏（后端 /api/clear/** 仅超级管理员可用，避免入口可见、点击才被拒） */
export const visibleNavGroups = (canClearData: boolean) =>
  canClearData
    ? SETTINGS_NAV_GROUPS
    : SETTINGS_NAV_GROUPS
        .map((group) => ({ ...group, children: group.children.filter((item) => item.key !== 'neo4j') }))
        .filter((group) => group.children.length > 0);
