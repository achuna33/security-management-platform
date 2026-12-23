import { describe, expect, it } from 'vitest';
import {
  AUDIT_SKILL_SECTION_TAB,
  DEFAULT_SETTINGS_TAB,
  LEGACY_TAB_ALIASES,
  MOVED_TO_OPS_MONITOR,
  SETTINGS_NAV_GROUPS,
  SETTINGS_TAB_KEYS,
  resolveSkillSection,
  resolveTabKey,
  visibleNavGroups,
} from './settingsNavigation';

const navItems = () => SETTINGS_NAV_GROUPS.flatMap((group) => group.children);

describe('设置页导航结构（平台设置重构）', () => {
  it('5 个分组、16 个标签页，原来是 7 组 21 项', () => {
    expect(SETTINGS_NAV_GROUPS.map((group) => group.label)).toEqual(['通用', '扫描', 'AI 审计', '集成', '维护']);
    expect(navItems()).toHaveLength(16);
    expect(SETTINGS_TAB_KEYS).toHaveLength(16);
  });

  it('每个标签页 key 唯一，导航与可解析的 tab 一一对应', () => {
    const keys = navItems().map((item) => item.key);
    expect(new Set(keys).size).toBe(keys.length);
    expect([...keys].sort()).toEqual([...SETTINGS_TAB_KEYS].sort());
    keys.forEach((key) => expect(resolveTabKey(key)).toBe(key));
  });

  it('默认落地页是「关于与授权」，不再是品牌定制页', () => {
    expect(DEFAULT_SETTINGS_TAB).toBe('license');
    expect(navItems().find((item) => item.key === DEFAULT_SETTINGS_TAB)?.label).toBe('关于与授权');
  });

  it('除沉底的「维护」外，每个分组至少两项（不留单项分组）', () => {
    SETTINGS_NAV_GROUPS.forEach((group) => {
      if (group.label === '维护') return;
      expect(group.children.length, group.label).toBeGreaterThanOrEqual(2);
    });
  });

  it('危险区只有「数据清理」，用删除图标并标为 danger，排在最后一组', () => {
    const dangerItems = navItems().filter((item) => item.danger);
    expect(dangerItems.map((item) => item.label)).toEqual(['数据清理']);
    expect(dangerItems[0].icon).toBe('DeleteOutlined');
    const last = SETTINGS_NAV_GROUPS[SETTINGS_NAV_GROUPS.length - 1];
    expect(last.label).toBe('维护');
    expect(last.children.map((item) => item.key)).toEqual(['neo4j']);
  });

  it('已移出导航的标签页不再是合法 tab：CodeQL 死页、AI 日志、系统日志、迁移说明页', () => {
    ['codeql', 'ai-logs', 'logs', 'ai-model', 'ai-config-overview', 'appearance', 'ai-mem-docs', 'skill-engine'].forEach(
      (key) => expect(SETTINGS_TAB_KEYS, key).not.toContain(key),
    );
  });

  it('旧标签页的深链解析到收敛后的位置', () => {
    expect(resolveTabKey('ai-model')).toBe('ai-providers');
    expect(resolveTabKey('ai-config-overview')).toBe('ai-providers');
    expect(resolveTabKey('security-agent-model')).toBe('ai-providers');
    expect(resolveTabKey('appearance')).toBe('system-info');
    expect(resolveTabKey('ai-mem-docs')).toBe('audit-skills');
    expect(resolveTabKey('skill-engine')).toBe('ai-patrol');
    expect(resolveTabKey('codeql')).toBe('sast');
  });

  it('每个别名都指向一个真实存在的标签页', () => {
    Object.values(LEGACY_TAB_ALIASES).forEach((target) => {
      expect(SETTINGS_TAB_KEYS, target).toContain(target);
    });
  });

  it('日志两个标签页迁到运维监控，深链目标用运维监控自己的 tab key', () => {
    expect(MOVED_TO_OPS_MONITOR).toEqual({ 'ai-logs': 'ai-logs', logs: 'logs' });
  });

  it('未知或空的 tab 返回 null，由页面落回默认页', () => {
    expect(resolveTabKey(null)).toBeNull();
    expect(resolveTabKey('')).toBeNull();
    expect(resolveTabKey('not-a-tab')).toBeNull();
  });

  it('巡检文档的旧深链对应「审计技能」的文档子页，子页切回技能包时用正式 key', () => {
    expect(resolveSkillSection('ai-mem-docs')).toBe('docs');
    expect(resolveSkillSection('audit-skills')).toBe('skills');
    expect(resolveSkillSection(null)).toBe('skills');
    expect(AUDIT_SKILL_SECTION_TAB).toEqual({ skills: 'audit-skills', docs: 'ai-mem-docs' });
  });

  it('没有数据清理权限时整个「维护」分组隐藏，其余不变', () => {
    const groups = visibleNavGroups(false);
    expect(groups.map((group) => group.label)).toEqual(['通用', '扫描', 'AI 审计', '集成']);
    expect(groups.flatMap((group) => group.children)).toHaveLength(15);
    expect(visibleNavGroups(true)).toBe(SETTINGS_NAV_GROUPS);
  });
});
