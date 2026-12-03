import { get } from './api';

let ruleNamesRequest: Promise<Set<string>> | null = null;

/**
 * 规则目录里全部规则的显示名（去空白、去重），一个会话只取一次。
 *
 * 用途：识别「修复建议其实是规则名」的存量数据。默认引擎曾把规则名写进修复建议字段
 * （DefaultEngineFindingFactory），而这类记录的标题与漏洞名是自动生成的
 * 「类.方法:行.规则类型」——单看一条漏洞记录分不出建议和规则名，必须和规则名比对。
 *
 * 数据源是规则目录的列表接口（GET /api/sast-rules，读取对登录用户开放，约 100 条规则）。
 * 失败不缓存，下次进详情可以重试。
 */
export const loadRuleNames = (): Promise<Set<string>> => {
  if (!ruleNamesRequest) {
    ruleNamesRequest = get<Array<{ ruleName?: string | null }>>('/api/sast-rules')
      .then((rules) => {
        const names = new Set<string>();
        (rules ?? []).forEach((rule) => {
          const name = (rule?.ruleName ?? '').trim();
          if (name) {
            names.add(name);
          }
        });
        return names;
      })
      .catch((error) => {
        ruleNamesRequest = null;
        throw error;
      });
  }
  return ruleNamesRequest;
};

/** 仅供测试重置缓存。 */
export const resetRuleNamesForTest = (): void => {
  ruleNamesRequest = null;
};
