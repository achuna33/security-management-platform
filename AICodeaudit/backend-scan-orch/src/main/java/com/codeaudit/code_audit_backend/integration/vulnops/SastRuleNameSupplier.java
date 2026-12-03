package com.codeaudit.code_audit_backend.integration.vulnops;

import java.util.Collection;

/**
 * 规则目录的规则名集合（结果体验 v2 TODO-240）：通报载荷过滤「修复建议 = 规则名」时用。
 * 规则表（sast_rules / SastRuleRepository）归 backend 模块所有，本模块不能反向依赖——
 * 因此这里只定义接口，由 backend 侧提供实现（见 backend 的 SastRuleNameProvider）；
 * 拿不到实现（单测、拆分期）时返回 null，判别退回「只与记录自身字段比对」。
 */
public interface SastRuleNameSupplier {

    /** 全部规则名（trim 后）；取不到返回 null，不冒充空集（空集表示「确认目录里没有规则名」）。 */
    Collection<String> ruleNames();
}
