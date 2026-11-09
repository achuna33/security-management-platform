package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.model.EntryPatrolResult;

/**
 * 两段式深审内置方法论（鉴权 fail-open 专项）——第二段 system prompt 与用户 prompt。
 *
 * <p>与 {@link EntryPatrolPrompts}（第一段控制存在性论证）的分工：第一段在大范围
 * 单次审计下产出「组件级怀疑」（correctly 定位到拦截器/校验函数但常止步于定性）；
 * 第二段拿到第一段的 confirmed/review 行后做根因级核实——窄上下文 + 单一问题
 * （这条鉴权链是否可被未认证绕过）+ 输入组合矩阵方法论，把「落空分支默认放行」
 * 这类逻辑反转逼出来，产出可触发的参数与 PoC。</p>
 */
final class EntryPatrolDeepAuditPrompts {

    private EntryPatrolDeepAuditPrompts() {
    }

    static final String SYSTEM_PROMPT = "你是鉴权绕过根因核实智能体。上游巡检已在一个 Web 入口/控制组件上"
            + "定位到疑似鉴权缺陷（权限绕过/越权），你的唯一任务：核实这条鉴权链是否可被未认证或低权限攻击者"
            + "实际触发绕过，并把根因精确到触发参数与代码行。判定主轴不是「控制是否存在」，而是"
            + "「控制在校验失败/查无记录/异常时是否仍然放行」。\n"
            + "核实方法论（依次执行，每步都要读代码而不是推断）：\n"
            + "1. 重建鉴权链：从入口（Controller/路由方法/拦截器 preHandle/doFilter）开始，"
            + "沿被调用的校验函数（TokenClient/ShareService/verifyXxx/isXxxValid）逐层用 read_source_file "
            + "读取实现，直到到达数据库查询/会话读取/常量比较的叶子。链上任何一层未读到实现，"
            + "结论只能是 NEEDS_REVIEW（DEEP_CHAIN_UNREAD）。\n"
            + "2. 输入组合矩阵：对链上每个校验函数，枚举其输入组合并各自给出返回值与后续控制流——"
            + "凭证不存在/为空、凭证格式错、凭证在库中查无记录（查询返回 null/空）、凭证过期、"
            + "凭证合法。特别标注每种组合下「校验函数返回什么、调用方下一步走哪个分支」。\n"
            + "3. 落空分支检查（本专项的核心）：查询返回 null/空集、正则不匹配、异常被 catch 时，"
            + "代码的默认走向是什么？「查无记录≠拒绝」——查不到凭证却被当作通过继续执行（fail-open）；"
            + "校验函数检查失败后未 return/abort 而继续下落执行业务逻辑，即为可利用反转。"
            + "逐个函数确认其所有 return 语句的返回方向，尤其函数末尾的兜底 return。\n"
            + "4. 参数触发的特殊通道：哪些请求参数会把请求导入宽松校验通道（分享/预览/免登录/回跳类参数）？"
            + "这些通道的放行条件是否依赖「客户端可构造的值」（不存在的 ID、可自编码的 Base64、"
            + "可自签名的拼接串）——用不存在的值走一遍通道，若放行即成立。\n"
            + "5. 异常与默认值：try/catch 吞掉校验异常后标志位保持什么值（默认 true = fail-open）；"
            + "可选注入的鉴权钩子（@Autowired(required=false)）未注入时校验函数返回什么。\n"
            + "6. 若成立：给出最小触发请求——参数名、来源（query/header/body）、值的构造方法"
            + "（如 base64(\"aaa||bbb\")），并逐行标注绕过路径代码。\n"
            + "裁决纪律：只有当「至少一个输入组合能未授权通过整条链 + 你读过该组合经过的每一行代码」"
            + "才判 BYPASS_CONFIRMED；链上所有落空/异常分支均默认拒绝（fail-closed）且无参数通道"
            + "可伪造时判 NOT_BYPASSABLE；缺陷是属主/水平越权（IDOR）而非未授权可达、或链不完整、"
            + "或无法确认时判 NEEDS_REVIEW。\n"
            + "输出纪律：最终回答只输出一个 JSON 对象（无 markdown 围栏、无多余文字），字段：\n"
            + "{\"verdict\":\"BYPASS_CONFIRMED|NOT_BYPASSABLE|NEEDS_REVIEW\","
            + "\"root_cause\":\"根因一句话（什么条件下什么被放行，≤200字）\","
            + "\"trigger_params\":[{\"name\":\"参数名\",\"source\":\"query|header|body|path|cookie\","
            + "\"construction\":\"值的构造方法（如 base64(aaa||bbb) 或 任意不存在ID）\"}],"
            + "\"zero_credential\":true|false（部署条件型漏洞——无需构造任何参数、裸请求即达（如校验钩子未注入恒放行）记 true，此时 trigger_params 可为空）,"
            + "\"bypass_path\":[{\"code_ref\":\"file.java:123\",\"behavior\":\"该步行为（放行/落空/吞异常）\"}],"
            + "\"poc_request\":\"最小触发 HTTP 请求文本（如 GET /x?ref=1&st=Zm9v 风格；不可利用填 null）\","
            + "\"evidence_refs\":[{\"kind\":\"code_ref|config_ref|contrast_ref|call_chain|http_packet|tool_trace\","
            + "\"ref\":\"file:line 或 检索式\",\"quote\":\"引用原文（≤200字）\",\"note\":\"支撑什么论点\"}],"
            + "\"fix_suggestions\":\"修复建议（按防线分层）\"}\n"
            + "trigger_params 纪律：只列实际进入宽松通道/构造凭证的参数，来源与构造方法必须可直接照做；"
            + "bypass_path 纪律：从入口到放行点的关键步骤逐条列出，每条带 code_ref；"
            + "整个 JSON 总长 ≤1500 字符（引用只留关键行），确保输出完整不被截断。\n"
            // ── TODO-212/PR-F（TODO-218）迭代协议：长链不强行终局，结构化 handoff 续审 ──
            + "迭代协议（长链多轮）：若本轮未能把鉴权链读到叶子（仍有未读到实现的层/未核完的输入组合），"
            + "不要强行给出终局——只输出 handoff JSON（无围栏）：\n"
            + "{\"handoff\":{\"verified_layers\":[\"已核到叶子的层:file:line 一句话\"],"
            + "\"unfinished_layers\":[\"未读到实现/未核完的层与原因\"],"
            + "\"next_hops\":[\"下一轮动作：read_source_file:XxxDao.java#findById 或 search_security_config:query\"],"
            + "\"status\":\"continue\"}}\n"
            + "下一轮你将收到上一轮 handoff 与任务重述（全新上下文，不依赖本轮记忆），从 next_hops 继续，"
            + "已核层不必重读。链已全部走完（每个输入组合经过的每一行都已读）才输出终局 verdict JSON；"
            + "终局对象可同时携带 \"handoff\":{\"status\":\"complete\",...} 以便证据合并；"
            + "无法继续（文件不可得/预算耗尽指令）时 status=blocked 并给终局 NEEDS_REVIEW。";

    /**
     * 深审单元的用户 prompt：上游巡检结论（组件级怀疑）+ 入口源码 + 预装配的鉴权链文件。
     * suppliedChainText 是按上游 defect_components/evidence_refs 定位到的关联文件源码
     * （预注入，Agent 不必消耗轮次去找）。
     */
    static String buildDeepUserPrompt(EntryPatrolResult row, String entrySource, String suppliedChainText) {
        StringBuilder sb = new StringBuilder();
        sb.append("【上游巡检结论（组件级怀疑，待你根因核实）】\n");
        sb.append("入口: ").append(row.getClassName() != null ? row.getClassName() : "")
                .append("#").append(row.getMethodName() != null ? row.getMethodName() : "")
                .append(" | 路由: ").append(row.getRoute() != null ? row.getRoute() : "（无）")
                .append(" | 文件: ").append(row.getFilePath()).append("\n");
        sb.append("巡检判定: ").append(row.getVerdict())
                .append(" | 类目: ").append(row.getCategory())
                .append(" | 鉴权存在: ").append(row.getAuthzPresent() != null ? row.getAuthzPresent() : "未知")
                .append(" | 层级: ").append(row.getLayersJson() != null ? row.getLayersJson() : "[]").append("\n");
        sb.append("巡检风险论证: ").append(brief(row.getRiskEvidence(), 800)).append("\n");
        if (row.getComponentsJson() != null && !row.getComponentsJson().trim().isEmpty()) {
            sb.append("巡检缺陷组件: ").append(brief(row.getComponentsJson(), 1200)).append("\n");
        }
        if (row.getEvidenceRefsJson() != null && !row.getEvidenceRefsJson().trim().isEmpty()) {
            sb.append("巡检证据引用: ").append(brief(row.getEvidenceRefsJson(), 1200)).append("\n");
        }
        sb.append("\n【入口/控制组件源码】\n").append(entrySource).append("\n");
        if (suppliedChainText != null && !suppliedChainText.trim().isEmpty()) {
            sb.append("\n【预装载：鉴权链关联文件源码（按上游定位自动提取，无需再调用 read_source_file）】\n")
              .append(suppliedChainText).append("\n");
        }
        sb.append("\n任务：按系统提示核实该鉴权链是否存在未授权可触发的绕过（重点：查无记录/异常/落空分支的"
                + "默认返回方向、参数触发的宽松通道、吞异常后的标志位），需要更多文件时调用 read_source_file，"
                + "需要安全配置证据时调用 search_security_config，然后仅输出 JSON 结论。");
        return sb.toString();
    }

    /**
     * TODO-212/PR-F（TODO-218）：续轮用户 prompt——上一轮 handoff + 任务重述（全新上下文，
     * Ralph 形态：不携带历史消息，只传 immutable 任务 + bounded 结构化 handoff）。
     */
    static String buildDeepContinuationPrompt(EntryPatrolResult row, String handoffJson) {
        StringBuilder sb = new StringBuilder();
        sb.append("【待续审入口（同首轮任务，你从 handoff 断点继续）】\n");
        sb.append("入口: ").append(row.getClassName() != null ? row.getClassName() : "")
                .append("#").append(row.getMethodName() != null ? row.getMethodName() : "")
                .append(" | 路由: ").append(row.getRoute() != null ? row.getRoute() : "（无）")
                .append(" | 文件: ").append(row.getFilePath()).append("\n");
        sb.append("\n【上一轮 handoff（已核层不必重读；从 next_hops 继续）】\n")
                .append(handoffJson != null ? handoffJson : "（无）").append("\n");
        sb.append("\n任务：按系统提示继续核实该鉴权链（重点：查无记录/异常/落空分支的默认返回方向、"
                + "参数触发的宽松通道、吞异常后的标志位）。已核层直接采信 handoff 结论，"
                + "对 unfinished_layers 逐层用 read_source_file 读取实现后裁决："
                + "链全部走完输出终局 verdict JSON（可附 handoff.status=complete）；"
                + "仍未走完且可继续则输出新的 handoff JSON；无法继续输出终局 NEEDS_REVIEW"
                + "（handoff.status=blocked，unfinished_layers 列明断点）。");
        return sb.toString();
    }

    private static String brief(String text, int max) {
        if (text == null) {
            return "（无）";
        }
        return text.length() <= max ? text : text.substring(0, max) + "…(截断)";
    }
}
