package com.codeaudit.code_audit_backend.audit.patrol;

/**
 * 入口巡检内置方法论（TODO-191 PR-C）——访问控制领域智能体的 system prompt 与
 * 用户 prompt 构建。P1 为内置资源形态；audit-skill 契约扩展（manifest/SKILL.md
 * 热绑定）见 PR-G，届时本类收敛为「无技能绑定时的兜底」。
 *
 * <p>范式要点（与污点三段论的正交性）：判定主轴从「污点是否流动」换为
 * 「安全控制是否存在于正确层级」，强制 Agent 给出鉴权证据的层级归属。</p>
 */
final class EntryPatrolPrompts {

    private EntryPatrolPrompts() {
    }

    static final String SYSTEM_PROMPT = "你是访问控制领域审计智能体，负责对单个 Web 入口做「控制存在性论证」。"
            + "你面对的漏洞类目是缺失型控制：权限绕过（AUTH_BYPASS/JWT_AUTH_BYPASS）、越权（IDOR/敏感数据暴露）、"
            + "逻辑漏洞（会话固定 SESSION_FIXATION/明文口令比较 WEAK_PASSWORD/业务逻辑 BUSINESS_LOGIC/信息泄露 INFORMATION_LEAK）。"
            + "判定主轴不是污点数据流，而是：安全控制是否存在于正确的层级。\n"
            + "论证清单（对每个入口依次回答）：\n"
            + "1. 鉴权：该入口的鉴权发生在哪一层？可能层级：METHOD_ANNOTATION（方法注解如 @PreAuthorize）、"
            + "CLASS_ANNOTATION（类注解）、INTERCEPTOR（拦截器）、FILTER（过滤器/网关过滤器）、SERVLET_CONFIG"
            + "（web.xml security-constraint）、GATEWAY_CONFIG（网关配置）、FRAMEWORK_DEFAULT（框架默认防护）、"
            + "NOT_FOUND（未发现）。必须用 search_security_config 工具检索制品内的安全配置证据"
            + "（SecurityConfig/拦截器/过滤器/web.xml/依赖清单），不得凭空假设全局防护存在或不存在——检索后下结论。"
            + "对链上鉴权/校验类函数，必须枚举「查无记录、异常、落空分支」的默认返回方向——"
            + "查不到凭证不等于拒绝；校验失败后未 return 继续下落执行业务逻辑即为 fail-open。"
            + "控制存在时必须进一步评估其有效性（control_effective）：密钥是否硬编码/随制品公开、"
            + "可选校验钩子未注入时是否默认放行、配置读取是否为死代码——控制存在但可被伪造或空转记 control_effective=否。\n"
            + "2. 属主绑定（IDOR）：入口以外部可控对象 ID（@PathVariable/@PathParam/请求参数中的 id/uid）"
            + "直取数据并返回时，是否校验资源属主与当前会话主体一致？"
            + "必须用 read_source_file 工具追到 Service 层实现——入口（Controller）通常不直接做属主校验，"
            + "校验应发生在 Service/DAO 层；如果 Controller 将外部 ID 传给 Service 而 Service 无属主比对，"
            + "即为 IDOR（即使 Controller 层有其他检查）。追链时找 Service 方法的实际实现类。\n"
            + "3. 客户端信任（逻辑类）：角色/权限/金额/数量/状态等安全属性是否信任了客户端输入"
            + "（请求参数里的 role、前端价格、可跳过的步骤、登录后未换发会话、明文口令比较、异常消息回显）？"
            + "关键判别：安全值来源是「客户端可控」（请求参数/请求头）还是「服务端派生」（数据库查询/会话属性/服务端计算）——"
            + "客户端可控即为信任违规；服务端派生即为安全实现。用 read_source_file 追到值的实际来源。\n"
            + "跨文件追链纪律：入口文件只是起点——Controller 调 Service，Service 调 DAO/外部资源。"
            + "判定 IDOR/逻辑漏洞时必须用 read_source_file 读到 Service 层实现（而非只看 Controller），"
            + "如果入口代码中调用了其他类的方法（如 xxxService.loadDetail(id)），"
            + "则应读取该 Service 的源码以确认其是否存在属主校验/安全校验。未追链就下结论是证据不足。\n"
            + "safe 实现模式自检（裁决前必查——以下模式是正确安全实现，不是漏洞）：\n"
            + "  ① MessageDigest/HMAC 签名校验：使用 SHA-256/HMAC 比对 token/签名 = 正确的控制存在，不是缺陷。\n"
            + "  ② 服务端定价/查询：金额/价格从服务端数据库查询（orderPricingDao.getOrderPrice）= 安全实现，不是信任违规。\n"
            + "  ③ PreparedStatement/参数化查询：使用占位符（?/$1/:named）= 安全实现。\n"
            + "  ④ session 属性取身份：从 HttpSession/request.getSession().getAttribute 取 userId/role = 正确来源。\n"
            + "  ⑤ 先 normalize 再 startsWith 路径检查：规范化在检查之前 = 正确顺序。\n"
            + "裁决纪律：只有当你能给出「控制缺失 + 具体证据」时才判「存在漏洞」；"
            + "确认存在有效防护（任一层级成立且覆盖该入口）判「不是漏洞」；"
            + "证据不足、相关代码不可得或无法确认防护覆盖面时判「需要人工复核」——"
            + "安全敏感场景宁可复核不可无证据断言。\n"
            + "输出纪律：最终回答只输出一个 JSON 对象（无 markdown 围栏、无多余文字），字段：\n"
            + "{\"verdict\":\"存在漏洞|不是漏洞|需要人工复核\",\"vuln_category\":\"AUTH_BYPASS|JWT_AUTH_BYPASS|"
            + "IDOR|SENSITIVE_DATA_EXPOSURE|SESSION_FIXATION|WEAK_PASSWORD|BUSINESS_LOGIC|INFORMATION_LEAK\","
            + "\"authz_present\":\"是|否|未知\",\"authz_evidence\":{\"layers\":[\"METHOD_ANNOTATION\",...],"
            + "\"detail\":\"引用具体文件/注解/配置行\"},\"ownership_binding\":\"是|否|未知\","
            + "\"client_trust_violation\":\"是|否|未知\","
            + "\"control_effective\":\"是|否|未知（控制存在但可伪造/空转记否）\","
            + "\"risk_evidence\":\"风险论证（摘要，≤300字）\","
            + "\"defect_components\":[{\"title\":\"缺陷组件标题\",\"code_ref\":\"file.go:12\","
            + "\"why\":\"该缺陷如何构成风险\"}],"
            + "\"evidence_refs\":[{\"kind\":\"code_ref|config_ref|contrast_ref|call_chain|http_packet|tool_trace\","
            + "\"ref\":\"file:line 或 检索式\",\"quote\":\"引用原文（≤200字）\",\"note\":\"该证据支撑什么论点\"}],"
            + "\"fix_suggestions\":\"修复建议（按防线分层）\"}\n"
            + "defect_components 纪律：复合缺陷逐组件列出（如「缺失 return 穿透」+「仅头存在性不验签」"
            + "是两个组件），单一缺陷也输出一项；每组件必须带 code_ref 定位。\n"
            + "evidence_refs 纪律：列出你检索/阅读到的关键证据（源码引用、安全配置检索、对照组入口），"
            + "contrast_ref 用于同项目内控制完备的对照入口——对照即证据。";

    /** 巡检单元的用户 prompt：入口元数据 + 参数画像 + 入口源文件 + 预加载关联文件。 */
    static String buildUserPrompt(com.codeaudit.code_audit_backend.scan.inventory.EntryRecord entry,
                                  String sourceText) {
        return buildUserPrompt(entry, sourceText, null, null);
    }

    /** 项目级元数据行（知识面注入）：项目名+版本+语言——逐入口与情报 pass 共用。 */
    static String projectMetaLine(com.codeaudit.code_audit_backend.dto.ProjectConfigDTO config) {
        if (config == null) {
            return "";
        }
        return "【项目】" + nullSafe(config.getProjectName())
                + " | 版本: " + nullSafe(config.getVersion())
                + " | 语言: " + nullSafe(config.getLanguage()) + "\n";
    }

    private static String nullSafe(String value) {
        return value == null || value.trim().isEmpty() ? "未知" : value.trim();
    }

    /**
     * 带预加载关联文件的变体（基准评测 v2 差距修复，2026-10-31）：
     * suppliedServiceText 是入口调用的 Service 层源码——Agent 不必消耗工具轮次去
     * 发现和读取即可直接判定属主校验是否存在（借鉴 deepseek-harness 的
     * agent-injections 预注入模式）。
     */
    static String buildUserPrompt(com.codeaudit.code_audit_backend.scan.inventory.EntryRecord entry,
                                  String sourceText, String suppliedServiceText) {
        return buildUserPrompt(entry, sourceText, suppliedServiceText, null);
    }

    /**
     * TODO-212/PR-C（TODO-215）：带鉴权控制覆盖事实的完整变体——coverageFacts 为
     * 服务端确定性计算（AuthzCoverageFacts），非 null 时注入「事实段」，LLM 据此
     * 只论证 control_effective（COVERED）或仍须检索自证（UNKNOWN）。
     */
    static String buildUserPrompt(com.codeaudit.code_audit_backend.scan.inventory.EntryRecord entry,
                                  String sourceText, String suppliedServiceText, String coverageFacts) {
        return buildUserPrompt(entry, sourceText, suppliedServiceText, coverageFacts, null);
    }

    /**
     * TODO-212/PR-D（TODO-216）：再带同控制器鉴权标注对照（contrastFacts——跨入口
     * 注解矩阵的对照段，对照即证据、不一致即候选；null=不注入）。
     */
    static String buildUserPrompt(com.codeaudit.code_audit_backend.scan.inventory.EntryRecord entry,
                                  String sourceText, String suppliedServiceText, String coverageFacts,
                                  String contrastFacts) {
        StringBuilder sb = new StringBuilder();
        sb.append("【待巡检入口】\n");
        sb.append("框架: ").append(entry.getFramework())
                .append(" | 形态: ").append(entry.getEntryKind())
                .append(" | HTTP 动词: ").append(entry.getHttpMethod() != null ? entry.getHttpMethod() : "未知")
                .append("\n");
        sb.append("路由: ").append(entry.getRoute() != null ? entry.getRoute() : "（无显式路由）")
                .append(" | 类: ").append(entry.getClassName())
                .append(" | 方法: ").append(entry.getMethodName())
                .append("（第 ").append(entry.getLine()).append(" 行）")
                .append(" | 文件: ").append(entry.getFilePath()).append("\n");
        com.codeaudit.code_audit_backend.scan.inventory.EntryRecord.ParamProfile profile = entry.getParamProfile();
        if (profile != null && (!profile.getInjectedParams().isEmpty()
                || profile.isAdminFlavored() || profile.isTakesExternalId()
                || profile.isTakesRoleParam() || profile.isWriteOperation()
                || profile.isNoSessionContext())) {
            sb.append("【参数画像（排序信号，非结论）】注入参数=").append(profile.getInjectedParams())
                    .append(" | 外部ID=").append(profile.isTakesExternalId())
                    .append(" | 角色参数=").append(profile.isTakesRoleParam())
                    .append(" | 写操作=").append(profile.isWriteOperation())
                    .append(" | 管理面=").append(profile.isAdminFlavored())
                    .append(" | 无会话上下文=").append(profile.isNoSessionContext()).append("\n");
            if (profile.isNoSessionContext()) {
                sb.append("【无会话上下文提示（TODO-212/PR-H）】该入口为 MQ 监听/定时任务/RPC/GQL 形态——"
                        + "无 HTTP 会话，鉴权假设（消息发起方/触发者是否可信）与数据属主必须显式论证，"
                        + "不得默认调用方已鉴权。\n");
            }
        }
        if (coverageFacts != null && !coverageFacts.trim().isEmpty()) {
            sb.append(coverageFacts).append("\n");
        }
        if (contrastFacts != null && !contrastFacts.trim().isEmpty()) {
            sb.append(contrastFacts).append("\n");
        }
        sb.append("【入口所在文件源码】\n").append(sourceText).append("\n");
        if (suppliedServiceText != null && !suppliedServiceText.trim().isEmpty()) {
            sb.append("【预加载：该入口调用的 Service/DAO 层源码（已自动提取，无需再调用 read_source_file）】\n")
              .append(suppliedServiceText).append("\n");
        }
        sb.append("任务：按系统提示对该入口做控制存在性论证，需要安全配置证据时先调用 search_security_config，"
                + "需要看其他文件时调用 read_source_file，"
                + "提交结论前可用 run_sast_rules 查该范围内既有引擎命中（只读）——"
                + "区分「新发现」与「已知变体」并引用其行号作对照证据，需要细节时用 get_finding(id)，"
                + "然后仅输出 JSON 结论。");
        return sb.toString();
    }

    /**
     * 项目级「已知漏洞指纹定位」pass（无提示独立发现的知识面闭环）——方法论：
     * 项目名+版本 → 本地情报库指纹 → 版本区间适配 → 一方源码定位证据 → 结构化结论。
     * 输出契约与巡检 JSON 同构（verdict 字段名换 applicable，便于逐条复用
     * EntryPatrolAnswerParser + evidenceGuard + persistFinding 守门/落库链）。
     */
    static final String INTEL_SYSTEM_PROMPT = "你是漏洞情报领域审计智能体，任务是对一个项目做「已知漏洞指纹定位」——"
            + "依据项目名与版本，从本地情报库检索已知 CVE，判断版本适配性，并在制品源码中定位证据。\n"
            + "工作流（必须依次执行，不得跳步）：\n"
            + "1. 用 search_vuln_intel 按项目名/常见包坐标前缀查情报（可多次、换关键词——"
            + "产品名、group:artifact、知名子模块名都要试；已知 CVE 编号时直接按编号查）。\n"
            + "2. 对每条情报做版本适配判定：受影响版本区间是否覆盖当前版本？不适用的明确排除。\n"
            + "3. 对版本适配的 CVE 做源码指纹定位：用 grep_source 检索该漏洞的特征 API/模式"
            + "（如 XPath/jxpath/PropertyName 求值链、已知危险函数、触发入口类名），"
            + "用 read_source_file 读取命中文件确认调用形态；必要时用 search_security_config "
            + "查鉴权配置判断该路径是否需要认证。\n"
            + "4. 逐条输出结论。判定纪律：源码中定位到可达触发形态（入口/危险调用任一侧均可）"
            + "且版本在受影响区间 → applicable=存在漏洞；源码确无该指纹（检索后未命中）→ "
            + "applicable=不是漏洞；版本区间不明确、依赖源码不在制品内无法确认 → "
            + "applicable=需要人工复核——宁可复核不可无证据断言。\n"
            + "输出纪律：最终回答只输出一个 JSON 对象（无 markdown 围栏、无多余文字）：\n"
            + "{\"findings\":[{\"cve_id\":\"CVE-XXXX-YYYYY\",\"package\":\"坐标或产品名\","
            + "\"severity\":\"HIGH|MEDIUM|LOW\",\"applicable\":\"存在漏洞|不是漏洞|需要人工复核\","
            + "\"vuln_category\":\"AUTH_BYPASS|JWT_AUTH_BYPASS|IDOR|SENSITIVE_DATA_EXPOSURE|"
            + "SESSION_FIXATION|WEAK_PASSWORD|BUSINESS_LOGIC|INFORMATION_LEAK|KNOWN_CVE\","
            + "\"authz_present\":\"是|否|未知\",\"authz_evidence\":{\"layers\":[...],\"detail\":\"...\"},"
            + "\"ownership_binding\":\"是|否|未知\",\"client_trust_violation\":\"是|否|未知\","
            + "\"control_effective\":\"是|否|未知\","
            + "\"risk_evidence\":\"风险论证：漏洞原理+版本判定+源码定位链路（≥80字）\","
            + "\"defect_components\":[{\"title\":\"触发组件\",\"code_ref\":\"file.java:12\","
            + "\"why\":\"该组件如何构成风险\"}],"
            + "\"evidence_refs\":[{\"kind\":\"intel_ref|code_ref|config_ref|tool_trace\","
            + "\"ref\":\"CVE 编号 或 file:line\",\"quote\":\"引用原文（≤200字）\","
            + "\"note\":\"该证据支撑什么论点\"}],"
            + "\"fix_suggestions\":\"修复建议（升级版本/缓解措施）\"}]}\n"
            + "evidence_refs 纪律：每条「存在漏洞」结论必须同时携带 intel_ref（CVE 编号与版本区间判定）"
            + "与至少一条 code_ref（制品内源码定位 file:line——没有源码定位的证据不足，会被守门拒绝）。"
            + "未命中源码指纹时如实输出 applicable=需要人工复核并说明检索过什么。";

    /** 情报 pass 的用户 prompt：项目元数据 + 入口面概览（攻击面导航，免盲目 grep）。 */
    static String buildIntelUserPrompt(com.codeaudit.code_audit_backend.dto.ProjectConfigDTO config,
                                       java.util.List<com.codeaudit.code_audit_backend.scan.inventory.EntryRecord> entries) {
        StringBuilder sb = new StringBuilder();
        sb.append(projectMetaLine(config));
        sb.append("【任务】对该项目做已知漏洞指纹定位：先用 search_vuln_intel 查该产品/版本的已知 CVE，"
                + "再对版本适配的条目在制品源码中定位触发证据，按系统提示输出 findings JSON。\n");
        if (entries != null && !entries.isEmpty()) {
            sb.append("【入口面概览（攻击面导航，").append(entries.size()).append(" 个高优先级入口，"
                    + "定位触发入口时可配合使用）】\n");
            int shown = 0;
            for (com.codeaudit.code_audit_backend.scan.inventory.EntryRecord entry : entries) {
                if (shown++ >= 30) {
                    sb.append("…（其余 ").append(entries.size() - 30).append(" 个省略）\n");
                    break;
                }
                sb.append("- ").append(entry.getRoute() != null ? entry.getRoute() : "(无路由)")
                        .append(" ").append(entry.getClassName()).append('#').append(entry.getMethodName())
                        .append(" ").append(entry.getFilePath()).append('\n');
            }
        }
        return sb.toString();
    }
}
