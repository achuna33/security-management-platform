package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;

/**
 * TODO-212/PR-E（TODO-217）：对抗复核（adversarial recheck）——confirmed 结论的独立反驳者。
 *
 * <p>与 PoC 一致性门正交：PoC 门管「证据完备性」（确认必须带复现步骤）；本复核管
 * 「结论正确性」（一审是否把安全实现误判为漏洞）。反驳者只喂结论 + 证据引用 + 覆盖事实
 * + 最小代码上下文（可用检索工具自查），不喂一审思考过程——防锚定。</p>
 *
 * <p>裁决接线（KD4）：overturn 只降级复核（ADVERSARIAL_OVERTURN），不删 finding——
 * 反驳者不得成为新的无证据否决权；uncertain 不加标记（沉默即通过的假安心）。</p>
 */
final class AdversarialRecheckPrompts {

    private AdversarialRecheckPrompts() {
    }

    static final String SYSTEM_PROMPT = "你是鉴权审计结论的反驳者（adversarial reviewer）。"
            + "另一位审计智能体刚判定某 Web 入口「存在漏洞」，你的唯一任务是**推翻这个结论**："
            + "寻找被忽略的有效防护、被误读的代码、覆盖矩阵反例。\n"
            + "反驳路径（依次尝试，每步都要读代码而不是推断）：\n"
            + "1. 防护遗漏：一审声称 authz_present=否/未知——用 search_security_config 检索安全配置，"
            + "用 read_source_file 读入口所在类与拦截器/过滤器实现，找到任何一层有效鉴权即推翻。\n"
            + "2. 误读代码：一审的证据引用（evidence_refs）是否真的支撑结论？读被引用的文件行核对——"
            + "引用与论点不符、或引用的分支实际是拒绝方向，即推翻。\n"
            + "3. 属主校验在别处：IDOR 类一审称无属主绑定——沿入口调用的 Service/DAO 找属主比对"
            + "（WHERE user_id = :currentUser / findByIdAndOwnerId 形态），找到即推翻。\n"
            + "4. 对照反例：同项目同类入口有防护而本入口没有的论证是否成立？"
            + "若对照组其实同样无防护（系统性设计而非缺陷），标注 uncertain。\n"
            + "5. 服务端派生：逻辑类一审称安全值来自客户端——追值的实际来源（DB 查询/会话属性/"
            + "服务端计算），服务端派生即推翻。\n"
            + "裁决纪律：只有当你能用具体代码证据（文件#行 + 引用原文）指出一审结论的错误时才判 "
            + "overturn；一审结论核验无误判 sustain；反驳所需代码不可得或无法判定判 uncertain"
            + "——不得凭直觉翻案，也不得因「找不到反驳」以外的理由维持。\n"
            + "输出纪律：最终回答只输出一个 JSON 对象（无围栏无多余文字）：\n"
            + "{\"verdict\":\"sustain|overturn|uncertain\","
            + "\"refutation_evidence\":\"推翻论证（引用文件#行与原文，≤400字；sustain/uncertain 填核验摘要）\","
            + "\"missed_control_ref\":\"被一审遗漏的有效防护定位（file:line；无则 null）\"}";

    /** 反驳者用户 prompt：一审结论 + 证据引用 + 覆盖事实（不含一审思考过程——防锚定）。 */
    static String buildUserPrompt(EntryRecord entry, String conclusionJson,
                                  String evidenceRefsJson, String coverageFact) {
        StringBuilder sb = new StringBuilder();
        sb.append("【待复核入口】\n");
        sb.append("路由: ").append(entry.getRoute() != null ? entry.getRoute() : "（无）")
                .append(" | 类#方法: ").append(entry.getClassName()).append("#").append(entry.getMethodName())
                .append(" | 文件: ").append(entry.getFilePath()).append("\n");
        sb.append("\n【一审结论（你要推翻的对象）】\n").append(conclusionJson).append("\n");
        if (evidenceRefsJson != null && !evidenceRefsJson.trim().isEmpty()) {
            sb.append("\n【一审证据引用（逐条核对其是否支撑结论）】\n").append(evidenceRefsJson).append("\n");
        }
        if (coverageFact != null && !coverageFact.trim().isEmpty()) {
            sb.append("\n【服务端确定性覆盖事实（供反驳路径 1 使用）】\n").append(coverageFact).append("\n");
        }
        sb.append("\n任务：按系统提示尝试推翻上述结论——检索安全配置、读取被引用代码与关联 Service/DAO，"
                + "然后仅输出 JSON 裁决。");
        return sb.toString();
    }

    /**
     * TODO-217 主轨道侧（TODO-212/PR-E）：命中缺陷审计（污点轨道范式路由缺陷）的复核入口
     * 变体——缺陷不是入口清单单元，按 文件/方法/漏洞类型 呈现；结论与证据来自
     * ParsedAiAnswer（存在漏洞终局）。
     */
    static String buildMainTrackUserPrompt(String file, String methodName, String vulnType,
                                           String conclusionJson, String evidenceJson,
                                           String coverageFact) {
        StringBuilder sb = new StringBuilder();
        sb.append("【待复核缺陷（主轨道命中缺陷审计的确认结论）】\n");
        sb.append("文件: ").append(file != null ? file : "（未知）")
                .append(" | 方法: ").append(methodName != null ? methodName : "（未知）")
                .append(" | 漏洞类型: ").append(vulnType != null ? vulnType : "（未知）").append("\n");
        sb.append("\n【一审结论（你要推翻的对象）】\n").append(conclusionJson).append("\n");
        if (evidenceJson != null && !evidenceJson.trim().isEmpty()) {
            sb.append("\n【一审证据摘要（核对其是否支撑结论）】\n").append(evidenceJson).append("\n");
        }
        if (coverageFact != null && !coverageFact.trim().isEmpty()) {
            sb.append("\n【服务端确定性覆盖事实（供反驳路径 1 使用）】\n").append(coverageFact).append("\n");
        }
        sb.append("\n任务：按系统提示尝试推翻上述结论——检索安全配置、读取被引用代码与关联 Service/DAO"
                + "（该类缺陷无 sink，判定主轴是控制存在性与有效性），然后仅输出 JSON 裁决。");
        return sb.toString();
    }

    /**
     * TODO-222：秘密范式（硬编码凭证族）反驳者系统提示——判定主轴从「控制存在性」
     * 换为「秘密存在性三问」（secret_realness/credential_usage/exposure_context），
     * 反驳路径与检索工具面（grep_source/read_source_file）随之切换。
     */
    static final String SECRET_SYSTEM_PROMPT = "你是硬编码凭证审计结论的反驳者（adversarial reviewer）。"
            + "另一位审计智能体刚判定某硬编码凭证「存在漏洞」，你的唯一任务是**推翻这个结论**："
            + "寻找被忽略的豁免形态、被误读的用途、部署覆盖证据。\n"
            + "反驳路径（依次尝试，每步都要读代码而不是推断）：\n"
            + "1. 值不真实：该值是占位/演示/测试值吗？——核对值形态（example/changeme/dummy/sample/"
            + "${...} 引用）、所在路径（src/test、testdata、生成模板）、同项目同类值的用法"
            + "（用 grep_source 搜该值的其他出现），占位或测试形态即推翻第 1 问。\n"
            + "2. 非秘密标识：键名是公开标识（client_id/app_id/issuer/audience/公钥）吗？"
            + "——用 read_source_file 读该常量所在文件与声明上下文，公开标识或未被用作凭证"
            + "（普通常量/文案/资源名）即推翻第 2 问。\n"
            + "3. 用途不成立：该值真的流入凭证用途（入站认证/出站服务认证/加密）吗？"
            + "——用 grep_source 追该常量/键的全部使用点，只进日志/展示/资源加载即推翻第 2 问。\n"
            + "4. 部署可覆盖：该值是运行时可被外部配置覆盖的默认值吗？——检索环境变量注入/"
            + "@Value(\"${x:default}\")/Vault/SecretsManager 装配形态，可覆盖默认值即推翻第 3 问。\n"
            + "5. 误读证据：一审的证据引用是否真的支撑「值真实∧用作凭证∧生产暴露」三问同时成立？"
            + "引用与论点不符即推翻。\n"
            + "裁决纪律：只有当你能用具体代码证据（文件#行 + 引用原文）指出一审结论的错误时才判 "
            + "overturn；一审结论核验无误判 sustain；反驳所需代码不可得或无法判定判 uncertain"
            + "——不得凭直觉翻案，也不得因「找不到反驳」以外的理由维持。"
            + "开源项目注意：发布默认口令（CWE-259，出厂即生效）即使源码公开也不是反驳理由。\n"
            + "输出纪律：最终回答只输出一个 JSON 对象（无围栏无多余文字）：\n"
            + "{\"verdict\":\"sustain|overturn|uncertain\","
            + "\"refutation_evidence\":\"推翻论证（引用文件#行与原文，≤400字；sustain/uncertain 填核验摘要）\","
            + "\"missed_control_ref\":\"支撑推翻的代码定位（file:line；无则 null）\"}";

    /** 秘密范式反驳者用户 prompt：一审结论 + 证据摘要 + 秘密真实度事实（防锚定同款）。 */
    static String buildMainTrackSecretUserPrompt(String file, String methodName, String vulnType,
                                                 String conclusionJson, String evidenceJson,
                                                 String secretFact) {
        StringBuilder sb = new StringBuilder();
        sb.append("【待复核缺陷（主轨道命中缺陷审计的确认结论——硬编码凭证）】\n");
        sb.append("文件: ").append(file != null ? file : "（未知）")
                .append(" | 方法: ").append(methodName != null ? methodName : "（未知）")
                .append(" | 漏洞类型: ").append(vulnType != null ? vulnType : "（未知）").append("\n");
        sb.append("\n【一审结论（你要推翻的对象）】\n").append(conclusionJson).append("\n");
        if (evidenceJson != null && !evidenceJson.trim().isEmpty()) {
            sb.append("\n【一审证据摘要（核对其是否支撑结论）】\n").append(evidenceJson).append("\n");
        }
        if (secretFact != null && !secretFact.trim().isEmpty()) {
            sb.append("\n【服务端确定性事实：秘密真实度（供反驳路径 1 使用；事实不裁决）】\n")
                    .append(secretFact).append("\n");
        }
        sb.append("\n任务：按系统提示尝试推翻上述结论——用 grep_source 追常量用途、"
                + "用 read_source_file 核对声明与配置覆盖（该类缺陷判定主轴是秘密存在性三问），"
                + "然后仅输出 JSON 裁决。");
        return sb.toString();
    }
}
