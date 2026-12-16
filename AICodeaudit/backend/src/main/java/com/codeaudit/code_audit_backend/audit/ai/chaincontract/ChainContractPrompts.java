package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.ChainNormalizer;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChainEdge;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

/**
 * S2/TODO-070：链清单注入段与输出义务文案（INJECT 模式）。
 * 独立于 {@code AuditPromptBuilder}（不侵入其既有组装），由编排器按开关追加。
 */
public final class ChainContractPrompts {

    /** 单 finding 注入链上限（超出按 S5 等价类折叠前的朴素截断，剩余标注 BOUNDED）。 */
    private static final int DEFAULT_MAX_CHAINS = 40;

    private ChainContractPrompts() {
    }

    /** 注入段：编号链清单 + 输出义务（逐条处置、chainId 原样回填、REFUTED 必须给证据）。 */
    public static String buildInjectionSection(List<AuditChain> chains, int maxChains) {
        if (chains == null || chains.isEmpty()) {
            return "";
        }
        int limit = maxChains > 0 ? maxChains : DEFAULT_MAX_CHAINS;
        StringBuilder sb = new StringBuilder();
        sb.append("\n\n## 调用链处置义务（链级输出契约）\n");
        sb.append("本问题点已知下列调用链（枚举层，逐条编号）。输出 JSON 必须包含 `chains` 数组，")
            .append("对每一条给出处置：\n");
        sb.append("- `chainId`：原样回填下方给出的完整 64 位十六进制值，不得改写、截断或自编；\n");
        sb.append("- `verdict`：CONFIRMED / REFUTED / INCONCLUSIVE（仅此三个枚举值，不要中文口语）；\n");
        sb.append("- REFUTED 必须给出 `refuteReason` 与至少一条 `evidenceRefs`（file + 行号），")
            .append("指出每条路径上的净化或不可达依据——只允许「出现但被证据否决」，不允许静默缺失；\n");
        sb.append("- 允许追加你新发现的链（同样结构，chainId 由你按路径计算说明，来源标 LLM）；\n");
        sb.append("- 可选字段 `globalRefutations`：数组，每项 {\"kind\":\"PATTERN_ABSENT\",")
            .append("\"pattern\":\"<Java 正则>\",\"corpus\":\"project\",\"claim\":\"<一句话事实>\"}——")
            .append("仅当本轮你已用检索工具实际验证过「该 pattern 在项目制品内零命中」时输出；")
            .append("系统将独立复验每一条，全部通过才生效，任一非零命中则整组不采用。\n");
        sb.append("chains 数组与既有结论字段同层，示例形态：\n");
        sb.append("{\"is_vulnerable\":\"存在漏洞！\",...,\"chains\":[{\"chainId\":\"<原样回填>\",")
            .append("\"verdict\":\"CONFIRMED\",\"note\":\"...\"},{\"chainId\":\"<原样回填>\",")
            .append("\"verdict\":\"REFUTED\",\"refuteReason\":\"...\",\"evidenceRefs\":[")
            .append("{\"file\":\"src/main/java/...\",\"lineStart\":41,\"lineEnd\":41}]}]}\n");
        sb.append("<known_chains count=\"").append(Math.min(chains.size(), limit)).append("\"");
        if (chains.size() > limit) {
            sb.append(" truncated=\"true\" total=\"").append(chains.size()).append("\"");
        }
        sb.append(">\n");
        int index = 1;
        for (AuditChain chain : chains) {
            if (index > limit) {
                break;
            }
            sb.append(index++).append(". chainId=").append(chain.getChainId())
                    .append(" 入口=").append(entryText(chain))
                    .append(" 路径=").append(pathText(chain))
                    .append('\n');
        }
        sb.append("</known_chains>\n");
        if (chains.size() > limit) {
            sb.append("（链数超注入上限，已截断至 ").append(limit)
                    .append(" 条；未注入链请在 note 中说明而非编造处置。）\n");
        }
        return sb.toString();
    }

    /**
     * S4/TODO-072：断点前沿注入段——入口为 UNKNOWN/INTERNAL 的链（图上够不到真实入口）
     * 即断链断点；给出三种合法动作（问图 / 带证据修边 / 存疑说明），不强迫修边。
     */
    public static String buildFrontierSection(List<AuditChain> chains, int maxFrontierNodes) {
        return buildFrontierSection(chains, maxFrontierNodes, null);
    }

    /**
     * TODO-172：带调用点预扫标注的前沿注入——每断点行尾附全文调用点计数（只注计数不注明细）：
     * zeroHit 断点可径直作不可达证据（与 verify_no_callers 同口径同源统计）；非零断点
     * 提示按需展开明细。prescan 为 null/空/断点未扫时降级为无标注（与既有行为一致）。
     */
    public static String buildFrontierSection(List<AuditChain> chains, int maxFrontierNodes,
                                              FrontierCallSitePrescan.PrescanResult prescan) {
        if (chains == null || chains.isEmpty()) {
            return "";
        }
        List<AuditChain> frontiers = new ArrayList<>();
        for (AuditChain chain : chains) {
            if (chain.getEntry() == null
                    || chain.getEntry().getType() == EntryPointType.INTERNAL
                    || chain.getEntry().getType() == EntryPointType.UNKNOWN) {
                frontiers.add(chain);
            }
        }
        if (frontiers.isEmpty()) {
            return "";
        }
        int limit = maxFrontierNodes > 0 ? maxFrontierNodes : 6;
        StringBuilder sb = new StringBuilder();
        sb.append("\n\n## 待修前沿（断链断点）\n");
        sb.append("下列链的起点未连到真实入口（图上 INTERNAL/UNKNOWN）——这是调用图断链处。对每个断点，")
                .append("你有三种合法动作，**不得编造连接**：\n");
        sb.append("1. `expand_frontier`（工具）：查询断点节点的直接调用者，基于图事实判断；\n");
        sb.append("2. `proposed_edges`（输出字段）：给出你依据代码证据提议的新边，每条必须携带")
                .append("`from`/`to`/`kind`/`file`/`lineStart`/`snippet`——证据将机械复验，")
                .append("通过才入图。证据口径（**够用即提，不要因「图上无边」而放弃——图上没有正需要你补**）：\n");
        sb.append("   - `from`/`to`：用你在 expand_frontier / 查调用者 结果或已读代码中看到的完整方法签名；\n");
        sb.append("   - `file`/`lineStart`/`snippet`：从你已读过的补码方法体**原样引用**——调用所在的")
                .append("文件路径（补码块头标注的路径）、该调用行号、那一行代码即 snippet；机械复验是")
                .append("「文件存在 + 片段落在该行附近」的包含匹配，从代码里原样抄一行即可通过；\n");
        sb.append("   - 只提交你在前文代码/工具输出中**亲眼看到**的调用关系，不得凭记忆或推测编造；")
                .append("已核实的调用即使图上无边也应提交（由复验裁决）。\n");
        sb.append("3. 判定 `INCONCLUSIVE` 并说明缺少什么信息。\n");
        if (prescan != null && !prescan.isEmpty()) {
            sb.append("断点行尾的「预扫」为平台对该方法名的**全制品源码调用点检索计数**（与 verify_no_callers ")
                    .append("同口径）：`0 命中` 即全文无任何调用/提及，可径直作为不可达证据引用；")
                    .append("命中计数只说明存在同名提及，是否真调用由你判断——明细按需调 verify_no_callers 展开。\n");
        }
        sb.append("<broken_frontiers count=\"").append(Math.min(frontiers.size(), limit)).append("\"");
        if (frontiers.size() > limit) {
            sb.append(" truncated=\"true\" total=\"").append(frontiers.size()).append("\"");
        }
        sb.append(">\n");
        int index = 1;
        for (AuditChain chain : frontiers) {
            if (index > limit) {
                break;
            }
            sb.append(index++).append(". 断点节点=")
                    .append(chain.getEdges() != null && !chain.getEdges().isEmpty()
                            ? nodeText(chain.getEdges().get(0).getFrom()) : "(no-edges)")
                    .append(" chainId=").append(chain.getChainId())
                    .append(prescanAnnotation(prescan, chain))
                    .append('\n');
        }
        sb.append("</broken_frontiers>\n");
        return sb.toString();
    }

    /** TODO-172：断点行尾预扫标注——三态（zeroHit / 有命中 / 未扫不标），键与注入行同源 canonical key。 */
    private static String prescanAnnotation(FrontierCallSitePrescan.PrescanResult prescan, AuditChain chain) {
        if (prescan == null || prescan.isEmpty()
                || chain.getEdges() == null || chain.getEdges().isEmpty()) {
            return "";
        }
        String key;
        try {
            key = ChainNormalizer.canonicalMethodKey(chain.getEdges().get(0).getFrom());
        } catch (Exception e) {
            return "";
        }
        FrontierCallSitePrescan.NodePrescan node = prescan.byNode.get(key);
        if (node == null || !node.parsed) {
            return "";
        }
        if (node.isZeroHit()) {
            return " ｜ 预扫：全文 0 命中（" + prescan.scannedFiles + " 文件，排除声明类）"
                    + "→ 可径直作不可达证据引用";
        }
        String calls = node.saturated ? "≥" + node.callSites : String.valueOf(node.callSites);
        if (node.callSites == 0) {
            return " ｜ 预扫：无调用形态命中，" + node.ambiguousMentions + " 处非调用提及 → 逐条确认";
        }
        return " ｜ 预扫：命中调用点 " + calls + " 处（另有提及 " + node.ambiguousMentions
                + " 处）→ 不可达不成立，明细按需 verify_no_callers 展开";
    }

    /**
     * TODO-250 Tier C：链闭环补码轮提示——补发此前未交付的帧代码 + 无判定链清单，
     * 要求按链契约既有格式回填处置（程序性收束指令，不含任何结论倾向）。
     *
     * @param codeBlocks 已格式化的补发帧代码块（formatCodeBlocks 产物）
     * @param undisposedChainIds 当前无判定的链 id（原样回填目标）
     */
    public static String buildClosureCompletionPrompt(String codeBlocks, java.util.List<String> undisposedChainIds) {
        StringBuilder sb = new StringBuilder();
        sb.append("以下是此前未随调用栈一并交付的帧代码（链闭环补发）：\n\n");
        sb.append(codeBlocks != null ? codeBlocks : "").append("\n\n");
        sb.append("请基于以上补充代码与你已掌握的全部证据，对下列尚未给出处置的调用链逐条补齐判定。")
                .append("只输出一个 JSON 对象（不要裸数组、不要叙述）：\n")
                .append("{\"chains\":[{\"chainId\":\"<原样回填完整 64 位十六进制值>\",")
                .append("\"verdict\":\"CONFIRMED / REFUTED / INCONCLUSIVE\",\"refuteReason\":\"...\",")
                .append("\"evidenceRefs\":[{\"file\":\"...\",\"lineStart\":1,\"lineEnd\":1}],\"note\":\"...\"}]}\n");
        sb.append("约束与主链契约一致：verdict 仅三个枚举值；REFUTED 必须给 refuteReason 与至少一条")
                .append("file:line 证据；证据不足以支撑任一枚举值时如实填 INCONCLUSIVE，不要为了闭合而猜测。\n");
        sb.append("待补齐链（chainId 原样回填）：\n");
        for (String chainId : undisposedChainIds != null ? undisposedChainIds
                : java.util.Collections.<String>emptyList()) {
            sb.append("- ").append(chainId).append('\n');
        }
        return sb.toString();
    }

    /** repair 轮提示：点名违规明细，要求补齐处置（一轮为限）。 */
    public static String buildRepairPrompt(ChainSupersetVerifier.Violations violations) {
        StringBuilder sb = new StringBuilder();
        sb.append("你的上一轮输出违反了调用链处置义务，请只输出补齐后的完整 JSON：")
            .append("{\"chains\":[...每条链的处置...]}（对象包裹 chains 数组，不要裸输出数组）：\n");
        if (!violations.missingChainIds.isEmpty()) {
            sb.append("- 遗漏未处置的链（chainId 须原样回填完整值）：\n");
            for (String chainId : violations.missingChainIds) {
                sb.append("  - ").append(chainId).append('\n');
            }
        }
        if (!violations.refutedWithoutEvidence.isEmpty()) {
            sb.append("- REFUTED 但缺少 refuteReason 或 evidenceRefs 的链：\n");
            for (String chainId : violations.refutedWithoutEvidence) {
                sb.append("  - ").append(chainId).append('\n');
            }
            sb.append("（补齐证据或改为 INCONCLUSIVE）\n");
        }
        if (!violations.malformedChainIds.isEmpty()) {
            sb.append("- 你上轮回填的 chainId 不是完整 64 位十六进制（可能被截断或自编），")
                    .append("已全部忽略。请对照注入清单中的完整 chainId 逐条原样回填。\n");
        }
        return sb.toString();
    }

    private static String entryText(AuditChain chain) {
        if (chain.getEntry() == null) {
            return "UNKNOWN";
        }
        String type = chain.getEntry().getType() == null ? "UNKNOWN" : chain.getEntry().getType().name();
        return StringUtils.hasText(chain.getEntry().getRef()) ? type + ":" + chain.getEntry().getRef() : type;
    }

    private static String pathText(AuditChain chain) {
        if (chain.getEdges() == null || chain.getEdges().isEmpty()) {
            return "(no-edges)";
        }
        StringBuilder sb = new StringBuilder();
        AuditChainEdge first = chain.getEdges().get(0);
        sb.append(nodeText(first != null ? first.getFrom() : null));
        for (AuditChainEdge edge : chain.getEdges()) {
            sb.append("->").append(nodeText(edge.getTo()));
        }
        return sb.toString();
    }

    private static String nodeText(com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef ref) {
        if (ref == null) {
            return "?";
        }
        String key = ChainNormalizer.canonicalMethodKey(ref);
        return key.length() <= 60 ? key : key.substring(0, 60) + "…";
    }
}
