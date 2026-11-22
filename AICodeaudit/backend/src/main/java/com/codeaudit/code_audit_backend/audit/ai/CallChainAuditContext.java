package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.lang.AuditDialect;
import com.codeaudit.code_audit_backend.audit.ai.lang.AuditLanguageResolver;
import com.codeaudit.code_audit_backend.audit.ai.lang.MethodHintResolvers;
import lombok.Builder;
import lombok.Data;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 单条漏洞 AI 审计所需的调用链与代码上下文。
 */
@Data
@Builder
public class CallChainAuditContext {
    private Long defectId;
    private com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport evidenceDelivery;
    /** 审计语言短码(go/java/php/…);null 表示未知,走 Java 兼容逻辑。判定见 {@link AuditLanguageResolver}。 */
    private String language;
    /**
     * 扫描引擎结构化审计方言(签名方言/补码围栏等);由 {@code AuditDialectResolver} 解析。
     * 提示词正文仍由 LanguageSpecComposer 产出,本字段不含 LLM prose。
     */
    private AuditDialect auditDialect;
    /** 漏洞类型 + 描述 */
    private String type;
    /**
     * TODO-212/PR-C（TODO-215）：鉴权控制覆盖事实段（服务端确定性计算，AuthzCoverageFactsService
     * 按缺陷文件匹配入口清单注入；null=未启用/不可判——不注入，现行为）。仅控制范式缺陷消费。
     */
    private String authzCoverageFacts;
    /**
     * TODO-222：秘密真实度事实段（服务端确定性计算，SecretRealnessFactsService 按缺陷
     * 文件/行读取制品源码后注入：占位词表/熵/测试路径/公开标识/覆盖形态；
     * null=未启用/不可判——不注入，回落 LLM 自证）。仅秘密范式（硬编码凭证族）缺陷消费，
     * 事实不裁决：REAL_LOOKING 仍须完成用途与暴露两问，PLACEHOLDER_OR_TEST 仍须与代码核对。
     */
    private String secretRealnessFacts;
    /**
     * 入口路由事实（AVUL-SAST-00022004 整改，服务端确定性提取，EntryRouteFactsService
     * 按审计单元方法/污点源帧匹配入口清单冻结产出；null/空=未启用/无匹配——不注入不裁决，
     * 现行为）。三类消费：初始提示词注入中性路由事实（事实不裁决漏洞结论）、
     * PoC 一致性门禁（poc_http_request 请求行与权威路由不符 → 结构化补全重问，
     * 仍不符降级人工复核）、落库守门归因（POC_ROUTE_MISMATCH）。
     */
    private List<PocRouteConsistency.RouteFact> entryRoutes;
    /**
     * 工作流 C：项目知识事实段（project_knowledge 表 ACTIVE 条目渲染——确定性提取的
     * 鉴权控制汇总 + 批次蒸馏的架构事实；null=无知识/未装配——不注入，现行为）。
     * 仅控制范式缺陷消费；事实不裁决：注入段自带「与当前调用链证据冲突时以调用链为准」。
     */
    private String projectFacts;
    /** Sink 点：类.方法 */
    private String slink;
    /** SAST 规则 pattern（原 slink 字段） */
    private String rulePattern;
    /** 可读调用链表 */
    private String stack;
    /** SAST/Mapper 解析出的去重路径数量。旧 call_graph 无嵌套路径时为 1。 */
    private int pathCount;
    /** 稳定的路径指纹/逻辑签名串，用于日志、Prompt 和后续路径级审计扩展。 */
    private List<String> pathKeys;
    /** 每条路径的可读证据摘要；与 stack 分开保存，避免旧调用方丢失兼容格式。 */
    private String pathDetails;
    /** 上游调用图或本地路径保护上限导致路径集合可能不完整。 */
    private boolean pathsTruncated;
    /** 全量有序链帧（用于 method 消歧与补码） */
    private List<CallChainFrame> chainFrames;
    /** 不在控制调用链中、但参与 Sink 参数求值的证据相关方法。 */
    private List<CallChainFrame> relatedFrames;
    /** 经代码预算后的展示帧 */
    private List<CallChainFrame> frames;
    /** 当前 finding 的规范静态分析证据。 */
    private AuditEvidenceContext auditEvidence;
    /** 请求级技能段(漏洞类型技能 promptSection + scriptHints,lang-* 语言技能除外——语言维走 language_spec 槽)。 */
    private List<String> requestSkillSections;
    /** 有值依赖但未能唯一解析到项目方法的调用。 */
    private List<String> unresolvedRelatedMethods;
    /** 代码或证据因预算发生截断。 */
    private boolean contextTruncated;
    /** Source/传播方法的项目代码缺失；外部库 Sink 不计入。 */
    private boolean missingCode;
    private String primaryCode;
    private String codeBlocks;
    private int promptCharCount;
    /**
     * M-R2b：PHP 图邻域摘要（sink 调用方 Top5 + entryReach）。
     * 结构：sinkLogicalId / callers / entryReachSummary / source
     * （entryReach|neo4j|both|none）。非 PHP 或不可用时为 null。
     */
    private Map<String, Object> phpGraphNeighborhood;

    public boolean hasResolvableFrames() {
        return chainFrames != null && !chainFrames.isEmpty();
    }

    public boolean hasAuditContext() {
        return hasResolvableFrames() || (auditEvidence != null && auditEvidence.isAvailable());
    }

    /** 上下文判定为 Go(含 hint 自带 go: 前缀的防御场景,见 {@link #resolveFrameByMethodHint})。 */
    public boolean isGoContext() {
        return AuditLanguageResolver.GO.equals(language);
    }

    /**
     * 补码 Markdown 围栏语言标签:优先方言声明,否则按 language 回落。
     */
    public String supplementFence() {
        if (auditDialect != null && StringUtils.hasText(auditDialect.getSupplementFence())) {
            return auditDialect.getSupplementFence().trim();
        }
        if (isGoContext()) {
            return "go";
        }
        if (AuditLanguageResolver.PHP.equals(language)) {
            return "php";
        }
        if (AuditLanguageResolver.PYTHON.equals(language)) {
            // 2026-11-14 其他语言覆盖分析：此前回落 java（高亮错语言）
            return "python";
        }
        if (AuditLanguageResolver.CSHARP.equals(language)) {
            return "csharp";
        }
        if (AuditLanguageResolver.JAVASCRIPT.equals(language)) {
            return "javascript";
        }
        return "java";
    }

    /**
     * 按 AI 返回的 method 字段解析链上帧(禁止默认回落到最后一帧)。
     * 按 {@link #language} / hint 形态经 {@link MethodHintResolvers} 分流到语言 SPI
     * (Java 的类.方法/JNI 拆分假设对 Go 帧不成立,Go 帧 className 为 null)。
     */
    public CallChainFrame resolveFrameByMethodHint(String methodHint) {
        if (methodHint == null || methodHint.trim().isEmpty()) {
            return null;
        }
        List<CallChainFrame> search = mergedFrameSearchScope();
        if (search == null || search.isEmpty()) {
            return null;
        }
        return MethodHintResolvers.resolveFrame(language, methodHint.trim(), search);
    }

    private List<CallChainFrame> mergedFrameSearchScope() {
        List<CallChainFrame> merged = new ArrayList<>();
        appendDistinctFrames(merged, chainFrames);
        appendDistinctFrames(merged, relatedFrames);
        appendDistinctFrames(merged, frames);
        return merged;
    }

    private static void appendDistinctFrames(List<CallChainFrame> target, List<CallChainFrame> source) {
        if (source == null) {
            return;
        }
        for (CallChainFrame candidate : source) {
            if (candidate != null && !containsSameSignature(target, candidate)) {
                target.add(candidate);
            }
        }
    }

    private static boolean containsSameSignature(List<CallChainFrame> frames, CallChainFrame candidate) {
        for (CallChainFrame existing : frames) {
            if (existing == candidate) {
                return true;
            }
            if (existing != null && candidate != null
                    && sameText(existing.getLogicalSignature(), candidate.getLogicalSignature())) {
                return true;
            }
        }
        return false;
    }

    private static boolean sameText(String left, String right) {
        return left != null && left.equals(right);
    }

    /** @deprecated 使用 {@link #resolveFrameByMethodHint} */
    @Deprecated
    public CallChainFrame findFrameByMethodHint(String methodHint) {
        return resolveFrameByMethodHint(methodHint);
    }

    /**
     * 补码成功后同步更新链帧与展示帧中的 methodBlock。
     */
    public void applyMethodBlockToFrame(CallChainFrame target, String methodBlock) {
        applyMethodEvidenceToFrame(target, com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle
                .unverifiedContent(null, target == null ? null : target.getFile(), methodBlock));
    }

    public void applyMethodEvidenceToFrame(CallChainFrame target,
            com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle evidence) {
        String methodBlock = evidence == null ? null : evidence.getContent();
        if (target == null || methodBlock == null || methodBlock.isEmpty()) {
            return;
        }
        evidence = com.alibaba.fastjson2.JSON.parseObject(com.alibaba.fastjson2.JSON.toJSONString(evidence),
                com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.class);
        evidence.setContent(null);
        target.setSourceEvidence(evidence);
        target.setMethodBlock(methodBlock);
        target.setFullCode(true);
        String sig = target.getLogicalSignature();
        updateMatchingFrame(chainFrames, sig, methodBlock, evidence);
        updateMatchingFrame(relatedFrames, sig, methodBlock, evidence);
        updateMatchingFrame(frames, sig, methodBlock, evidence);
        if (codeBlocks != null && frames != null) {
            // 由 CallChainCodeExtractor 在 orchestrator 侧重算 codeBlocks
        }
    }

    private static void updateMatchingFrame(List<CallChainFrame> list, String signature, String methodBlock,
            com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle evidence) {
        if (list == null || signature == null) {
            return;
        }
        for (int i = 0; i < list.size(); i++) {
            CallChainFrame f = list.get(i);
            if (signature.equals(f.getLogicalSignature())) {
                list.set(i, CallChainFrame.builder()
                        .logicalSignature(f.getLogicalSignature())
                        .normalizedSignature(f.getNormalizedSignature())
                        .className(f.getClassName())
                        .methodName(f.getMethodName())
                        .file(f.getFile())
                        .line(f.getLine())
                        .role(f.getRole())
                        .codeSource(CallChainFrame.CodeSource.PROJECT)
                        .fullCode(true)
                        .codeExtent(f.getCodeExtent())
                        .sourceEvidence(evidence)
                        .methodBlock(methodBlock)
                        .index(f.getIndex())
                        .build());
                return;
            }
        }
    }
}
