package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 补码 hint 解析 SPI 调度入口（双链路共享）。
 *
 * <p>{@link com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditOrchestrator} 外循环与
 * {@link com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService} 内循环
 * 必须经此入口分流，禁止各写一套 if/else（设计文档 §15.1）。
 *
 * <p>注册序：Go → PHP → JavaScript → C# → Python → Java 兜底（hint 前缀或语言码优先匹配）。
 */
public final class MethodHintResolvers {

    private static final List<MethodHintResolver> RESOLVERS = Collections.unmodifiableList(Arrays.asList(
            new GoMethodHintResolverAdapter(),
            PhpMethodHintResolver.INSTANCE,
            JsMethodHintResolver.INSTANCE,
            CsharpMethodHintResolver.INSTANCE,
            PythonMethodHintResolver.INSTANCE,
            JavaMethodHintResolver.INSTANCE
    ));

    private MethodHintResolvers() {
    }

    public static CallChainFrame resolveFrame(String language, String methodHint,
                                              List<CallChainFrame> scope) {
        if (methodHint == null || methodHint.trim().isEmpty()) {
            return null;
        }
        String hint = methodHint.trim();
        MethodHintResolver resolver = select(language, hint);
        return resolver.resolveFrame(hint, scope);
    }

    /**
     * 归档回退候选；从 ctx 收集链上顶层类 FQN 后按语言分流。
     * Go / Java 变体生成与改造前双链路同序。
     */
    public static List<String> fallbackCandidates(String hint, CallChainAuditContext ctx) {
        if (hint == null || hint.trim().isEmpty()) {
            return Collections.emptyList();
        }
        String language = ctx != null ? ctx.getLanguage() : null;
        MethodHintResolver resolver = select(language, hint.trim());
        return resolver.fallbackCandidates(hint.trim(), collectChainClassFqns(ctx));
    }

    static MethodHintResolver select(String language, String hint) {
        for (MethodHintResolver resolver : RESOLVERS) {
            if (resolver.supports(language, hint)) {
                return resolver;
            }
        }
        return JavaMethodHintResolver.INSTANCE;
    }

    private static Set<String> collectChainClassFqns(CallChainAuditContext ctx) {
        Set<String> chainClassFqns = new LinkedHashSet<>();
        if (ctx == null) {
            return chainClassFqns;
        }
        List<CallChainFrame> allFrames = new ArrayList<>();
        if (ctx.getChainFrames() != null) {
            allFrames.addAll(ctx.getChainFrames());
        }
        if (ctx.getRelatedFrames() != null) {
            allFrames.addAll(ctx.getRelatedFrames());
        }
        for (CallChainFrame frame : allFrames) {
            if (frame == null) {
                continue;
            }
            String sig = frame.getLogicalSignature();
            if (sig != null && !sig.isEmpty()) {
                String fqn = JavaMethodHintResolver.classFqnFromSignature(sig);
                if (fqn != null && !fqn.isEmpty()) {
                    int dollar = fqn.indexOf('$');
                    chainClassFqns.add(dollar > 0 ? fqn.substring(0, dollar) : fqn);
                }
            }
        }
        return chainClassFqns;
    }

    /**
     * 将既有静态 {@link GoMethodHintResolver} 适配为 SPI；行为不变。
     */
    private static final class GoMethodHintResolverAdapter implements MethodHintResolver {
        @Override
        public boolean supports(String language, String hint) {
            return GoMethodHintResolver.isGoHint(hint)
                    || AuditLanguageResolver.GO.equals(language);
        }

        @Override
        public CallChainFrame resolveFrame(String methodHint, List<CallChainFrame> scope) {
            return GoMethodHintResolver.resolveFrame(methodHint, scope);
        }

        @Override
        public List<String> fallbackCandidates(String hint, Iterable<String> chainClassFqns) {
            return GoMethodHintResolver.fallbackCandidates(hint);
        }
    }
}
