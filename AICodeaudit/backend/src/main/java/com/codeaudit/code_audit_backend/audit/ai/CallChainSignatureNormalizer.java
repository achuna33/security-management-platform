package com.codeaudit.code_audit_backend.audit.ai;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 调用链 JNI 签名规范化与多别名查找（含构造函数 {@code Class.(...)V} 形式）。
 */
public final class CallChainSignatureNormalizer {

    /** 常见 java.lang 类型简单名，用于修复被误拼进业务包的伪 JNI 数组描述符。 */
    private static final Set<String> JAVA_LANG_SIMPLE_TYPES = new HashSet<>(Arrays.asList(
            "String", "Integer", "Long", "Boolean", "Byte", "Short", "Character",
            "Double", "Float", "Object", "Number", "CharSequence", "Class", "Iterable"));

    private CallChainSignatureNormalizer() {
    }

    /**
     * 将链上签名规范为 ZIP 索引常用形式（构造函数空方法名 -> {@code <init>}）。
     */
    public static String normalize(String logicalSignature) {
        if (logicalSignature == null || logicalSignature.isEmpty()) {
            return logicalSignature;
        }
        int paren = logicalSignature.indexOf('(');
        if (paren < 0) {
            return logicalSignature;
        }
        int lastDot = logicalSignature.lastIndexOf('.', paren);
        if (lastDot < 0) {
            return logicalSignature;
        }
        String methodPart = logicalSignature.substring(lastDot + 1, paren);
        if (!methodPart.isEmpty()) {
            return logicalSignature;
        }
        return logicalSignature.substring(0, lastDot) + ".<init>" + logicalSignature.substring(paren);
    }

    /**
     * 修复 SAST 调用图签名中的伪 JNI 数组类型（如 {@code Lcom/xq/tmall/service/impl/Byte[];}）：
     * 数组维度 {@code []} 被嵌进了 {@code L...;} 描述符内部，导致帧签名无法与源码索引的
     * 规范 JNI（{@code [Ljava/lang/Byte;}）对齐。已知 java.lang 类型按 {@code java/lang} 归位，
     * 其余按原写入包名视为元素类包名。仅处理参数段，其余部分原样保留。
     */
    public static String sanitizeJniArrayTypes(String logicalSignature) {
        if (logicalSignature == null || logicalSignature.indexOf('[') < 0) {
            return logicalSignature;
        }
        int open = logicalSignature.indexOf('(');
        if (open < 0) {
            return logicalSignature;
        }
        int close = logicalSignature.indexOf(')', open);
        if (close < 0) {
            return logicalSignature;
        }
        String params = logicalSignature.substring(open + 1, close);
        if (!params.contains("[]")) {
            return logicalSignature;
        }
        StringBuilder fixed = new StringBuilder();
        boolean changed = false;
        int i = 0;
        while (i < params.length()) {
            char c = params.charAt(i);
            if (c != 'L') {
                fixed.append(c);
                i++;
                continue;
            }
            int semi = params.indexOf(';', i);
            if (semi < 0) {
                fixed.append(params, i, params.length());
                break;
            }
            String inner = params.substring(i + 1, semi);
            String dims = "";
            while (inner.endsWith("[]")) {
                dims += "[";
                inner = inner.substring(0, inner.length() - 2);
            }
            if (dims.isEmpty()) {
                fixed.append(params, i, semi + 1);
            } else {
                int slash = inner.lastIndexOf('/');
                String simple = slash >= 0 ? inner.substring(slash + 1) : inner;
                String pkg = slash >= 0 ? inner.substring(0, slash) : null;
                // 混淆器把数组维度拼进了外层类的包路径：常见 java.lang 简单名优先归位 java/lang，
                // 其余按原写入包名视为元素类包名；两者都不可靠时保持原样
                String resolvedPkg = JAVA_LANG_SIMPLE_TYPES.contains(simple) ? "java/lang" : pkg;
                if (resolvedPkg != null) {
                    fixed.append(dims).append('L').append(resolvedPkg).append('/').append(simple).append(';');
                    changed = true;
                } else {
                    fixed.append(params, i, semi + 1);
                }
            }
            i = semi + 1;
        }
        if (!changed) {
            return logicalSignature;
        }
        return logicalSignature.substring(0, open + 1) + fixed + logicalSignature.substring(close);
    }

    /**
     * 按优先级返回用于 methodBlocksByJni 查找的 key 列表（去重保序）。
     */
    public static List<String> lookupKeys(String logicalSignature) {
        return CallChainSignatureUtils.allLookupKeys(logicalSignature);
    }

    public static String effectiveMethodName(String logicalSignature) {
        if (logicalSignature == null) {
            return "";
        }
        String normalized = normalize(logicalSignature);
        String fromNorm = ProjectArchiveSession.extractMethodFromSignature(normalized);
        if (fromNorm != null && !fromNorm.isEmpty()) {
            return fromNorm;
        }
        return ProjectArchiveSession.extractMethodFromSignature(logicalSignature);
    }
}
