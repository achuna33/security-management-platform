package com.codeaudit.code_audit_backend.audit.ai;

import java.util.List;

/**
 * 调用链 JNI 签名规范化与多别名查找（含构造函数 {@code Class.(...)V} 形式）。
 */
public final class CallChainSignatureNormalizer {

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
