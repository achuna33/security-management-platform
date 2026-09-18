package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * C# 补码 hint：{@code csharp:file#Type.method}、{@code csharp-il:Asm::Type::Method}、
 * {@code asp:file#lineN}。exact 全串 → 文件+方法名 → 链上唯一方法名；歧义拒猜。
 */
public final class CsharpMethodHintResolver implements MethodHintResolver {

    public static final CsharpMethodHintResolver INSTANCE = new CsharpMethodHintResolver();

    private CsharpMethodHintResolver() {
    }

    public static boolean isCsharpHint(String hint) {
        if (hint == null) {
            return false;
        }
        String trimmed = hint.trim();
        return trimmed.startsWith(AuditLanguageResolver.CSHARP_SIGNATURE_PREFIX)
                || trimmed.startsWith("csharp-il:")
                || trimmed.startsWith("asp:");
    }

    @Override
    public boolean supports(String language, String hint) {
        return isCsharpHint(hint) || AuditLanguageResolver.CSHARP.equals(language);
    }

    @Override
    public CallChainFrame resolveFrame(String methodHint, List<CallChainFrame> scope) {
        if (methodHint == null || methodHint.trim().isEmpty() || scope == null || scope.isEmpty()) {
            return null;
        }
        String hint = methodHint.trim();
        List<CallChainFrame> exact = new ArrayList<CallChainFrame>();
        List<CallChainFrame> fileMethod = new ArrayList<CallChainFrame>();
        List<CallChainFrame> nameOnly = new ArrayList<CallChainFrame>();
        String hintMethod = methodPart(hint);
        String hintFile = filePart(hint);
        for (CallChainFrame frame : scope) {
            if (frame == null) {
                continue;
            }
            String sig = frame.getLogicalSignature();
            if (sig != null && sig.equals(hint)) {
                exact.add(frame);
                continue;
            }
            String frameMethod = methodPart(sig != null ? sig : frame.getMethodName());
            if (hintMethod == null || frameMethod == null || !hintMethod.equals(frameMethod)) {
                continue;
            }
            String frameFile = filePart(sig);
            if (hintFile != null && frameFile != null && fileCompatible(hintFile, frameFile)) {
                fileMethod.add(frame);
            } else if (hintFile == null) {
                nameOnly.add(frame);
            }
        }
        if (!exact.isEmpty()) {
            return exact.get(exact.size() - 1);
        }
        if (fileMethod.size() == 1) {
            return fileMethod.get(0);
        }
        if (nameOnly.size() == 1) {
            return nameOnly.get(0);
        }
        return null;
    }

    @Override
    public List<String> fallbackCandidates(String hint, Iterable<String> chainClassFqns) {
        if (hint == null || hint.trim().isEmpty()) {
            return Collections.emptyList();
        }
        return Collections.singletonList(hint.trim());
    }

    static String methodPart(String sig) {
        if (sig == null) {
            return null;
        }
        int hash = sig.lastIndexOf('#');
        if (hash >= 0 && hash < sig.length() - 1) {
            String rest = sig.substring(hash + 1);
            int line = rest.indexOf('#');
            if (line >= 0) {
                rest = rest.substring(0, line);
            }
            int dot = rest.lastIndexOf('.');
            if (dot >= 0 && dot < rest.length() - 1) {
                return rest.substring(dot + 1);
            }
            int colon = rest.lastIndexOf("::");
            if (colon >= 0 && colon < rest.length() - 2) {
                return rest.substring(colon + 2);
            }
            return rest;
        }
        int dot = sig.lastIndexOf('.');
        return dot >= 0 && dot < sig.length() - 1 ? sig.substring(dot + 1) : sig;
    }

    static String filePart(String sig) {
        if (sig == null) {
            return null;
        }
        String body = sig;
        if (body.startsWith("csharp:") || body.startsWith("csharp-il:") || body.startsWith("asp:")) {
            int colon = body.indexOf(':');
            body = body.substring(colon + 1);
        }
        int hash = body.indexOf('#');
        if (hash < 0) {
            return body.contains(".") ? body : null;
        }
        return body.substring(0, hash);
    }

    static boolean fileCompatible(String hintFile, String frameFile) {
        if (hintFile.equals(frameFile)) {
            return true;
        }
        return frameFile.endsWith("/" + hintFile) || hintFile.endsWith("/" + frameFile);
    }
}
