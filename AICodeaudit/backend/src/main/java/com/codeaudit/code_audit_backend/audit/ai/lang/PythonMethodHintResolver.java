package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Python 补码 hint：{@code python:file#func}、{@code python:file#Class.method}、
 * {@code python:file#file-scope}。exact 全串 → 文件+函数名 → 链上唯一函数名；歧义拒猜。
 */
public final class PythonMethodHintResolver implements MethodHintResolver {

    public static final PythonMethodHintResolver INSTANCE = new PythonMethodHintResolver();

    private PythonMethodHintResolver() {
    }

    public static boolean isPythonHint(String hint) {
        return hint != null && hint.trim().startsWith(AuditLanguageResolver.PYTHON_SIGNATURE_PREFIX);
    }

    @Override
    public boolean supports(String language, String hint) {
        return isPythonHint(hint) || AuditLanguageResolver.PYTHON.equals(language);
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

    /** `python:app/views.py#UserService.query` → `query`；裸函数名原样返回。 */
    static String methodPart(String sig) {
        if (sig == null) {
            return null;
        }
        int hash = sig.lastIndexOf('#');
        String rest = hash >= 0 && hash < sig.length() - 1
                ? sig.substring(hash + 1) : sig;
        int dot = rest.lastIndexOf('.');
        return dot >= 0 && dot < rest.length() - 1 ? rest.substring(dot + 1) : rest;
    }

    /** `python:app/views.py#func` → `app/views.py`；无 # 的退化格式视为函数名而非文件。 */
    static String filePart(String sig) {
        if (sig == null) {
            return null;
        }
        String body = sig;
        if (body.startsWith(AuditLanguageResolver.PYTHON_SIGNATURE_PREFIX)) {
            body = body.substring(AuditLanguageResolver.PYTHON_SIGNATURE_PREFIX.length());
        }
        int hash = body.indexOf('#');
        if (hash < 0) {
            return null;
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
