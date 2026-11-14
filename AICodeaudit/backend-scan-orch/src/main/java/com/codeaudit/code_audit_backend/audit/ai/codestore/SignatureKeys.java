package com.codeaudit.code_audit_backend.audit.ai.codestore;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 补码内容库签名键契约(docs/supplement-code-store-design.md §4.4)。
 *
 * <p>Java 侧不另造规则:导入键 = {@link com.codeaudit.code_audit_backend.audit.ai.CallChainSignatureUtils#indexKeysForMethod},
 * 查询键 = {@link com.codeaudit.code_audit_backend.audit.ai.CallChainSignatureUtils#allLookupKeys}。
 * 本类只补 Go 侧的键形态,并统一 sha256 哈希。
 *
 * <p>Go 键形态(与 GoMethodHintResolver 匹配矩阵对齐,最具体在前):
 * <ul>
 *   <li>canonical: {@code go:<module>/<dir>#<Recv>.<M>}(包级函数无接收者段)</li>
 *   <li>variant: 包尾段形式 {@code go:<dirTail>#<Recv>.<M>}、短形式 {@code <Recv>.<M>}、裸名 {@code <M>}</li>
 * </ul>
 */
public final class SignatureKeys {

    private SignatureKeys() {
    }

    /** sha256(键) 的十六进制小写,内容库 signature_hash 列统一取值。 */
    public static String sha256Hex(String key) {
        if (key == null) {
            return null;
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] out = digest.digest(key.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(out.length * 2);
            for (byte b : out) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** 导入侧:为一个 Go 声明生成 canonical + variant 键(首元素为 canonical)。 */
    public static List<String> goIndexKeys(String fullPackage, String receiver, String methodName) {
        Set<String> keys = new LinkedHashSet<>();
        if (methodName == null || methodName.trim().isEmpty()) {
            return new ArrayList<>(keys);
        }
        String pkg = fullPackage == null ? "" : fullPackage.trim();
        String recv = receiver == null ? "" : receiver.trim();
        String member = recv.isEmpty() ? methodName : recv + "." + methodName;
        if (!pkg.isEmpty()) {
            keys.add("go:" + pkg + "#" + member);
            String tail = pkgTail(pkg);
            if (tail != null && !tail.equals(pkg)) {
                keys.add("go:" + tail + "#" + member);
            }
        }
        if (!recv.isEmpty()) {
            keys.add(member);
        }
        keys.add(methodName);
        return new ArrayList<>(keys);
    }

    /** 查询侧:把模型给的 Go hint 归一为候选键(与 goIndexKeys 形态镜像,最具体在前)。 */
    public static List<String> goLookupKeys(String hint) {
        Set<String> keys = new LinkedHashSet<>();
        if (hint == null || hint.trim().isEmpty()) {
            return new ArrayList<>(keys);
        }
        // 剥 @L 行号后缀与 " func(...)" 签名段
        String h = hint.trim();
        h = h.replaceAll("@L\\d+$", "");
        int funcIdx = h.indexOf(" func(");
        if (funcIdx > 0) {
            h = h.substring(0, funcIdx);
        }
        h = h.trim();
        if (h.isEmpty()) {
            return new ArrayList<>(keys);
        }
        if (h.startsWith("go:")) {
            String body = h.substring(3);
            int hash = body.indexOf('#');
            if (hash > 0) {
                String pkg = body.substring(0, hash);
                String member = body.substring(hash + 1).trim();
                keys.add("go:" + pkg + "#" + member);
                String tail = pkgTail(pkg);
                if (tail != null && !tail.equals(pkg)) {
                    keys.add("go:" + tail + "#" + member);
                }
                addMemberForms(keys, member);
            }
        } else if (h.indexOf('#') > 0) {
            // 缺 go: 前缀的完整形态 pkg#Recv.M
            keys.add("go:" + h);
            String tail = pkgTail(h.substring(0, h.indexOf('#')));
            if (tail != null) {
                keys.add("go:" + tail + "#" + h.substring(h.indexOf('#') + 1).trim());
            }
            addMemberForms(keys, h.substring(h.indexOf('#') + 1).trim());
        } else {
            // pkg.Recv.M / Recv.M / pkg/path.Recv.M / 裸名
            keys.add(h);
            int slash = h.lastIndexOf('/');
            String afterSlash = slash >= 0 ? h.substring(slash + 1) : h;
            if (!afterSlash.equals(h)) {
                keys.add(afterSlash);
            }
            int dot = afterSlash.lastIndexOf('.');
            if (dot > 0) {
                keys.add(afterSlash.substring(dot + 1));
                int prevDot = afterSlash.lastIndexOf('.', dot - 1);
                if (prevDot >= 0) {
                    keys.add(afterSlash.substring(prevDot + 1));
                }
            }
        }
        return new ArrayList<>(keys);
    }

    private static void addMemberForms(Set<String> keys, String member) {
        if (member == null || member.isEmpty()) {
            return;
        }
        keys.add(member);
        int dot = member.lastIndexOf('.');
        if (dot > 0) {
            keys.add(member.substring(dot + 1));
        }
    }

    private static String pkgTail(String pkg) {
        if (pkg == null || pkg.trim().isEmpty()) {
            return null;
        }
        String trimmed = pkg.trim();
        int slash = trimmed.lastIndexOf('/');
        return slash >= 0 ? trimmed.substring(slash + 1) : trimmed;
    }

    /** 判定条目扩展名对应的内容库语言码。 */
    public static String languageOfEntry(String entryName) {
        String lower = entryName == null ? "" : entryName.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".java") || lower.endsWith(".class")) {
            return "java";
        }
        if (lower.endsWith(".go")) {
            return "go";
        }
        if (lower.endsWith(".cs")) {
            // 2026-11-14 sitecms 车次：C# 方法块入库（此前走 other 文件级，补码 0 命中）
            return "csharp";
        }
        if (lower.endsWith(".php")) {
            return "php";
        }
        if (lower.endsWith(".js") || lower.endsWith(".mjs") || lower.endsWith(".ts")) {
            return "javascript";
        }
        if (lower.endsWith(".py")) {
            return "python";
        }
        return "other";
    }

    /**
     * 导入侧：为一个 C# 方法声明生成 canonical + variant 键（首元素为 canonical）。
     * 2026-11-14 sitecms 车次补码失败根因修复（方法块层）：与 C# worker
     * logicalId（{@code csharp:<相对路径>#<Type>.<Method>}，见
     * CsharpCallGraphPersistenceService 的帧签名权威形态）及 Go 键族先例对齐。
     * <ul>
     *   <li>canonical: {@code csharp:<relativePath>#<Type>.<Method>}</li>
     *   <li>variant: {@code csharp:<Type>.<Method>}、{@code <Type>.<Method>}、裸名 {@code <Method>}</li>
     * </ul>
     */
    public static List<String> csharpIndexKeys(String relativePath, String typeName, String methodName) {
        Set<String> keys = new LinkedHashSet<>();
        if (typeName == null || typeName.trim().isEmpty()
                || methodName == null || methodName.trim().isEmpty()) {
            return new ArrayList<>(keys);
        }
        String type = typeName.trim();
        String method = methodName.trim();
        String member = type + "." + method;
        String rel = relativePath == null ? "" : relativePath.trim();
        if (!rel.isEmpty()) {
            keys.add("csharp:" + rel + "#" + member);
        }
        keys.add("csharp:" + member);
        keys.add(member);
        keys.add(method);
        return new ArrayList<>(keys);
    }

    /** 查询侧：把模型给的 C# hint 归一为候选键（与 csharpIndexKeys 形态镜像，最具体在前）。 */
    public static List<String> csharpLookupKeys(String hint) {
        Set<String> keys = new LinkedHashSet<>();
        if (hint == null || hint.trim().isEmpty()) {
            return new ArrayList<>(keys);
        }
        // 剥 @L 行号后缀与 "(...)" 参数段（模型常带签名参数或行号复制）
        String h = hint.trim();
        h = h.replaceAll("@L\\d+$", "");
        int paren = h.indexOf('(');
        if (paren > 0) {
            h = h.substring(0, paren).trim();
        }
        if (h.isEmpty()) {
            return new ArrayList<>(keys);
        }
        if (h.startsWith("csharp:")) {
            String body = h.substring("csharp:".length());
            int hash = body.indexOf('#');
            if (hash > 0) {
                keys.add("csharp:" + body);
                keys.add("csharp:" + body.substring(hash + 1).trim());
                addMemberForms(keys, body.substring(hash + 1).trim());
            } else {
                keys.add("csharp:" + body);
                addMemberForms(keys, body);
            }
        } else if (h.indexOf('#') > 0) {
            // 缺 csharp: 前缀的完整形态 path#Type.Method
            String member = h.substring(h.indexOf('#') + 1).trim();
            keys.add("csharp:" + h);
            keys.add("csharp:" + member);
            addMemberForms(keys, member);
        } else {
            // Type.Method / Ns.Type.Method / 裸 Method
            keys.add(h);
            int dot = h.lastIndexOf('.');
            if (dot > 0) {
                keys.add(h.substring(dot + 1));
                int prevDot = h.lastIndexOf('.', dot - 1);
                if (prevDot >= 0) {
                    keys.add(h.substring(prevDot + 1));
                }
            }
        }
        return new ArrayList<>(keys);
    }
}
