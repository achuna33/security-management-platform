package com.codeaudit.code_audit_backend.audit.ai.codestore;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * C# 方法成员轻量扫描器（2026-11-14 sitecms 车次补码失败根因修复，方法块层）。
 *
 * <p>为 {@code ArtifactContentImporter} 的 C# 方法块入库提供切片：类成员级方法/构造器
 * 声明 → (类名, 方法名, 起止行)。与 C# worker 的 logicalId 权威形态对齐——类名取
 * 直接包含该方法的类型（嵌套类用内层名，同 worker FrameLogicalId 语义）。
 *
 * <p>实现为行驱动状态机（非完整语法分析，健壮性优先于精确性）：
 * <ul>
 *   <li>词法感知：行/块注释、普通/逐字(@")/插值($")/字符字符串，字符串内花括号不计数</li>
 *   <li>括号深度栈 + 容器栈（namespace/type/method/other），仅「类型成员层」识别方法</li>
 *   <li>按结构字符分段累积挂起声明：跨行签名在 <code>{</code> 前归一判定；
 *       先遇 <code>;</code>（字段/表达式体/抽象成员）丢弃</li>
 *   <li>排除控制流语句（if/for/... 均带括号）、<code>=</code> 赋值/初始化</li>
 *   <li>表达式体方法（<code>=&gt; ... ;</code>）不入块（SSCMS 控制器全为块体，v1 取舍）</li>
 * </ul>
 * 启发式的已知局限：元组返回类型 {@code (int,string) Foo()}（方法名前含括号）会漏切——
 * 罕见形态，漏报方向可接受（整类回退兜底）。
 */
final class CsharpMethodScanner {

    private CsharpMethodScanner() {
    }

    /** 一个方法成员切片（行号 1-based，闭区间）。 */
    static final class MethodView {
        final String className;
        final String methodName;
        final int startLine;
        final int endLine;

        MethodView(String className, String methodName, int startLine, int endLine) {
            this.className = className;
            this.methodName = methodName;
            this.startLine = startLine;
            this.endLine = endLine;
        }
    }

    /** 括号容器栈帧。method 帧的 name 编码为 {@code className\u0000methodName}。 */
    private static final class Block {
        final String kind; // namespace | type | method | other
        final String name;
        final int startLine;

        Block(String kind, String name, int startLine) {
            this.kind = kind;
            this.name = name;
            this.startLine = startLine;
        }
    }

    static List<MethodView> scan(String content) {
        List<MethodView> out = new ArrayList<>();
        if (content == null || content.isEmpty()) {
            return out;
        }
        String[] lines = content.replace("\r\n", "\n").replace('\r', '\n').split("\n", -1);

        List<Block> stack = new ArrayList<>();
        StringBuilder pending = new StringBuilder();
        int pendingStartLine = -1;
        boolean inAttribute = false; // 挂起的特性段（[HttpGet, Route(..)]）不进声明文本
        StringBuilder attributeBuffer = new StringBuilder();
        boolean inBlockComment = false;
        boolean inVerbatimString = false;

        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            int lineNo = i + 1;
            StringBuilder code = new StringBuilder();
            boolean inString = false;
            boolean inChar = false;
            for (int j = 0; j < line.length(); j++) {
                char c = line.charAt(j);
                char next = j + 1 < line.length() ? line.charAt(j + 1) : '\0';
                if (inBlockComment) {
                    if (c == '*' && next == '/') {
                        inBlockComment = false;
                        j++;
                    }
                    continue;
                }
                if (inVerbatimString) {
                    if (c == '"') {
                        if (next == '"') {
                            j++;
                        } else {
                            inVerbatimString = false;
                        }
                    }
                    continue;
                }
                if (inString) {
                    if (c == '\\') {
                        j++;
                    } else if (c == '"') {
                        inString = false;
                    }
                    continue;
                }
                if (inChar) {
                    if (c == '\\') {
                        j++;
                    } else if (c == '\'') {
                        inChar = false;
                    }
                    continue;
                }
                if (c == '/' && next == '/') {
                    break;
                }
                if (c == '/' && next == '*') {
                    inBlockComment = true;
                    j++;
                    continue;
                }
                if (c == '@' && next == '"') {
                    inVerbatimString = true;
                    j++;
                    code.append(' ');
                    continue;
                }
                if (c == '$' && next == '"') {
                    inString = true;
                    j++;
                    code.append(' ');
                    continue;
                }
                if (c == '"') {
                    inString = true;
                    code.append(' ');
                    continue;
                }
                if (c == '\'') {
                    inChar = true;
                    code.append(' ');
                    continue;
                }
                code.append(c);
            }

            // 按结构字符分段：段文本累积进 pending，结构字符处触发开块/闭块/丢弃
            String codeText = code.toString();
            int segStart = 0;
            for (int j = 0; j <= codeText.length(); j++) {
                boolean atEnd = j == codeText.length();
                char c = atEnd ? '\0' : codeText.charAt(j);
                if (!atEnd && c != '{' && c != '}' && c != ';') {
                    continue;
                }
                String segment = codeText.substring(segStart, j).trim();
                segStart = j + 1;
                if (!segment.isEmpty()) {
                    // 特性段缓冲：以 '[' 开始（或特性跨行续段）单独吞掉，防其括号/等号污染方法头
                    if (inAttribute || segment.startsWith("[")) {
                        inAttribute = true;
                        attributeBuffer.append(segment).append(' ');
                        if (segment.endsWith("]")) {
                            inAttribute = false;
                            attributeBuffer.setLength(0);
                        }
                        segment = "";
                    }
                    if (!segment.isEmpty()) {
                        if (pending.length() == 0) {
                            pendingStartLine = lineNo;
                        }
                        pending.append(segment).append(' ');
                    }
                }
                if (atEnd) {
                    break;
                }
                if (c == '{') {
                    int startLine = pendingStartLine > 0 ? pendingStartLine : lineNo;
                    stack.add(classify(pending.toString().trim(), startLine,
                            innermostType(stack), innermostBlockKind(stack)));
                    pending.setLength(0);
                    pendingStartLine = -1;
                } else if (c == '}') {
                    if (!stack.isEmpty()) {
                        Block popped = stack.remove(stack.size() - 1);
                        if ("method".equals(popped.kind) && popped.name != null) {
                            int sep = popped.name.indexOf('\u0000');
                            String className = sep >= 0 ? popped.name.substring(0, sep) : "";
                            String methodName = sep >= 0 ? popped.name.substring(sep + 1) : popped.name;
                            if (!className.isEmpty() && !methodName.isEmpty()) {
                                out.add(new MethodView(className, methodName, popped.startLine, lineNo));
                            }
                        }
                    }
                    pending.setLength(0);
                    pendingStartLine = -1;
                } else { // ';'
                    pending.setLength(0);
                    pendingStartLine = -1;
                }
            }
        }
        return out;
    }

    /** 判定挂起声明文本开启的块类型（method 仅在「类型直接成员层」识别——局部函数排除）。 */
    private static Block classify(String decl, int startLine, String currentType, String innermostKind) {
        if (decl.isEmpty()) {
            return new Block("other", null, startLine);
        }
        String lower = decl.toLowerCase(Locale.ROOT);
        if (lower.startsWith("namespace ")) {
            return new Block("namespace", null, startLine);
        }
        String typeName = typeNameOf(decl);
        if (typeName != null) {
            return new Block("type", typeName, startLine);
        }
        int paren = decl.indexOf('(');
        if (paren <= 0 || !decl.contains(")")) {
            return new Block("other", null, startLine);
        }
        String head = decl.substring(0, paren).trim();
        if (head.contains("=")) {
            return new Block("other", null, startLine);
        }
        String firstWord = firstIdentifier(lower);
        if (firstWord != null && CONTROL_FLOW_WORDS.contains(firstWord)) {
            return new Block("other", null, startLine);
        }
        String methodName = methodNameOf(head);
        if (methodName == null || methodName.isEmpty()) {
            return new Block("other", null, startLine);
        }
        if (currentType == null || currentType.isEmpty()) {
            return new Block("other", null, startLine);
        }
        if (!"type".equals(innermostKind)) {
            // 方法体内声明（局部函数/局部类/语句）：不是类型直接成员，不切方法块
            return new Block("other", null, startLine);
        }
        return new Block("method", currentType + '\u0000' + methodName, startLine);
    }

    /** 类/接口/结构/记录/枚举声明 → 类型名；否则 null。 */
    private static String typeNameOf(String decl) {
        java.util.regex.Matcher m = TYPE_DECL.matcher(decl);
        if (m.find()) {
            String name = m.group(2);
            return name == null || name.isEmpty() ? null : name;
        }
        return null;
    }

    private static final java.util.regex.Pattern TYPE_DECL = java.util.regex.Pattern.compile(
            "\\b(class|interface|struct|record|enum)\\s+([A-Za-z_][A-Za-z0-9_]*)");

    private static final java.util.Set<String> CONTROL_FLOW_WORDS = new java.util.HashSet<>(
            java.util.Arrays.asList("if", "for", "foreach", "while", "switch", "catch", "using",
                    "lock", "else", "do", "try", "fixed", "checked", "unchecked", "return", "throw",
                    "yield", "case", "default", "new", "get", "set", "add", "remove", "init", "when",
                    "nameof", "typeof", "sizeof", "base", "this"));

    /**
     * 声明头（首个 '(' 前）提取方法名：剥方法名泛型尾（{@code Foo<T>} → Foo），取末个
     * 非语法词标识符（"public async Task Foo" → Foo；构造器 "public C" → C）。
     */
    private static String methodNameOf(String head) {
        String h = head;
        if (h.endsWith(">")) {
            int lt = h.lastIndexOf('<');
            if (lt >= 0) {
                h = h.substring(0, lt);
            }
        }
        String[] tokens = h.split("[^A-Za-z0-9_@]+");
        for (int i = tokens.length - 1; i >= 0; i--) {
            String t = tokens[i];
            if (t == null || t.isEmpty() || t.startsWith("@")) {
                continue;
            }
            if (MODIFIER_WORDS.contains(t)) {
                continue;
            }
            return t;
        }
        return null;
    }

    private static final java.util.Set<String> MODIFIER_WORDS = new java.util.HashSet<>(
            java.util.Arrays.asList("public", "private", "protected", "internal", "static", "async",
                    "override", "virtual", "sealed", "abstract", "extern", "new", "partial", "readonly",
                    "unsafe", "volatile", "ref", "in", "out", "operator", "explicit", "implicit",
                    "event", "const"));

    private static String firstIdentifier(String lowerText) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("[a-z_][a-z0-9_]*").matcher(lowerText);
        return m.find() ? m.group() : null;
    }

    private static String innermostType(List<Block> stack) {
        for (int i = stack.size() - 1; i >= 0; i--) {
            if ("type".equals(stack.get(i).kind)) {
                return stack.get(i).name;
            }
        }
        return null;
    }

    /** 栈顶块类型（方法体/其他块内非「类型直接成员层」）。 */
    private static String innermostBlockKind(List<Block> stack) {
        return stack.isEmpty() ? "none" : stack.get(stack.size() - 1).kind;
    }
}
