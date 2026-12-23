package com.codeaudit.code_audit_backend.audit.ai;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 脚本语言（PHP / Python）方法体的语法边界提取。
 *
 * <p>帧取码此前是「按名字找首个声明行再截 ±40 行」：长方法被截掉后半段、sink 行居中时看不到
 * 方法签名与形参、同文件同名方法恒取第一个类的。这里按语言自身的块边界裁剪——PHP 做花括号配对
 * （跳过字符串 / 注释 / heredoc / 属性，否则 SQL 字符串里的花括号会被当成块边界），Python 按
 * 缩进结束并按类链消歧。
 *
 * <p>纯文本实现，不是语法树：目标是把「整段方法」取对取全，取代行窗口；取不到边界时返回 null，
 * 由调用方退回原有口径。完整性仍由调用方按既有证据口径标注，这里不做「完整」承诺。
 * backend-scan-orch 仅 JDK 8。
 */
public final class ScriptMethodExtractor {

    /** 单个方法块的行数上限：生成代码 / 超长方法只取前这么多行并标记不完整。 */
    public static final int MAX_BLOCK_LINES = 2000;

    private ScriptMethodExtractor() {
    }

    /** 提取结果。{@code signatureOnly} 为 true 表示只命中接口 / 抽象声明（无方法体）。 */
    public static final class Block {
        private final String text;
        private final int startLine;
        private final int endLine;
        private final boolean complete;
        private final boolean signatureOnly;

        Block(String text, int startLine, int endLine, boolean complete, boolean signatureOnly) {
            this.text = text;
            this.startLine = startLine;
            this.endLine = endLine;
            this.complete = complete;
            this.signatureOnly = signatureOnly;
        }

        public String getText() {
            return text;
        }

        public int getStartLine() {
            return startLine;
        }

        public int getEndLine() {
            return endLine;
        }

        public boolean isComplete() {
            return complete;
        }

        public boolean isSignatureOnly() {
            return signatureOnly;
        }
    }

    // ── PHP ──────────────────────────────────────────────────────────────────

    /** 具名 function 声明（含修饰符；闭包没有名字，天然不匹配）。 */
    private static final Pattern PHP_DECLARATION = Pattern.compile(
            "^[\\t ]*(?:(?:public|protected|private|static|abstract|final)[\\t ]+)*function[\\t ]+&?[\\t ]*"
                    + "([A-Za-z_\\x80-\\uffff][A-Za-z0-9_\\x80-\\uffff]*)[\\t ]*\\(",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern PHP_HEREDOC_LABEL = Pattern.compile(
            "<<<[ \\t]*([\"']?)([A-Za-z_\\x80-\\uffff][A-Za-z0-9_\\x80-\\uffff]*)\\1");

    /** 类 / 接口 / trait / enum 声明（PHP 类型名不区分大小写；定义索引与整类取码共用）。 */
    static final Pattern PHP_TYPE = Pattern.compile(
            "^[\\t ]*(?:(?:abstract|final)[\\t ]+)?(?:class|interface|trait|enum)[\\t ]+"
                    + "([A-Za-z_\\x80-\\uffff][A-Za-z0-9_\\x80-\\uffff]*)",
            Pattern.CASE_INSENSITIVE);

    private static final int PHP_BODY = 0;
    private static final int PHP_SIGNATURE_ONLY = 1;
    private static final int PHP_UNTERMINATED = 2;

    /**
     * 提取 PHP 方法 / 函数的完整声明块。
     *
     * @param method    方法名或函数名（PHP 大小写不敏感）
     * @param lineHint  行号提示（节点行号或 sink 行）。多个同名声明时取块范围包含该行的那一个；
     *                  没有任何同名声明的块包含该行（sink 在顶层代码、闭包里，或名字对不上）返回 null，
     *                  不退回「第一个同名声明」——由调用方按窗口取码
     * @return 找不到具名声明返回 null
     */
    public static Block extractPhp(String content, String method, Integer lineHint) {
        return extractPhpDeclaration(content, PHP_DECLARATION, method, true, lineHint);
    }

    /**
     * 提取 PHP 类 / 接口 / trait / enum 的完整声明块（含上方属性与文档注释）。同名类按行号提示消歧，
     * 没有行号时取第一个；取码语义（找不到返回 null、行号不在任何同名声明内返回 null）同 {@link #extractPhp}。
     */
    public static Block extractPhpType(String content, String simpleName, Integer lineHint) {
        return extractPhpDeclaration(content, PHP_TYPE, simpleName, true, lineHint);
    }

    private static Block extractPhpDeclaration(String content, Pattern pattern, String wanted,
                                              boolean ignoreCase, Integer lineHint) {
        if (content == null || content.isEmpty() || wanted == null || wanted.trim().isEmpty()) {
            return null;
        }
        String[] lines = content.split("\n", -1);
        int[] lineOffsets = lineStartOffsets(content, lines.length);
        String target = wanted.trim();
        boolean[] inPhp = phpCodeLines(lines);
        List<int[]> declarations = new ArrayList<>(); // {声明行下标, 声明头结束偏移}
        for (int i = 0; i < lines.length; i++) {
            // PHP 文件里内联的 HTML / JS 也有 function / class 关键字，只认 <?php … ?> 之内的声明
            if (!inPhp[i]) {
                continue;
            }
            Matcher matcher = pattern.matcher(lines[i]);
            if (!matcher.find()) {
                continue;
            }
            boolean same = ignoreCase ? matcher.group(1).equalsIgnoreCase(target)
                    : matcher.group(1).equals(target);
            if (same) {
                declarations.add(new int[] {i, lineOffsets[i] + matcher.end()});
            }
        }
        if (declarations.isEmpty()) {
            return null;
        }
        int[] chosen = declarations.get(0);
        int[] chosenRange = null;
        if (lineHint != null && lineHint > 0 && lineHint <= lines.length) {
            for (int[] declaration : declarations) {
                int[] range = phpBlockRange(content, lines, lineOffsets, declaration[0], declaration[1]);
                // 行号落在块内（sink 行在方法体里）：取范围最小的那个，嵌套同名时取内层
                if (range[0] <= lineHint - 1 && lineHint - 1 <= range[1]
                        && (chosenRange == null
                            || (range[1] - range[0]) < (chosenRange[1] - chosenRange[0]))) {
                    chosen = declaration;
                    chosenRange = range;
                }
            }
            if (chosenRange == null) {
                return null;
            }
        } else {
            chosenRange = phpBlockRange(content, lines, lineOffsets, chosen[0], chosen[1]);
        }
        int startLine = chosenRange[0];
        int endLine = Math.min(chosenRange[1], startLine + MAX_BLOCK_LINES - 1);
        boolean truncated = endLine < chosenRange[1];
        boolean signatureOnly = chosenRange[2] == PHP_SIGNATURE_ONLY;
        boolean complete = signatureOnly || (chosenRange[2] == PHP_BODY && !truncated);
        return new Block(joinLines(lines, startLine, endLine), startLine + 1, endLine + 1, complete,
                signatureOnly);
    }

    /** {块起始行下标（含上方属性）, 块结束行下标, 状态}。 */
    private static int[] phpBlockRange(String source, String[] lines, int[] lineOffsets,
                                       int declLine, int scanStart) {
        int depth = 0;
        int i = scanStart;
        int state = PHP_UNTERMINATED;
        int endOffset = source.length() - 1;
        while (i < source.length()) {
            int skipped = skipNonCode(source, i);
            if (skipped >= 0) {
                i = skipped;
                continue;
            }
            char c = source.charAt(i);
            if (depth == 0 && c == ';') {
                // 接口 / 抽象方法：只有签名没有体
                return new int[] {attributeStart(lines, declLine), lineOfOffset(lineOffsets, i),
                        PHP_SIGNATURE_ONLY};
            }
            if (c == '{') {
                depth++;
            } else if (c == '}' && --depth == 0) {
                endOffset = i;
                state = PHP_BODY;
                break;
            }
            i++;
        }
        return new int[] {attributeStart(lines, declLine), lineOfOffset(lineOffsets, endOffset), state};
    }

    /**
     * PHP 源码每一行行首处的花括号深度，与块边界提取同一套词法（字符串 / 注释 / heredoc / 属性里的括号不算，
     * {@code <?php … ?>} 之外的 HTML 不计）。定义索引用它判断函数是否声明在某个类的体内。
     */
    static int[] phpBraceDepthAtLineStarts(String source) {
        String[] lines = source.split("\n", -1);
        int[] depths = new int[lines.length];
        int[] lineOffsets = lineStartOffsets(source, lines.length);
        int depth = 0;
        int line = 0;
        boolean php = false;
        for (int i = 0; i < source.length(); i++) {
            while (line < lines.length && lineOffsets[line] == i) {
                depths[line++] = depth;
            }
            if (!php) {
                if (source.startsWith("<?php", i) || source.startsWith("<?=", i)) {
                    php = true;
                }
                continue;
            }
            if (source.startsWith("?>", i)) {
                php = false;
                i++;
                continue;
            }
            int skipped = skipNonCode(source, i);
            if (skipped >= 0) {
                i = skipped - 1;
                continue;
            }
            char c = source.charAt(i);
            if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
            }
        }
        while (line < lines.length) {
            depths[line++] = depth;
        }
        return depths;
    }

    /**
     * {@code i} 处若是字符串 / 注释 / heredoc / 属性的起点，返回跳过之后的下标；否则返回 -1。
     */
    private static int skipNonCode(String source, int i) {
        char c = source.charAt(i);
        char next = i + 1 < source.length() ? source.charAt(i + 1) : '\0';
        if (c == '\'' || c == '"') {
            return skipQuoted(source, i, c);
        }
        if (c == '#' && next == '[') {
            return skipAttribute(source, i);
        }
        if (c == '#' || (c == '/' && next == '/')) {
            return skipToLineEnd(source, i);
        }
        if (c == '/' && next == '*') {
            return skipBlockComment(source, i);
        }
        if (c == '<' && next == '<' && i + 2 < source.length() && source.charAt(i + 2) == '<') {
            int heredocEnd = skipHeredoc(source, i);
            if (heredocEnd > i) {
                return heredocEnd;
            }
        }
        return -1;
    }

    /** 每一行是否处在 PHP 代码内（行首已在 &lt;?php 之内，或本行就是开标签行）。声明扫描（取码 / 定义索引 / 内容库导入）共用。 */
    static boolean[] phpCodeLines(String[] lines) {
        boolean[] inPhp = new boolean[lines.length];
        boolean php = false;
        for (int i = 0; i < lines.length; i++) {
            boolean startInPhp = php;
            String line = lines[i];
            for (int j = 0; j < line.length(); j++) {
                if (!php && (line.startsWith("<?php", j) || line.startsWith("<?=", j))) {
                    php = true;
                    j += 4;
                } else if (php && line.startsWith("?>", j)) {
                    php = false;
                    j += 1;
                }
            }
            inPhp[i] = startInPhp || php;
        }
        return inPhp;
    }

    /**
     * 方法上方的属性行（#[Route(...)] 等）与紧邻的文档注释块并入块起始；多行属性的续行一并带入。
     * 文档注释是方法语义的一部分（路由 / 参数 / 鉴权说明），并入后行号提示落在注释行也算块内。
     */
    private static int attributeStart(String[] lines, int declLine) {
        int start = declLine;
        int k = declLine - 1;
        while (k >= 0) {
            String trimmed = lines[k].trim();
            if (trimmed.startsWith("#[")) {
                start = k;
                k--;
            } else if (k > 0 && lines[k - 1].trim().startsWith("#[")
                    && !lines[k - 1].trim().endsWith("]")
                    && !trimmed.isEmpty()) {
                // 上一行属性未闭合：本行是它的续行
                start = k - 1;
                k -= 2;
            } else {
                break;
            }
        }
        if (k >= 0 && lines[k].trim().endsWith("*/")) {
            int open = k;
            while (open >= 0 && !lines[open].trim().startsWith("/*")) {
                String text = lines[open].trim();
                if (text.isEmpty() || text.endsWith(";") || text.endsWith("{") || text.endsWith("}")) {
                    open = -1;
                    break;
                }
                open--;
            }
            if (open >= 0) {
                start = Math.min(start, open);
            }
        }
        return start;
    }

    private static int skipQuoted(String source, int start, char quote) {
        int i = start + 1;
        while (i < source.length()) {
            char c = source.charAt(i);
            if (c == '\\') {
                i += 2;
                continue;
            }
            if (c == quote) {
                return i + 1;
            }
            i++;
        }
        return source.length();
    }

    private static int skipAttribute(String source, int start) {
        int depth = 0;
        int i = start;
        while (i < source.length()) {
            char c = source.charAt(i);
            if (c == '\'' || c == '"') {
                i = skipQuoted(source, i, c);
                continue;
            }
            if (c == '[') {
                depth++;
            } else if (c == ']' && --depth == 0) {
                return i + 1;
            }
            i++;
        }
        return source.length();
    }

    private static int skipToLineEnd(String source, int start) {
        int end = source.indexOf('\n', start);
        return end < 0 ? source.length() : end + 1;
    }

    private static int skipBlockComment(String source, int start) {
        int end = source.indexOf("*/", start + 2);
        return end < 0 ? source.length() : end + 2;
    }

    /** heredoc / nowdoc：跳到结束标识符所在行的行尾；不是 heredoc 形态时返回 -1。 */
    private static int skipHeredoc(String source, int start) {
        Matcher matcher = PHP_HEREDOC_LABEL.matcher(source);
        if (!matcher.find(start) || matcher.start() != start) {
            return -1;
        }
        int afterLabel = matcher.end();
        while (afterLabel < source.length()
                && (source.charAt(afterLabel) == ' ' || source.charAt(afterLabel) == '\r'
                    || source.charAt(afterLabel) == '\t')) {
            afterLabel++;
        }
        if (afterLabel >= source.length() || source.charAt(afterLabel) != '\n') {
            return -1;
        }
        String label = matcher.group(2);
        int lineStart = afterLabel + 1;
        while (lineStart < source.length()) {
            int lineEnd = source.indexOf('\n', lineStart);
            if (lineEnd < 0) {
                lineEnd = source.length();
            }
            String line = source.substring(lineStart, lineEnd).trim();
            if (line.startsWith(label) && !isIdentifierChar(line, label.length())) {
                return Math.min(lineEnd + 1, source.length());
            }
            lineStart = lineEnd + 1;
        }
        return source.length();
    }

    private static boolean isIdentifierChar(String text, int index) {
        if (index >= text.length()) {
            return false;
        }
        char c = text.charAt(index);
        return Character.isLetterOrDigit(c) || c == '_';
    }

    // ── Python ───────────────────────────────────────────────────────────────

    private static final Pattern PY_DEF = Pattern.compile(
            "^[\\t ]*(async[\\t ]+)?def[\\t ]+([A-Za-z_]\\w*)[\\t ]*\\(");
    private static final Pattern PY_CLASS = Pattern.compile(
            "^[\\t ]*class[\\t ]+([A-Za-z_]\\w*)[\\t ]*(\\(|:|$)");

    /** 一个 def 的定位信息。{@code classes} 是自外向内的类名链（模块级函数为空）。 */
    static final class PyDef {
        final String name;
        final List<String> classes;
        final int startLine;
        final int endLine;

        PyDef(String name, List<String> classes, int startLine, int endLine) {
            this.name = name;
            this.classes = classes;
            this.startLine = startLine;
            this.endLine = endLine;
        }
    }

    /**
     * 提取 Python 函数 / 方法的完整定义块（含装饰器）。
     *
     * @param qualifiedName {@code func}、{@code Class.method} 或 {@code Outer.Inner.method}
     * @param lineHint      行号提示。有行号时以行号为准（取块范围包含该行且最内层的定义）；没有任何同名
     *                      定义的块包含该行返回 null，不退回「第一个同名 def」——由调用方按窗口取码
     * @return 找不到对应定义返回 null
     */
    public static Block extractPython(String content, String qualifiedName, Integer lineHint) {
        if (content == null || content.isEmpty() || qualifiedName == null || qualifiedName.trim().isEmpty()) {
            return null;
        }
        String[] lines = content.split("\n", -1);
        String wanted = qualifiedName.trim();
        List<String> chain = new ArrayList<>();
        int dot = wanted.lastIndexOf('.');
        String name = dot >= 0 ? wanted.substring(dot + 1) : wanted;
        if (dot >= 0) {
            for (String part : wanted.substring(0, dot).split("\\.")) {
                if (!part.isEmpty()) {
                    chain.add(part);
                }
            }
        }
        List<PyDef> candidates = new ArrayList<>();
        for (PyDef def : scanPythonDefs(lines)) {
            if (!def.name.equals(name) || !endsWithChain(def.classes, chain)) {
                continue;
            }
            candidates.add(def);
        }
        if (candidates.isEmpty()) {
            return null;
        }
        PyDef chosen = null;
        if (lineHint != null && lineHint > 0) {
            // 行号优先于「模块级优先」：帧行落在一个同名方法的体里时，取的是那个方法
            for (PyDef def : candidates) {
                if (def.startLine <= lineHint - 1 && lineHint - 1 <= def.endLine
                        && (chosen == null || (def.endLine - def.startLine) < (chosen.endLine - chosen.startLine))) {
                    chosen = def;
                }
            }
            if (chosen == null) {
                return null;
            }
        } else if (chain.isEmpty()) {
            // 裸函数名且无行号：模块级函数优先，其次才是类里的同名方法
            for (PyDef def : candidates) {
                if (def.classes.isEmpty()) {
                    chosen = def;
                    break;
                }
            }
        }
        if (chosen == null) {
            chosen = candidates.get(0);
        }
        int endLine = Math.min(chosen.endLine, chosen.startLine + MAX_BLOCK_LINES - 1);
        return new Block(joinLines(lines, chosen.startLine, endLine), chosen.startLine + 1, endLine + 1,
                endLine >= chosen.endLine, false);
    }

    /** def 的类链以 hint 的类链结尾（hint 给了几层就核对几层，自内向外）。 */
    private static boolean endsWithChain(List<String> classes, List<String> chain) {
        if (chain.size() > classes.size()) {
            return false;
        }
        for (int i = 1; i <= chain.size(); i++) {
            if (!classes.get(classes.size() - i).equals(chain.get(chain.size() - i))) {
                return false;
            }
        }
        return true;
    }

    /**
     * 提取 Python 类的完整声明块（含装饰器，体按缩进截止到下一个不更深缩进的语句）。
     * 嵌套类用 {@code Outer.Inner} 限定；有行号时取包含该行且最内层的那个，行号不在任何同名类内返回 null。
     */
    public static Block extractPythonClass(String content, String qualifiedName, Integer lineHint) {
        if (content == null || content.isEmpty() || qualifiedName == null || qualifiedName.trim().isEmpty()) {
            return null;
        }
        String[] lines = content.split("\n", -1);
        String wanted = qualifiedName.trim();
        String name = wanted.substring(wanted.lastIndexOf('.') + 1);
        List<int[]> candidates = new ArrayList<>(); // {起始行（含装饰器）, 结束行}
        List<Integer> classIndents = new ArrayList<>();
        List<String> classNames = new ArrayList<>();
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (isBlankOrComment(line)) {
                continue;
            }
            int indent = indentOf(line);
            while (!classIndents.isEmpty() && indent <= classIndents.get(classIndents.size() - 1)) {
                classIndents.remove(classIndents.size() - 1);
                classNames.remove(classNames.size() - 1);
            }
            String className = pythonClassName(line);
            if (className == null) {
                continue;
            }
            int headerEnd = headerEndLine(lines, i);
            if (className.equals(name)
                    && endsWithChain(classNames, outerChain(wanted))) {
                candidates.add(new int[] {decoratorStart(lines, i, indent), pythonBodyEnd(lines, headerEnd, indent)});
            }
            classIndents.add(indent);
            classNames.add(className);
            i = headerEnd;
        }
        if (candidates.isEmpty()) {
            return null;
        }
        int[] chosen = null;
        if (lineHint != null && lineHint > 0) {
            for (int[] candidate : candidates) {
                if (candidate[0] <= lineHint - 1 && lineHint - 1 <= candidate[1]
                        && (chosen == null || (candidate[1] - candidate[0]) < (chosen[1] - chosen[0]))) {
                    chosen = candidate;
                }
            }
        } else {
            chosen = candidates.get(0);
        }
        if (chosen == null) {
            return null;
        }
        int endLine = Math.min(chosen[1], chosen[0] + MAX_BLOCK_LINES - 1);
        return new Block(joinLines(lines, chosen[0], endLine), chosen[0] + 1, endLine + 1,
                endLine >= chosen[1], false);
    }

    /** {@code Outer.Inner} → {@code [Outer]}（自外向内的外层类链）。 */
    private static List<String> outerChain(String qualifiedName) {
        List<String> chain = new ArrayList<>();
        int dot = qualifiedName.lastIndexOf('.');
        if (dot >= 0) {
            for (String part : qualifiedName.substring(0, dot).split("\\.")) {
                if (!part.isEmpty()) {
                    chain.add(part);
                }
            }
        }
        return chain;
    }

    static List<PyDef> scanPythonDefs(String[] lines) {
        List<PyDef> defs = new ArrayList<>();
        List<int[]> classIndents = new ArrayList<>(); // 当作栈：类头缩进
        List<String> classNames = new ArrayList<>();  // 与 classIndents 同步，自外向内
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (isBlankOrComment(line)) {
                continue;
            }
            int indent = indentOf(line);
            while (!classIndents.isEmpty() && indent <= classIndents.get(classIndents.size() - 1)[0]) {
                classIndents.remove(classIndents.size() - 1);
                classNames.remove(classNames.size() - 1);
            }
            Matcher classMatcher = PY_CLASS.matcher(line);
            if (classMatcher.find()) {
                classIndents.add(new int[] {indent});
                classNames.add(classMatcher.group(1));
                i = headerEndLine(lines, i);
                continue;
            }
            Matcher defMatcher = PY_DEF.matcher(line);
            if (!defMatcher.find()) {
                continue;
            }
            int headerEnd = headerEndLine(lines, i);
            int end = pythonBodyEnd(lines, headerEnd, indent);
            defs.add(new PyDef(defMatcher.group(2), new ArrayList<>(classNames),
                    decoratorStart(lines, i, indent), end));
        }
        return defs;
    }

    /** def / class 头可能跨行（参数表逐行书写、收尾的右括号顶格）：按括号配平找到头部的最后一行。 */
    private static int headerEndLine(String[] lines, int startLine) {
        int depth = 0;
        for (int i = startLine; i < lines.length; i++) {
            depth += bracketDelta(lines[i]);
            if (depth <= 0) {
                return i;
            }
        }
        return lines.length - 1;
    }

    /** 函数体：头部之后缩进更深的那一段；空行与注释行不终止，三引号字符串的顶格内容不算缩进回退。 */
    private static int pythonBodyEnd(String[] lines, int headerEnd, int defIndent) {
        int end = headerEnd;
        Character triple = null;
        for (int j = headerEnd + 1; j < lines.length; j++) {
            String line = lines[j];
            if (triple != null) {
                end = j;
                triple = tripleQuoteStateAfter(line, triple);
                continue;
            }
            if (isBlankOrComment(line)) {
                continue;
            }
            if (indentOf(line) <= defIndent) {
                break;
            }
            end = j;
            triple = tripleQuoteStateAfter(line, null);
        }
        return end;
    }

    /** 本行结束时仍未闭合的三引号（无则返回 null）。只看引号与注释，不解析表达式。 */
    private static Character tripleQuoteStateAfter(String line, Character open) {
        Character state = open;
        int i = 0;
        while (i < line.length()) {
            char c = line.charAt(i);
            if (state != null) {
                if (c == state && line.startsWith(triple(c), i)) {
                    state = null;
                    i += 3;
                    continue;
                }
                i++;
                continue;
            }
            if (c == '#') {
                break;
            }
            if (c == '"' || c == '\'') {
                if (line.startsWith(triple(c), i)) {
                    state = c;
                    i += 3;
                    continue;
                }
                i = skipQuoted(line, i, c);
                continue;
            }
            i++;
        }
        return state;
    }

    /** 装饰器并入块起始：向上收连续的装饰器行及其续行，遇到别的语句即停。 */
    private static int decoratorStart(String[] lines, int defLine, int defIndent) {
        int start = defLine;
        int k = defLine - 1;
        while (k >= 0) {
            String trimmed = lines[k].trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                break;
            }
            int indent = indentOf(lines[k]);
            if (trimmed.startsWith("@") && indent == defIndent) {
                start = k;
            } else if (indent > defIndent || (indent == 0 && isClosingContinuation(trimmed))) {
                // 装饰器参数的续行：缩进更深，或顶格的右括号收尾
            } else {
                break;
            }
            k--;
        }
        return start;
    }

    private static boolean isClosingContinuation(String trimmed) {
        return trimmed.startsWith(")") || trimmed.startsWith("]") || trimmed.startsWith("}");
    }

    private static String triple(char quote) {
        return String.valueOf(quote) + quote + quote;
    }

    /** Python 类头行返回类名；不是类头返回 null。 */
    static String pythonClassName(String line) {
        Matcher matcher = PY_CLASS.matcher(line);
        return matcher.find() ? matcher.group(1) : null;
    }

    /** Python 类 / 函数头之前的装饰器起始行（给定义索引用：装饰器里的路由形态属于该定义）。 */
    static int pythonDecoratorStart(String[] lines, int defLine, int defIndent) {
        return decoratorStart(lines, defLine, defIndent);
    }

    /** 行内括号净增量（字符串与注释里的不算）。 */
    private static int bracketDelta(String line) {
        int delta = 0;
        int i = 0;
        while (i < line.length()) {
            char c = line.charAt(i);
            if (c == '#') {
                break;
            }
            if (c == '"' || c == '\'') {
                i = skipQuoted(line, i, c);
                continue;
            }
            if (c == '(' || c == '[' || c == '{') {
                delta++;
            } else if (c == ')' || c == ']' || c == '}') {
                delta--;
            }
            i++;
        }
        return delta;
    }

    /** 缩进宽度：制表符按 8 列对齐（与 CPython tokenizer 的列口径一致）。 */
    static int indentOf(String line) {
        int column = 0;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == ' ') {
                column++;
            } else if (c == '\t') {
                column += 8 - (column % 8);
            } else if (c == '\f') {
                column = 0;
            } else {
                break;
            }
        }
        return column;
    }

    private static boolean isBlankOrComment(String line) {
        String trimmed = line.trim();
        return trimmed.isEmpty() || trimmed.startsWith("#");
    }

    // ── 公共 ─────────────────────────────────────────────────────────────────

    private static int[] lineStartOffsets(String source, int lineCount) {
        int[] offsets = new int[lineCount];
        int line = 1;
        for (int i = 0; i < source.length() && line < lineCount; i++) {
            if (source.charAt(i) == '\n') {
                offsets[line++] = i + 1;
            }
        }
        return offsets;
    }

    private static int lineOfOffset(int[] lineOffsets, int offset) {
        int result = 0;
        for (int i = 0; i < lineOffsets.length; i++) {
            if (lineOffsets[i] <= offset) {
                result = i;
            } else {
                break;
            }
        }
        return result;
    }

    private static String joinLines(String[] lines, int from, int to) {
        StringBuilder sb = new StringBuilder();
        for (int i = from; i <= to; i++) {
            if (i > from) {
                sb.append('\n');
            }
            sb.append(lines[i]);
        }
        return sb.toString();
    }
}
