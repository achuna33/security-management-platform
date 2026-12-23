package com.codeaudit.code_audit_backend.audit.inspect;

import com.codeaudit.code_audit_backend.analysis.worker.PythonAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.PythonSymbolAtResponse;
import com.codeaudit.code_audit_backend.audit.ai.ScriptDefinitionIndex;
import com.codeaudit.code_audit_backend.neo4j.entity.Method;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Python「跳转到定义」门面消歧（Inspect SPI：Server 聚合 Worker symbol-at + 本文件声明扫描 + Neo4j 符号表）。
 *
 * <p>Worker {@code symbol-at} 的口径与 Go 不同，不能照搬「declLine &gt; 0 即跳」：
 * <ul>
 *   <li>偏移落在 {@code ast.Name} 上 → {@code kind=reference}，{@code declLine} 是<b>外层定义</b>的行
 *       （不是被引用符号的定义行）；</li>
 *   <li>偏移没落在 Name 上（def / class 关键字、定义名本身、{@code obj.attr} 的属性段）→
 *       返回该行所在定义（{@code kind=function|class}）或 found=false。</li>
 * </ul>
 * 所以本类只把「定义行」结果当作跳转目标，引用一律按名字重新定位：
 * <ol>
 *   <li>本文件声明：模块级函数 / 点名类的方法 / {@code self.方法} 所在类的方法；</li>
 *   <li>图内候选（{@code python:相对路径#限定名}）：类名限定 → 模块别名限定 → 同文件 → 全局唯一；</li>
 *   <li>都定不了就按原因带内返回（ambiguous / not-found / not-navigable），不猜。</li>
 * </ol>
 * 实例属性（{@code svc.query()}）的类型静态定不了，返回 not-navigable 而不是按叶子名乱跳。
 */
@Service
@RequiredArgsConstructor
public class PythonSymbolNavigationService {

    /** route 合成节点在图里的 className（见 PythonCallGraphPersistenceService），不是源码里的定义。 */
    static final String ROUTE_NODE_CLASS = "http-route";

    private static final Set<String> SELF_RECEIVERS = Collections.unmodifiableSet(
            new HashSet<String>(Arrays.asList("self", "cls")));
    private static final Set<String> KEYWORDS = Collections.unmodifiableSet(new HashSet<String>(
            Arrays.asList("False", "None", "True", "and", "as", "assert", "async", "await", "break",
                    "class", "continue", "def", "del", "elif", "else", "except", "finally", "for",
                    "from", "global", "if", "import", "in", "is", "lambda", "nonlocal", "not", "or",
                    "pass", "raise", "return", "try", "while", "with", "yield")));
    /** 落在定义行上时跳该定义行的关键字（其余关键字不可跳）。 */
    private static final Set<String> DEFINITION_KEYWORDS = Collections.unmodifiableSet(
            new HashSet<String>(Arrays.asList("def", "class", "async")));
    /** 常见内建名：项目内找不到定义时给出准确原因（「内建」而不是含糊的未找到）。 */
    private static final Set<String> BUILTINS = Collections.unmodifiableSet(new HashSet<String>(
            Arrays.asList("abs", "all", "any", "bool", "bytes", "callable", "dict", "dir", "enumerate",
                    "filter", "float", "format", "getattr", "hasattr", "hash", "id", "input", "int",
                    "isinstance", "issubclass", "iter", "len", "list", "map", "max", "min", "next",
                    "object", "open", "print", "range", "repr", "reversed", "round", "set", "setattr",
                    "sorted", "staticmethod", "classmethod", "property", "str", "sum", "super", "tuple",
                    "type", "vars", "zip")));
    private static final Pattern CLASS_LINE = Pattern.compile("^\\s*class\\s+([A-Za-z_]\\w*)");
    private static final Pattern FROM_IMPORT_LINE = Pattern.compile("^\\s*from\\s+[\\w.\\s]*\\bimport\\b");
    private static final Pattern DEF_HEADER = Pattern.compile("^\\s*(?:async\\s+)?def\\s+([A-Za-z_]\\w*)\\s*\\(");
    private static final Pattern IMPORT_LINE = Pattern.compile("^\\s*import\\s+(.+)$");
    private static final Pattern IMPORT_ITEM = Pattern.compile(
            "^\\s*([A-Za-z_][\\w.]*)(?:\\s+as\\s+([A-Za-z_]\\w*))?\\s*(?:[,#]|$)");

    private final PythonAnalysisWorkerClient pythonAnalysisWorkerClient;
    private final MethodRepository methodRepository;

    public Map<String, Object> resolve(Long projectId, String entryName, String sourceText, int offset) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        if (!StringUtils.hasText(entryName)) {
            return failure(body, "bad-request", "entryName 不能为空");
        }
        if (!StringUtils.hasText(sourceText)) {
            return failure(body, "bad-request", "源码为空，无法解析符号");
        }
        PythonSymbolAtResponse symbol;
        try {
            symbol = pythonAnalysisWorkerClient.symbolAt(entryName, sourceText, offset);
        } catch (Exception workerFailure) {
            return failure(body, "worker-unavailable",
                    "python-analysis-worker 未启用或不可达：" + workerFailure.getMessage());
        }
        if (symbol == null) {
            return failure(body, "worker-unavailable", "python-analysis-worker 未返回 symbol-at 结果");
        }
        boolean workerFound = symbol.isFound() && StringUtils.hasText(symbol.getName());
        // worker 没命中 Name 时回的是「所在行最外层的定义」（kind=function|class），不是被点的那一个
        boolean insideDefinition = workerFound && isDefinitionKind(symbol.getKind());
        Identifier clicked = identifierAt(sourceText, offset);
        int clickLine = lineOfUtf8Offset(sourceText, offset);
        List<ScriptDefinitionIndex.Decl> decls = ScriptDefinitionIndex.pythonDeclarations(sourceText);
        List<ClassDecl> classDecls = classDeclarations(sourceText);

        if (!StringUtils.hasText(clicked.name)) {
            // 空白、运算符、注释：没有可跳的目标（不猜最近的那条声明）
            return failure(body, "symbol-not-found", messageOf(symbol, "偏移处不是标识符，请右键点击标识符"));
        }
        String name = clicked.name;
        String clickedLine = lineText(sourceText, clickLine);
        if (IMPORT_LINE.matcher(clickedLine).find() || FROM_IMPORT_LINE.matcher(clickedLine).find()) {
            // import 语句里的名字是模块 / 别名（不是 Name 节点，也不是项目内的定义）
            return failure(body, "not-navigable",
                    "import 语句里的「" + name + "」是模块或别名，不是项目内的定义");
        }
        if (KEYWORDS.contains(name)) {
            // def / class / async 关键字：跳到它所在的那条声明行；其余关键字（return / import …）不可跳
            int nearest = DEFINITION_KEYWORDS.contains(name)
                    ? nearestDeclarationLine(decls, classDecls, clickLine) : 0;
            if (nearest > 0) {
                return sameFile(body, entryName, name, "definition", nearest);
            }
            return failure(body, "not-navigable", "Python 关键字（" + name + "）不是可跳转的定义");
        }
        if (insideDefinition && clicked.chain.isEmpty()) {
            // 裸标识符却不是 Name 节点：只可能是 定义名 / 形参名 / 关键字实参名
            if (isDefinitionHeaderAt(sourceText, clickLine, name)) {
                int nearest = nearestDeclarationLine(decls, classDecls, clickLine);
                if (nearest > 0) {
                    return sameFile(body, entryName, name, "definition", nearest);
                }
            }
            if (DEF_HEADER.matcher(clickedLine).find()) {
                return failure(body, "not-navigable", "「" + name + "」是形参名，不是可跳转的定义");
            }
            // 关键字实参名（f(limit=10)）：按名解析，找不到就如实未找到
        }

        body.put("symbol", name);
        body.put("kind", "reference");
        // 外层定义名：Name 命中时 worker 的 base 是最外层的定义（方法里就是所在类，模块级函数里是函数）；
        // 属性段点击时 worker 回的 name 同样是最外层定义
        String enclosing = trimToNull(workerFound
                ? (isDefinitionKind(symbol.getKind()) ? symbol.getName() : symbol.getBase()) : null);

        // 1) 本文件声明
        InFile inFile = resolveInFile(decls, classDecls, name, clicked.chain, enclosing);
        if (inFile.line > 0) {
            return sameFile(body, entryName, name, inFile.kind, inFile.line, inFile.qualifiedName);
        }
        if (inFile.ambiguous) {
            body.put("found", Boolean.FALSE);
            body.put("reason", "ambiguous");
            body.put("message", "当前文件内有多个名为 " + name + " 的定义");
            body.put("candidates", inFile.candidates);
            return body;
        }

        // 2) 图内候选（按叶子名）
        List<Method> candidates;
        try {
            candidates = graphCandidates(methodRepository.findPythonMethodCandidatesByName(projectId, name), name);
        } catch (Exception graphFailure) {
            return failure(body, "graph-error", "调用图查询失败：" + graphFailure.getMessage());
        }
        String receiver = clicked.receiver();
        boolean attributeAccess = StringUtils.hasText(receiver);
        boolean selfAccess = attributeAccess && SELF_RECEIVERS.contains(receiver);
        boolean localClassAccess = attributeAccess && !selfAccess && inFile.classNames.contains(receiver);
        if (attributeAccess && !selfAccess && !localClassAccess) {
            // obj.name：obj 既不是 self/cls 也不是本文件的类——只认两种静态可定的形态，其余不按叶子名乱跳
            // (a) obj 是别的文件 / import 进来的类：图内限定名唯一
            List<Method> qualified = filter(candidates,
                    candidate -> matchesQualified(candidate.getName(), clicked.chain, name));
            if (qualified.size() == 1) {
                return resolved(body, qualified.get(0), entryName, name);
            }
            if (qualified.size() > 1) {
                return ambiguous(body, qualified, name);
            }
            // (b) obj 是 import 绑定的模块（import a.b as x / import a.b）：按模块路径定位文件
            String bound = boundModuleOf(sourceText, clicked.chain.get(0));
            if (bound != null) {
                List<Method> inModule = filter(candidates,
                        candidate -> inModule(candidate.getFile(), bound, clicked.chain));
                if (inModule.size() == 1) {
                    return resolved(body, inModule.get(0), entryName, name);
                }
                if (inModule.size() > 1) {
                    return ambiguous(body, inModule, name);
                }
            }
            return failure(body, "not-navigable", "「" + clicked.dotted() + '.' + name
                    + "」的接收者类型无法静态确定，未跳转（支持 类名.方法、self.方法、import 模块别名.函数）");
        }
        // 裸名字，或 self.方法而本文件当前类里没有（父类方法在别的文件）：图内按名消歧
        List<Method> sameFile = filter(candidates,
                candidate -> sameArchiveFile(entryName, candidate.getFile()));
        if (sameFile.size() == 1) {
            return resolved(body, sameFile.get(0), entryName, name);
        }
        if (candidates.size() == 1) {
            return resolved(body, candidates.get(0), entryName, name);
        }
        if (candidates.isEmpty()) {
            return failure(body, "not-found", BUILTINS.contains(name)
                    ? "「" + name + "」是 Python 内建名，项目源码内没有同名定义"
                    : "项目内未找到「" + name + "」的定义（可能来自标准库 / 第三方依赖，或本项目尚未完成 Python 扫描）");
        }
        return ambiguous(body, candidates, name);
    }

    // ------------------------------------------------------------------
    // 结果形态
    // ------------------------------------------------------------------

    private static Map<String, Object> sameFile(Map<String, Object> body, String entryName, String symbol,
                                                String kind, int line) {
        return sameFile(body, entryName, symbol, kind, line, null);
    }

    private static Map<String, Object> sameFile(Map<String, Object> body, String entryName, String symbol,
                                                String kind, int line, String qualifiedName) {
        body.put("symbol", symbol);
        body.put("kind", kind);
        body.put("found", Boolean.TRUE);
        body.put("sameFile", Boolean.TRUE);
        body.put("entryName", entryName);
        body.put("line", line);
        if (qualifiedName != null) {
            body.put("qualifiedName", qualifiedName);
        }
        return body;
    }

    private static Map<String, Object> resolved(Map<String, Object> body, Method target, String entryName,
                                                String symbol) {
        body.put("found", Boolean.TRUE);
        boolean sameFile = sameArchiveFile(entryName, target.getFile());
        body.put("sameFile", sameFile);
        body.put("entryName", sameFile ? entryName : target.getFile());
        body.put("line", target.getStartLine() == null ? 0 : target.getStartLine());
        body.put("qualifiedName", target.getName());
        return body;
    }

    private static Map<String, Object> ambiguous(Map<String, Object> body, List<Method> candidates, String symbol) {
        body.put("found", Boolean.FALSE);
        body.put("reason", "ambiguous");
        body.put("message", "项目内有多个名为 " + symbol + " 的定义");
        body.put("candidates", graphCandidateSummaries(candidates));
        return body;
    }

    private static Map<String, Object> failure(Map<String, Object> body, String reason, String message) {
        body.put("found", Boolean.FALSE);
        body.put("reason", reason);
        body.put("message", message);
        return body;
    }

    // ------------------------------------------------------------------
    // 点击处标识符
    // ------------------------------------------------------------------

    /**
     * 点击处的标识符及其点号前缀链：{@code a.b.c} 中点到 {@code c} → name=c、chain=[a, b]。
     * 只在标识符之内（或紧贴末尾）才算命中；数字字面量不算标识符。
     */
    static final class Identifier {
        final String name;
        /** 点号前缀，自外向内（{@code a.b.c} 点到 c → [a, b]）；裸名字为空表。 */
        final List<String> chain;

        Identifier(String name, List<String> chain) {
            this.name = name;
            this.chain = chain;
        }

        String receiver() {
            return chain.isEmpty() ? null : chain.get(chain.size() - 1);
        }

        String dotted() {
            return String.join(".", chain);
        }
    }

    static final Identifier NO_IDENTIFIER = new Identifier(null, Collections.<String>emptyList());

    static Identifier identifierAt(String text, int utf8ByteOffset) {
        if (!StringUtils.hasText(text) || utf8ByteOffset < 0) {
            return NO_IDENTIFIER;
        }
        int index = charIndexOfUtf8Offset(text, utf8ByteOffset);
        if (index >= text.length()) {
            index = text.length() - 1;
        }
        int start;
        if (isIdentifierChar(text.charAt(index))) {
            start = index;
        } else if (index > 0 && isIdentifierChar(text.charAt(index - 1))) {
            // 光标落在标识符之后一个字符（点在最后一个字符的右半边）
            start = index - 1;
        } else {
            return NO_IDENTIFIER;
        }
        while (start > 0 && isIdentifierChar(text.charAt(start - 1))) {
            start--;
        }
        int end = start + 1;
        while (end < text.length() && isIdentifierChar(text.charAt(end))) {
            end++;
        }
        String name = text.substring(start, end);
        if (Character.isDigit(name.charAt(0))) {
            return NO_IDENTIFIER;
        }
        List<String> chain = new ArrayList<String>();
        int cursor = start - 1;
        while (cursor >= 0) {
            cursor = skipBlankBackward(text, cursor);
            if (cursor < 0 || text.charAt(cursor) != '.') {
                break;
            }
            int segmentEnd = skipBlankBackward(text, cursor - 1) + 1;
            int segmentStart = segmentEnd;
            while (segmentStart > 0 && isIdentifierChar(text.charAt(segmentStart - 1))) {
                segmentStart--;
            }
            if (segmentStart >= segmentEnd || Character.isDigit(text.charAt(segmentStart))) {
                break;
            }
            chain.add(0, text.substring(segmentStart, segmentEnd));
            cursor = segmentStart - 1;
        }
        return new Identifier(name, chain);
    }

    /** utf-8 字节偏移 → UTF-16 下标：偏移落在多字节字符之内时取该字符起点。 */
    static int charIndexOfUtf8Offset(String text, int byteOffset) {
        int bytes = 0;
        int index = 0;
        while (index < text.length()) {
            char c = text.charAt(index);
            boolean surrogatePair = Character.isHighSurrogate(c) && index + 1 < text.length()
                    && Character.isLowSurrogate(text.charAt(index + 1));
            int width = surrogatePair ? 4 : c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
            if (bytes + width > byteOffset) {
                return index;
            }
            bytes += width;
            index += surrogatePair ? 2 : 1;
        }
        return index;
    }

    private static int lineOfUtf8Offset(String text, int byteOffset) {
        int index = charIndexOfUtf8Offset(text, byteOffset);
        int line = 1;
        for (int i = 0; i < index && i < text.length(); i++) {
            if (text.charAt(i) == '\n') {
                line++;
            }
        }
        return line;
    }

    private static int skipBlankBackward(String text, int index) {
        int cursor = index;
        while (cursor >= 0 && (text.charAt(cursor) == ' ' || text.charAt(cursor) == '\t')) {
            cursor--;
        }
        return cursor;
    }

    private static boolean isIdentifierChar(char c) {
        return c == '_' || Character.isLetterOrDigit(c);
    }

    // ------------------------------------------------------------------
    // 本文件声明
    // ------------------------------------------------------------------

    private static final class InFile {
        int line;
        String kind = "function";
        String qualifiedName;
        boolean ambiguous;
        List<Map<String, Object>> candidates;
        final Set<String> classNames;

        InFile(Set<String> classNames) {
            this.classNames = classNames;
        }
    }

    /** class 头声明（名字、行）。没有任何方法的类不会出现在 def 声明里，所以单独扫。 */
    private static final class ClassDecl {
        final String name;
        final int line;

        ClassDecl(String name, int line) {
            this.name = name;
            this.line = line;
        }
    }

    /**
     * 本文件按名定位：{@code self.名} 取外层定义所在类的方法；{@code 本文件类.名} 取该类的方法；
     * 裸名字优先模块级函数，其次全文件唯一同名定义。多候选不猜（ambiguous）。
     */
    private static InFile resolveInFile(List<ScriptDefinitionIndex.Decl> decls, List<ClassDecl> classDecls,
                                        String name, List<String> chain, String enclosing) {
        Set<String> classNames = new HashSet<String>();
        for (ClassDecl declaration : classDecls) {
            classNames.add(declaration.name);
        }
        InFile result = new InFile(classNames);
        String receiver = chain.isEmpty() ? null : chain.get(chain.size() - 1);
        List<ScriptDefinitionIndex.Decl> matches;
        if (SELF_RECEIVERS.contains(receiver)) {
            String ownerPrefix = enclosingOwner(enclosing, decls, classDecls);
            if (ownerPrefix == null) {
                return result; // 不知道当前类（外层定义不在本文件 / 顶层函数里用了 self）：不猜
            }
            matches = filterDecls(decls, decl -> decl.getName().equals(name) && decl.getOwner() != null
                    && (decl.getOwner().equals(ownerPrefix) || decl.getOwner().startsWith(ownerPrefix + ".")));
            if (matches.isEmpty()) {
                return result; // 当前类没定义：可能是父类方法，交给图内按名消歧
            }
        } else if (receiver != null && classNames.contains(receiver)) {
            matches = filterDecls(decls, decl -> decl.getName().equals(name)
                    && receiver.equals(lastSegment(decl.getOwner())));
        } else if (receiver == null) {
            List<ScriptDefinitionIndex.Decl> topLevel = filterDecls(decls, decl -> decl.getName().equals(name)
                    && decl.getOwner() == null);
            matches = topLevel.size() == 1 ? topLevel
                    : filterDecls(decls, decl -> decl.getName().equals(name));
        } else {
            return result; // 其他限定部（模块别名 / 实例变量）：本文件声明不适用
        }
        if (matches.size() == 1) {
            ScriptDefinitionIndex.Decl decl = matches.get(0);
            result.line = decl.getLine();
            result.qualifiedName = decl.qualifiedName();
        } else if (matches.size() > 1) {
            result.ambiguous = true;
            List<Map<String, Object>> candidates = new ArrayList<Map<String, Object>>();
            for (ScriptDefinitionIndex.Decl decl : matches) {
                Map<String, Object> summary = new LinkedHashMap<String, Object>();
                summary.put("name", decl.getName());
                summary.put("owner", decl.getOwner());
                summary.put("file", null);
                summary.put("line", decl.getLine());
                candidates.add(summary);
            }
            result.candidates = candidates;
        }
        return result;
    }

    /**
     * 外层定义所在的类链：worker 给的外层定义名是类时就是它（方法里的代码，base 是最外层的类）；
     * 是函数时取该函数的类链（模块级函数 → null）。
     */
    private static String enclosingOwner(String enclosing, List<ScriptDefinitionIndex.Decl> decls,
                                         List<ClassDecl> classDecls) {
        if (enclosing == null) {
            return null;
        }
        for (ClassDecl declaration : classDecls) {
            if (declaration.name.equals(enclosing)) {
                return enclosing;
            }
        }
        for (ScriptDefinitionIndex.Decl decl : decls) {
            if (decl.getName().equals(enclosing)) {
                return decl.getOwner();
            }
        }
        return null;
    }

    /** 点击行之前（含）最近的一条声明行（def 取装饰器起始行 / class 头）；没有返回 0。 */
    private static int nearestDeclarationLine(List<ScriptDefinitionIndex.Decl> decls,
                                              List<ClassDecl> classDecls, int clickLine) {
        int nearest = 0;
        for (ScriptDefinitionIndex.Decl decl : decls) {
            if (decl.getLine() <= clickLine && decl.getLine() > nearest) {
                nearest = decl.getLine();
            }
        }
        for (ClassDecl declaration : classDecls) {
            if (declaration.line <= clickLine && declaration.line > nearest) {
                nearest = declaration.line;
            }
        }
        return nearest;
    }

    /** 点击行是不是 {@code name} 自己的 def / class 头（定义名不是 Name 节点，只能按行文本认）。 */
    private static boolean isDefinitionHeaderAt(String text, int line, String name) {
        String header = lineText(text, line);
        Matcher defMatcher = DEF_HEADER.matcher(header);
        if (defMatcher.find() && name.equals(defMatcher.group(1))) {
            return true;
        }
        Matcher classMatcher = CLASS_LINE.matcher(header);
        return classMatcher.find() && name.equals(classMatcher.group(1));
    }

    private static String lineText(String text, int line) {
        String[] lines = text.split("\n", -1);
        return line >= 1 && line <= lines.length ? lines[line - 1] : "";
    }

    private static List<ClassDecl> classDeclarations(String text) {
        List<ClassDecl> declarations = new ArrayList<ClassDecl>();
        String[] lines = text.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            Matcher matcher = CLASS_LINE.matcher(lines[i]);
            if (matcher.find()) {
                declarations.add(new ClassDecl(matcher.group(1), i + 1));
            }
        }
        return declarations;
    }

    /** {@code import a.b [as x]}（逗号列表逐项）绑定的名字 → 模块路径；点号名（import a.b）绑定的是顶层包 a。 */
    static String boundModuleOf(String text, String boundName) {
        if (!StringUtils.hasText(boundName)) {
            return null;
        }
        for (String rawLine : text.split("\n", -1)) {
            String line = stripComment(rawLine);
            Matcher header = IMPORT_LINE.matcher(line);
            if (!header.find()) {
                continue;
            }
            for (String item : header.group(1).split(",")) {
                Matcher matcher = IMPORT_ITEM.matcher(item);
                if (!matcher.find()) {
                    continue;
                }
                String module = matcher.group(1);
                String alias = matcher.group(2);
                String bound = alias != null ? alias : module.substring(0, indexOfDotOrLength(module));
                if (bound.equals(boundName)) {
                    return module;
                }
            }
        }
        return null;
    }

    private static int indexOfDotOrLength(String value) {
        int dot = value.indexOf('.');
        return dot >= 0 ? dot : value.length();
    }

    private static String stripComment(String line) {
        int index = line.indexOf('#');
        return index >= 0 ? line.substring(0, index) : line;
    }

    // ------------------------------------------------------------------
    // 图内候选
    // ------------------------------------------------------------------

    /** route 合成节点与 file-scope 伪方法不是源码定义；同一位置的重载（类链相同的同名）只留一条。 */
    private static List<Method> graphCandidates(List<Method> rows, String leafName) {
        List<Method> result = new ArrayList<Method>();
        if (rows == null) {
            return result;
        }
        Set<String> seen = new HashSet<String>();
        for (Method row : rows) {
            if (row == null || !StringUtils.hasText(row.getName()) || !StringUtils.hasText(row.getFile())) {
                continue;
            }
            if (ROUTE_NODE_CLASS.equals(row.getClassName()) || "file-scope".equals(row.getName())) {
                continue;
            }
            if (!leafName.equals(lastSegment(row.getName()))) {
                continue;
            }
            if (seen.add(row.getName() + "@" + row.getFile() + "#" + row.getStartLine())) {
                result.add(row);
            }
        }
        return result;
    }

    /** 候选限定名以「点号前缀链.叶子名」结尾（UserService.query / services.UserService.query）。 */
    private static boolean matchesQualified(String qualifiedName, List<String> chain, String leafName) {
        String suffix = String.join(".", chain) + "." + leafName;
        return qualifiedName.equals(suffix) || qualifiedName.endsWith("." + suffix);
    }

    /** 候选所在文件是 import 绑定模块（或其子模块）对应的文件。 */
    private static boolean inModule(String file, String boundModule, List<String> chain) {
        if (!StringUtils.hasText(file)) {
            return false;
        }
        String normalized = file.replace('\\', '/');
        // chain[0] 是绑定的别名本身，其后才是子模块段：import pkg 后 pkg.helpers.f → 模块 pkg.helpers 或 pkg；
        // import a.b as x 后 x.c.f → 模块 a.b.c 或 a.b。长的先试（最具体的模块优先）
        for (int depth = chain.size() - 1; depth >= 0; depth--) {
            StringBuilder modulePath = new StringBuilder(boundModule);
            for (int i = 1; i <= depth; i++) {
                modulePath.append('.').append(chain.get(i));
            }
            String asPath = modulePath.toString().replace('.', '/');
            if (matchesModuleFile(normalized, asPath)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesModuleFile(String file, String modulePath) {
        return matchesTail(file, modulePath + ".py") || matchesTail(file, modulePath + "/__init__.py");
    }

    /** 图内 file 与归档条目按尾段对齐（zip 顶层目录前缀不参与比较）。 */
    private static boolean sameArchiveFile(String entryName, String file) {
        return StringUtils.hasText(file) && matchesTail(entryName.replace('\\', '/'), file.replace('\\', '/'));
    }

    private static boolean matchesTail(String value, String tail) {
        return value.equals(tail) || value.endsWith("/" + tail);
    }

    private static List<Method> filter(List<Method> rows, java.util.function.Predicate<Method> predicate) {
        List<Method> matched = new ArrayList<Method>();
        for (Method row : rows) {
            if (predicate.test(row)) {
                matched.add(row);
            }
        }
        return matched;
    }

    private static List<Map<String, Object>> graphCandidateSummaries(List<Method> rows) {
        List<Map<String, Object>> summaries = new ArrayList<Map<String, Object>>();
        for (Method row : rows) {
            Map<String, Object> summary = new LinkedHashMap<String, Object>();
            summary.put("name", lastSegment(row.getName()));
            summary.put("owner", ownerOf(row.getName()));
            summary.put("file", row.getFile());
            summary.put("line", row.getStartLine());
            summaries.add(summary);
        }
        return summaries;
    }

    private static String ownerOf(String qualifiedName) {
        int dot = qualifiedName.lastIndexOf('.');
        return dot >= 0 ? qualifiedName.substring(0, dot) : null;
    }

    private static String lastSegment(String qualifiedName) {
        if (qualifiedName == null) {
            return null;
        }
        int dot = qualifiedName.lastIndexOf('.');
        return dot >= 0 ? qualifiedName.substring(dot + 1) : qualifiedName;
    }

    private static List<ScriptDefinitionIndex.Decl> filterDecls(List<ScriptDefinitionIndex.Decl> decls,
                                                                java.util.function.Predicate<ScriptDefinitionIndex.Decl> predicate) {
        List<ScriptDefinitionIndex.Decl> matched = new ArrayList<ScriptDefinitionIndex.Decl>();
        for (ScriptDefinitionIndex.Decl decl : decls) {
            if (predicate.test(decl)) {
                matched.add(decl);
            }
        }
        return matched;
    }

    // ------------------------------------------------------------------

    private static boolean isDefinitionKind(String kind) {
        return "function".equals(kind) || "class".equals(kind);
    }

    private static String messageOf(PythonSymbolAtResponse symbol, String fallback) {
        return StringUtils.hasText(symbol.getMessage()) ? symbol.getMessage() : fallback;
    }

    private static String trimToNull(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        return value.trim();
    }
}
