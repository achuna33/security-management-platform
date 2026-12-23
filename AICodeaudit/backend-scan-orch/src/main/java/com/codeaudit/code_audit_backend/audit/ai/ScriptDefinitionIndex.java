package com.codeaudit.code_audit_backend.audit.ai;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 脚本语言源码的「名字 → 定义位置」索引（PHP / Python / Go），供链外点名补码按名字找定义。
 *
 * <p>补码此前只认两种检索面：链上帧的精确签名，和 Java / C# / PHP 风格的类名 basename。模型用
 * 函数名点名一个不在链上的被调方（{@code get_user_by_id}、{@code recv.M}、{@code helper}）时，
 * 这两种检索面都查不到，PHP / Go / Python 的函数名只能落到「未找到」。这里对归档内的源码条目
 * 做一次线性扫描建立名字索引，命中后仍交给语法边界提取取整段定义。
 *
 * <p>只存名字和位置，不存源码；超大规模归档有文件数上限，超限时 {@link #isTruncated()} 置位——
 * 此时「没找到」不能当作「不存在」。
 */
public final class ScriptDefinitionIndex {

    /** 参与索引的源码文件数上限；超过后停止扫描并标记不完整。 */
    static final int MAX_INDEXED_FILES = 20000;
    /** 单文件参与索引的大小上限，超过的文件跳过（生成代码 / 打包产物）。 */
    static final int MAX_INDEXED_FILE_BYTES = 2 * 1024 * 1024;
    /** 同名定义最多保留的候选数，防框架里成百上千的同名方法把索引撑大。 */
    static final int MAX_CANDIDATES_PER_NAME = 50;

    /** 一个定义的位置。 */
    public static final class Def {
        private final String entry;
        private final int line;
        /** PHP：所属类的简单名（顶层函数为 null）；Python：自外向内的类链；Go：接收者基名（包级函数为 null）。 */
        private final String owner;
        /** 给人看的限定名（PHP 带 namespace）。 */
        private final String label;

        Def(String entry, int line, String owner, String label) {
            this.entry = entry;
            this.line = line;
            this.owner = owner;
            this.label = label;
        }

        public String getEntry() {
            return entry;
        }

        public int getLine() {
            return line;
        }

        public String getOwner() {
            return owner;
        }

        public String getLabel() {
            return label;
        }
    }

    /** 读源码的回调：(条目路径, 大小字节) → UTF-8 文本；读不到返回 null。 */
    public interface SourceReader {
        String read(String entry, long size);
    }

    private static final Pattern PHP_FUNCTION = Pattern.compile(
            "^[\\t ]*(?:(?:public|protected|private|static|abstract|final)[\\t ]+)*function[\\t ]+&?[\\t ]*"
                    + "([A-Za-z_\\x80-\\uffff][A-Za-z0-9_\\x80-\\uffff]*)[\\t ]*\\(",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern PHP_TYPE = ScriptMethodExtractor.PHP_TYPE;
    private static final Pattern PHP_NAMESPACE = Pattern.compile("^namespace[\\t ]+([^;\\s]+)\\s*;");
    private static final Pattern GO_FUNC = Pattern.compile(
            "^[\\t ]*func[\\t ]+(?:\\([\\t ]*(?:\\w+[\\t ]+)?\\*?([A-Za-z_][A-Za-z0-9_.]*)(?:\\[[^\\]]*\\])?"
                    + "[\\t ]*\\)[\\t ]*)?([A-Za-z_][A-Za-z0-9_]*)(?:\\[[^\\]]*\\])?[\\t ]*\\(");

    private final Map<String, List<Def>> phpFunctions = new HashMap<>();   // key：小写函数名
    private final Map<String, List<Def>> phpTypes = new HashMap<>();       // key：小写类名
    private final Map<String, List<Def>> pythonByLeaf = new HashMap<>();   // key：函数名
    private final Map<String, List<Def>> pythonByQual = new HashMap<>();   // key：小写 类.方法
    private final Map<String, List<Def>> goFunctions = new HashMap<>();    // key：函数名
    private int indexedFiles;
    private boolean truncated;

    private ScriptDefinitionIndex() {
    }

    public int getIndexedFiles() {
        return indexedFiles;
    }

    /** 归档超过索引上限：没找到不能当作不存在。 */
    public boolean isTruncated() {
        return truncated;
    }

    /** 待扫描的条目：{路径, 扩展名（小写，含点）, 大小}。 */
    public static ScriptDefinitionIndex build(List<String[]> entries, SourceReader reader) {
        ScriptDefinitionIndex index = new ScriptDefinitionIndex();
        for (String[] entry : entries) {
            if (index.indexedFiles >= MAX_INDEXED_FILES) {
                index.truncated = true;
                break;
            }
            String path = entry[0];
            String ext = entry[1];
            long size = entry.length > 2 && entry[2] != null ? Long.parseLong(entry[2]) : -1;
            if (size > MAX_INDEXED_FILE_BYTES) {
                // 超大文件里也可能有定义：跳过它之后「没找到」就不能当作「不存在」
                index.truncated = true;
                continue;
            }
            if (!".php".equals(ext) && !".py".equals(ext) && !".go".equals(ext)) {
                continue;
            }
            String text = reader.read(path, size);
            if (text == null || text.isEmpty()) {
                continue;
            }
            index.indexedFiles++;
            if (".php".equals(ext)) {
                index.indexPhp(path, text);
            } else if (".py".equals(ext)) {
                index.indexPython(path, text);
            } else if (".go".equals(ext)) {
                index.indexGo(path, text);
            }
        }
        return index;
    }

    /** 单文件里的具名声明（内容库方法块导入用）：名字、声明行（1 起，function / def 关键字所在行）、所属类。 */
    public static final class Decl {
        private final String name;
        private final int line;
        /** PHP：所属类的简单名（顶层函数为 null）；Python：自外向内的类链（点连接）。 */
        private final String owner;
        /** PHP：所在命名空间（可为空串）。 */
        private final String namespace;

        Decl(String name, int line, String owner, String namespace) {
            this.name = name;
            this.line = line;
            this.owner = owner;
            this.namespace = namespace;
        }

        public String getName() {
            return name;
        }

        public int getLine() {
            return line;
        }

        public String getOwner() {
            return owner;
        }

        public String getNamespace() {
            return namespace;
        }

        /** 限定名：Python 为 {@code Class.method} / {@code func}（按限定名取码）；PHP 恒为方法名（取码按名字 + 行号）。 */
        public String qualifiedName() {
            return owner == null ? name : owner + "." + name;
        }
    }

    /**
     * PHP 单文件的具名 function 声明（函数与方法；闭包没有名字，不在此列）。
     * 只认 {@code <?php … ?>} 之内的声明——内联 HTML / JS 里的 function 关键字不是 PHP 定义。
     */
    public static List<Decl> phpDeclarations(String text) {
        if (text == null || text.isEmpty()) {
            return Collections.emptyList();
        }
        return Collections.unmodifiableList(scanPhp(text).functions);
    }

    /** Python 单文件的 def 声明（模块级函数、方法、嵌套函数）。 */
    public static List<Decl> pythonDeclarations(String text) {
        if (text == null || text.isEmpty()) {
            return Collections.emptyList();
        }
        List<Decl> decls = new ArrayList<>();
        for (ScriptMethodExtractor.PyDef def
                : ScriptMethodExtractor.scanPythonDefs(text.split("\n", -1))) {
            decls.add(new Decl(def.name, def.startLine + 1,
                    def.classes.isEmpty() ? null : String.join(".", def.classes), ""));
        }
        return Collections.unmodifiableList(decls);
    }

    /** PHP 单文件扫描结果：具名 function 声明与类型声明（都带当时的命名空间）。 */
    private static final class PhpScan {
        private final List<Decl> functions = new ArrayList<>();
        private final List<Decl> types = new ArrayList<>();
    }

    private static PhpScan scanPhp(String text) {
        String[] lines = text.split("\n", -1);
        int[] depths = ScriptMethodExtractor.phpBraceDepthAtLineStarts(text);
        boolean[] inPhp = ScriptMethodExtractor.phpCodeLines(lines);
        PhpScan scan = new PhpScan();
        String namespace = "";
        String currentClass = null;
        int classDeclDepth = -1;
        int classBodyDepth = -1;
        boolean classBodyEntered = false;
        for (int i = 0; i < lines.length; i++) {
            if (!inPhp[i]) {
                continue;
            }
            String line = lines[i];
            int depth = i < depths.length ? depths[i] : -1;
            if (currentClass != null && classBodyEntered && depth <= classDeclDepth) {
                // 深度回到了类声明那一层：类体已结束，之后的函数不属于它（哪怕恰好嵌在一层花括号里）
                currentClass = null;
                classBodyDepth = -1;
            }
            Matcher namespaceMatcher = PHP_NAMESPACE.matcher(line);
            if (namespaceMatcher.find()) {
                namespace = namespaceMatcher.group(1);
            }
            Matcher typeMatcher = PHP_TYPE.matcher(line);
            if (typeMatcher.find()) {
                int nextDepth = i + 1 < depths.length ? depths[i + 1] : -1;
                boolean closedOnDeclLine = line.indexOf('{') >= 0 && nextDepth <= depth;
                if (closedOnDeclLine) {
                    // 单行空类型 class A {}：声明行自己开、自己关，没有类体
                    currentClass = null;
                    classBodyDepth = -1;
                    classBodyEntered = false;
                } else {
                    currentClass = typeMatcher.group(1);
                    classDeclDepth = depth;
                    classBodyDepth = depth + 1;
                    // 大括号另起一行的写法（class A\n{）在下一行才进入类体
                    classBodyEntered = nextDepth >= classBodyDepth;
                }
                scan.types.add(new Decl(typeMatcher.group(1), i + 1, null, namespace));
                continue;
            }
            if (currentClass != null && !classBodyEntered && depth >= classBodyDepth) {
                classBodyEntered = true;
            }
            Matcher functionMatcher = PHP_FUNCTION.matcher(line);
            if (!functionMatcher.find()) {
                continue;
            }
            // 函数声明在类体这一层深度才属于当前类；嵌套在函数里的函数不属于它
            String owner = currentClass != null && depth == classBodyDepth ? currentClass : null;
            scan.functions.add(new Decl(functionMatcher.group(1), i + 1, owner, namespace));
        }
        return scan;
    }

    private void indexPhp(String entry, String text) {
        PhpScan scan = scanPhp(text);
        for (Decl type : scan.types) {
            add(phpTypes, type.name.toLowerCase(Locale.ROOT),
                    new Def(entry, type.line, null, qualify(type.namespace, null, type.name)));
        }
        for (Decl function : scan.functions) {
            add(phpFunctions, function.name.toLowerCase(Locale.ROOT),
                    new Def(entry, function.line, function.owner,
                            qualify(function.namespace, function.owner, function.name)));
        }
    }

    private static String qualify(String namespace, String owner, String name) {
        StringBuilder label = new StringBuilder();
        if (namespace != null && !namespace.isEmpty()) {
            label.append(namespace).append('\\');
        }
        if (owner != null) {
            label.append(owner).append("::");
        }
        label.append(name);
        return label.toString();
    }

    private void indexPython(String entry, String text) {
        for (Decl decl : pythonDeclarations(text)) {
            Def record = new Def(entry, decl.line, decl.owner,
                    decl.owner == null ? decl.name : decl.owner + "." + decl.name);
            add(pythonByLeaf, decl.name, record);
            if (decl.owner != null) {
                add(pythonByQual, (decl.owner + "." + decl.name).toLowerCase(Locale.ROOT), record);
            }
        }
        String[] lines = text.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String className = ScriptMethodExtractor.pythonClassName(lines[i]);
            if (className != null) {
                add(pythonByLeaf, className, new Def(entry, i + 1, "class", "class " + className));
            }
        }
    }

    private void indexGo(String entry, String text) {
        String[] lines = text.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            Matcher matcher = GO_FUNC.matcher(lines[i]);
            if (!matcher.find()) {
                continue;
            }
            String receiver = matcher.group(1);
            String name = matcher.group(2);
            String base = receiver == null ? null : receiver.substring(receiver.lastIndexOf('.') + 1);
            add(goFunctions, name, new Def(entry, i + 1, base, base == null ? name : base + "." + name));
        }
    }

    private static void add(Map<String, List<Def>> index, String key, Def def) {
        List<Def> defs = index.get(key);
        if (defs == null) {
            defs = new ArrayList<>(2);
            index.put(key, defs);
        }
        if (defs.size() < MAX_CANDIDATES_PER_NAME) {
            defs.add(def);
        }
    }

    private static boolean fileCompatible(String hintFile, String entry) {
        return entry.equals(hintFile) || entry.endsWith("/" + hintFile);
    }

    /**
     * PHP 函数 / 方法定义。{@code fileHint} / {@code classHint} 可为空；按文件、类名收窄后仍不止一个时全部返回，
     * 由调用方列候选。类名为空时顶层函数优先。
     */
    public List<Def> phpFunctions(String method, String fileHint, String classHint) {
        List<Def> defs = phpFunctions.get(method == null ? "" : method.toLowerCase(Locale.ROOT));
        if (defs == null || defs.isEmpty()) {
            return Collections.emptyList();
        }
        List<Def> matched = new ArrayList<>();
        for (Def def : defs) {
            if (fileHint != null && !fileHint.isEmpty() && !fileCompatible(fileHint, def.entry)) {
                continue;
            }
            if (classHint != null && !classHint.isEmpty()
                    && (def.owner == null || !def.owner.equalsIgnoreCase(classHint))) {
                continue;
            }
            matched.add(def);
        }
        if ((classHint == null || classHint.isEmpty()) && matched.size() > 1) {
            List<Def> topLevel = new ArrayList<>();
            for (Def def : matched) {
                if (def.owner == null) {
                    topLevel.add(def);
                }
            }
            if (!topLevel.isEmpty()) {
                return topLevel;
            }
        }
        return matched;
    }

    /** PHP 类 / 接口 / trait / enum 的定义位置。 */
    public List<Def> phpTypes(String simpleName, String fileHint) {
        List<Def> defs = phpTypes.get(simpleName == null ? "" : simpleName.toLowerCase(Locale.ROOT));
        if (defs == null || fileHint == null || fileHint.isEmpty()) {
            return defs == null ? Collections.<Def>emptyList() : defs;
        }
        List<Def> matched = new ArrayList<>();
        for (Def def : defs) {
            if (fileCompatible(fileHint, def.entry)) {
                matched.add(def);
            }
        }
        return matched;
    }

    /**
     * Python 定义。{@code qualifiedName} 可为 {@code func}、{@code Class.method} 或 {@code Outer.Inner.method}：
     * 带类名的按限定名精确取；裸名字先取模块级函数，没有再取类里的同名方法。
     */
    public List<Def> pythonDefs(String qualifiedName, String fileHint) {
        if (qualifiedName == null || qualifiedName.trim().isEmpty()) {
            return Collections.emptyList();
        }
        String wanted = qualifiedName.trim();
        int dot = wanted.lastIndexOf('.');
        List<Def> matched = dot >= 0
                ? pythonByQual.get(wanted.toLowerCase(Locale.ROOT))
                : pythonByLeaf.get(wanted);
        if (matched == null) {
            return Collections.emptyList();
        }
        List<Def> result = new ArrayList<>();
        for (Def def : matched) {
            if (fileHint == null || fileHint.isEmpty() || fileCompatible(fileHint, def.entry)) {
                result.add(def);
            }
        }
        if (dot < 0 && result.size() > 1) {
            List<Def> moduleLevel = new ArrayList<>();
            for (Def def : result) {
                if (def.owner == null) {
                    moduleLevel.add(def);
                }
            }
            if (!moduleLevel.isEmpty()) {
                return moduleLevel;
            }
        }
        return result;
    }

    /**
     * Go 函数 / 方法定义；{@code receiverHint} 为空时只取包级函数。
     *
     * <p>{@code packageHint}（如 {@code internal/service}）只用来在同接收者的多个命中里优先收窄：
     * 条目目录以该包路径结尾，或目录尾段等于包路径尾段（包名通常等于目录名）。收窄后为空则返回
     * 收窄前的全部命中，由调用方列候选。
     */
    public List<Def> goFunctions(String method, String receiverHint, String packageHint) {
        List<Def> defs = goFunctions.get(method);
        if (defs == null) {
            return Collections.emptyList();
        }
        String receiver = receiverHint == null ? "" : receiverHint.replace("(*", "").replace(")", "").trim();
        List<Def> matched = new ArrayList<>();
        for (Def def : defs) {
            if (def.owner == null ? receiver.isEmpty() : def.owner.equals(receiver)) {
                matched.add(def);
            }
        }
        if (packageHint == null || packageHint.trim().isEmpty() || matched.size() <= 1) {
            return matched;
        }
        String pkg = packageHint.trim();
        String tail = pkg.substring(pkg.lastIndexOf('/') + 1);
        List<Def> narrowed = new ArrayList<>();
        for (Def def : matched) {
            int slash = def.entry.lastIndexOf('/');
            String dir = slash >= 0 ? def.entry.substring(0, slash) : "";
            String dirTail = dir.substring(dir.lastIndexOf('/') + 1);
            if (dir.equals(pkg) || dir.endsWith("/" + pkg) || dirTail.equals(tail)) {
                narrowed.add(def);
            }
        }
        return narrowed.isEmpty() ? matched : narrowed;
    }

    /** 两参形态：不带包路径提示。 */
    public List<Def> goFunctions(String method, String receiverHint) {
        return goFunctions(method, receiverHint, null);
    }

    // ── 跨会话缓存：同一制品每条漏洞都会新开会话，索引不必每次重建 ───────────

    private static final int CACHE_ENTRIES = 6;
    private static final Map<String, ScriptDefinitionIndex> CACHE = new LinkedHashMap<String, ScriptDefinitionIndex>(
            CACHE_ENTRIES, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, ScriptDefinitionIndex> eldest) {
            return size() > CACHE_ENTRIES;
        }
    };

    /** 缓存键：归档路径 + 最后修改时间 + 大小；任一项变化即视为不同制品。 */
    public static String cacheKey(String path, long lastModified, long size) {
        return path + "|" + lastModified + "|" + size;
    }

    public static ScriptDefinitionIndex peekCache(String key) {
        if (key == null) {
            return null;
        }
        synchronized (CACHE) {
            return CACHE.get(key);
        }
    }

    public static void cache(String key, ScriptDefinitionIndex index) {
        if (key == null || index == null) {
            return;
        }
        synchronized (CACHE) {
            CACHE.put(key, index);
        }
    }
}
