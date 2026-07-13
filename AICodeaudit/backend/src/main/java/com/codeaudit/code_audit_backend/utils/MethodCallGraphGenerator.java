package com.codeaudit.code_audit_backend.utils;

import com.codeaudit.code_audit_backend.utils.callgraph.JavaImportContext;
import com.codeaudit.code_audit_backend.utils.callgraph.ReflectionBytecodeCallGraphEnhancer;
import com.codeaudit.code_audit_backend.utils.callgraph.ReflectionClassContext;
import com.codeaudit.code_audit_backend.utils.callgraph.ReflectionCallGraphEnhancer;
import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.ConstructorDeclaration;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.InitializerDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.TypeDeclaration;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.MethodReferenceExpr;
import com.github.javaparser.ast.expr.ArrayAccessExpr;
import com.github.javaparser.ast.expr.ArrayCreationExpr;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.BooleanLiteralExpr;
import com.github.javaparser.ast.expr.CastExpr;
import com.github.javaparser.ast.expr.CharLiteralExpr;
import com.github.javaparser.ast.expr.ClassExpr;
import com.github.javaparser.ast.expr.ConditionalExpr;
import com.github.javaparser.ast.expr.DoubleLiteralExpr;
import com.github.javaparser.ast.expr.EnclosedExpr;
import com.github.javaparser.ast.expr.FieldAccessExpr;
import com.github.javaparser.ast.expr.IntegerLiteralExpr;
import com.github.javaparser.ast.expr.LongLiteralExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.NullLiteralExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.expr.SuperExpr;
import com.github.javaparser.ast.expr.ThisExpr;
import com.github.javaparser.ast.expr.UnaryExpr;
import com.github.javaparser.ast.expr.VariableDeclarationExpr;
import com.github.javaparser.ast.stmt.ExplicitConstructorInvocationStmt;
import com.github.javaparser.ast.type.ClassOrInterfaceType;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class MethodCallGraphGenerator {

    private static final Logger log = LoggerFactory.getLogger(MethodCallGraphGenerator.class);
    private static final String IMPL_INDEX_PREFIX = "\u0001impl:";
    private static final String SPRING_COMPONENT_PREFIX = "\u0001spring:";
    private static final String INDEX_VALUE_SEPARATOR = "\n";

    // 方法调用关系图
    private Map<String, Set<String>> methodCallGraph;
    // 当前正在分析的类名
    private String currentClassName;
    // 当前正在分析的方法名
    private String currentMethodName;

    public Map<String, String> methodLine;

    /**
     * 当前正在处理的类的方法索引（方案二·本类）。
     * key: "methodName#argCount"，value: 该方法的完整 key（含真实返回类型）。
     * 只对同一源文件/同一类的方法有效；跨类调用由 globalDeclarationIndex 处理。
     */
    private final Map<String, String> sameClassMethodIndex = new HashMap<>();

    /**
     * 跨文件全局方法声明索引（方案二·跨类）。
     * 在同一个 MethodCallGraphGenerator 实例分析 JAR 中多个 .java 文件时，
     * 每分析一个类就将其方法声明登记此处，供后续处理其他类时查询。
     * key: "FQN.methodName#argCount"（FQN = 全限定类名），
     * value: 完整方法 key（含真实返回类型），null 表示同参数数量重载冲突。
     * <p>
     * 注意：此 Map 不在 analyzeFile/analyzeJavaSource 调用时清空，
     * 与 methodCallGraph（逐文件 clear）的生命周期不同。
     * 若需要分析新项目，请调用 clearGlobalDeclarationIndex()。
     */
    private final Map<String, String> globalDeclarationIndex = new HashMap<>();

    /** 当前文件 import 上下文（含 static import），供无 scope 调用解析。 */
    private JavaImportContext currentImportContext;

    /** 当前类型的反射字段上下文（跨方法 Class/Method 字段绑定）。 */
    private ReflectionClassContext currentReflectionClassContext = ReflectionClassContext.empty();

    /** 清空全局声明索引（在切换新 JAR/新项目时调用）。 */
    public void clearGlobalDeclarationIndex() {
        globalDeclarationIndex.clear();
    }

    /** 获取全局声明索引（供 Phase 2 各 per-file generator 注入）。 */
    public Map<String, String> getGlobalDeclarationIndex() {
        return globalDeclarationIndex;
    }

    public MethodCallGraphGenerator() {
        this.methodCallGraph = new HashMap<>();
        this.methodLine = new HashMap<>();
    }

    /**
     * 两阶段分析：Phase 2 用构造器，接收 Phase 1 预扫描产生的共享全局索引。
     * 该索引由 Map 引用传入，多个 per-file generator 只读共享，不存在冲突。
     *
     * @param sharedGlobalDeclarationIndex Phase 1 预扫描产生的 globalDeclarationIndex
     */
    public MethodCallGraphGenerator(Map<String, String> sharedGlobalDeclarationIndex) {
        this.methodCallGraph = new HashMap<>();
        this.methodLine = new HashMap<>();
        // 将共享索引的所有条目复制进来（保证 per-file generator 相互独立，只读即可）
        if (sharedGlobalDeclarationIndex != null) {
            this.globalDeclarationIndex.putAll(sharedGlobalDeclarationIndex);
        }
    }

    /**
     * 【两阶段 Phase 1】预扫描方法声明，仅填充 globalDeclarationIndex，
     * 不构建 methodCallGraph，不分析任何调用关系。
     * <p>
     * 典型用法：在 Phase 2 线程池分析之前，对所有 .java 文件依次调用此方法。
     * 完成后通过 {@link #getGlobalDeclarationIndex()} 获取完整索引。
     *
     * @param fileBytes .java 文件字节（.class 文件自动跳过，交由 ASM 处理，ASM 无需预扫描）
     * @param className 该文件对应的全限定类名（hint）
     */
    public void preScanDeclarations(byte[] fileBytes, String className) {
        if (fileBytes == null) {
            return;
        }
        if (isClassFile(fileBytes)) {
            preScanClassDeclarations(fileBytes, className);
            return;
        }
        try {
            String src = new String(fileBytes, java.nio.charset.StandardCharsets.UTF_8);
            preScanDeclarationsSource(src, className);
        } catch (Exception e) {
            log.warn("[preScanDeclarations] 跳过 class={}: {}", className, e.getMessage());
        }
    }

    /**
     * 【Phase 1】从 .class 字节码预扫描方法声明，填充 globalDeclarationIndex。
     */
    public void preScanClassDeclarations(byte[] classBytes, String hintClassName) {
        if (classBytes == null || !isClassFile(classBytes)) {
            return;
        }
        try {
            ClassReader classReader = new ClassReader(classBytes);
            ClassNode classNode = new ClassNode();
            classReader.accept(classNode, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            String classFqn = classNode.name != null
                    ? classNode.name.replace('/', '.')
                    : hintClassName;
            registerClassNodeToGlobalIndex(classFqn, classNode);
        } catch (Exception e) {
            log.warn("[preScanClassDeclarations] 跳过 class={}: {}", hintClassName, e.getMessage());
        }
    }

    private void registerClassNodeToGlobalIndex(String classFqn, ClassNode classNode) {
        for (MethodNode method : classNode.methods) {
            if ("<clinit>".equals(method.name)) {
                continue;
            }
            String fullKey = classFqn + "." + method.name + method.desc;
            int argCount = countMethodDescParams(method.desc);
            String globalKey = classFqn + "." + method.name + "#" + argCount;
            if (globalDeclarationIndex.containsKey(globalKey)) {
                globalDeclarationIndex.put(globalKey, null);
            } else {
                globalDeclarationIndex.put(globalKey, fullKey);
            }
        }
    }

    private static int countMethodDescParams(String methodDesc) {
        if (methodDesc == null || !methodDesc.startsWith("(")) {
            return 0;
        }
        int close = methodDesc.indexOf(')');
        if (close < 0) {
            return 0;
        }
        return ReflectionCallGraphEnhancer.countJvmParams(methodDesc.substring(0, close + 1));
    }

    /** 同上，接受字符串源码。 */
    public void preScanDeclarations(String sourceCode, String className) {
        if (sourceCode == null || sourceCode.isEmpty()) return;
        try {
            preScanDeclarationsSource(sourceCode, className);
        } catch (Exception e) {
            log.warn("[preScanDeclarations] 跳过 class={}: {}", className, e.getMessage());
        }
    }

    /** 内部实现：解析 Java 源码，仅登记方法声明到 globalDeclarationIndex。 */
    private void preScanDeclarationsSource(String sourceCode, String hintClassName) {
        if (sourceCode == null || sourceCode.isEmpty() || sourceCode.charAt(0) == '\u0000') return;
        JavaParser javaParser = new JavaParser();
        ParseResult<CompilationUnit> parseResult = javaParser.parse(sourceCode);
        if (!parseResult.isSuccessful() || !parseResult.getResult().isPresent()) return;
        CompilationUnit cu = parseResult.getResult().get();
        String packageName = cu.getPackageDeclaration().map(pd -> pd.getNameAsString()).orElse("");
        Map<String, String> importMap = buildImportMap(cu);
        cu.getTypes().forEach(typeDecl -> {
            String qualifiedClass = packageName.isEmpty()
                    ? typeDecl.getNameAsString()
                    : packageName + "." + typeDecl.getNameAsString();
            registerTypeToGlobalIndex(typeDecl, qualifiedClass, importMap);
        });
    }

    /** 递归登记类型及其嵌套类型的所有方法到 globalDeclarationIndex。 */
    private void registerTypeToGlobalIndex(TypeDeclaration<?> typeDecl,
                                            String qualifiedClass,
                                            Map<String, String> importMap) {
        registerTypeMetadata(typeDecl, qualifiedClass, importMap);
        for (MethodDeclaration md : typeDecl.getMethods()) {
            String fullKey = buildJavaMethodKey(qualifiedClass, md, importMap);
            String globalKey = qualifiedClass + "." + md.getNameAsString() + "#" + md.getParameters().size();
            if (globalDeclarationIndex.containsKey(globalKey)) {
                globalDeclarationIndex.put(globalKey, null); // 重载冲突 → 歧义哨兵
            } else {
                globalDeclarationIndex.put(globalKey, fullKey);
            }
        }
        // 递归处理嵌套类型
        typeDecl.getMembers().forEach(member -> {
            if (member instanceof TypeDeclaration) {
                TypeDeclaration<?> nested = (TypeDeclaration<?>) member;
                registerTypeToGlobalIndex(nested, qualifiedClass + "$" + nested.getNameAsString(), importMap);
            }
        });
    }

    private void registerTypeMetadata(TypeDeclaration<?> typeDecl,
                                      String qualifiedClass,
                                      Map<String, String> importMap) {
        if (isSpringComponentType(typeDecl)) {
            globalDeclarationIndex.put(SPRING_COMPONENT_PREFIX + qualifiedClass, "true");
        }
        if (!(typeDecl instanceof ClassOrInterfaceDeclaration)) {
            return;
        }
        ClassOrInterfaceDeclaration classDecl = (ClassOrInterfaceDeclaration) typeDecl;
        if (classDecl.isInterface()) {
            return;
        }
        for (ClassOrInterfaceType implementedType : classDecl.getImplementedTypes()) {
            String interfaceFqn = resolveTypeNameInContext(
                    implementedType.getNameAsString(), importMap, qualifiedClass);
            addEncodedIndexValue(IMPL_INDEX_PREFIX + interfaceFqn, qualifiedClass);
        }
        for (ClassOrInterfaceType extendedType : classDecl.getExtendedTypes()) {
            String parentFqn = resolveTypeNameInContext(
                    extendedType.getNameAsString(), importMap, qualifiedClass);
            addEncodedIndexValue(IMPL_INDEX_PREFIX + parentFqn, qualifiedClass);
        }
    }

    private static boolean isSpringComponentType(TypeDeclaration<?> typeDecl) {
        return typeDecl.getAnnotations().stream().anyMatch(annotation -> {
            String name = annotation.getNameAsString();
            int dot = name.lastIndexOf('.');
            String simple = dot >= 0 ? name.substring(dot + 1) : name;
            return "Component".equals(simple)
                    || "Service".equals(simple)
                    || "Repository".equals(simple)
                    || "Mapper".equals(simple);
        });
    }

    private void addEncodedIndexValue(String key, String value) {
        String existing = globalDeclarationIndex.get(key);
        if (existing == null || existing.isEmpty()) {
            globalDeclarationIndex.put(key, value);
            return;
        }
        for (String item : existing.split(INDEX_VALUE_SEPARATOR, -1)) {
            if (value.equals(item)) {
                return;
            }
        }
        globalDeclarationIndex.put(key, existing + INDEX_VALUE_SEPARATOR + value);
    }

    public static List<String> findImplementationMethodTargets(Map<String, String> index,
                                                               String interfaceFqn,
                                                               String methodName,
                                                               int argCount,
                                                               int maxTargets) {
        if (index == null || interfaceFqn == null || methodName == null || maxTargets <= 0) {
            return Collections.emptyList();
        }
        String encodedImpls = index.get(IMPL_INDEX_PREFIX + interfaceFqn);
        if (encodedImpls == null || encodedImpls.isEmpty()) {
            return Collections.emptyList();
        }
        String[] impls = encodedImpls.split(INDEX_VALUE_SEPARATOR, -1);
        if (impls.length > maxTargets) {
            return Collections.emptyList();
        }
        List<String> targets = new ArrayList<String>();
        for (String impl : impls) {
            if (impl == null || impl.isEmpty()) {
                continue;
            }
            String globalKey = impl + "." + methodName + "#" + argCount;
            if (!index.containsKey(globalKey)) {
                continue;
            }
            String exactMethod = index.get(globalKey);
            if (exactMethod != null) {
                targets.add(exactMethod);
            }
        }
        return targets;
    }

    // ═══════════════════════════════════════════════════════════════════════
    // ASM 字节码分析（.class 文件）
    // ═══════════════════════════════════════════════════════════════════════

    public Map<String, Set<String>> analyzeJar(String jarFilePath) {
        try (JarFile jarFile = new JarFile(jarFilePath)) {
            jarFile.stream().forEach(entry -> {
                if (entry.getName().endsWith(".class") && !entry.isDirectory()) {
                    try {
                        analyzeClass(jarFile, entry);
                    } catch (IOException e) {
                        log.warn("分析 JAR 类文件失败 entry={}", entry.getName(), e);
                    }
                }
            });
        } catch (IOException e) {
            log.warn("分析 JAR 失败 path={}", jarFilePath, e);
        }
        return methodCallGraph;
    }

    private void analyzeClass(JarFile jarFile, JarEntry entry) throws IOException {
        try (InputStream inputStream = jarFile.getInputStream(entry)) {
            ClassReader classReader = new ClassReader(inputStream);
            currentClassName = entry.getName().replace(".class", "").replace('/', '.');
            ClassVisitor classVisitor = new MethodCallClassVisitor(Opcodes.ASM9);
            classReader.accept(classVisitor, ClassReader.EXPAND_FRAMES);
        }
    }

    public Map<String, Set<String>> analyzeClass(byte[] classBytes, String className) {
        methodCallGraph.clear();
        currentClassName = className;
        try {
            ClassReader classReader = new ClassReader(classBytes);
            ClassNode classNode = new ClassNode();
            classReader.accept(classNode, ClassReader.EXPAND_FRAMES);
            currentClassName = classNode.name.replace('/', '.');

            for (MethodNode method : classNode.methods) {
                if ("<clinit>".equals(method.name)) {
                    continue;
                }
                String callerKey = currentClassName + "." + method.name + method.desc;
                Set<String> callees = methodCallGraph.computeIfAbsent(callerKey, k -> new HashSet<String>());

                if (method.instructions != null) {
                    for (org.objectweb.asm.tree.AbstractInsnNode insn : method.instructions) {
                        if (insn instanceof MethodInsnNode) {
                            MethodInsnNode min = (MethodInsnNode) insn;
                            if ("<clinit>".equals(min.name)) {
                                continue;
                            }
                            String ownerClassName = min.owner.replace('/', '.');
                            String calledMethodFullName = ownerClassName + "." + min.name + min.desc;
                            callees.add(calledMethodFullName);
                            methodCallGraph.putIfAbsent(calledMethodFullName, new HashSet<String>());
                        }
                    }
                }

                ReflectionBytecodeCallGraphEnhancer.enhance(
                        method, callerKey, globalDeclarationIndex, callees);
            }
        } catch (Exception e) {
            log.warn("分析类 class={} 时出错: {}", className, e.getMessage());
        }
        return methodCallGraph;
    }

    public String generateDotGraph() {
        StringBuilder dotBuilder = new StringBuilder();
        dotBuilder.append("digraph MethodCallGraph {\n");
        dotBuilder.append("    rankdir=LR;\n");
        dotBuilder.append("    node [shape=box, style=filled, fillcolor=lightblue];\n\n");
        for (Map.Entry<String, Set<String>> entry : methodCallGraph.entrySet()) {
            String method = entry.getKey();
            Set<String> calledMethods = entry.getValue();
            for (String calledMethod : calledMethods) {
                dotBuilder.append(String.format("    \"%s\" -> \"%s\";\n", method, calledMethod));
            }
        }
        dotBuilder.append("}\n");
        return dotBuilder.toString();
    }

    public void saveDotGraph(String outputPath) throws IOException {
        Files.write(Paths.get(outputPath), generateDotGraph().getBytes());
    }

    private class MethodCallClassVisitor extends ClassVisitor {
        public MethodCallClassVisitor(int api) { super(api); }

        /**
         * 从字节码中直接读取真实的全限定类名（package + 类名），
         * 而不依赖调用方传入的路径推导值，避免 "Vul.src.main.java.com.xxx" 这类错误前缀。
         */
        @Override
        public void visit(int version, int access, String name, String signature,
                          String superName, String[] interfaces) {
            // name 格式为 JVM 内部格式（/分隔），转换为 . 分隔的全限定名
            currentClassName = name.replace('/', '.');
            super.visit(version, access, name, signature, superName, interfaces);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor,
                                         String signature, String[] exceptions) {
            currentMethodName = name + descriptor;
            String methodFullName = currentClassName + "." + currentMethodName;
            methodCallGraph.putIfAbsent(methodFullName, new HashSet<>());
            return new MethodCallMethodVisitor(api, null);
        }
    }

    private class MethodCallMethodVisitor extends MethodVisitor {
        public MethodCallMethodVisitor(int api, MethodVisitor mv) { super(api, mv); }

        @Override
        public void visitMethodInsn(int opcode, String owner, String name,
                                     String descriptor, boolean isInterface) {
            if (name.equals("<clinit>")) return;
            String ownerClassName = owner.replace('/', '.');
            String calledMethodFullName = ownerClassName + "." + name + descriptor;
            String currentMethodFullName = currentClassName + "." + currentMethodName;
            methodCallGraph.get(currentMethodFullName).add(calledMethodFullName);
            methodCallGraph.putIfAbsent(calledMethodFullName, new HashSet<>());
        }

        @Override
        public void visitLineNumber(int line, org.objectweb.asm.Label start) {
            methodLine.putIfAbsent(currentClassName + "." + currentMethodName, String.valueOf(line));
            super.visitLineNumber(line, start);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // Java 源文件分析（JavaParser）—— 与 analyzeClass(byte[], String) 格式兼容
    // ═══════════════════════════════════════════════════════════════════════

    private static boolean isClassFile(byte[] bytes) {
        return bytes != null && bytes.length >= 4
                && (bytes[0] & 0xFF) == 0xCA
                && (bytes[1] & 0xFF) == 0xFE
                && (bytes[2] & 0xFF) == 0xBA
                && (bytes[3] & 0xFF) == 0xBE;
    }

    public Map<String, Set<String>> analyzeFile(byte[] fileBytes, String className) {
        if (isClassFile(fileBytes)) {
            return analyzeClass(fileBytes, className);
        } else {
            return analyzeJavaSource(fileBytes, className);
        }
    }

    public Map<String, Set<String>> analyzeJavaSource(byte[] javaSourceBytes, String className) {
        methodCallGraph.clear();
        currentClassName = className;
        try {
            String src = new String(javaSourceBytes, StandardCharsets.UTF_8);
            doAnalyzeJavaSource(src, className);
        } catch (Exception e) {
            log.warn("分析 Java 源文件 class={} 时出错: {}", className, e.getMessage());
        }
        return methodCallGraph;
    }

    public Map<String, Set<String>> analyzeJavaSource(String sourceCode, String className) {
        methodCallGraph.clear();
        currentClassName = className;
        try {
            doAnalyzeJavaSource(sourceCode, className);
        } catch (Exception e) {
            log.warn("分析 Java 源码 class={} 时出错: {}", className, e.getMessage());
        }
        return methodCallGraph;
    }

    /** 内部实现：解析源码并遍历 AST 提取调用关系（全量覆盖版） */
    private void doAnalyzeJavaSource(String sourceCode, String hintClassName) {
        if (sourceCode == null || sourceCode.isEmpty() || sourceCode.charAt(0) == '\u0000') {
            log.warn("跳过非 Java 文本内容 class={}", hintClassName);
            return;
        }
        JavaParser javaParser = new JavaParser();
        ParseResult<CompilationUnit> parseResult = javaParser.parse(sourceCode);
        if (!parseResult.isSuccessful() || !parseResult.getResult().isPresent()) {
            log.warn("JavaParser 解析失败 class={} problems={}", hintClassName, parseResult.getProblems());
            return;
        }
        CompilationUnit cu = parseResult.getResult().get();

        String packageName = cu.getPackageDeclaration()
                .map(pd -> pd.getNameAsString()).orElse("");

        this.currentImportContext = JavaImportContext.from(cu);
        Map<String, String> importMap = currentImportContext.getTypeImports();

        cu.getTypes().forEach(typeDecl -> {
            String qualifiedClass = packageName.isEmpty()
                    ? typeDecl.getNameAsString()
                    : packageName + "." + typeDecl.getNameAsString();
            visitJavaTypeDecl(typeDecl, qualifiedClass, importMap);
        });
    }

    /**
     * 递归处理类/接口/枚举/记录中的所有可调用成员，覆盖：
     *  1. 普通方法（MethodDeclaration）
     *  2. 构造方法（ConstructorDeclaration）
     *  3. 静态/实例初始化块（InitializerDeclaration）
     *  4. 字段初始化器（FieldDeclaration with initializer）
     *  5. 匿名类体（ObjectCreationExpr with anonymous body → 递归）
     *  6. 嵌套类型（TypeDeclaration → 递归）
     *
     * 每个"可调用体"内采集：
     *  a. MethodCallExpr         — 普通方法调用
     *  b. ObjectCreationExpr     — 构造方法调用（new Foo()）
     *  c. MethodReferenceExpr    — 方法引用（Foo::bar、this::bar）
     *  d. ExplicitConstructorInvocationStmt — super()/this() 构造器委托
     */
    private void visitJavaTypeDecl(TypeDeclaration<?> typeDecl,
                                    String qualifiedClass,
                                    Map<String, String> importMap) {

        // ── 字段类型映射（变量名 → FQN），用于解析实例方法调用的 owner ──
        Map<String, String> fieldTypeMap = buildFieldTypeMap(typeDecl, importMap);

        Map<String, String> staticStringFields =
                ReflectionCallGraphEnhancer.collectStaticStringFieldsForType(typeDecl);
        currentReflectionClassContext = ReflectionClassContext.collect(
                typeDecl, qualifiedClass, ReflectionCallGraphEnhancer.packageFromFqn(qualifiedClass),
                importMap, staticStringFields);

        // ── 0. 预建本类方法索引（方案二：精确返回类型）──────────────────────
        // key: "methodName#argCount"，value: 完整方法 key（含真实返回类型描述符）。
        //   若多个重载具有相同名称+参数数量（例如 native void sink(int i) 与 sink(String s)），
        //   则该 key 标记为歧义（value = null），buildCalledMethodKey 遇到歧义时回退到
        //   正常参数类型推断路径，不影响正确性。
        sameClassMethodIndex.clear();
        for (MethodDeclaration md : typeDecl.getMethods()) {
            String fullKey = buildJavaMethodKey(qualifiedClass, md, importMap);
            // ① 本类索引（仅限 methodName#argCount，方法 key 前缀为当前类）
            String shortKey = md.getNameAsString() + "#" + md.getParameters().size();
            if (sameClassMethodIndex.containsKey(shortKey)) {
                sameClassMethodIndex.put(shortKey, null); // 重载冲突 → 歧义哨兵
            } else {
                sameClassMethodIndex.put(shortKey, fullKey);
            }
            // ② 全局索引（FQN.methodName#argCount，跨文件可见）
            String globalKey = qualifiedClass + "." + md.getNameAsString() + "#" + md.getParameters().size();
            if (globalDeclarationIndex.containsKey(globalKey)) {
                globalDeclarationIndex.put(globalKey, null); // 重载冲突 → 歧义哨兵
            } else {
                globalDeclarationIndex.put(globalKey, fullKey);
            }
        }

        // ── 1. 字段声明初始化器 ──
        typeDecl.getFields().forEach(field -> {
            // 静态字段 → <clinit>，实例字段 → <field_init>（合并到 <init> 语义）
            String initKey = field.isStatic()
                    ? qualifiedClass + ".<clinit>()V"
                    : qualifiedClass + ".<field_init>()V";
            field.getVariables().forEach(var ->
                    var.getInitializer().ifPresent(init -> {
                        methodCallGraph.putIfAbsent(initKey, new HashSet<>());
                        collectCallsFromNode(init, initKey, qualifiedClass, importMap, fieldTypeMap, null);
                    })
            );
        });

        // ── 2. 静态/实例初始化块 ──
        typeDecl.getMembers().forEach(member -> {
            if (!(member instanceof InitializerDeclaration)) return;
            InitializerDeclaration initDecl = (InitializerDeclaration) member;
            String initKey = initDecl.isStatic()
                    ? qualifiedClass + ".<clinit>()V"
                    : qualifiedClass + ".<init_block>()V";
            methodCallGraph.putIfAbsent(initKey, new HashSet<>());
            initDecl.getBegin().ifPresent(pos -> methodLine.putIfAbsent(initKey, String.valueOf(pos.line)));
            collectCallsFromNode(initDecl.getBody(), initKey, qualifiedClass,
                    importMap, fieldTypeMap, null);
        });

        // ── 3. 普通方法 ──
        for (MethodDeclaration md : typeDecl.getMethods()) {
            String methodKey = buildJavaMethodKey(qualifiedClass, md, importMap);
            methodCallGraph.putIfAbsent(methodKey, new HashSet<>());
            md.getBegin().ifPresent(pos -> methodLine.putIfAbsent(methodKey, String.valueOf(pos.line)));

            Map<String, String> localTypeMap = buildLocalTypeMap(fieldTypeMap, md.getParameters(), md, importMap);
            collectCallsFromNode(md, methodKey, qualifiedClass, importMap, localTypeMap, md);
        }

        // ── 4. 构造方法 ──
        for (ConstructorDeclaration cd : typeDecl.getConstructors()) {
            String ctorKey = buildJavaConstructorKey(qualifiedClass, cd, importMap);
            methodCallGraph.putIfAbsent(ctorKey, new HashSet<>());
            cd.getBegin().ifPresent(pos -> methodLine.putIfAbsent(ctorKey, String.valueOf(pos.line)));

            Map<String, String> localTypeMap = buildLocalTypeMap(fieldTypeMap, cd.getParameters(), cd, importMap);
            collectCallsFromNode(cd, ctorKey, qualifiedClass, importMap, localTypeMap, cd);

            // super(...)/this(...) 构造器委托
            cd.findAll(ExplicitConstructorInvocationStmt.class).forEach(eci -> {
                StringBuilder desc = new StringBuilder("(");
                eci.getArguments().forEach(arg -> desc.append(inferArgJvmType(arg, importMap)));
                desc.append(")V");
                String delegateName = eci.isThis()
                        ? qualifiedClass + ".<init>" + desc        // this(...)
                        : "super.<init>" + desc;                   // super(...)
                methodCallGraph.computeIfAbsent(ctorKey, k -> new HashSet<>()).add(delegateName);
                methodCallGraph.putIfAbsent(delegateName, new HashSet<>());
            });
        }

        // ── 5. 递归处理嵌套类型（内部类、静态嵌套类） ──
        typeDecl.getMembers().forEach(member -> {
            if (member instanceof TypeDeclaration) {
                TypeDeclaration<?> nested = (TypeDeclaration<?>) member;
                visitJavaTypeDecl(nested,
                        qualifiedClass + "$" + nested.getNameAsString(), importMap);
            }
        });
    }

    /**
     * 从给定 AST 节点树中采集方法调用、构造调用、方法引用，
     * 写入 {@code callerKey} 对应的调用关系集合。
     * <p>
     * scopeNode：用于 isInsideAnonymousClass 边界判断；传 null 时不过滤。
     */
    private void collectCallsFromNode(Node rootNode,
                                       String callerKey,
                                       String callerClass,
                                       Map<String, String> importMap,
                                       Map<String, String> localTypeMap,
                                       Node scopeNode) {
        // a. MethodCallExpr — 跳过匿名类内部（由 visitAnonymousClassBody 单独处理）
        rootNode.findAll(MethodCallExpr.class).forEach(call -> {
            if (scopeNode != null && isInsideAnonymousClass(call, scopeNode)) return;
            String calledKey = buildCalledMethodKey(callerClass, call, importMap, localTypeMap);
            methodCallGraph.computeIfAbsent(callerKey, k -> new HashSet<>()).add(calledKey);
            methodCallGraph.putIfAbsent(calledKey, new HashSet<>());
        });

        // b. ObjectCreationExpr — new Foo() → Foo.<init>(...)V
        rootNode.findAll(ObjectCreationExpr.class).forEach(oce -> {
            if (scopeNode != null && isInsideAnonymousClass(oce, scopeNode)) return;

            if (oce.getAnonymousClassBody().isPresent()) {
                // 匿名类：为其创建独立节点并递归采集其方法
                String anonClass = callerClass + "$" + oce.getType().getNameAsString() + "_anon_"
                        + oce.getBegin().map(p -> String.valueOf(p.line)).orElse("0");
                visitAnonymousClassBody(oce, anonClass, callerClass, importMap, localTypeMap);
                // 调用关系：callerKey → anonClass.<init>()V
                String anonCtorKey = anonClass + ".<init>()V";
                methodCallGraph.computeIfAbsent(callerKey, k -> new HashSet<>()).add(anonCtorKey);
                methodCallGraph.putIfAbsent(anonCtorKey, new HashSet<>());
            } else {
                String ctorKey = buildObjectCreationKey(oce, importMap);
                methodCallGraph.computeIfAbsent(callerKey, k -> new HashSet<>()).add(ctorKey);
                methodCallGraph.putIfAbsent(ctorKey, new HashSet<>());
            }
        });

        // c. MethodReferenceExpr — Foo::bar、this::method、super::method
        rootNode.findAll(MethodReferenceExpr.class).forEach(mre -> {
            if (scopeNode != null && isInsideAnonymousClass(mre, scopeNode)) return;
            String refKey = buildMethodReferenceKey(callerClass, mre, importMap, localTypeMap);
            methodCallGraph.computeIfAbsent(callerKey, k -> new HashSet<>()).add(refKey);
            methodCallGraph.putIfAbsent(refKey, new HashSet<>());
        });

        Set<String> callerCallees = methodCallGraph.computeIfAbsent(callerKey, k -> new HashSet<>());
        ReflectionCallGraphEnhancer.enhance(
                rootNode,
                callerKey,
                callerClass,
                ReflectionCallGraphEnhancer.packageFromFqn(callerClass),
                importMap,
                globalDeclarationIndex,
                callerCallees,
                currentReflectionClassContext);
    }

    /**
     * 递归处理匿名类体：为匿名类的每个方法创建独立节点，并采集其内部调用。
     */
    private void visitAnonymousClassBody(ObjectCreationExpr oce,
                                          String anonClass,
                                          String callerClass,
                                          Map<String, String> importMap,
                                          Map<String, String> parentLocalTypeMap) {
        oce.getAnonymousClassBody().ifPresent(body -> body.forEach(member -> {
            if (member instanceof MethodDeclaration) {
                MethodDeclaration md = (MethodDeclaration) member;
                String methodKey = buildJavaMethodKey(anonClass, md, importMap);
                methodCallGraph.putIfAbsent(methodKey, new HashSet<>());
                md.getBegin().ifPresent(pos -> methodLine.putIfAbsent(methodKey, String.valueOf(pos.line)));

                Map<String, String> localTypeMap = buildLocalTypeMap(
                        parentLocalTypeMap, md.getParameters(), md, importMap);
                collectCallsFromNode(md, methodKey, anonClass, importMap, localTypeMap, md);
            } else if (member instanceof ConstructorDeclaration) {
                ConstructorDeclaration cd = (ConstructorDeclaration) member;
                String ctorKey = buildJavaConstructorKey(anonClass, cd, importMap);
                methodCallGraph.putIfAbsent(ctorKey, new HashSet<>());
                Map<String, String> localTypeMap = buildLocalTypeMap(
                        parentLocalTypeMap, cd.getParameters(), cd, importMap);
                collectCallsFromNode(cd, ctorKey, anonClass, importMap, localTypeMap, cd);
            } else if (member instanceof TypeDeclaration) {
                // 匿名类内部嵌套类，递归
                TypeDeclaration<?> nested = (TypeDeclaration<?>) member;
                visitJavaTypeDecl(nested, anonClass + "$" + nested.getNameAsString(), importMap);
            }
        }));
    }

    /**
     * 判断节点 node 是否位于某个匿名类体（ObjectCreationExpr with anonymous body）内部，
     * 且该匿名类层次在 scopeNode 之内（即属于"内层"而非"当前层"的调用）。
     */
    private static boolean isInsideAnonymousClass(Node node, Node scopeNode) {
        Node parent = node.getParentNode().orElse(null);
        while (parent != null && parent != scopeNode) {
            if (parent instanceof ObjectCreationExpr) {
                ObjectCreationExpr oce = (ObjectCreationExpr) parent;
                if (oce.getAnonymousClassBody().isPresent()) return true;
            }
            parent = parent.getParentNode().orElse(null);
        }
        return false;
    }

    // ────────────────────────────────────────────────────────────────────────
    // 类型映射构建辅助方法
    // ────────────────────────────────────────────────────────────────────────

    /** 构建字段名 → FQN 映射 */
    private static Map<String, String> buildFieldTypeMap(TypeDeclaration<?> typeDecl,
                                                          Map<String, String> importMap) {
        Map<String, String> fieldTypeMap = new HashMap<>();
        typeDecl.getFields().forEach(field -> {
            field.getVariables().forEach(var -> fieldTypeMap.put(
                    var.getNameAsString(),
                    resolveTypeNamePreserveGenerics(var.getType().asString(), importMap)));
        });
        return fieldTypeMap;
    }

    /**
     * 构建局部类型映射：继承字段映射，再叠加参数和方法体内的局部变量声明。
     *
     * @param baseMap    字段类型映射（作为 base）
     * @param params     方法/构造器参数列表
     * @param bodyNode   方法/构造器 AST 节点（用于 findAll VariableDeclarationExpr）
     * @param importMap  import 映射
     */
    private static Map<String, String> buildLocalTypeMap(Map<String, String> baseMap,
                                                          Iterable<Parameter> params,
                                                          Node bodyNode,
                                                          Map<String, String> importMap) {
        Map<String, String> localTypeMap = new HashMap<>(baseMap);
        params.forEach(param -> {
            String paramType = param.getType().asString();
            if (param.isVarArgs()) paramType += "[]";
            localTypeMap.put(param.getNameAsString(), resolveTypeNamePreserveGenerics(paramType, importMap));
        });
        bodyNode.findAll(VariableDeclarationExpr.class).forEach(varDecl -> {
            varDecl.getVariables().forEach(var ->
                    localTypeMap.putIfAbsent(
                            var.getNameAsString(),
                            resolveTypeNamePreserveGenerics(var.getType().asString(), importMap)));
        });
        return localTypeMap;
    }

    // ────────────────────────────────────────────────────────────────────────
    // Key 构建辅助方法
    // ────────────────────────────────────────────────────────────────────────

    /** new Foo(args) → Foo.<init>(argTypes...)V */
    private String buildObjectCreationKey(ObjectCreationExpr oce, Map<String, String> importMap) {
        String typeName = oce.getType().getNameAsString();
        String resolved = resolveTypeName(typeName, importMap);
        StringBuilder desc = new StringBuilder("(");
        oce.getArguments().forEach(arg -> desc.append(inferArgJvmType(arg, importMap)));
        desc.append(")V");
        return resolved + ".<init>" + desc;
    }

    /**
     * Foo::bar、this::bar、super::bar → owner.bar(...)Ljava/lang/Object;
     * 方法引用不携带参数类型，使用无参占位描述符。
     */
    private String buildMethodReferenceKey(String callerClass,
                                            MethodReferenceExpr mre,
                                            Map<String, String> importMap,
                                            Map<String, String> localTypeMap) {
        String identifier = mre.getIdentifier(); // 被引用的方法名，或 "new"
        Expression scope = mre.getScope();
        String owner;

        if (scope instanceof ThisExpr) {
            owner = callerClass;
        } else if (scope instanceof SuperExpr) {
            owner = "super";
        } else {
            String raw = scope.toString();
            int ltIdx = raw.indexOf('<');
            if (ltIdx != -1) raw = raw.substring(0, ltIdx).trim();
            if (importMap != null && importMap.containsKey(raw)) {
                owner = importMap.get(raw);
            } else if (localTypeMap != null && localTypeMap.containsKey(raw)) {
                owner = localTypeMap.get(raw);
            } else if (raw.contains(".")) {
                owner = raw;
            } else {
                owner = raw;
            }
        }

        if ("new".equals(identifier)) {
            // Foo::new → constructor reference
            return owner + ".<init>()V";
        }
        // 方法引用无法获知精确返回类型，追加 Object 占位符与 ASM key 格式结构保持一致
        return owner + "." + identifier + "()Ljava/lang/Object;";
    }

    /**
     * 构建被调用方法的 key（JVM 描述符格式）。
     *
     * owner 解析优先级（已增强）：
     *   1. ThisExpr  scope   → 当前类 callerClassName
     *   2. SuperExpr scope   → "super"（父类未知时的占位）
     *   3. importMap         → scope 是已 import 的类名（如静态工具类 Math.abs()）
     *   4. localTypeMap      → scope 是字段/参数/局部变量名
     *   5. scope 原始字符串  → best-effort fallback
     *   无 scope             → implicit this → callerClassName
     */
    private String buildCalledMethodKey(String callerClassName, MethodCallExpr callExpr,
                                         Map<String, String> importMap,
                                         Map<String, String> localTypeMap) {
        String methodName = callExpr.getNameAsString();
        String owner;

        if (callExpr.getScope().isPresent()) {
            Expression scope = callExpr.getScope().get();

            if (scope instanceof ThisExpr) {
                // this.xxx() → 当前类
                owner = callerClassName;
            } else if (scope instanceof SuperExpr) {
                // super.xxx() → 父类（FQN 未知，用 "super" 占位）
                owner = "super";
            } else {
                String scopeStr = scope.toString();
                int ltIdx = scopeStr.indexOf('<');
                String raw = (ltIdx != -1) ? scopeStr.substring(0, ltIdx).trim() : scopeStr;

                if (importMap != null && importMap.containsKey(raw)) {
                    // 1. scope 是已 import 的类名（静态调用/工具类）
                    owner = importMap.get(raw);
                } else if (localTypeMap != null && localTypeMap.containsKey(raw)) {
                    // 2. scope 是字段/参数/局部变量名 → 使用其声明类型
                    owner = localTypeMap.get(raw);
                } else if (raw.equals("this")) {
                    owner = callerClassName;
                } else if (raw.equals("super")) {
                    owner = "super";
                } else {
                    // 3. 无法解析 → 保留原始字符串（best-effort）
                    owner = raw;
                }
            }
        } else {
            String staticOwner = currentImportContext != null
                    ? currentImportContext.resolveStaticCallOwner(methodName) : null;
            if (staticOwner != null) {
                String globalKey = callerClassName + "." + methodName + "#" + callExpr.getArguments().size();
                if (globalDeclarationIndex.containsKey(globalKey)
                        && globalDeclarationIndex.get(globalKey) != null) {
                    owner = callerClassName;
                } else {
                    owner = staticOwner;
                }
            } else {
                owner = callerClassName;
            }
        }

        StringBuilder descriptor = new StringBuilder("(");
        callExpr.getArguments().forEach(arg -> descriptor.append(inferArgJvmType(arg, importMap, localTypeMap)));
        // 外部/未解析调用：追加 Object 返回类型占位符，与 ASM key 格式结构保持一致
        String returnType = inferKnownMethodReturnType(owner, methodName, callExpr, importMap, localTypeMap);
        descriptor.append(')').append(returnType != null ? returnType : "Ljava/lang/Object;");

        // ── 方案二·本类：本类方法返回类型精确修正 ──────────────────────────────
        if (owner.equals(callerClassName)) {
            String shortKey = methodName + "#" + callExpr.getArguments().size();
            String exactKey = sameClassMethodIndex.get(shortKey);
            if (exactKey != null) {
                return exactKey;
            }
        }

        // ── 方案二·跨类：全局声明索引查找（跨文件 .java 分析时生效）────────────
        // 若 globalDeclarationIndex 中已经登记了 owner 类的方法声明（即该类的
        // .java 文件已先于当前文件被分析），则直接返回其精确 key（含真实返回类型）。
        // 重载冲突（null 哨兵）或未登记（owner 是外部库/尚未分析）时回落到 Object 占位。
        {
            String globalKey = owner + "." + methodName + "#" + callExpr.getArguments().size();
            if (globalDeclarationIndex.containsKey(globalKey)) {
                String exactKeyFromGlobal = globalDeclarationIndex.get(globalKey);
                if (exactKeyFromGlobal != null) {
                    return exactKeyFromGlobal;
                }
            }
        }

        return owner + "." + methodName + descriptor;
    }

    private String buildJavaMethodKey(String className, MethodDeclaration md,
                                       Map<String, String> importMap) {
        StringBuilder descriptor = new StringBuilder("(");
        for (Parameter param : md.getParameters()) {
            String typeStr = param.getType().asString();
            if (param.isVarArgs()) typeStr += "[]";
            descriptor.append(toJvmType(typeStr, importMap));
        }
        // 追加返回类型，与 ASM 字节码解析生成的 key 格式保持一致：
        // className.methodName(paramDescriptor)ReturnTypeDescriptor
        descriptor.append(')');
        descriptor.append(toJvmType(md.getType().asString(), importMap));
        return className + "." + md.getNameAsString() + descriptor;
    }

    private String buildJavaConstructorKey(String className, ConstructorDeclaration cd,
                                            Map<String, String> importMap) {
        StringBuilder descriptor = new StringBuilder("(");
        for (Parameter param : cd.getParameters()) {
            String typeStr = param.getType().asString();
            if (param.isVarArgs()) typeStr += "[]";
            descriptor.append(toJvmType(typeStr, importMap));
        }
        descriptor.append(")V");
        return className + ".<init>" + descriptor;
    }

    // ────────────────────────────────────────────────────────────────────────
    // JVM 描述符工具方法
    // ────────────────────────────────────────────────────────────────────────

    private static Map<String, String> buildImportMap(CompilationUnit cu) {
        return JavaImportContext.from(cu).getTypeImports();
    }

    private static String resolveTypeName(String simpleType, Map<String, String> importMap) {
        if (simpleType == null || simpleType.isEmpty()) return simpleType;
        int ltIdx = simpleType.indexOf('<');
        String raw = (ltIdx != -1) ? simpleType.substring(0, ltIdx).trim() : simpleType;
        while (raw.endsWith("[]")) {
            raw = raw.substring(0, raw.length() - 2).trim();
        }
        if (raw.contains(".")) return raw;
        if (importMap != null && importMap.containsKey(raw)) return importMap.get(raw);
        switch (raw) {
            case "String":  return "java.lang.String";
            case "Integer": return "java.lang.Integer";
            case "Long":    return "java.lang.Long";
            case "Boolean": return "java.lang.Boolean";
            case "Object":  return "java.lang.Object";
            case "List":    return "java.util.List";
            case "Map":     return "java.util.Map";
            case "Set":     return "java.util.Set";
        }
        return raw;
    }

    private static String resolveTypeNamePreserveGenerics(String typeName, Map<String, String> importMap) {
        if (typeName == null || typeName.isEmpty()) {
            return typeName;
        }
        String type = typeName.trim();
        String arraySuffix = "";
        while (type.endsWith("[]")) {
            arraySuffix += "[]";
            type = type.substring(0, type.length() - 2).trim();
        }
        int ltIdx = type.indexOf('<');
        String genericSuffix = ltIdx != -1 ? type.substring(ltIdx) : "";
        String raw = ltIdx != -1 ? type.substring(0, ltIdx).trim() : type;
        String resolvedRaw = resolveTypeName(raw, importMap);
        return resolvedRaw + genericSuffix + arraySuffix;
    }

    private static String resolveTypeNameInContext(String simpleType,
                                                   Map<String, String> importMap,
                                                   String currentClassFqn) {
        String resolved = resolveTypeName(simpleType, importMap);
        if (resolved == null || resolved.contains(".")) {
            return resolved;
        }
        int dot = currentClassFqn != null ? currentClassFqn.lastIndexOf('.') : -1;
        if (dot > 0 && !resolved.isEmpty() && Character.isUpperCase(resolved.charAt(0))) {
            return currentClassFqn.substring(0, dot + 1) + resolved;
        }
        return resolved;
    }

    private static String toJvmType(String javaType, Map<String, String> importMap) {
        if (javaType == null || javaType.isEmpty()) return "V";
        String type = javaType.trim();
        // byte[] 特殊处理：使用 Lbyte[]; 格式（与 Neo4j key 保持一致）
        if (type.equals("byte[]") || type.equals("byte...")) return "Lbyte[];";
        if (type.endsWith("...")) return "[" + toJvmType(type.substring(0, type.length() - 3).trim(), importMap);
        if (type.endsWith("[]"))  return "[" + toJvmType(type.substring(0, type.length() - 2).trim(), importMap);
        int ltIdx = type.indexOf('<');
        if (ltIdx != -1) type = type.substring(0, ltIdx).trim();
        switch (type) {
            case "void":    return "V";
            case "boolean": return "Z";
            case "byte":    return "B";
            case "char":    return "C";
            case "short":   return "S";
            case "int":     return "I";
            case "long":    return "J";
            case "float":   return "F";
            case "double":  return "D";
        }
        if (type.contains(".")) return "L" + type.replace('.', '/') + ";";
        if (importMap != null) {
            String fqn = importMap.get(type);
            if (fqn != null) return "L" + fqn.replace('.', '/') + ";";
        }
        // java.lang
        switch (type) {
            case "Object":           return "Ljava/lang/Object;";
            case "String":           return "Ljava/lang/String;";
            case "Boolean":          return "Ljava/lang/Boolean;";
            case "Byte":             return "Ljava/lang/Byte;";
            case "Character":        return "Ljava/lang/Character;";
            case "Short":            return "Ljava/lang/Short;";
            case "Integer":          return "Ljava/lang/Integer;";
            case "Long":             return "Ljava/lang/Long;";
            case "Float":            return "Ljava/lang/Float;";
            case "Double":           return "Ljava/lang/Double;";
            case "Number":           return "Ljava/lang/Number;";
            case "Comparable":       return "Ljava/lang/Comparable;";
            case "Iterable":         return "Ljava/lang/Iterable;";
            case "Runnable":         return "Ljava/lang/Runnable;";
            case "Thread":           return "Ljava/lang/Thread;";
            case "Exception":        return "Ljava/lang/Exception;";
            case "Throwable":        return "Ljava/lang/Throwable;";
            case "RuntimeException": return "Ljava/lang/RuntimeException;";
            case "Error":            return "Ljava/lang/Error;";
            case "StringBuilder":    return "Ljava/lang/StringBuilder;";
            case "StringBuffer":     return "Ljava/lang/StringBuffer;";
            case "Class":            return "Ljava/lang/Class;";
            case "Enum":             return "Ljava/lang/Enum;";
            case "Void":             return "Ljava/lang/Void;";
        }
        // java.util
        switch (type) {
            case "List":          return "Ljava/util/List;";
            case "ArrayList":     return "Ljava/util/ArrayList;";
            case "LinkedList":    return "Ljava/util/LinkedList;";
            case "Set":           return "Ljava/util/Set;";
            case "HashSet":       return "Ljava/util/HashSet;";
            case "TreeSet":       return "Ljava/util/TreeSet;";
            case "LinkedHashSet": return "Ljava/util/LinkedHashSet;";
            case "Map":           return "Ljava/util/Map;";
            case "HashMap":       return "Ljava/util/HashMap;";
            case "TreeMap":       return "Ljava/util/TreeMap;";
            case "LinkedHashMap": return "Ljava/util/LinkedHashMap;";
            case "Collection":    return "Ljava/util/Collection;";
            case "Iterator":      return "Ljava/util/Iterator;";
            case "Optional":      return "Ljava/util/Optional;";
            case "Arrays":        return "Ljava/util/Arrays;";
            case "Collections":   return "Ljava/util/Collections;";
            case "Date":          return "Ljava/util/Date;";
            case "UUID":          return "Ljava/util/UUID;";
            case "Queue":         return "Ljava/util/Queue;";
            case "Deque":         return "Ljava/util/Deque;";
            case "Stack":         return "Ljava/util/Stack;";
            case "Properties":    return "Ljava/util/Properties;";
            case "Callable":      return "Ljava/util/concurrent/Callable;";
        }
        // java.io
        switch (type) {
            case "InputStream":      return "Ljava/io/InputStream;";
            case "OutputStream":     return "Ljava/io/OutputStream;";
            case "File":             return "Ljava/io/File;";
            case "IOException":      return "Ljava/io/IOException;";
            case "BufferedReader":   return "Ljava/io/BufferedReader;";
            case "BufferedWriter":   return "Ljava/io/BufferedWriter;";
            case "PrintWriter":      return "Ljava/io/PrintWriter;";
            case "FileInputStream":  return "Ljava/io/FileInputStream;";
            case "FileOutputStream": return "Ljava/io/FileOutputStream;";
            case "Serializable":     return "Ljava/io/Serializable;";
        }
        return "L" + type + ";";
    }

    /**
     * 推断表达式的 JVM 类型描述符（增强版），覆盖场景：
     *  字面量 → 精确原生类型；
     *  NameExpr (变量/参数/字段引用) → 查 localTypeMap；
     *  CastExpr → cast 目标类型；
     *  ObjectCreationExpr → 构造类型；
     *  EnclosedExpr (括号) → 透传内层；
     *  UnaryExpr → 逻辑非→Z，其余透传操作数类型；
     *  BinaryExpr → 比较/逻辑→Z，String+→String，数值加宽规则；
     *  ConditionalExpr (三元) → 两分支相同→确定类型，否则 Object；
     *  ArrayCreationExpr → [elementType；
     *  ArrayAccessExpr → 剥去数组维度后的元素类型；
     *  MethodCallExpr (参数位置的嵌套调用) → 启发式方法名映射；
     *  其余 → Ljava/lang/Object;（保守占位）。
     *
     * @param localTypeMap 当前作用域的变量类型映射（字段 + 参数 + 局部变量），可为 null
     */
    private static String inferArgJvmType(Expression argExpr,
                                           Map<String, String> importMap,
                                           Map<String, String> localTypeMap) {
        if (argExpr == null) return "Ljava/lang/Object;";

        // ── 字面量 ──────────────────────────────────────────────────────────
        if (argExpr instanceof IntegerLiteralExpr)  return "I";
        if (argExpr instanceof LongLiteralExpr)     return "J";
        if (argExpr instanceof DoubleLiteralExpr)   return "D";
        if (argExpr instanceof CharLiteralExpr)     return "C";
        if (argExpr instanceof BooleanLiteralExpr)  return "Z";
        if (argExpr instanceof StringLiteralExpr)   return "Ljava/lang/String;";
        if (argExpr instanceof NullLiteralExpr)     return "Ljava/lang/Object;";
        if (argExpr instanceof ClassExpr)           return "Ljava/lang/Class;";

        // ── NameExpr：变量/参数/字段引用 ────────────────────────────────────
        if (argExpr instanceof NameExpr) {
            String varName = ((NameExpr) argExpr).getNameAsString();
            if (localTypeMap != null && localTypeMap.containsKey(varName)) {
                return toJvmType(localTypeMap.get(varName), importMap);
            }
            if (importMap != null && importMap.containsKey(varName)) {
                return "L" + importMap.get(varName).replace('.', '/') + ";";
            }
            return "Ljava/lang/Object;";
        }

        // ── FieldAccessExpr：静态常量/枚举值（如 HttpMethod.GET、MediaType.ALL）──
        if (argExpr instanceof FieldAccessExpr) {
            String staticOwner = resolveStaticFieldOwnerType((FieldAccessExpr) argExpr, importMap);
            if (staticOwner != null && !staticOwner.isEmpty()) {
                return toJvmType(staticOwner, importMap);
            }
            return "Ljava/lang/Object;";
        }

        // ── CastExpr：(Type) expr ────────────────────────────────────────────
        if (argExpr instanceof CastExpr) {
            return toJvmType(((CastExpr) argExpr).getType().asString(), importMap);
        }

        // ── ObjectCreationExpr：new Foo(...) ────────────────────────────────
        if (argExpr instanceof ObjectCreationExpr) {
            return toJvmType(((ObjectCreationExpr) argExpr).getType().asString(), importMap);
        }

        // ── EnclosedExpr：(expr) → 透传 ─────────────────────────────────────
        if (argExpr instanceof EnclosedExpr) {
            return inferArgJvmType(((EnclosedExpr) argExpr).getInner(), importMap, localTypeMap);
        }

        // ── UnaryExpr：!x→Z，其余透传操作数类型 ─────────────────────────────
        if (argExpr instanceof UnaryExpr) {
            UnaryExpr ue = (UnaryExpr) argExpr;
            if (ue.getOperator() == UnaryExpr.Operator.LOGICAL_COMPLEMENT) return "Z";
            return inferArgJvmType(ue.getExpression(), importMap, localTypeMap);
        }

        // ── BinaryExpr：比较/逻辑→Z，String+→String，数值加宽 ───────────────
        if (argExpr instanceof BinaryExpr) {
            BinaryExpr be = (BinaryExpr) argExpr;
            switch (be.getOperator()) {
                case EQUALS: case NOT_EQUALS:
                case LESS: case LESS_EQUALS:
                case GREATER: case GREATER_EQUALS:
                case AND: case OR:
                case BINARY_AND: case BINARY_OR:
                    return "Z";
                default: break;
            }
            String leftType  = inferArgJvmType(be.getLeft(),  importMap, localTypeMap);
            String rightType = inferArgJvmType(be.getRight(), importMap, localTypeMap);
            if ("Ljava/lang/String;".equals(leftType) || "Ljava/lang/String;".equals(rightType)) {
                return "Ljava/lang/String;";
            }
            return widenNumericType(leftType, rightType);
        }

        // ── ConditionalExpr（三元）：两分支类型一致则确定，否则 Object ────────
        if (argExpr instanceof ConditionalExpr) {
            ConditionalExpr ce = (ConditionalExpr) argExpr;
            String thenType = inferArgJvmType(ce.getThenExpr(), importMap, localTypeMap);
            String elseType = inferArgJvmType(ce.getElseExpr(), importMap, localTypeMap);
            return thenType.equals(elseType) ? thenType : "Ljava/lang/Object;";
        }

        // ── ArrayCreationExpr：new byte[n] → Lbyte[];，其他 → [elementType ─
        if (argExpr instanceof ArrayCreationExpr) {
            ArrayCreationExpr ace = (ArrayCreationExpr) argExpr;
            String elementType = ace.getElementType().asString();
            if ("byte".equals(elementType)) return "Lbyte[];";
            return "[" + toJvmType(elementType, importMap);
        }

        // ── ArrayAccessExpr：arr[i] → 元素类型（剥去一层 "["）───────────────
        if (argExpr instanceof ArrayAccessExpr) {
            String arrayType = inferArgJvmType(
                    ((ArrayAccessExpr) argExpr).getName(), importMap, localTypeMap);
            return arrayType.startsWith("[") ? arrayType.substring(1) : "Ljava/lang/Object;";
        }

        // ── MethodCallExpr（参数位置的嵌套调用）：启发式返回类型识别 ──────────
        if (argExpr instanceof MethodCallExpr) {
            MethodCallExpr mce = (MethodCallExpr) argExpr;
            String mn = mce.getNameAsString();
            String owner = resolveCallScopeOwnerType(mce, importMap, localTypeMap);
            String knownReturn = inferKnownMethodReturnType(owner, mn, mce, importMap, localTypeMap);
            if (knownReturn != null) {
                return knownReturn;
            }
            if (mn.equals("size") || mn.equals("length") || mn.equals("indexOf")
                    || mn.equals("compareTo") || mn.equals("compareToIgnoreCase")
                    || mn.equals("hashCode") || mn.equals("intValue")) return "I";
            if (mn.equals("longValue"))   return "J";
            if (mn.equals("doubleValue")) return "D";
            if (mn.equals("floatValue"))  return "F";
            if (mn.equals("booleanValue") || mn.startsWith("is")
                    || mn.equals("contains") || mn.equals("isEmpty")
                    || mn.equals("startsWith") || mn.equals("endsWith")
                    || mn.equals("equals") || mn.equals("equalsIgnoreCase")) return "Z";
            if (mn.equals("toString") || mn.equals("substring") || mn.equals("trim")
                    || mn.equals("toLowerCase") || mn.equals("toUpperCase")
                    || mn.equals("replace") || mn.equals("replaceAll")
                    || mn.equals("replaceFirst") || mn.equals("strip")
                    || mn.equals("format") || mn.equals("intern")
                    || mn.equals("concat")) return "Ljava/lang/String;";
            // getXxx() → 从 localTypeMap 猜测 xxx 字段类型
            if (mn.startsWith("get") && mn.length() > 3 && mce.getArguments().isEmpty()) {
                String fieldGuess = Character.toLowerCase(mn.charAt(3)) + mn.substring(4);
                if (localTypeMap != null && localTypeMap.containsKey(fieldGuess)) {
                    return toJvmType(localTypeMap.get(fieldGuess), importMap);
                }
            }
            return "Ljava/lang/Object;";
        }

        return "Ljava/lang/Object;";
    }

    private static String resolveStaticFieldOwnerType(FieldAccessExpr expr, Map<String, String> importMap) {
        Expression scope = expr.getScope();
        if (scope instanceof NameExpr) {
            String scopeName = ((NameExpr) scope).getNameAsString();
            if (importMap != null && importMap.containsKey(scopeName)) {
                return importMap.get(scopeName);
            }
            if (!scopeName.isEmpty() && Character.isUpperCase(scopeName.charAt(0))) {
                return resolveTypeName(scopeName, importMap);
            }
        }
        if (scope instanceof FieldAccessExpr) {
            return resolveStaticFieldOwnerType((FieldAccessExpr) scope, importMap);
        }
        return null;
    }

    private static String resolveCallScopeOwnerType(MethodCallExpr callExpr,
                                                    Map<String, String> importMap,
                                                    Map<String, String> localTypeMap) {
        if (!callExpr.getScope().isPresent()) {
            return null;
        }
        return resolveExpressionTypeName(callExpr.getScope().get(), importMap, localTypeMap);
    }

    private static String resolveExpressionTypeName(Expression expr,
                                                    Map<String, String> importMap,
                                                    Map<String, String> localTypeMap) {
        if (expr == null) {
            return null;
        }
        if (expr instanceof NameExpr) {
            String name = ((NameExpr) expr).getNameAsString();
            if (localTypeMap != null && localTypeMap.containsKey(name)) {
                return localTypeMap.get(name);
            }
            if (importMap != null && importMap.containsKey(name)) {
                return importMap.get(name);
            }
            return resolveTypeName(name, importMap);
        }
        if (expr instanceof FieldAccessExpr) {
            return resolveStaticFieldOwnerType((FieldAccessExpr) expr, importMap);
        }
        if (expr instanceof ObjectCreationExpr) {
            return resolveTypeName(((ObjectCreationExpr) expr).getType().asString(), importMap);
        }
        if (expr instanceof CastExpr) {
            return resolveTypeName(((CastExpr) expr).getType().asString(), importMap);
        }
        if (expr instanceof EnclosedExpr) {
            return resolveExpressionTypeName(((EnclosedExpr) expr).getInner(), importMap, localTypeMap);
        }
        if (expr instanceof MethodCallExpr) {
            MethodCallExpr nested = (MethodCallExpr) expr;
            String owner = resolveCallScopeOwnerType(nested, importMap, localTypeMap);
            String javaType = inferKnownMethodReturnJavaType(owner, nested.getNameAsString(), nested, importMap, localTypeMap);
            if (javaType != null && !javaType.isEmpty()) {
                return javaType;
            }
            String desc = inferKnownMethodReturnType(owner, nested.getNameAsString(), nested, importMap, localTypeMap);
            return descriptorToTypeName(desc);
        }
        return null;
    }

    private static String inferKnownMethodReturnType(String ownerType,
                                                     String methodName,
                                                     MethodCallExpr callExpr,
                                                     Map<String, String> importMap,
                                                     Map<String, String> localTypeMap) {
        String javaType = inferKnownMethodReturnJavaType(ownerType, methodName, callExpr, importMap, localTypeMap);
        return javaType != null ? toJvmType(javaType, importMap) : null;
    }

    private static String inferKnownMethodReturnJavaType(String ownerType,
                                                         String methodName,
                                                         MethodCallExpr callExpr,
                                                         Map<String, String> importMap,
                                                         Map<String, String> localTypeMap) {
        if (methodName == null || methodName.isEmpty()) {
            return null;
        }
        if (ownerType == null || ownerType.isEmpty()) {
            return null;
        }
        String rawOwnerType = rawTypeName(ownerType);
        if ("builder".equals(methodName) && callExpr != null && callExpr.getArguments().isEmpty()) {
            String builderType = inferBuilderTypeFromOwner(rawOwnerType);
            if (builderType != null) {
                return builderType;
            }
        }
        if ("org.springframework.beans.factory.ObjectProvider".equals(rawOwnerType)
                || "org.springframework.beans.factory.ObjectFactory".equals(rawOwnerType)
                || "javax.inject.Provider".equals(rawOwnerType)) {
            switch (methodName) {
                case "getObject":
                case "getIfAvailable":
                case "getIfUnique":
                case "get":
                    return genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object";
                case "iterator":
                    return "java.util.Iterator<"
                            + (genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object")
                            + ">";
                case "stream":
                case "orderedStream":
                    return "java.util.stream.Stream<"
                            + (genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object")
                            + ">";
                default:
                    return null;
            }
        }
        if ("java.util.Optional".equals(rawOwnerType)) {
            switch (methodName) {
                case "get":
                case "orElse":
                case "orElseGet":
                case "orElseThrow":
                    return genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object";
                case "isPresent":
                case "isEmpty":
                    return "boolean";
                case "filter":
                    return ownerType;
                case "map":
                case "flatMap":
                    return "java.util.Optional<java.lang.Object>";
                default:
                    return null;
            }
        }
        if ("java.util.List".equals(rawOwnerType)
                || "java.util.Set".equals(rawOwnerType)
                || "java.util.Collection".equals(rawOwnerType)
                || "java.lang.Iterable".equals(rawOwnerType)) {
            switch (methodName) {
                case "stream":
                case "parallelStream":
                    return "java.util.stream.Stream<"
                            + (genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object")
                            + ">";
                case "iterator":
                    return "java.util.Iterator<"
                            + (genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object")
                            + ">";
                default:
                    return null;
            }
        }
        if ("java.util.Iterator".equals(rawOwnerType)) {
            if ("next".equals(methodName)) {
                return genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object";
            }
            return null;
        }
        if ("java.util.stream.Stream".equals(rawOwnerType)) {
            String elementType = genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object";
            switch (methodName) {
                case "filter":
                case "distinct":
                case "sorted":
                case "peek":
                case "limit":
                case "skip":
                case "sequential":
                case "parallel":
                case "unordered":
                    return ownerType;
                case "map":
                case "flatMap":
                    return "java.util.stream.Stream<java.lang.Object>";
                case "collect":
                    return inferCollectorTerminalJavaType(callExpr, elementType, importMap, localTypeMap);
                case "count":
                    return "long";
                case "findFirst":
                case "findAny":
                case "max":
                case "min":
                    return "java.util.Optional<" + elementType + ">";
                default:
                    return null;
            }
        }
        if (isLikelyBuilderType(rawOwnerType)) {
            if ("build".equals(methodName)) {
                String builtType = inferBuiltTypeFromBuilder(rawOwnerType);
                if (builtType != null) {
                    return builtType;
                }
            }
            return ownerType;
        }
        if ("org.springframework.web.client.RestTemplate".equals(rawOwnerType)
                || "org.springframework.web.client.RestOperations".equals(rawOwnerType)) {
            switch (methodName) {
                case "exchange":
                case "getForEntity":
                case "postForEntity":
                    return "org.springframework.http.ResponseEntity";
                case "headForHeaders":
                    return "org.springframework.http.HttpHeaders";
                case "postForLocation":
                    return "java.net.URI";
                case "optionsForAllow":
                    return "java.util.Set";
                case "getForObject":
                case "postForObject":
                case "patchForObject":
                    return inferRequestedBodyJavaType(callExpr, importMap);
                default:
                    return null;
            }
        }
        if ("org.springframework.http.ResponseEntity".equals(rawOwnerType)
                || "org.springframework.http.HttpEntity".equals(rawOwnerType)) {
            switch (methodName) {
                case "getHeaders":
                    return "org.springframework.http.HttpHeaders";
                case "getStatusCode":
                    return "org.springframework.http.HttpStatusCode";
                case "getBody":
                    return genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object";
                default:
                    return null;
            }
        }
        if ("org.springframework.http.HttpHeaders".equals(rawOwnerType)) {
            if ("getContentType".equals(methodName)) {
                return "org.springframework.http.MediaType";
            }
            return null;
        }
        if ("java.util.Collections".equals(rawOwnerType) || "java.util.Arrays".equals(rawOwnerType)) {
            switch (methodName) {
                case "singletonList":
                case "emptyList":
                case "asList":
                    return "java.util.List";
                case "singletonMap":
                case "emptyMap":
                    return "java.util.Map";
                case "singleton":
                case "emptySet":
                    return "java.util.Set";
                default:
                    return null;
            }
        }
        if ("org.springframework.core.ParameterizedTypeReference".equals(rawOwnerType)) {
            return genericArgument(ownerType, 0);
        }
        if ("reactor.core.publisher.Mono".equals(rawOwnerType)) {
            switch (methodName) {
                case "block":
                    return genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object";
                case "blockOptional":
                    return "java.util.Optional<" + (genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object") + ">";
                case "toFuture":
                    return "java.util.concurrent.CompletableFuture<" + (genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object") + ">";
                default:
                    return null;
            }
        }
        if ("reactor.core.publisher.Flux".equals(rawOwnerType)) {
            switch (methodName) {
                case "blockFirst":
                case "blockLast":
                    return genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object";
                case "collectList":
                    return "reactor.core.publisher.Mono<java.util.List<"
                            + (genericArgument(ownerType, 0) != null ? genericArgument(ownerType, 0) : "java.lang.Object") + ">";
                default:
                    return null;
            }
        }
        if ("org.springframework.web.reactive.function.client.WebClient".equals(rawOwnerType)) {
            switch (methodName) {
                case "get":
                case "head":
                case "delete":
                case "options":
                    return "org.springframework.web.reactive.function.client.WebClient.RequestHeadersUriSpec";
                case "post":
                case "put":
                case "patch":
                case "method":
                    return "org.springframework.web.reactive.function.client.WebClient.RequestBodyUriSpec";
                case "mutate":
                    return "org.springframework.web.reactive.function.client.WebClient.Builder";
                default:
                    return null;
            }
        }
        if ("org.springframework.web.reactive.function.client.WebClient.Builder".equals(rawOwnerType)) {
            if ("build".equals(methodName)) {
                return "org.springframework.web.reactive.function.client.WebClient";
            }
            if ("baseUrl".equals(methodName) || "defaultHeader".equals(methodName) || "defaultHeaders".equals(methodName)
                    || "defaultCookie".equals(methodName) || "defaultCookies".equals(methodName) || "filter".equals(methodName)
                    || "filters".equals(methodName) || "clientConnector".equals(methodName) || "exchangeFunction".equals(methodName)
                    || "codecs".equals(methodName) || "exchangeStrategies".equals(methodName) || "clone".equals(methodName)) {
                return "org.springframework.web.reactive.function.client.WebClient.Builder";
            }
            return null;
        }
        if (rawOwnerType != null && rawOwnerType.startsWith("org.springframework.web.reactive.function.client.WebClient.")) {
            if (rawOwnerType.endsWith("UriSpec") || rawOwnerType.endsWith("RequestBodySpec")
                    || rawOwnerType.endsWith("RequestHeadersSpec") || rawOwnerType.endsWith("RequestBodyUriSpec")
                    || rawOwnerType.endsWith("RequestHeadersUriSpec")) {
                if ("retrieve".equals(methodName)) {
                    return "org.springframework.web.reactive.function.client.WebClient.ResponseSpec";
                }
                if ("exchangeToMono".equals(methodName)) {
                    return "reactor.core.publisher.Mono<java.lang.Object>";
                }
                if ("exchangeToFlux".equals(methodName)) {
                    return "reactor.core.publisher.Flux<java.lang.Object>";
                }
                if ("uri".equals(methodName) || "header".equals(methodName) || "headers".equals(methodName)
                        || "accept".equals(methodName) || "acceptCharset".equals(methodName) || "cookie".equals(methodName)
                        || "cookies".equals(methodName) || "contentType".equals(methodName) || "contentLength".equals(methodName)
                        || "ifModifiedSince".equals(methodName) || "ifNoneMatch".equals(methodName) || "attribute".equals(methodName)
                        || "attributes".equals(methodName) || "bodyValue".equals(methodName) || "body".equals(methodName)
                        || "syncBody".equals(methodName)) {
                    return ownerType;
                }
            }
        }
        if ("org.springframework.web.reactive.function.client.WebClient.ResponseSpec".equals(rawOwnerType)) {
            switch (methodName) {
                case "bodyToMono":
                    return "reactor.core.publisher.Mono<" + inferRequestedBodyJavaType(callExpr, importMap) + ">";
                case "bodyToFlux":
                    return "reactor.core.publisher.Flux<" + inferRequestedBodyJavaType(callExpr, importMap) + ">";
                case "toEntity":
                    return "reactor.core.publisher.Mono<org.springframework.http.ResponseEntity<"
                            + inferRequestedBodyJavaType(callExpr, importMap) + ">>";
                case "toEntityList":
                    return "reactor.core.publisher.Mono<org.springframework.http.ResponseEntity<java.util.List<"
                            + inferRequestedBodyJavaType(callExpr, importMap) + ">>>";
                case "toBodilessEntity":
                    return "reactor.core.publisher.Mono<org.springframework.http.ResponseEntity<java.lang.Void>>";
                default:
                    return null;
            }
        }
        return null;
    }

    private static String inferCollectorTerminalJavaType(MethodCallExpr callExpr,
                                                         String elementType,
                                                         Map<String, String> importMap,
                                                         Map<String, String> localTypeMap) {
        if (callExpr == null || callExpr.getArguments().isEmpty()) {
            return "java.lang.Object";
        }
        Expression collectorArg = callExpr.getArgument(0);
        if (!(collectorArg instanceof MethodCallExpr)) {
            return "java.lang.Object";
        }
        MethodCallExpr collectorCall = (MethodCallExpr) collectorArg;
        String owner = resolveCallScopeOwnerType(collectorCall, importMap, localTypeMap);
        String rawOwner = rawTypeName(owner);
        if (!"java.util.stream.Collectors".equals(rawOwner)) {
            return "java.lang.Object";
        }
        switch (collectorCall.getNameAsString()) {
            case "toList":
                return "java.util.List<" + elementType + ">";
            case "toSet":
                return "java.util.Set<" + elementType + ">";
            case "toCollection":
                return "java.util.Collection<" + elementType + ">";
            case "joining":
                return "java.lang.String";
            case "counting":
                return "java.lang.Long";
            case "toMap":
            case "groupingBy":
                return "java.util.Map";
            default:
                return "java.lang.Object";
        }
    }

    private static boolean isLikelyBuilderType(String rawOwnerType) {
        return rawOwnerType != null && rawOwnerType.endsWith("Builder");
    }

    private static String inferBuilderTypeFromOwner(String rawOwnerType) {
        if (rawOwnerType == null || rawOwnerType.isEmpty()) {
            return null;
        }
        int lastDot = rawOwnerType.lastIndexOf('.');
        String simpleName = lastDot >= 0 ? rawOwnerType.substring(lastDot + 1) : rawOwnerType;
        if (simpleName.isEmpty()) {
            return null;
        }
        return rawOwnerType + "." + simpleName + "Builder";
    }

    private static String inferBuiltTypeFromBuilder(String rawOwnerType) {
        if (rawOwnerType == null || rawOwnerType.isEmpty()) {
            return null;
        }
        int lastDot = rawOwnerType.lastIndexOf('.');
        if (lastDot < 0) {
            return rawOwnerType.endsWith("Builder")
                    ? rawOwnerType.substring(0, rawOwnerType.length() - "Builder".length())
                    : null;
        }
        String ownerPrefix = rawOwnerType.substring(0, lastDot);
        String builderSimpleName = rawOwnerType.substring(lastDot + 1);
        if (!builderSimpleName.endsWith("Builder")) {
            return null;
        }
        String ownerSimpleName = ownerPrefix.substring(ownerPrefix.lastIndexOf('.') + 1);
        String expectedNestedBuilder = ownerSimpleName + "Builder";
        if (builderSimpleName.equals(expectedNestedBuilder)) {
            return ownerPrefix;
        }
        return rawOwnerType.substring(0, rawOwnerType.length() - "Builder".length());
    }

    private static String descriptorForGenericArgument(String ownerType, int index, Map<String, String> importMap) {
        String genericType = genericArgument(ownerType, index);
        if (genericType == null || genericType.isEmpty()) {
            return "Ljava/lang/Object;";
        }
        return toJvmType(genericType, importMap);
    }

    private static String rawTypeName(String typeName) {
        if (typeName == null) {
            return null;
        }
        String type = typeName.trim();
        while (type.endsWith("[]")) {
            type = type.substring(0, type.length() - 2).trim();
        }
        int ltIdx = type.indexOf('<');
        return ltIdx >= 0 ? type.substring(0, ltIdx).trim() : type;
    }

    private static String genericArgument(String typeName, int index) {
        if (typeName == null || index < 0) {
            return null;
        }
        int ltIdx = typeName.indexOf('<');
        int gtIdx = typeName.lastIndexOf('>');
        if (ltIdx < 0 || gtIdx <= ltIdx) {
            return null;
        }
        List<String> args = splitGenericArguments(typeName.substring(ltIdx + 1, gtIdx));
        if (index >= args.size()) {
            return null;
        }
        return args.get(index).trim();
    }

    private static List<String> splitGenericArguments(String genericPart) {
        List<String> result = new ArrayList<>();
        if (genericPart == null || genericPart.trim().isEmpty()) {
            return result;
        }
        int depth = 0;
        StringBuilder current = new StringBuilder();
        for (int i = 0; i < genericPart.length(); i++) {
            char c = genericPart.charAt(i);
            if (c == '<') {
                depth++;
            } else if (c == '>') {
                if (depth > 0) {
                    depth--;
                }
            } else if (c == ',' && depth == 0) {
                result.add(current.toString().trim());
                current.setLength(0);
                continue;
            }
            current.append(c);
        }
        if (current.length() > 0) {
            result.add(current.toString().trim());
        }
        return result;
    }

    private static String inferResponseClassDescriptor(MethodCallExpr callExpr,
                                                       Map<String, String> importMap,
                                                       Map<String, String> localTypeMap) {
        if (callExpr == null || callExpr.getArguments().isEmpty()) {
            return "Ljava/lang/Object;";
        }
        for (int i = callExpr.getArguments().size() - 1; i >= 0; i--) {
            Expression arg = callExpr.getArgument(i);
            if (arg instanceof ClassExpr) {
                return toJvmType(((ClassExpr) arg).getType().asString(), importMap);
            }
        }
        return "Ljava/lang/Object;";
    }

    private static String inferRequestedBodyJavaType(MethodCallExpr callExpr, Map<String, String> importMap) {
        if (callExpr == null || callExpr.getArguments().isEmpty()) {
            return "java.lang.Object";
        }
        for (int i = callExpr.getArguments().size() - 1; i >= 0; i--) {
            Expression arg = callExpr.getArgument(i);
            if (arg instanceof ClassExpr) {
                return resolveTypeNamePreserveGenerics(((ClassExpr) arg).getType().asString(), importMap);
            }
            if (arg instanceof ObjectCreationExpr) {
                ObjectCreationExpr oce = (ObjectCreationExpr) arg;
                String createdType = resolveTypeNamePreserveGenerics(oce.getType().asString(), importMap);
                String rawCreatedType = rawTypeName(createdType);
                if ("org.springframework.core.ParameterizedTypeReference".equals(rawCreatedType)) {
                    String generic = genericArgument(createdType, 0);
                    if (generic != null && !generic.isEmpty()) {
                        return generic;
                    }
                }
            }
        }
        return "java.lang.Object";
    }

    private static String descriptorToTypeName(String descriptor) {
        if (descriptor == null || descriptor.isEmpty()) {
            return null;
        }
        if ("V".equals(descriptor)) return "void";
        if ("Z".equals(descriptor)) return "boolean";
        if ("B".equals(descriptor)) return "byte";
        if ("C".equals(descriptor)) return "char";
        if ("S".equals(descriptor)) return "short";
        if ("I".equals(descriptor)) return "int";
        if ("J".equals(descriptor)) return "long";
        if ("F".equals(descriptor)) return "float";
        if ("D".equals(descriptor)) return "double";
        if ("Lbyte[];".equals(descriptor)) return "byte[]";
        if (descriptor.startsWith("L") && descriptor.endsWith(";")) {
            return descriptor.substring(1, descriptor.length() - 1).replace('/', '.');
        }
        if (descriptor.startsWith("[")) {
            String component = descriptorToTypeName(descriptor.substring(1));
            return component == null ? null : component + "[]";
        }
        return null;
    }

    /** 为向后兼容保留的无 localTypeMap 版本 */
    private static String inferArgJvmType(Expression argExpr, Map<String, String> importMap) {
        return inferArgJvmType(argExpr, importMap, null);
    }

    /**
     * 数值类型加宽规则（JLS §5.6.2 Binary Numeric Promotion）：
     * double > float > long > int；其余基本类型→int；非数值→Object。
     */
    private static String widenNumericType(String t1, String t2) {
        if ("D".equals(t1) || "D".equals(t2)) return "D";
        if ("F".equals(t1) || "F".equals(t2)) return "F";
        if ("J".equals(t1) || "J".equals(t2)) return "J";
        if ("I".equals(t1) || "I".equals(t2)) return "I";
        if (isPrimitive(t1) && isPrimitive(t2)) return "I"; // byte/short/char → int
        return "Ljava/lang/Object;";
    }

    private static boolean isPrimitive(String jvmType) {
        return "Z".equals(jvmType) || "B".equals(jvmType) || "C".equals(jvmType)
                || "S".equals(jvmType) || "I".equals(jvmType) || "J".equals(jvmType)
                || "F".equals(jvmType) || "D".equals(jvmType);
    }

    // ────────────────────────────────────────────────────────────────────────
    // main（测试入口）
    // ────────────────────────────────────────────────────────────────────────

    public static void main(String[] args) {
        if (args.length != 1) {
            System.out.println("Usage: java MethodCallGraphGenerator <jar-file-path>");
            return;
        }
        String jarFilePath = args[0];
        MethodCallGraphGenerator generator = new MethodCallGraphGenerator();
        Map<String, Set<String>> callGraph = generator.analyzeJar(jarFilePath);
        System.out.println("Method Call Relationships:");
        for (Map.Entry<String, Set<String>> entry : callGraph.entrySet()) {
            if (!entry.getValue().isEmpty()) {
                System.out.println(entry.getKey() + " calls:");
                entry.getValue().forEach(m -> System.out.println("  - " + m));
            }
        }
        String dotGraph = generator.generateDotGraph();
        System.out.println("\nDOT Graph:\n" + dotGraph);
        try {
            generator.saveDotGraph("method-call-graph.dot");
            System.out.println("DOT graph saved to method-call-graph.dot");
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
}
