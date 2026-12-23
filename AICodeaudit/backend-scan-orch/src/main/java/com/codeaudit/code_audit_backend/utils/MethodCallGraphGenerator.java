package com.codeaudit.code_audit_backend.utils;

import com.codeaudit.code_audit_backend.utils.callgraph.JavaImportContext;
import com.codeaudit.code_audit_backend.utils.callgraph.InjectionBinding;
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
import com.github.javaparser.ast.expr.AnnotationExpr;
import com.github.javaparser.ast.expr.NormalAnnotationExpr;
import com.github.javaparser.ast.expr.SingleMemberAnnotationExpr;
import com.github.javaparser.ast.stmt.ExplicitConstructorInvocationStmt;
import com.github.javaparser.ast.type.ClassOrInterfaceType;
import com.github.javaparser.ast.nodeTypes.NodeWithAnnotations;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.AnnotationNode;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveJars;

public class MethodCallGraphGenerator {

    private static final Logger log = LoggerFactory.getLogger(MethodCallGraphGenerator.class);
    private static final String IMPL_INDEX_PREFIX = "\u0001impl:";
    private static final String PARENT_INDEX_PREFIX = "\u0001parent:";
    private static final String INTERFACE_INDEX_PREFIX = "\u0001interface:";
    private static final String ABSTRACT_INDEX_PREFIX = "\u0001abstract:";
    private static final String TYPE_INDEX_PREFIX = "\u0001type:";
    private static final String TYPE_ALIAS_INDEX_PREFIX = "\u0001type-alias:";
    private static final String TYPE_SIMPLE_INDEX_PREFIX = "\u0001type-simple:";
    private static final String METHOD_INDEX_PREFIX = "\u0001method:";
    private static final String DEFAULT_METHOD_INDEX_PREFIX = "\u0001default-method:";
    private static final String ABSTRACT_METHOD_INDEX_PREFIX = "\u0001abstract-method:";
    private static final String SPRING_COMPONENT_PREFIX = "\u0001spring:";
    private static final String BEAN_NAME_PREFIX = "\u0001bean:";
    private static final String INDEX_VALUE_SEPARATOR = "\n";
    /** 单处接口调用最多补连的实现类数；超出时截断并优先 Spring Bean。 */
    private static final int MAX_IMPLEMENTATION_EDGE_TARGETS = 12;

    public static int maxImplementationEdgeTargets() {
        return MAX_IMPLEMENTATION_EDGE_TARGETS;
    }

    // 方法调用关系图
    private Map<String, Set<String>> methodCallGraph;
    // 当前正在分析的类名
    private String currentClassName;
    // 当前正在分析的方法名
    private String currentMethodName;

    public Map<String, String> methodLine;

    /**
     * 当前正在处理的类的方法索引。
     * key: "methodName#argCount"，value: JavaParser 方法节点 ID（仅包含参数描述符）。
     * 只对同一源文件/同一类的方法有效；跨类调用由 globalDeclarationIndex 处理。
     */
    private final Map<String, String> sameClassMethodIndex = new HashMap<>();

    /**
     * 跨文件全局方法声明索引（方案二·跨类）。
     * 在同一个 MethodCallGraphGenerator 实例分析 JAR 中多个 .java 文件时，
     * 每分析一个类就将其方法声明登记此处，供后续处理其他类时查询。
     * key: "FQN.methodName#argCount"（FQN = 全限定类名），
     * value: 源码方法节点 ID（仅包含参数描述符）或字节码方法 ID（包含返回类型），
     * null 表示同参数数量重载冲突。
     * <p>
     * 注意：此 Map 不在 analyzeFile/analyzeJavaSource 调用时清空，
     * 与 methodCallGraph（逐文件 clear）的生命周期不同。
     * 若需要分析新项目，请调用 clearGlobalDeclarationIndex()。
     */
    private final Map<String, String> globalDeclarationIndex = new HashMap<>();

    /**
     * 当前预扫描文件的包名（第三遍方法/构造器登记期间有效）——同包感知类型解析
     * （{@link #resolveIndexedTypeNameWithSamePackage}）用。旧算法 Phase2 未设置时
     * 为空串，行为退化为纯索引解析（与迁移前一致）。刻意不与 AST 子类的
     * currentPackageName 同名，避免字段遮蔽歧义。
     */
    private String prescanPackageName = "";

    /** 当前源码类型/方法作用域内可由字段或参数名命中的注入绑定。 */
    protected Map<String, com.codeaudit.code_audit_backend.utils.callgraph.InjectionBinding>
            currentInjectionBindings = Collections.emptyMap();

    /**
     * 调用边上的注入绑定提示。key 为 callerId + NUL + calleeId，value 使用关系属性名。
     * 每个文件由独立 generator 解析，因此不需要跨线程共享。
     */
    private final Map<String, Map<String, Object>> edgeBindingHints = new HashMap<>();

    /**
     * 调用边上的调用点行号。key 为 callerId + NUL + calleeId，value 为调用表达式所在行
     * （同一 caller→callee 多处调用保留首个，作为代表调用点）。
     * 供 SINK 调用点定位使用：逻辑方法节点（如 Logger.error）共享，行号只能来自边。
     */
    private final Map<String, Integer> edgeCallSites = new HashMap<>();

    /**
     * 解析期字符串去重池（与 globalDeclarationIndex 同生命周期）。
     * 索引 key 由「前缀 + 类名」或「类名 + 方法签名」拼接而来，同一个类名会出现在
     * TYPE 键、IMPL 键、METHOD 键、关系 value 等多处，各处字面内容相同但对象各异。
     * 池化后这些位置共享同一 String 实例；内容、equals、序列化行为完全不变。
     */
    private final ParseStringPool stringPool = new ParseStringPool(1 << 13);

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

    public Map<String, Map<String, Object>> snapshotEdgeBindingHints() {
        Map<String, Map<String, Object>> snapshot = new HashMap<>();
        for (Map.Entry<String, Map<String, Object>> entry : edgeBindingHints.entrySet()) {
            snapshot.put(entry.getKey(), new HashMap<String, Object>(entry.getValue()));
        }
        return snapshot;
    }

    public Map<String, Integer> snapshotEdgeCallSites() {
        return new HashMap<>(edgeCallSites);
    }

    protected void clearEdgeCallSites() {
        edgeCallSites.clear();
    }

    /**
     * 记录调用点行号。行号非正（未知）时静默跳过；
     * 同一 caller→callee 已有记录时保留首个（方法体内的首个调用点）。
     */
    protected void recordCallSite(String callerId, String calleeId, int line) {
        if (callerId == null || calleeId == null || line <= 0) {
            return;
        }
        edgeCallSites.putIfAbsent(callerId + '\u0000' + calleeId, line);
    }

    private Integer callSiteLine(String callerId, String calleeId) {
        if (callerId == null || calleeId == null) {
            return null;
        }
        return edgeCallSites.get(callerId + '\u0000' + calleeId);
    }

    protected void clearEdgeBindingHints() {
        edgeBindingHints.clear();
    }

    protected void recordBindingHint(String callerId,
                                     String calleeId,
                                     com.codeaudit.code_audit_backend.utils.callgraph.InjectionBinding binding,
                                     boolean resolved) {
        if (callerId == null || calleeId == null || binding == null) {
            return;
        }
        Map<String, Object> hint = edgeBindingHints.computeIfAbsent(
                callerId + '\u0000' + calleeId, ignored -> new HashMap<String, Object>());
        if (binding.getBeanName() != null && !binding.getBeanName().isEmpty()) {
            hint.put("bindingBeanName", binding.getBeanName());
        }
        if (binding.getSource() != null && !binding.getSource().isEmpty()) {
            hint.put("bindingSource", binding.getSource());
        }
        hint.put("bindingStrong", binding.isStrongName());
        hint.put("bindingResolution", resolved ? "RESOLVED" : "UNRESOLVED");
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
        registerClassNodeMetadata(classFqn, classNode);
        boolean isInterface = (classNode.access & Opcodes.ACC_INTERFACE) != 0;
        for (MethodNode method : classNode.methods) {
            if ("<clinit>".equals(method.name)) {
                continue;
            }
            // 单一 id 构造路径迁移第 3 步：字节码登记 id 去 ASM desc 返回类型尾巴——
            // 与源码登记值（无尾）同形，消除同方法双登记（源码+字节码）在裸键
            // owner.method#N 上的 null 歧义哨兵冲突（该哨兵会使索引回退分派失效）。
            String fullKey = JvmMethodIds.normalizeIndexId(classFqn + "." + method.name + method.desc);
            int argCount = countMethodDescParams(method.desc);
            boolean isDefaultMethod = isInterface
                    && (method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_STATIC | Opcodes.ACC_PRIVATE)) == 0;
            boolean isAbstractMethod = (method.access & Opcodes.ACC_ABSTRACT) != 0;
            registerMethodToGlobalIndex(classFqn, method.name, argCount, fullKey,
                    isDefaultMethod, isAbstractMethod);
        }
    }

    private void registerClassNodeMetadata(String classFqn, ClassNode classNode) {
        if (classNode == null || classFqn == null || classFqn.isEmpty()) {
            return;
        }
        String pooledFqn = stringPool.dedup(classFqn);
        registerTypeName(pooledFqn);
        if ((classNode.access & Opcodes.ACC_INTERFACE) != 0) {
            globalDeclarationIndex.put(INTERFACE_INDEX_PREFIX + pooledFqn, "true");
        }
        if ((classNode.access & Opcodes.ACC_ABSTRACT) != 0) {
            globalDeclarationIndex.put(ABSTRACT_INDEX_PREFIX + pooledFqn, "true");
        }
        registerBytecodeSpringBean(classFqn, classNode);
        if (classNode.interfaces != null) {
            for (Object item : classNode.interfaces) {
                if (item == null) {
                    continue;
                }
                String interfaceFqn = stringPool.dedup(String.valueOf(item).replace('/', '.'));
                if (!interfaceFqn.isEmpty()) {
                    registerDirectTypeRelation(pooledFqn, interfaceFqn);
                }
            }
        }
        if (classNode.superName != null && !"java/lang/Object".equals(classNode.superName)) {
            String parentFqn = stringPool.dedup(classNode.superName.replace('/', '.'));
            registerDirectTypeRelation(pooledFqn, parentFqn);
        }
    }

    private void registerBytecodeSpringBean(String classFqn, ClassNode classNode) {
        List<AnnotationNode> annotations = new ArrayList<AnnotationNode>();
        if (classNode.visibleAnnotations != null) {
            annotations.addAll(classNode.visibleAnnotations);
        }
        if (classNode.invisibleAnnotations != null) {
            annotations.addAll(classNode.invisibleAnnotations);
        }
        for (AnnotationNode annotation : annotations) {
            if (annotation == null || !isSpringComponentDescriptor(annotation.desc)) {
                continue;
            }
            globalDeclarationIndex.put(SPRING_COMPONENT_PREFIX + classFqn, "true");
            String explicit = annotationStringValue(annotation);
            String defaultName = springDefaultBeanName(classFqn);
            addEncodedIndexValue(BEAN_NAME_PREFIX + (explicit != null ? explicit : defaultName), classFqn);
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

    /**
     * 内部实现：解析 Java 源码，登记类型声明（类型名/元数据）到 globalDeclarationIndex。
     *
     * <p>方法声明不在本遍登记——单一 id 构造路径迁移第 3 步起 buildJavaMethodKey 经
     * JvmMethodIds 引入索引解析回调（跨文件未导入简名/嵌套类 $ 归一），回调依赖完整
     * 类型索引，单遍登记会因文件遍历顺序（HashMap 无序）产出不稳定描述符。方法登记
     * 由 {@link #preScanSourceMethodDeclarations}（第三遍）负责。</p>
     */
    private void preScanDeclarationsSource(String sourceCode, String hintClassName) {
        if (sourceCode == null || sourceCode.isEmpty() || sourceCode.charAt(0) == '\u0000') return;
        JavaParser javaParser = JavaParsers.light();
        ParseResult<CompilationUnit> parseResult = javaParser.parse(sourceCode);
        if (!parseResult.isSuccessful() || !parseResult.getResult().isPresent()) return;
        CompilationUnit cu = parseResult.getResult().get();
        String packageName = cu.getPackageDeclaration().map(pd -> pd.getNameAsString()).orElse("");
        JavaImportContext importContext = JavaImportContext.from(cu);
        Map<String, String> importMap = buildImportMap(importContext);
        registerSourceTypeNames(cu, packageName, importMap);
        cu.getTypes().forEach(typeDecl -> {
            String qualifiedClass = packageName.isEmpty()
                    ? typeDecl.getNameAsString()
                    : packageName + "." + typeDecl.getNameAsString();
            registerSourceTypeDeclarations(typeDecl, qualifiedClass, importMap);
        });
    }

    /**
     * 在所有源码/字节码声明已完成首轮登记后，补登记源码类型之间的继承和实现关系。
     *
     * <p>首轮扫描时，通配符 import 指向的类型可能尚未进入全局索引；此阶段只重建类型
     * 关系而不重复登记方法声明，避免把同一个方法的临时错误描述符误标记为重载歧义。
     */
    public void preScanSourceTypeRelations(byte[] fileBytes, String className) {
        if (fileBytes == null || fileBytes.length == 0) {
            return;
        }
        try {
            preScanSourceTypeRelations(new String(fileBytes, StandardCharsets.UTF_8), className);
        } catch (Exception e) {
            log.warn("[preScanSourceTypeRelations] 跳过 class={}: {}", className, e.getMessage());
        }
    }

    void preScanSourceTypeRelations(String sourceCode, String hintClassName) {
        if (sourceCode == null || sourceCode.isEmpty() || sourceCode.charAt(0) == '\u0000') {
            return;
        }
        JavaParser javaParser = JavaParsers.light();
        ParseResult<CompilationUnit> parseResult = javaParser.parse(sourceCode);
        if (!parseResult.isSuccessful() || !parseResult.getResult().isPresent()) {
            return;
        }
        CompilationUnit cu = parseResult.getResult().get();
        String packageName = cu.getPackageDeclaration().map(pd -> pd.getNameAsString()).orElse("");
        Map<String, String> importMap = buildImportMap(JavaImportContext.from(cu));
        registerSourceTypeNames(cu, packageName, importMap);
        cu.getTypes().forEach(typeDecl -> {
            String qualifiedClass = packageName.isEmpty()
                    ? typeDecl.getNameAsString()
                    : packageName + "." + typeDecl.getNameAsString();
            registerTypeMetadata(typeDecl, qualifiedClass, importMap);
        });
    }

    /** 递归登记类型元数据（含嵌套类型，$ 命名）；方法声明由第三遍负责。 */
    private void registerSourceTypeDeclarations(TypeDeclaration<?> typeDecl,
                                                 String qualifiedClass,
                                                 Map<String, String> importMap) {
        registerTypeMetadata(typeDecl, qualifiedClass, importMap);
        typeDecl.getMembers().forEach(member -> {
            if (member instanceof TypeDeclaration) {
                TypeDeclaration<?> nested = (TypeDeclaration<?>) member;
                registerSourceTypeDeclarations(nested,
                        qualifiedClass + "$" + nested.getNameAsString(), importMap);
            }
        });
    }

    /**
     * 【第三遍预扫描】全部类型可见后登记源码方法声明到 globalDeclarationIndex。
     *
     * <p>单一 id 构造路径迁移第 3 步：buildJavaMethodKey 经 JvmMethodIds 的索引解析
     * 回调依赖完整类型索引（跨文件未导入简名、嵌套类 $ 归一），首轮单遍登记会因
     * 文件遍历顺序产出不稳定描述符——与第二遍只补类型关系同理（见
     * preScanSourceTypeRelations 注释），方法登记拆为独立一遍，代价是每文件多一次
     * 轻量解析。</p>
     */
    public void preScanSourceMethodDeclarations(byte[] fileBytes, String className) {
        if (fileBytes == null || fileBytes.length == 0) {
            return;
        }
        try {
            preScanSourceMethodDeclarationsSource(
                    new String(fileBytes, StandardCharsets.UTF_8), className);
        } catch (Exception e) {
            log.warn("[preScanSourceMethodDeclarations] 跳过 class={}: {}", className, e.getMessage());
        }
    }

    private void preScanSourceMethodDeclarationsSource(String sourceCode, String hintClassName) {
        if (sourceCode == null || sourceCode.isEmpty() || sourceCode.charAt(0) == '\u0000') return;
        JavaParser javaParser = JavaParsers.light();
        ParseResult<CompilationUnit> parseResult = javaParser.parse(sourceCode);
        if (!parseResult.isSuccessful() || !parseResult.getResult().isPresent()) return;
        CompilationUnit cu = parseResult.getResult().get();
        String packageName = cu.getPackageDeclaration().map(pd -> pd.getNameAsString()).orElse("");
        Map<String, String> importMap = buildImportMap(JavaImportContext.from(cu));
        this.prescanPackageName = packageName;
        cu.getTypes().forEach(typeDecl -> {
            String qualifiedClass = packageName.isEmpty()
                    ? typeDecl.getNameAsString()
                    : packageName + "." + typeDecl.getNameAsString();
            registerTypeMethodsToGlobalIndex(typeDecl, qualifiedClass, importMap);
        });
    }

    /** 递归登记类型及其嵌套类型的所有方法声明到 globalDeclarationIndex（$ 命名）。 */
    private void registerTypeMethodsToGlobalIndex(TypeDeclaration<?> typeDecl,
                                                   String qualifiedClass,
                                                   Map<String, String> importMap) {
        for (MethodDeclaration md : typeDecl.getMethods()) {
            String fullKey = buildJavaMethodKey(qualifiedClass, md, importMap);
            boolean isInterfaceDefault = typeDecl instanceof ClassOrInterfaceDeclaration
                    && ((ClassOrInterfaceDeclaration) typeDecl).isInterface()
                    && md.getBody().isPresent()
                    && !md.isStatic();
            registerMethodToGlobalIndex(qualifiedClass, md.getNameAsString(), md.getParameters().size(),
                    fullKey, isInterfaceDefault, md.isAbstract());
        }
        // 显式构造器同入索引（2026-11-21 幽灵重载整改延伸）：源码索引此前只登记方法，
        // <init> 调用无法按 owner.<init>#参数个数 回退，构造器实参推断失准时悬挂在
        // 幽灵构造器上（AVUL-SAST-00022003 重扫后仍残留 5 处 <init> 分裂）。字节码索引
        // 早已登记 <init>（registerClassNodeToGlobalIndex），此处补齐源码路径的对称性。
        // id 由 toAstMethodId 截断 )V 返回类型并归一 byte[]，与 AST 声明节点对齐。
        for (ConstructorDeclaration cd : typeDecl.getConstructors()) {
            String fullKey = buildJavaConstructorKey(qualifiedClass, cd, importMap);
            registerMethodToGlobalIndex(qualifiedClass, "<init>", cd.getParameters().size(),
                    fullKey, false, false);
        }
        // 递归处理嵌套类型
        typeDecl.getMembers().forEach(member -> {
            if (member instanceof TypeDeclaration) {
                TypeDeclaration<?> nested = (TypeDeclaration<?>) member;
                registerTypeMethodsToGlobalIndex(nested, qualifiedClass + "$" + nested.getNameAsString(), importMap);
            }
        });
    }

    private void registerTypeMetadata(TypeDeclaration<?> typeDecl,
                                      String qualifiedClass,
                                      Map<String, String> importMap) {
        registerTypeName(qualifiedClass);
        if (isSpringComponentType(typeDecl)) {
            globalDeclarationIndex.put(SPRING_COMPONENT_PREFIX + qualifiedClass, "true");
            String explicitBeanName = springAnnotationValue(typeDecl);
            addEncodedIndexValue(BEAN_NAME_PREFIX
                    + (explicitBeanName != null ? explicitBeanName : springDefaultBeanName(qualifiedClass)),
                    qualifiedClass);
        }
        if (!(typeDecl instanceof ClassOrInterfaceDeclaration)) {
            return;
        }
        ClassOrInterfaceDeclaration classDecl = (ClassOrInterfaceDeclaration) typeDecl;
        if (classDecl.isInterface()) {
            globalDeclarationIndex.put(INTERFACE_INDEX_PREFIX + qualifiedClass, "true");
        }
        if (classDecl.isAbstract()) {
            globalDeclarationIndex.put(ABSTRACT_INDEX_PREFIX + qualifiedClass, "true");
        }
        for (ClassOrInterfaceType implementedType : classDecl.getImplementedTypes()) {
            String interfaceFqn = resolveTypeNameInContext(
                    implementedType.asString(), importMap, qualifiedClass);
            registerDirectTypeRelation(qualifiedClass, interfaceFqn);
        }
        for (ClassOrInterfaceType extendedType : classDecl.getExtendedTypes()) {
            String parentFqn = resolveTypeNameInContext(
                    extendedType.asString(), importMap, qualifiedClass);
            registerDirectTypeRelation(qualifiedClass, parentFqn);
        }
    }

    private void registerDirectTypeRelation(String childFqn, String parentFqn) {
        if (childFqn == null || childFqn.isEmpty() || parentFqn == null || parentFqn.isEmpty()) {
            return;
        }
        String child = resolveIndexedTypeName(globalDeclarationIndex, stringPool.dedup(childFqn));
        String parent = resolveIndexedTypeName(globalDeclarationIndex, stringPool.dedup(parentFqn));
        addEncodedIndexValue(IMPL_INDEX_PREFIX + parent, child);
        addEncodedIndexValue(PARENT_INDEX_PREFIX + child, parent);
    }

    private void registerTypeName(String typeFqn) {
        String pooled = stringPool.dedup(typeFqn);
        globalDeclarationIndex.put(TYPE_INDEX_PREFIX + pooled, "true");
        int separator = Math.max(pooled.lastIndexOf('.'), pooled.lastIndexOf('$'));
        String simpleName = separator >= 0 ? pooled.substring(separator + 1) : pooled;
        if (!simpleName.isEmpty()) {
            addEncodedIndexValue(TYPE_SIMPLE_INDEX_PREFIX + simpleName, pooled);
        }
        if (pooled.indexOf('$') >= 0) {
            globalDeclarationIndex.put(TYPE_ALIAS_INDEX_PREFIX + pooled.replace('$', '.'), pooled);
        }
    }

    private void registerMethodToGlobalIndex(String typeFqn,
                                             String methodName,
                                             int argCount,
                                             String fullKey,
                                             boolean isDefaultMethod,
                                             boolean isAbstractMethod) {
        String pooledType = stringPool.dedup(typeFqn);
        String pooledMethod = stringPool.dedup(methodName);
        String pooledKey = stringPool.dedup(fullKey);
        String globalKey = pooledType + "." + pooledMethod + "#" + argCount;
        if (!globalDeclarationIndex.containsKey(globalKey)) {
            globalDeclarationIndex.put(globalKey, pooledKey);
        } else if (!Objects.equals(globalDeclarationIndex.get(globalKey), pooledKey)) {
            globalDeclarationIndex.put(globalKey, null);
        }
        addEncodedIndexValue(METHOD_INDEX_PREFIX + globalKey, pooledKey);
        if (isDefaultMethod) {
            globalDeclarationIndex.put(DEFAULT_METHOD_INDEX_PREFIX + pooledKey, "true");
        }
        if (isAbstractMethod) {
            globalDeclarationIndex.put(ABSTRACT_METHOD_INDEX_PREFIX + pooledKey, "true");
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

    private static String springAnnotationValue(TypeDeclaration<?> typeDecl) {
        for (AnnotationExpr annotation : typeDecl.getAnnotations()) {
            String simple = annotationSimpleName(annotation);
            if (!isSpringComponentName(simple)) {
                continue;
            }
            String value = annotationStringValue(annotation);
            if (value != null && !value.trim().isEmpty()) {
                return value.trim();
            }
        }
        return null;
    }

    private static boolean isSpringComponentName(String simple) {
        return "Component".equals(simple)
                || "Service".equals(simple)
                || "Repository".equals(simple)
                || "Mapper".equals(simple);
    }

    private static String annotationSimpleName(AnnotationExpr annotation) {
        if (annotation == null) {
            return "";
        }
        String name = annotation.getNameAsString();
        int dot = name.lastIndexOf('.');
        return dot >= 0 ? name.substring(dot + 1) : name;
    }

    private static String annotationStringValue(AnnotationExpr annotation) {
        if (annotation instanceof SingleMemberAnnotationExpr) {
            Expression value = ((SingleMemberAnnotationExpr) annotation).getMemberValue();
            return value instanceof StringLiteralExpr
                    ? ((StringLiteralExpr) value).asString() : null;
        }
        if (annotation instanceof NormalAnnotationExpr) {
            for (com.github.javaparser.ast.expr.MemberValuePair pair
                    : ((NormalAnnotationExpr) annotation).getPairs()) {
                if (("value".equals(pair.getNameAsString()) || "name".equals(pair.getNameAsString()))
                        && pair.getValue() instanceof StringLiteralExpr) {
                    return ((StringLiteralExpr) pair.getValue()).asString();
                }
            }
        }
        return null;
    }

    private static boolean isSpringComponentDescriptor(String descriptor) {
        return "Lorg/springframework/stereotype/Component;".equals(descriptor)
                || "Lorg/springframework/stereotype/Service;".equals(descriptor)
                || "Lorg/springframework/stereotype/Repository;".equals(descriptor)
                || "Lorg/mybatis/spring/annotation/Mapper;".equals(descriptor)
                || "Lorg/apache/ibatis/annotations/Mapper;".equals(descriptor);
    }

    private static String annotationStringValue(AnnotationNode annotation) {
        if (annotation == null || annotation.values == null) {
            return null;
        }
        for (int i = 0; i + 1 < annotation.values.size(); i += 2) {
            Object key = annotation.values.get(i);
            Object value = annotation.values.get(i + 1);
            if (("value".equals(key) || "name".equals(key)) && value instanceof String) {
                String text = String.valueOf(value);
                return text.isEmpty() ? null : text;
            }
        }
        return null;
    }

    public static String springDefaultBeanName(String classFqn) {
        if (classFqn == null || classFqn.isEmpty()) {
            return classFqn;
        }
        int dot = classFqn.lastIndexOf('.');
        String simple = dot >= 0 ? classFqn.substring(dot + 1) : classFqn;
        int dollar = simple.lastIndexOf('$');
        if (dollar >= 0) {
            simple = simple.substring(dollar + 1);
        }
        if (simple.isEmpty()) {
            return simple;
        }
        // java.beans.Introspector.decapitalize 的 Spring 默认命名规则。
        if (simple.length() > 1
                && Character.isUpperCase(simple.charAt(0))
                && Character.isUpperCase(simple.charAt(1))) {
            return simple;
        }
        return Character.toLowerCase(simple.charAt(0)) + simple.substring(1);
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

    /**
     * 方法引用（Type::name / this::name）的调用目标扇出（2026-10 lambda/Stream 链断整改）：
     * 引用处无实参上下文，无法确定重载签名——对该类型同名方法的全部声明建边
     * （宁多链不漏链；多边只可能多报链，不会漏报）。
     */
    public static java.util.List<String> methodReferenceTargets(Map<String, String> index,
                                                                 String typeFqn,
                                                                 String methodName) {
        java.util.List<String> targets = new java.util.ArrayList<String>();
        if (index == null || typeFqn == null || methodName == null) {
            return targets;
        }
        String type = rawTypeName(resolveIndexedTypeName(index, typeFqn));
        if (type == null || type.isEmpty()) {
            return targets;
        }
        String prefix = METHOD_INDEX_PREFIX + type + "." + methodName + "#";
        for (Map.Entry<String, String> entry : index.entrySet()) {
            if (entry.getKey().startsWith(prefix)
                    && entry.getValue() != null && !entry.getValue().isEmpty()) {
                for (String value : entry.getValue().split(INDEX_VALUE_SEPARATOR, -1)) {
                    if (!value.isEmpty()) {
                        targets.add(value);
                    }
                }
            }
        }
        return targets;
    }

    public static List<String> findImplementationMethodTargets(Map<String, String> index,
                                                               String interfaceFqn,
                                                               String methodName,
                                                               int argCount,
                                                               int maxTargets) {
        return findImplementationMethodTargets(index, interfaceFqn, methodName,
                argCount, null, maxTargets, null, false);
    }

    /**
     * 查找接口/抽象类型调用可到达的方法体。调用描述符可包含返回类型（字节码）或仅包含
     * 参数（源码 AST）；提供它可消除同名同参数个数重载及桥接方法的歧义。
     */
    public static List<String> findImplementationMethodTargets(Map<String, String> index,
                                                                String interfaceFqn,
                                                                String methodName,
                                                                int argCount,
                                                                String callDescriptor,
                                                                int maxTargets) {
        return findImplementationMethodTargets(index, interfaceFqn, methodName, argCount,
                callDescriptor, maxTargets, null, false);
    }

    /**
     * 按注入点的 Bean 名称筛选实现类。strongName 表示显式名称，名称不存在时必须
     * 返回空集合；非 strong 的字段名/属性名允许回退到声明类型。
     */
    public static List<String> findImplementationMethodTargets(Map<String, String> index,
                                                                String interfaceFqn,
                                                                String methodName,
                                                                int argCount,
                                                                String callDescriptor,
                                                                int maxTargets,
                                                                String beanName,
                                                                boolean strongName) {
        if (index == null || interfaceFqn == null || methodName == null || maxTargets <= 0) {
            return Collections.emptyList();
        }
        String rootType = rawTypeName(resolveIndexedTypeName(index, interfaceFqn));
        List<String> concreteImplementations;
        if (beanName != null && !beanName.isEmpty()) {
            concreteImplementations = findNamedConcreteImplementations(
                    index, rootType, beanName, maxTargets);
            if (concreteImplementations.isEmpty() && strongName) {
                return Collections.emptyList();
            }
            if (concreteImplementations.isEmpty()) {
                concreteImplementations = findConcreteImplementations(index, rootType, maxTargets);
            }
        } else {
            concreteImplementations = findConcreteImplementations(index, rootType, maxTargets);
        }
        if (concreteImplementations == null) {
            return Collections.emptyList();
        }
        Set<String> targets = new LinkedHashSet<String>();
        for (String implementation : concreteImplementations) {
            String exactMethod = findMethodInTypeHierarchy(
                    index, implementation, methodName, argCount, callDescriptor);
            if (exactMethod != null) {
                targets.add(exactMethod);
            }
        }
        // 具体实现覆盖接口 default 方法时，运行时不会再落到 default 方法；只有所有
        // 具体候选都无法提供方法体时才把 default 作为回退目标。
        if (targets.isEmpty()) {
            String defaultMethod = findDefaultMethodInInterfaceHierarchy(
                    index, rootType, methodName, argCount, callDescriptor);
            if (defaultMethod != null) {
                targets.add(defaultMethod);
            }
        }
        return new ArrayList<String>(targets);
    }

    private static List<String> findNamedConcreteImplementations(Map<String, String> index,
                                                                  String rootType,
                                                                  String beanName,
                                                                  int maxTargets) {
        String encoded = index.get(BEAN_NAME_PREFIX + beanName);
        if (encoded == null || encoded.isEmpty()) {
            return Collections.emptyList();
        }
        Set<String> namedClasses = new HashSet<String>(
                Arrays.asList(encoded.split(INDEX_VALUE_SEPARATOR, -1)));
        List<String> compatible = new ArrayList<String>();
        for (String candidate : namedClasses) {
            if (candidate == null || candidate.isEmpty()) {
                continue;
            }
            String resolved = resolveIndexedTypeName(index, candidate);
            if (isInterfaceType(index, resolved)
                    || index.containsKey(ABSTRACT_INDEX_PREFIX + resolved)) {
                continue;
            }
            if (isConcreteReachableFrom(index, rootType, resolved)) {
                compatible.add(resolved);
            }
        }
        sortConcreteImplementations(index, compatible);
        return compatible.size() > maxTargets
                ? new ArrayList<String>(compatible.subList(0, maxTargets))
                : compatible;
    }

    private static boolean isConcreteReachableFrom(Map<String, String> index,
                                                    String rootType,
                                                    String candidate) {
        ArrayDeque<String> queue = new ArrayDeque<String>();
        Set<String> visited = new HashSet<String>();
        queue.add(resolveIndexedTypeName(index, rootType));
        while (!queue.isEmpty()) {
            String current = resolveIndexedTypeName(index, queue.removeFirst());
            if (!visited.add(current)) {
                continue;
            }
            if (current.equals(candidate)) {
                return true;
            }
            addIndexedTypeValues(queue, index, IMPL_INDEX_PREFIX, current);
        }
        return false;
    }

    public static String beanNameIndexKey(String beanName) {
        return BEAN_NAME_PREFIX + beanName;
    }

    public static boolean hasBeanName(Map<String, String> index, String beanName) {
        return index != null && beanName != null
                && index.containsKey(BEAN_NAME_PREFIX + beanName);
    }

    protected static String annotationStringValue(NodeWithAnnotations<?> node) {
        if (node == null) {
            return null;
        }
        for (AnnotationExpr annotation : node.getAnnotations()) {
            String simple = annotationSimpleName(annotation);
            if ("Resource".equals(simple) || "Qualifier".equals(simple)) {
                String value = annotationStringValue(annotation);
                if (value != null && !value.trim().isEmpty()) {
                    return value.trim();
                }
            }
        }
        return null;
    }

    protected static String annotationValueByName(NodeWithAnnotations<?> node, String annotationName) {
        if (node == null) {
            return null;
        }
        for (AnnotationExpr annotation : node.getAnnotations()) {
            if (!annotationName.equals(annotationSimpleName(annotation))) {
                continue;
            }
            String value = annotationStringValue(annotation, "value");
            if (value == null && "Resource".equals(annotationName)) {
                value = annotationStringValue(annotation, "name");
            }
            if (value != null && !value.trim().isEmpty()) {
                return value.trim();
            }
        }
        return null;
    }

    private static String annotationStringValue(AnnotationExpr annotation, String requestedName) {
        if (annotation instanceof SingleMemberAnnotationExpr) {
            return "value".equals(requestedName)
                    ? stringLiteralValue(((SingleMemberAnnotationExpr) annotation).getMemberValue())
                    : null;
        }
        if (annotation instanceof NormalAnnotationExpr) {
            for (com.github.javaparser.ast.expr.MemberValuePair pair
                    : ((NormalAnnotationExpr) annotation).getPairs()) {
                if (requestedName.equals(pair.getNameAsString())
                        && pair.getValue() instanceof StringLiteralExpr) {
                    return ((StringLiteralExpr) pair.getValue()).asString();
                }
            }
        }
        return null;
    }

    private static String stringLiteralValue(Expression expression) {
        return expression instanceof StringLiteralExpr
                ? ((StringLiteralExpr) expression).asString()
                : null;
    }

    protected static boolean hasAnnotation(NodeWithAnnotations<?> node, String annotationName) {
        if (node == null) {
            return false;
        }
        for (AnnotationExpr annotation : node.getAnnotations()) {
            if (annotationName.equals(annotationSimpleName(annotation))) {
                return true;
            }
        }
        return false;
    }

    protected static InjectionBinding buildInjectionBinding(NodeWithAnnotations<?> node,
                                                            String identifier,
                                                            String declaredType,
                                                            boolean implicitConstructor) {
        String resourceName = annotationValueByName(node, "Resource");
        if (hasAnnotation(node, "Resource")) {
            if (resourceName != null) {
                return new InjectionBinding(declaredType, resourceName,
                        "RESOURCE_NAME", true);
            }
            return new InjectionBinding(declaredType, identifier,
                    "RESOURCE_FIELD_NAME", false);
        }
        String qualifier = annotationValueByName(node, "Qualifier");
        if (qualifier != null) {
            return new InjectionBinding(declaredType, qualifier,
                    "QUALIFIER", true);
        }
        if (hasAnnotation(node, "Autowired") || implicitConstructor) {
            return new InjectionBinding(declaredType, null, "TYPE", false);
        }
        return null;
    }

    /**
     * 顺着 parent -> child 关系找到具体实现。超出上限时按 Spring Bean 优先、类名排序后截断。
     */
    private static List<String> findConcreteImplementations(Map<String, String> index,
                                                             String rootType,
                                                             int maxTargets) {
        ArrayDeque<String> queue = new ArrayDeque<String>();
        Set<String> visited = new HashSet<String>();
        List<String> concreteTypes = new ArrayList<String>();
        addIndexedTypeValues(queue, index, IMPL_INDEX_PREFIX, rootType);
        while (!queue.isEmpty()) {
            String candidate = resolveIndexedTypeName(index, queue.removeFirst());
            if (!visited.add(candidate)) {
                continue;
            }
            boolean nonConcrete = isInterfaceType(index, candidate)
                    || index.containsKey(ABSTRACT_INDEX_PREFIX + candidate);
            if (!nonConcrete) {
                concreteTypes.add(candidate);
            }
            addIndexedTypeValues(queue, index, IMPL_INDEX_PREFIX, candidate);
        }
        sortConcreteImplementations(index, concreteTypes);
        if (concreteTypes.size() > maxTargets) {
            // 盲区声明（TODO-143 追加，沿用 P1-② 模式）：超上限的实现类被丢弃，
            // 那些实现内的方法节点不可达——途经该实现的多态调用链漏报边界
            log.warn("[BLIND_SPOT] 接口 {} 的具体实现 {} 个超过分发补边上限 {}，仅保留排序后前 {} 个："
                            + "第 {}+ 个实现内的调用链将不可达",
                    rootType, concreteTypes.size(), maxTargets, maxTargets, maxTargets + 1);
            return new ArrayList<String>(concreteTypes.subList(0, maxTargets));
        }
        return concreteTypes;
    }

    /** 从具体实现向上查找方法体，类父类优先于接口声明。 */
    private static String findMethodInTypeHierarchy(Map<String, String> index,
                                                    String implementation,
                                                    String methodName,
                                                    int argCount,
                                                    String callDescriptor) {
        ArrayDeque<String> classes = new ArrayDeque<String>();
        ArrayDeque<String> interfaces = new ArrayDeque<String>();
        Set<String> visited = new HashSet<String>();
        classes.add(implementation);
        while (!classes.isEmpty() || !interfaces.isEmpty()) {
            String current = resolveIndexedTypeName(
                    index, !classes.isEmpty() ? classes.removeFirst() : interfaces.removeFirst());
            if (!visited.add(current)) {
                continue;
            }
            String exactMethod = selectDeclaredMethod(
                    index, current, methodName, argCount, callDescriptor);
            if (exactMethod != null
                    && !index.containsKey(ABSTRACT_METHOD_INDEX_PREFIX + exactMethod)) {
                return exactMethod;
            }
            for (String parent : indexedTypeValues(index, PARENT_INDEX_PREFIX, current)) {
                if (isInterfaceType(index, parent)) {
                    interfaces.addLast(parent);
                } else {
                    classes.addLast(parent);
                }
            }
        }
        return null;
    }

    /**
     * 没有具体实现类时，调用仍可能落在父接口的 default 方法。若子接口以抽象方法重声明，
     * 则该分支在此停止，避免把不可继承的父接口 default 方法误连入调用图。
     */
    private static String findDefaultMethodInInterfaceHierarchy(Map<String, String> index,
                                                                 String rootType,
                                                                 String methodName,
                                                                 int argCount,
                                                                 String callDescriptor) {
        String root = resolveIndexedTypeName(index, rootType);
        if (!isInterfaceType(index, root)) {
            return null;
        }
        ArrayDeque<String> queue = new ArrayDeque<String>();
        Set<String> visited = new HashSet<String>();
        queue.add(root);
        while (!queue.isEmpty()) {
            String current = resolveIndexedTypeName(index, queue.removeFirst());
            if (!visited.add(current)) {
                continue;
            }
            List<String> candidates = matchingDeclaredMethods(
                    index, current, methodName, argCount, callDescriptor);
            if (!candidates.isEmpty()) {
                for (String candidate : candidates) {
                    if (index.containsKey(DEFAULT_METHOD_INDEX_PREFIX + candidate)) {
                        return candidate;
                    }
                }
                return null;
            }
            for (String parent : indexedTypeValues(index, PARENT_INDEX_PREFIX, current)) {
                if (isInterfaceType(index, parent)) {
                    queue.addLast(parent);
                }
            }
        }
        return null;
    }

    private static String selectDeclaredMethod(Map<String, String> index,
                                               String typeFqn,
                                               String methodName,
                                               int argCount,
                                               String callDescriptor) {
        List<String> candidates = matchingDeclaredMethods(
                index, typeFqn, methodName, argCount, callDescriptor);
        if (candidates.isEmpty()) {
            return null;
        }
        if (candidates.size() == 1) {
            return candidates.get(0);
        }
        candidates.sort(new Comparator<String>() {
            @Override
            public int compare(String left, String right) {
                String classLeft = classNameFromMethodId(left);
                String classRight = classNameFromMethodId(right);
                boolean springLeft = index.containsKey(SPRING_COMPONENT_PREFIX + classLeft);
                boolean springRight = index.containsKey(SPRING_COMPONENT_PREFIX + classRight);
                if (springLeft != springRight) {
                    return springLeft ? -1 : 1;
                }
                return left.compareTo(right);
            }
        });
        return candidates.get(0);
    }

    private static String classNameFromMethodId(String methodId) {
        if (methodId == null) {
            return "";
        }
        int openParen = methodId.indexOf('(');
        String head = openParen >= 0 ? methodId.substring(0, openParen) : methodId;
        int lastDot = head.lastIndexOf('.');
        return lastDot >= 0 ? head.substring(0, lastDot) : head;
    }

    private static List<String> matchingDeclaredMethods(Map<String, String> index,
                                                         String typeFqn,
                                                         String methodName,
                                                         int argCount,
                                                         String callDescriptor) {
        List<String> candidates = declaredMethodCandidates(index, typeFqn, methodName, argCount);
        if (candidates.size() <= 1 || callDescriptor == null || callDescriptor.isEmpty()) {
            // 同名同参数个数只有唯一候选时不存在重载歧义，直接采用；
            // callDescriptor 仅用于消歧多个候选，AST 算法对实参类型的推断
            // 在 null 字面量、数组、链式调用等场景下并不精确，若仍要求描述符
            // 匹配会把这个唯一候选误过滤掉，导致接口->实现的桥接边丢失。
            return candidates;
        }
        List<String> exact = new ArrayList<String>();
        for (String candidate : candidates) {
            if (callDescriptor.equals(methodDescriptor(candidate))) {
                exact.add(candidate);
            }
        }
        if (!exact.isEmpty()) {
            return exact;
        }
        String callParameters = methodParameterDescriptor(callDescriptor);
        List<String> parameterMatch = new ArrayList<String>();
        for (String candidate : candidates) {
            if (callParameters.equals(methodParameterDescriptor(candidate))) {
                parameterMatch.add(candidate);
            }
        }
        if (!parameterMatch.isEmpty()) {
            return parameterMatch;
        }
        List<String> genericCompatible = new ArrayList<String>();
        for (String candidate : candidates) {
            if (areParametersCompatible(methodParameterDescriptor(candidate), callParameters)) {
                genericCompatible.add(candidate);
            }
        }
        return genericCompatible;
    }

    private static List<String> declaredMethodCandidates(Map<String, String> index,
                                                         String typeFqn,
                                                         String methodName,
                                                         int argCount) {
        String type = resolveIndexedTypeName(index, typeFqn);
        String globalKey = type + "." + methodName + "#" + argCount;
        LinkedHashSet<String> candidates = new LinkedHashSet<String>();
        String encoded = index.get(METHOD_INDEX_PREFIX + globalKey);
        if (encoded != null && !encoded.isEmpty()) {
            Collections.addAll(candidates, encoded.split(INDEX_VALUE_SEPARATOR, -1));
        }
        if (candidates.isEmpty() && index.containsKey(globalKey) && index.get(globalKey) != null) {
            candidates.add(index.get(globalKey));
        }
        candidates.remove("");
        return new ArrayList<String>(candidates);
    }

    private static boolean areParametersCompatible(String candidateParameters, String callParameters) {
        if (candidateParameters == null || callParameters == null) {
            return false;
        }
        try {
            org.objectweb.asm.Type[] candidateTypes =
                    org.objectweb.asm.Type.getArgumentTypes(candidateParameters + "V");
            org.objectweb.asm.Type[] callTypes = org.objectweb.asm.Type.getArgumentTypes(callParameters + "V");
            if (candidateTypes.length != callTypes.length) {
                return false;
            }
            for (int i = 0; i < candidateTypes.length; i++) {
                if (candidateTypes[i].equals(callTypes[i])) {
                    continue;
                }
                if (!isGenericTypeVariable(candidateTypes[i])
                        || !isReferenceType(callTypes[i])) {
                    return false;
                }
            }
            return true;
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    private static boolean isGenericTypeVariable(org.objectweb.asm.Type type) {
        if (type.getSort() != org.objectweb.asm.Type.OBJECT) {
            return false;
        }
        String name = type.getInternalName();
        return name != null && (name.matches("[A-Z]") || name.matches("T[A-Z][A-Za-z0-9_]*"));
    }

    private static boolean isReferenceType(org.objectweb.asm.Type type) {
        return type.getSort() == org.objectweb.asm.Type.OBJECT
                || type.getSort() == org.objectweb.asm.Type.ARRAY;
    }

    private static String methodDescriptor(String methodId) {
        if (methodId == null) {
            return "";
        }
        int start = methodId.indexOf('(');
        return start >= 0 ? methodId.substring(start) : "";
    }

    private static String methodParameterDescriptor(String methodIdOrDescriptor) {
        if (methodIdOrDescriptor == null) {
            return "";
        }
        int start = methodIdOrDescriptor.indexOf('(');
        int end = methodIdOrDescriptor.indexOf(')', start);
        return start >= 0 && end >= start ? methodIdOrDescriptor.substring(start, end + 1) : "";
    }

    private static boolean isInterfaceType(Map<String, String> index, String typeFqn) {
        for (String key : indexedTypeLookupKeys(index, typeFqn)) {
            if (index.containsKey(INTERFACE_INDEX_PREFIX + key)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isIndexedInterfaceType(Map<String, String> index, String typeFqn) {
        return isInterfaceType(index, typeFqn);
    }

    public static boolean isIndexedAbstractType(Map<String, String> index, String typeFqn) {
        if (typeFqn == null || typeFqn.isEmpty() || index == null) {
            return false;
        }
        for (String key : indexedTypeLookupKeys(index, typeFqn)) {
            if (index.containsKey(ABSTRACT_INDEX_PREFIX + key)) {
                return true;
            }
        }
        return false;
    }

    private static void sortConcreteImplementations(Map<String, String> index, List<String> concreteTypes) {
        Collections.sort(concreteTypes, new Comparator<String>() {
            @Override
            public int compare(String left, String right) {
                boolean springLeft = index.containsKey(SPRING_COMPONENT_PREFIX + left);
                boolean springRight = index.containsKey(SPRING_COMPONENT_PREFIX + right);
                if (springLeft != springRight) {
                    return springLeft ? -1 : 1;
                }
                return left.compareTo(right);
            }
        });
    }

    /**
     * 同包感知的索引类型解析（2026-11-21 幽灵重载整改延伸，两侧共用）。
     *
     * <p>同名异包类使简单名索引产生多候选，{@link #resolveIndexedTypeName} 按"唯一才返回"
     * 保守放弃 → 描述符落裸名（LResult; 形态）。同包类无需 import，同名冲突下
     * "当前包 + 索引确认"是唯一无损消歧来源；索引未确认则保持原值（泛型类型参数 T 等
     * 非类名不做臆测补全）。索引侧 buildJavaMethodKey/buildJavaConstructorKey 与 AST 侧
     * buildMethodId 的解析回调均经此处，保证两侧 id 同形。</p>
     */
    public static String resolveIndexedTypeNameWithSamePackage(Map<String, String> index,
                                                               String typeName,
                                                               String packageName) {
        String resolved = resolveIndexedTypeName(index, typeName);
        if (resolved == null || !resolved.equals(typeName)
                || typeName == null || typeName.indexOf('.') >= 0
                || packageName == null || packageName.isEmpty()) {
            return resolved;
        }
        String trimmed = typeName.trim();
        if (trimmed.isEmpty() || trimmed.indexOf('.') >= 0
                || !Character.isUpperCase(trimmed.charAt(0))) {
            return resolved;
        }
        String samePackage = packageName + "." + trimmed;
        return isIndexedType(index, samePackage) ? samePackage : resolved;
    }

    /** 将源码形式的嵌套类型名（Outer.Inner）归一化为 JVM 二进制名（Outer$Inner）。 */
    public static String resolveIndexedTypeName(Map<String, String> index, String typeName) {
        if (typeName == null || typeName.isEmpty() || index == null) {
            return typeName;
        }
        String original = typeName.trim();
        String type = rawTypeName(original);
        if (type.indexOf('.') < 0 && type.indexOf('$') < 0) {
            String simpleCandidates = index.get(TYPE_SIMPLE_INDEX_PREFIX + type);
            if (simpleCandidates != null && !simpleCandidates.isEmpty()) {
                String[] candidates = simpleCandidates.split(INDEX_VALUE_SEPARATOR, -1);
                if (candidates.length == 1 && !candidates[0].isEmpty()) {
                    return preserveTypeSuffix(candidates[0], type, original);
                }
            }
        }
        String alias = index.get(TYPE_ALIAS_INDEX_PREFIX + type);
        if (alias != null && !alias.isEmpty()) {
            return preserveTypeSuffix(alias, type, original);
        }
        if (index.containsKey(TYPE_INDEX_PREFIX + type)) {
            return original;
        }
        String candidate = type;
        int dot = candidate.lastIndexOf('.');
        while (dot > 0) {
            candidate = candidate.substring(0, dot) + "$" + candidate.substring(dot + 1);
            if (index.containsKey(TYPE_INDEX_PREFIX + candidate)) {
                return preserveTypeSuffix(candidate, type, original);
            }
            dot = candidate.lastIndexOf('.');
        }
        return original;
    }

    /**
     * TODO-195：带调用方上下文的可信解析——裸简名的唯一候选绑定仅在上下文许可时成立
     * （同包 / 显式或通配解析出的 import（含其嵌套类）/ java.lang）。
     *
     * <p>动机：增量扫描子集预索引或依赖过滤后，全局索引可能只登记了同名类中的一个
     * （如 common.util.l 与 desreport.util.l），"唯一候选"其实是伪唯一——盲绑会把
     * 调用边拼到错误的类上（AVUL-SAST-00017416 帧误拼形态）。上下文不许可时返回
     * 原始简名（下游全局键未命中 → 弃边），宁弃勿错。</p>
     *
     * @param callerPackage 调用方类的包名（可为空串表示默认包/未知）
     * @param importMap     调用方文件的 import 表（简名→FQN，含通配符解析结果；可为 null）
     */
    public static String resolveIndexedTypeNameWithContext(Map<String, String> index,
                                                           String typeName,
                                                           Map<String, String> importMap,
                                                           String callerPackage) {
        if (typeName == null || typeName.isEmpty() || index == null) {
            return typeName;
        }
        String original = typeName.trim();
        String type = rawTypeName(original);
        if (type.indexOf('.') < 0 && type.indexOf('$') < 0) {
            String simpleCandidates = index.get(TYPE_SIMPLE_INDEX_PREFIX + type);
            if (simpleCandidates != null && !simpleCandidates.isEmpty()) {
                String[] candidates = simpleCandidates.split(INDEX_VALUE_SEPARATOR, -1);
                if (candidates.length == 1 && !candidates[0].isEmpty()
                        && admitsSimpleNameBinding(candidates[0], importMap, callerPackage)) {
                    return preserveTypeSuffix(candidates[0], type, original);
                }
            }
            // 上下文不许可 → 不做简名绑定，返回原样（限定名路径交给调用方其他解析层）
            return original;
        }
        return resolveIndexedTypeName(index, typeName);
    }

    /** 简名 → 候选 FQN 的绑定是否被调用方上下文许可。 */
    /** 类 FQN（含嵌套）→ 包名：最后一个 {@code .}（置于任何 {@code $} 之前）之前的部分。 */
    static String packageOfClassName(String classFqn) {
        if (classFqn == null || classFqn.isEmpty()) {
            return "";
        }
        int dot = classFqn.lastIndexOf('.');
        return dot > 0 ? classFqn.substring(0, dot) : "";
    }

    private static boolean admitsSimpleNameBinding(String candidateFqn,
                                                   Map<String, String> importMap,
                                                   String callerPackage) {
        if (candidateFqn == null || candidateFqn.isEmpty()) {
            return false;
        }
        int cut = Math.max(candidateFqn.lastIndexOf('.'), candidateFqn.lastIndexOf('$'));
        String candidatePackage = cut > 0 ? candidateFqn.substring(0, cut) : "";
        if (candidatePackage.equals("java.lang")) {
            return true;
        }
        if (callerPackage != null && !callerPackage.isEmpty()
                && callerPackage.equals(candidatePackage)) {
            return true;
        }
        if (importMap != null) {
            for (String importedFqn : importMap.values()) {
                if (importedFqn == null || importedFqn.isEmpty()) {
                    continue;
                }
                if (candidateFqn.equals(importedFqn) || candidateFqn.startsWith(importedFqn + "$")) {
                    return true;
                }
            }
        }
        return false;
    }

    /** 判断类型是否已被 Phase 1 全局声明索引登记。 */
    public static boolean isIndexedType(Map<String, String> index, String typeName) {
        if (index == null || typeName == null || typeName.isEmpty()) {
            return false;
        }
        for (String key : indexedTypeLookupKeys(index, typeName)) {
            if (index.containsKey(TYPE_INDEX_PREFIX + key)) {
                return true;
            }
        }
        return false;
    }

    private static String preserveTypeSuffix(String resolvedRawType,
                                             String originalRawType,
                                             String originalTypeName) {
        return originalTypeName.startsWith(originalRawType)
                ? resolvedRawType + originalTypeName.substring(originalRawType.length())
                : resolvedRawType;
    }

    private static List<String> indexedTypeValues(Map<String, String> index,
                                                   String prefix,
                                                   String typeFqn) {
        LinkedHashSet<String> values = new LinkedHashSet<String>();
        for (String key : indexedTypeLookupKeys(index, typeFqn)) {
            String encoded = index.get(prefix + key);
            if (encoded == null || encoded.isEmpty()) {
                continue;
            }
            for (String value : encoded.split(INDEX_VALUE_SEPARATOR, -1)) {
                if (value != null && !value.isEmpty()) {
                    values.add(resolveIndexedTypeName(index, value));
                }
            }
        }
        return new ArrayList<String>(values);
    }

    private static Set<String> indexedTypeLookupKeys(Map<String, String> index, String typeFqn) {
        LinkedHashSet<String> keys = new LinkedHashSet<String>();
        if (typeFqn == null || typeFqn.isEmpty()) {
            return keys;
        }
        String canonical = resolveIndexedTypeName(index, typeFqn);
        keys.add(typeFqn);
        keys.add(canonical);
        if (canonical != null && canonical.indexOf('$') >= 0) {
            keys.add(canonical.replace('$', '.'));
        }
        return keys;
    }

    private static void addIndexedTypeValues(ArrayDeque<String> queue,
                                             Map<String, String> index,
                                             String prefix,
                                             String typeFqn) {
        for (String value : indexedTypeValues(index, prefix, typeFqn)) {
            queue.addLast(value);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // ASM 字节码分析（.class 文件）
    // ═══════════════════════════════════════════════════════════════════════

    public Map<String, Set<String>> analyzeJar(String jarFilePath) {
        try (ZipFile jarFile = ArchiveJars.open(jarFilePath)) {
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

    private void analyzeClass(ZipFile jarFile, ZipEntry entry) throws IOException {
        try (InputStream inputStream = jarFile.getInputStream(entry)) {
            ClassReader classReader = new ClassReader(inputStream);
            currentClassName = entry.getName().replace(".class", "").replace('/', '.');
            ClassVisitor classVisitor = new MethodCallClassVisitor(Opcodes.ASM9);
            classReader.accept(classVisitor, ClassReader.EXPAND_FRAMES);
        }
    }

    public Map<String, Set<String>> analyzeClass(byte[] classBytes, String className) {
        methodCallGraph.clear();
        clearEdgeBindingHints();
        clearEdgeCallSites();
        currentInjectionBindings = Collections.emptyMap();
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
                // 与索引登记、接口补边目标、visitMethod 路径同形：去掉 ASM desc 的返回类型尾巴。
                // 否则同一方法会有两个节点（带尾巴的真实方法体、不带尾巴的补边目标），
                // 字节码调用链在接口调用处断开（实测 spring-beans 5.3.31：8506 条包内边里 1663 条落在不存在的节点上）
                String callerKey = JvmMethodIds.normalizeIndexId(currentClassName + "." + method.name + method.desc);
                Set<String> callees = methodCallGraph.computeIfAbsent(callerKey, k -> new HashSet<String>());

                if (method.instructions != null) {
                    int currentLine = 0;
                    for (org.objectweb.asm.tree.AbstractInsnNode insn : method.instructions) {
                        if (insn instanceof org.objectweb.asm.tree.LineNumberNode) {
                            currentLine = ((org.objectweb.asm.tree.LineNumberNode) insn).line;
                            continue;
                        }
                        if (insn instanceof MethodInsnNode) {
                            MethodInsnNode min = (MethodInsnNode) insn;
                            if ("<clinit>".equals(min.name)) {
                                continue;
                            }
                            String ownerClassName = min.owner.replace('/', '.');
                            String calledMethodFullName = JvmMethodIds.normalizeIndexId(
                                    ownerClassName + "." + min.name + min.desc);
                            callees.add(calledMethodFullName);
                            methodCallGraph.putIfAbsent(calledMethodFullName, new HashSet<String>());
                            recordCallSite(callerKey, calledMethodFullName, currentLine);
                            addBytecodeImplementationTargets(
                                    callees, calledMethodFullName, ownerClassName, min.name, min.desc);
                        } else if (insn instanceof InvokeDynamicInsnNode) {
                            InvokeDynamicInsnNode indy = (InvokeDynamicInsnNode) insn;
                            if (isLambdaMetafactory(indy.bsm)) {
                                addLambdaImplementationEdges(callees, callerKey, indy.bsmArgs, currentLine);
                            }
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
            // 单一 id 构造路径迁移第 3 步：字节码图节点与索引登记/源码节点同形（无返回类型尾巴）
            currentMethodName = JvmMethodIds.normalizeIndexId(name + descriptor);
            String methodFullName = currentClassName + "." + currentMethodName;
            methodCallGraph.putIfAbsent(methodFullName, new HashSet<>());
            return new MethodCallMethodVisitor(api, null);
        }
    }

    private class MethodCallMethodVisitor extends MethodVisitor {
        /** 当前指令行号（由 visitLineNumber 滚动更新，供调用点行号记录使用）。 */
        private int currentLine = 0;

        public MethodCallMethodVisitor(int api, MethodVisitor mv) { super(api, mv); }

        @Override
        public void visitMethodInsn(int opcode, String owner, String name,
                                     String descriptor, boolean isInterface) {
            if (name.equals("<clinit>")) return;
            String ownerClassName = owner.replace('/', '.');
            String calledMethodFullName = JvmMethodIds.normalizeIndexId(ownerClassName + "." + name + descriptor);
            String currentMethodFullName = currentClassName + "." + currentMethodName;
            methodCallGraph.get(currentMethodFullName).add(calledMethodFullName);
            methodCallGraph.putIfAbsent(calledMethodFullName, new HashSet<>());
            recordCallSite(currentMethodFullName, calledMethodFullName, currentLine);
            addBytecodeImplementationTargets(
                    methodCallGraph.get(currentMethodFullName),
                    calledMethodFullName, ownerClassName, name, descriptor);
        }

        @Override
        public void visitInvokeDynamicInsn(String name, String descriptor,
                                            Handle bootstrapMethodHandle,
                                            Object[] bootstrapMethodArguments) {
            if (!isLambdaMetafactory(bootstrapMethodHandle)) {
                return;
            }
            String currentMethodFullName = currentClassName + "." + currentMethodName;
            addLambdaImplementationEdges(
                    methodCallGraph.get(currentMethodFullName),
                    currentMethodFullName, bootstrapMethodArguments, currentLine);
        }

        @Override
        public void visitLineNumber(int line, org.objectweb.asm.Label start) {
            currentLine = line;
            methodLine.putIfAbsent(currentClassName + "." + currentMethodName, String.valueOf(line));
            super.visitLineNumber(line, start);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // 字节码动态分派补边
    // ═══════════════════════════════════════════════════════════════════════

    private void addBytecodeImplementationTargets(Set<String> callees,
                                                  String dispatchMethod,
                                                  String ownerClassName,
                                                  String methodName,
                                                  String descriptor) {
        int argCount = org.objectweb.asm.Type.getArgumentTypes(descriptor).length;
        for (String target : findImplementationMethodTargets(
                globalDeclarationIndex,
                ownerClassName,
                methodName,
                argCount,
                descriptor,
                MAX_IMPLEMENTATION_EDGE_TARGETS)) {
            callees.add(target);
            if (!dispatchMethod.equals(target)) {
                methodCallGraph.computeIfAbsent(dispatchMethod, k -> new HashSet<String>()).add(target);
            }
            methodCallGraph.putIfAbsent(target, new HashSet<String>());
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // 字节码 invokedynamic（lambda/方法引用）补边
    // ═══════════════════════════════════════════════════════════════════════

    private static final String LAMBDA_METAFACTORY_OWNER = "java/lang/invoke/LambdaMetafactory";

    private static boolean isLambdaMetafactory(Handle bootstrapMethodHandle) {
        return bootstrapMethodHandle != null
                && LAMBDA_METAFACTORY_OWNER.equals(bootstrapMethodHandle.getOwner());
    }

    /**
     * lambda/方法引用编译为 invokedynamic + LambdaMetafactory 引导，implMethod
     * （bsmArgs 中的 Handle）指向真实目标：lambda 体合成的 lambda$xxx$0 私有方法，
     * 或方法引用目标（含构造器引用的 <init>）。此前两条字节码路径只扫 MethodInsnNode，
     * class-only 制品里 executor.submit(() -> …)/stream().map(this::fn) 的目标结构性零边。
     * 与 MethodInsnNode 同口径补 CALLS 边（含接口实现类分发补边）；字符串拼接
     * （StringConcatFactory）等其它引导方法不建边。
     */
    private void addLambdaImplementationEdges(Set<String> callees,
                                              String callerKey,
                                              Object[] bootstrapMethodArguments,
                                              int currentLine) {
        if (bootstrapMethodArguments == null) {
            return;
        }
        for (Object bsmArg : bootstrapMethodArguments) {
            if (!(bsmArg instanceof Handle)) {
                continue;
            }
            Handle impl = (Handle) bsmArg;
            if ("<clinit>".equals(impl.getName())) {
                continue;
            }
            String ownerClassName = impl.getOwner().replace('/', '.');
            String targetFullName = JvmMethodIds.normalizeIndexId(ownerClassName + "." + impl.getName() + impl.getDesc());
            callees.add(targetFullName);
            methodCallGraph.putIfAbsent(targetFullName, new HashSet<String>());
            recordCallSite(callerKey, targetFullName, currentLine);
            addBytecodeImplementationTargets(
                    callees, targetFullName, ownerClassName, impl.getName(), impl.getDesc());
        }
    }

    // Java 源文件分析（JavaParser）—— 与 analyzeClass(byte[], String) 格式兼容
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
        clearEdgeBindingHints();
        clearEdgeCallSites();
        currentInjectionBindings = Collections.emptyMap();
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
        clearEdgeBindingHints();
        clearEdgeCallSites();
        currentInjectionBindings = Collections.emptyMap();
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
        JavaParser javaParser = JavaParsers.light();
        ParseResult<CompilationUnit> parseResult = javaParser.parse(sourceCode);
        if (!parseResult.isSuccessful() || !parseResult.getResult().isPresent()) {
            log.warn("JavaParser 解析失败 class={} problems={}", hintClassName, parseResult.getProblems());
            return;
        }
        CompilationUnit cu = parseResult.getResult().get();

        String packageName = cu.getPackageDeclaration()
                .map(pd -> pd.getNameAsString()).orElse("");

        this.currentImportContext = JavaImportContext.from(cu);
        Map<String, String> importMap = buildImportMap(currentImportContext);
        registerSourceTypeNames(cu, packageName, importMap);

        cu.getTypes().forEach(typeDecl -> {
            String qualifiedClass = packageName.isEmpty()
                    ? typeDecl.getNameAsString()
                    : packageName + "." + typeDecl.getNameAsString();
            visitJavaTypeDecl(typeDecl, qualifiedClass, importMap);
        });
    }

    /**
     * 将本编译单元声明的顶层/嵌套类型纳入类型解析上下文。
     * JavaParser 的 NameExpr 只保留简单名；没有这里的索引，FooService、Result 等
     * 同文件嵌套类型会退化为无包名类型，进而中断泛型和链式调用返回值推断。
     */
    private static void registerSourceTypeNames(CompilationUnit cu,
                                                String packageName,
                                                Map<String, String> typeMap) {
        if (cu == null || typeMap == null) {
            return;
        }
        cu.getTypes().forEach(typeDecl -> {
            String qualifiedClass = packageName == null || packageName.isEmpty()
                    ? typeDecl.getNameAsString()
                    : packageName + "." + typeDecl.getNameAsString();
            registerSourceTypeNames(typeDecl, qualifiedClass, typeDecl.getNameAsString(), typeMap);
        });
    }

    private static void registerSourceTypeNames(TypeDeclaration<?> typeDecl,
                                                String qualifiedClass,
                                                String sourceTypeName,
                                                Map<String, String> typeMap) {
        if (typeDecl == null || qualifiedClass == null || qualifiedClass.isEmpty()) {
            return;
        }
        typeMap.put(typeDecl.getNameAsString(), qualifiedClass);
        typeMap.put(sourceTypeName, qualifiedClass);
        typeMap.put(qualifiedClass.replace('$', '.'), qualifiedClass);
        typeDecl.getMembers().forEach(member -> {
            if (member instanceof TypeDeclaration) {
                TypeDeclaration<?> nested = (TypeDeclaration<?>) member;
                registerSourceTypeNames(nested,
                        qualifiedClass + "$" + nested.getNameAsString(),
                        sourceTypeName + "." + nested.getNameAsString(), typeMap);
            }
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
        Map<String, InjectionBinding> fieldBindingMap = buildFieldBindingMap(typeDecl, importMap);
        applySetterBindings(typeDecl, fieldTypeMap, fieldBindingMap, importMap);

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
            boolean isInterfaceDefault = typeDecl instanceof ClassOrInterfaceDeclaration
                    && ((ClassOrInterfaceDeclaration) typeDecl).isInterface()
                    && md.getBody().isPresent()
                    && !md.isStatic();
            registerMethodToGlobalIndex(qualifiedClass, md.getNameAsString(), md.getParameters().size(),
                    fullKey, isInterfaceDefault, md.isAbstract());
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
                        currentInjectionBindings = fieldBindingMap;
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
            currentInjectionBindings = fieldBindingMap;
            collectCallsFromNode(initDecl.getBody(), initKey, qualifiedClass,
                    importMap, fieldTypeMap, null);
        });

        // ── 3. 普通方法 ──
        for (MethodDeclaration md : typeDecl.getMethods()) {
            String methodKey = buildJavaMethodKey(qualifiedClass, md, importMap);
            methodCallGraph.putIfAbsent(methodKey, new HashSet<>());
            md.getBegin().ifPresent(pos -> methodLine.putIfAbsent(methodKey, String.valueOf(pos.line)));

            Map<String, String> localTypeMap = buildLocalTypeMap(fieldTypeMap, md.getParameters(), md, importMap);
            currentInjectionBindings = buildLocalBindingMap(fieldBindingMap, md.getParameters(),
                    localTypeMap, false);
            collectCallsFromNode(md, methodKey, qualifiedClass, importMap, localTypeMap, md);
        }

        // ── 4. 构造方法 ──
        for (ConstructorDeclaration cd : typeDecl.getConstructors()) {
            String ctorKey = buildJavaConstructorKey(qualifiedClass, cd, importMap);
            methodCallGraph.putIfAbsent(ctorKey, new HashSet<>());
            cd.getBegin().ifPresent(pos -> methodLine.putIfAbsent(ctorKey, String.valueOf(pos.line)));

            Map<String, String> localTypeMap = buildLocalTypeMap(fieldTypeMap, cd.getParameters(), cd, importMap);
            currentInjectionBindings = buildLocalBindingMap(fieldBindingMap, cd.getParameters(),
                    localTypeMap, typeDecl.getConstructors().size() == 1 || hasAnnotation(cd, "Autowired"));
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
                recordCallSite(ctorKey, delegateName, eci.getBegin().map(p -> p.line).orElse(0));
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
            recordCallSite(callerKey, calledKey, call.getBegin().map(p -> p.line).orElse(0));
            addSourceImplementationTargets(callerKey, calledKey, call, resolveCallBinding(call));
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
                recordCallSite(callerKey, anonCtorKey, oce.getBegin().map(p -> p.line).orElse(0));
            } else {
                String ctorKey = buildObjectCreationKey(oce, importMap);
                methodCallGraph.computeIfAbsent(callerKey, k -> new HashSet<>()).add(ctorKey);
                methodCallGraph.putIfAbsent(ctorKey, new HashSet<>());
                recordCallSite(callerKey, ctorKey, oce.getBegin().map(p -> p.line).orElse(0));
            }
        });

        // c. MethodReferenceExpr — Foo::bar、this::method、super::method
        rootNode.findAll(MethodReferenceExpr.class).forEach(mre -> {
            if (scopeNode != null && isInsideAnonymousClass(mre, scopeNode)) return;
            String refKey = buildMethodReferenceKey(callerClass, mre, importMap, localTypeMap);
            methodCallGraph.computeIfAbsent(callerKey, k -> new HashSet<>()).add(refKey);
            methodCallGraph.putIfAbsent(refKey, new HashSet<>());
            recordCallSite(callerKey, refKey, mre.getBegin().map(p -> p.line).orElse(0));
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

    /** JavaParser 备用引擎与 AST 引擎使用相同的接口动态分派规则。 */
    private void addSourceImplementationTargets(String callerKey,
                                                String calledKey,
                                                MethodCallExpr callExpr,
                                                InjectionBinding binding) {
        if (calledKey == null || callExpr == null) {
            return;
        }
        int descriptorStart = calledKey.indexOf('(');
        String methodPrefix = "." + callExpr.getNameAsString();
        int methodStart = descriptorStart >= 0 ? calledKey.lastIndexOf(methodPrefix, descriptorStart) : -1;
        if (methodStart <= 0) {
            return;
        }
        String owner = calledKey.substring(0, methodStart);
        String descriptor = methodParameterDescriptor(calledKey);
        Set<String> callees = methodCallGraph.computeIfAbsent(callerKey, k -> new HashSet<>());
        Set<String> dispatchCallees = methodCallGraph.computeIfAbsent(calledKey, k -> new HashSet<>());
        List<String> targets = findImplementationMethodTargets(
                globalDeclarationIndex,
                owner,
                callExpr.getNameAsString(),
                callExpr.getArguments().size(),
                descriptor,
                MAX_IMPLEMENTATION_EDGE_TARGETS,
                binding != null ? binding.getBeanName() : null,
                binding != null && binding.isStrongName());
        if (binding != null && isIndexedInterfaceType(globalDeclarationIndex, owner)) {
            recordBindingHint(callerKey, calledKey, binding, !targets.isEmpty());
        }
        int callLine = callExpr.getBegin().map(p -> p.line).orElse(0);
        for (String target : targets) {
            callees.add(target);
            recordCallSite(callerKey, target, callLine);
            if (!calledKey.equals(target)) {
                dispatchCallees.add(target);
                if (binding != null) {
                    recordBindingHint(callerKey, target, binding, true);
                    recordBindingHint(calledKey, target, binding, true);
                }
            }
            methodCallGraph.putIfAbsent(target, new HashSet<>());
        }
    }

    private InjectionBinding resolveCallBinding(MethodCallExpr callExpr) {
        if (callExpr == null || !callExpr.getScope().isPresent()
                || currentInjectionBindings == null) {
            return null;
        }
        Expression scope = callExpr.getScope().get();
        String name = null;
        if (scope instanceof NameExpr) {
            name = ((NameExpr) scope).getNameAsString();
        } else if (scope instanceof FieldAccessExpr) {
            name = ((FieldAccessExpr) scope).getNameAsString();
        }
        return name == null ? null : currentInjectionBindings.get(name);
    }

    private static Map<String, InjectionBinding> buildFieldBindingMap(
            TypeDeclaration<?> typeDecl, Map<String, String> importMap) {
        Map<String, InjectionBinding> bindings = new HashMap<String, InjectionBinding>();
        typeDecl.getFields().forEach(field -> {
            String type = resolveTypeNamePreserveGenerics(field.getElementType().asString(), importMap);
            field.getVariables().forEach(variable -> {
                InjectionBinding binding = buildInjectionBinding(
                        field, variable.getNameAsString(), type, false);
                if (binding != null) {
                    bindings.put(variable.getNameAsString(), binding);
                }
            });
        });
        return bindings;
    }

    private static void applySetterBindings(TypeDeclaration<?> typeDecl,
                                             Map<String, String> fieldTypes,
                                             Map<String, InjectionBinding> bindings,
                                             Map<String, String> importMap) {
        for (MethodDeclaration method : typeDecl.getMethods()) {
            if (!method.getNameAsString().startsWith("set")
                    || method.getParameters().size() != 1) {
                continue;
            }
            String suffix = method.getNameAsString().substring(3);
            if (suffix.isEmpty()) {
                continue;
            }
            String property = Character.toLowerCase(suffix.charAt(0)) + suffix.substring(1);
            Parameter parameter = method.getParameter(0);
            String type = resolveTypeNamePreserveGenerics(parameter.getType().asString(), importMap);
            InjectionBinding binding = buildInjectionBinding(method, property, type, false);
            if (binding == null) {
                binding = buildInjectionBinding(parameter, property, type, false);
            }
            if (binding != null) {
                bindings.put(property, binding);
                bindings.put(parameter.getNameAsString(), binding);
            }
        }
    }

    private static Map<String, InjectionBinding> buildLocalBindingMap(
            Map<String, InjectionBinding> fields,
            Iterable<Parameter> params,
            Map<String, String> localTypes,
            boolean implicitConstructor) {
        Map<String, InjectionBinding> bindings = new HashMap<String, InjectionBinding>();
        if (fields != null) {
            bindings.putAll(fields);
        }
        for (Parameter parameter : params) {
            String type = localTypes.get(parameter.getNameAsString());
            InjectionBinding binding = buildInjectionBinding(
                    parameter, parameter.getNameAsString(), type, implicitConstructor);
            if (binding != null) {
                bindings.put(parameter.getNameAsString(), binding);
            }
        }
        return bindings;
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
                String resolvedOwner = resolveExpressionTypeName(scope, importMap, localTypeMap);
                if (resolvedOwner != null && !resolvedOwner.isEmpty()) {
                    // TODO-195：裸简名候选绑定须被调用方上下文许可（同包/import/java.lang），
                    // 防增量子集索引下的伪唯一候选把调用边拼到同名异包类上
                    owner = resolveIndexedTypeNameWithContext(globalDeclarationIndex, resolvedOwner,
                            importMap, packageOfClassName(callerClassName));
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
        // 单一 id 构造路径迁移第 3 步：委托 JvmMethodIds，编码器引入索引解析回调
        //（嵌套类 $ 归一、跨文件未导入简名解析——与 AST 生成器 buildMethodId 同源，
        // 见 DescriptorDivergenceLedgerTest）。输入形状保持 asString()+varargs"[]"，
        // 模块对 []/... 统一计维；返回类型不进 id。回调经同包感知解析（2026-11-21
        // 幽灵重载整改延伸）：同名异包多候选时按"当前包+索引确认"补全，消灭裸名参数。
        List<String> paramTypes = new ArrayList<String>(md.getParameters().size());
        for (Parameter param : md.getParameters()) {
            String typeStr = param.getType().asString();
            if (param.isVarArgs()) typeStr += "[]";
            paramTypes.add(typeStr);
        }
        return JvmMethodIds.methodNodeId(className, md.getNameAsString(), paramTypes,
                importMap, type -> resolveIndexedTypeNameWithSamePackage(
                        globalDeclarationIndex, type, prescanPackageName));
    }

    private String buildJavaConstructorKey(String className, ConstructorDeclaration cd,
                                            Map<String, String> importMap) {
        // 残余方言袋收口（2026-11-21 幽灵重载整改延伸）：构造器 key 此前保留旧 toJvmType
        // + ")V" 形态，与规范 id 不同形——显式构造器入声明索引后（<init> 按 arity 回退）
        // 该分歧会直接生成断链。委托 JvmMethodIds 与 buildJavaMethodKey 同源：无返回类型、
        // byte[]=[B、经索引解析回调（同包感知）消简名分歧。
        List<String> paramTypes = new ArrayList<String>(cd.getParameters().size());
        for (Parameter param : cd.getParameters()) {
            String typeStr = param.getType().asString();
            if (param.isVarArgs()) typeStr += "[]";
            paramTypes.add(typeStr);
        }
        return JvmMethodIds.methodNodeId(className, "<init>", paramTypes,
                importMap, type -> resolveIndexedTypeNameWithSamePackage(
                        globalDeclarationIndex, type, prescanPackageName));
    }

    // ────────────────────────────────────────────────────────────────────────
    // JVM 描述符工具方法
    // ────────────────────────────────────────────────────────────────────────

    /**
     * 构建当前源码文件可用的类型名映射。
     *
     * <p>对普通 import 直接使用声明的 FQN；对 {@code import a.b.*}，仅将全局声明
     * 索引中唯一存在的同包类型加入映射。这样既不会把接口误推断到当前 impl 包，也不会
     * 在多个通配符包中存在同名类型时任意绑定。
     */
    private Map<String, String> buildImportMap(JavaImportContext importContext) {
        Map<String, String> importMap = new HashMap<String, String>();
        if (importContext == null) {
            return importMap;
        }
        importMap.putAll(importContext.getTypeImports());
        if (importContext.getTypeWildcardPackages().isEmpty()) {
            return importMap;
        }

        Set<String> ambiguousNames = new HashSet<String>();
        for (Map.Entry<String, String> entry : globalDeclarationIndex.entrySet()) {
            String key = entry.getKey();
            if (key == null || !key.startsWith(TYPE_INDEX_PREFIX)) {
                continue;
            }
            String typeFqn = key.substring(TYPE_INDEX_PREFIX.length());
            int packageSeparator = typeFqn.lastIndexOf('.');
            if (packageSeparator <= 0 || typeFqn.indexOf('$') >= 0) {
                continue;
            }
            String packageName = typeFqn.substring(0, packageSeparator);
            if (!importContext.getTypeWildcardPackages().contains(packageName)) {
                continue;
            }
            String simpleName = typeFqn.substring(packageSeparator + 1);
            if (importMap.containsKey(simpleName)) {
                if (!typeFqn.equals(importMap.get(simpleName))) {
                    ambiguousNames.add(simpleName);
                }
                continue;
            }
            importMap.put(simpleName, typeFqn);
        }
        ambiguousNames.forEach(importMap::remove);
        return importMap;
    }

    private static String resolveTypeName(String simpleType, Map<String, String> importMap) {
        if (simpleType == null || simpleType.isEmpty()) return simpleType;
        int ltIdx = simpleType.indexOf('<');
        String raw = (ltIdx != -1) ? simpleType.substring(0, ltIdx).trim() : simpleType;
        while (raw.endsWith("[]")) {
            raw = raw.substring(0, raw.length() - 2).trim();
        }
        if (importMap != null && importMap.containsKey(raw)) return importMap.get(raw);
        if (raw.contains(".")) return raw;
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
        String raw = ltIdx != -1 ? type.substring(0, ltIdx).trim() : type;
        String resolvedRaw = resolveTypeName(raw, importMap);
        if (ltIdx == -1) {
            return resolvedRaw + arraySuffix;
        }
        int gtIdx = type.lastIndexOf('>');
        if (gtIdx <= ltIdx) {
            return resolvedRaw + type.substring(ltIdx) + arraySuffix;
        }
        List<String> genericArguments = splitGenericArguments(type.substring(ltIdx + 1, gtIdx));
        StringBuilder resolved = new StringBuilder(resolvedRaw).append('<');
        for (int i = 0; i < genericArguments.size(); i++) {
            if (i > 0) {
                resolved.append(',');
            }
            resolved.append(resolveGenericTypeArgument(genericArguments.get(i), importMap));
        }
        return resolved.append('>').append(arraySuffix).toString();
    }

    private static String resolveGenericTypeArgument(String typeArgument,
                                                     Map<String, String> importMap) {
        if (typeArgument == null) {
            return null;
        }
        String argument = typeArgument.trim();
        if (argument.startsWith("? extends ")) {
            return "? extends " + resolveTypeNamePreserveGenerics(argument.substring(10), importMap);
        }
        if (argument.startsWith("? super ")) {
            return "? super " + resolveTypeNamePreserveGenerics(argument.substring(8), importMap);
        }
        return "?".equals(argument) ? argument : resolveTypeNamePreserveGenerics(argument, importMap);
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
        // 数组/varargs 统一产出 JVM 描述符前缀（byte[] → [B）。历史 byte[]→Lbyte[];
        // 特例（Neo4j key 兼容遗留）已随单一 id 构造路径迁移第 2 步删除：Neo4j 侧无代码
        // 依赖该形态（MethodNeo4jIds/MethodLogicalIdParser 均形态无关透传，图按项目重建）。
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
        // 隐式类型兜底统一查 JvmMethodIds（约 170 项，为原 java.lang/util/io 三表的
        // 严格超集）——消"通配 import 简名"在索引空间（toJvmType）与 AST 空间
        //（toJvmDesc）的描述符分歧（单一 id 构造路径迁移第 2 步，
        // 见 DescriptorDivergenceLedgerTest）。
        String implicit = JvmMethodIds.implicitTypeFqn(type);
        if (implicit != null) return "L" + implicit.replace('.', '/') + ";";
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

        // ── ArrayCreationExpr：统一走 toJvmType 前缀路径（new byte[n] → [B）────
        if (argExpr instanceof ArrayCreationExpr) {
            ArrayCreationExpr ace = (ArrayCreationExpr) argExpr;
            String elementType = ace.getElementType().asString();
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
        int separator = Math.max(rawOwnerType.lastIndexOf('.'), rawOwnerType.lastIndexOf('$'));
        String simpleName = separator >= 0 ? rawOwnerType.substring(separator + 1) : rawOwnerType;
        if (simpleName.isEmpty()) {
            return null;
        }
        return rawOwnerType + "$" + simpleName + "Builder";
    }

    private static String inferBuiltTypeFromBuilder(String rawOwnerType) {
        if (rawOwnerType == null || rawOwnerType.isEmpty()) {
            return null;
        }
        int lastDollar = rawOwnerType.lastIndexOf('$');
        if (lastDollar >= 0) {
            String ownerPrefix = rawOwnerType.substring(0, lastDollar);
            String builderSimpleName = rawOwnerType.substring(lastDollar + 1);
            int ownerSeparator = Math.max(ownerPrefix.lastIndexOf('.'), ownerPrefix.lastIndexOf('$'));
            String ownerSimpleName = ownerSeparator >= 0
                    ? ownerPrefix.substring(ownerSeparator + 1) : ownerPrefix;
            if (builderSimpleName.equals(ownerSimpleName + "Builder")) {
                return ownerPrefix;
            }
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
