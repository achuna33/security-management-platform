package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.utils.JavaParsers;
import com.codeaudit.code_audit_backend.utils.JvmMethodIds;
import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import com.codeaudit.code_audit_backend.utils.callgraph.JavaImportContext;
import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.ConstructorDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.TypeDeclaration;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.BooleanLiteralExpr;
import com.github.javaparser.ast.expr.CastExpr;
import com.github.javaparser.ast.expr.CharLiteralExpr;
import com.github.javaparser.ast.expr.DoubleLiteralExpr;
import com.github.javaparser.ast.expr.EnclosedExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.IntegerLiteralExpr;
import com.github.javaparser.ast.expr.LambdaExpr;
import com.github.javaparser.ast.expr.LongLiteralExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.FieldAccessExpr;
import com.github.javaparser.ast.expr.NullLiteralExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.expr.SuperExpr;
import com.github.javaparser.ast.expr.ThisExpr;
import com.github.javaparser.ast.expr.VariableDeclarationExpr;
import com.github.javaparser.ast.stmt.CatchClause;
import lombok.extern.slf4j.Slf4j;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * AST 指令式调用图算法（增强版）。
 *
 * <p>相比初版，本版本增加：
 * <ol>
 *   <li>隐式 java.lang / java.io / java.util 类型自动解析（无需显式 import）</li>
 *   <li>本地变量类型追踪：参数、局部变量声明、catch 子句变量 → FQN 映射</li>
 *   <li>链式方法调用 owner 正确解析（如 {@code output.append(x).append(y)}）</li>
 *   <li>构造器和方法调用参数类型精确推断（字面量、变量引用、new 表达式、方法返回值）</li>
 * </ol>
 * </p>
 */
@Slf4j
public class AstInstructionMethodCallGraphGenerator extends MethodCallGraphGenerator {

    private static final int MAX_IMPLEMENTATION_EDGE_TARGETS =
            MethodCallGraphGenerator.maxImplementationEdgeTargets();

    /**
     * 当前正在解析的文件所属包名（如 {@code com.example.vuln.service}）。
     * 用于解析同包内未 import 的类名（如字段类型 {@code CommandExecutor} → {@code com.example.vuln.service.CommandExecutor}）。
     */
    private String currentPackageName = "";
    private JavaImportContext currentImportContext;
    private final AtomicInteger lambdaCounter = new AtomicInteger(0);

    public AstInstructionMethodCallGraphGenerator(Map<String, String> sharedGlobalIndex) {
        super(sharedGlobalIndex);
    }

    // ══════════════════════════════════════════════════════════════════════
    // 入口重写
    // ══════════════════════════════════════════════════════════════════════

    @Override
    public Map<String, Set<String>> analyzeFile(byte[] fileBytes, String className) {
        return analyzeJavaSourceAst(fileBytes, className);
    }

    private Map<String, Set<String>> analyzeJavaSourceAst(byte[] javaBytes, String hintClassName) {
        Map<String, Set<String>> result = new LinkedHashMap<>();
        try {
            String sourceCode = new String(javaBytes, StandardCharsets.UTF_8);
            ParseResult<CompilationUnit> parseResult = JavaParsers.light().parse(sourceCode);
            if (!parseResult.isSuccessful() || !parseResult.getResult().isPresent()) {
                log.warn("[AST-CallGraph] JavaParser 解析失败 class={} problems={}",
                        hintClassName, parseResult.getProblems());
                return result;
            }
            CompilationUnit cu = parseResult.getResult().get();
            String packageName = cu.getPackageDeclaration().map(pd -> pd.getNameAsString()).orElse("");
            this.currentPackageName = packageName;
            this.currentImportContext = JavaImportContext.from(cu);
            Map<String, String> importMap = new HashMap<>(currentImportContext.getTypeImports());
            registerSourceTypeNames(cu, packageName, importMap);

            for (TypeDeclaration<?> typeDecl : cu.getTypes()) {
                String classFqn = packageName.isEmpty()
                        ? typeDecl.getNameAsString()
                        : packageName + "." + typeDecl.getNameAsString();
                collectTypeCalls(typeDecl, classFqn, importMap, result);
            }
        } catch (Exception e) {
            log.warn("[AST-CallGraph] 跳过 class={}: {}", hintClassName, e.getMessage());
        }
        return result;
    }

    // ══════════════════════════════════════════════════════════════════════
    // 核心遍历
    // ══════════════════════════════════════════════════════════════════════

    private void collectTypeCalls(TypeDeclaration<?> typeDecl,
                                  String classFqn,
                                  Map<String, String> importMap,
                                  Map<String, Set<String>> callGraph) {
        // 类字段类型映射：字段名 → FQN（作为所有方法 localTypeMap 的公共基础）
        Map<String, String> fieldTypeMap = buildFieldTypeMap(typeDecl, importMap);
        Map<String, InjectionBinding> fieldBindings = buildFieldBindingMap(typeDecl, importMap);
        applySetterBindings(typeDecl, fieldTypeMap, fieldBindings, importMap);
        Map<String, String> staticStringFields =
                ReflectionCallGraphEnhancer.collectStaticStringFieldsForType(typeDecl);
        ReflectionClassContext classContext = ReflectionClassContext.collect(
                typeDecl, classFqn, currentPackageName, importMap, staticStringFields);

        // ── 普通方法 ──────────────────────────────────────────────────────
        for (MethodDeclaration md : typeDecl.getMethods()) {
            String caller = buildMethodId(classFqn, md.getNameAsString(),
                    md.getParameters(), md.getType().asString(), importMap);
            Set<String> callees = callGraph.computeIfAbsent(caller, k -> new HashSet<>());

            Map<String, String> local = buildLocalTypeMap(md.getParameters(), md, importMap, fieldTypeMap);
            Map<String, InjectionBinding> bindings = buildLocalBindingMap(
                    md.getParameters(), local, fieldBindings, false);
            collectCallExprs(md, caller, classFqn, importMap, local, bindings,
                    callees, classContext, callGraph, null);
        }

        // ── 构造器 ────────────────────────────────────────────────────────
        for (ConstructorDeclaration cd : typeDecl.getConstructors()) {
            String caller = buildMethodId(classFqn, "<init>", cd.getParameters(), "void", importMap);
            Set<String> callees = callGraph.computeIfAbsent(caller, k -> new HashSet<>());

            Map<String, String> local = buildLocalTypeMap(cd.getParameters(), cd, importMap, fieldTypeMap);
            Map<String, InjectionBinding> bindings = buildLocalBindingMap(
                    cd.getParameters(), local, fieldBindings,
                    typeDecl.getConstructors().size() == 1);
            collectCallExprs(cd, caller, classFqn, importMap, local, bindings,
                    callees, classContext, callGraph, null);

            // 无显式 super() 时补默认父类构造
            if (!cd.findFirst(SuperExpr.class).isPresent()) {
                callees.add("java.lang.Object.<init>()");
            }
        }

        // ── 嵌套类递归 ───────────────────────────────────────────────────
        typeDecl.getMembers().forEach(member -> {
            if (member instanceof TypeDeclaration) {
                TypeDeclaration<?> nested = (TypeDeclaration<?>) member;
                collectTypeCalls(nested, classFqn + "$" + nested.getNameAsString(), importMap, callGraph);
            }
        });
    }

    /** 将当前源码文件的嵌套类型按 JVM 二进制名登记，避免 Outer.Service 被解析成同包顶层 Service。 */
    private static void registerSourceTypeNames(CompilationUnit cu,
                                                String packageName,
                                                Map<String, String> typeMap) {
        if (cu == null || typeMap == null) {
            return;
        }
        cu.getTypes().forEach(typeDecl -> {
            String classFqn = packageName == null || packageName.isEmpty()
                    ? typeDecl.getNameAsString()
                    : packageName + "." + typeDecl.getNameAsString();
            registerSourceTypeNames(typeDecl, classFqn, typeDecl.getNameAsString(), typeMap);
        });
    }

    private static void registerSourceTypeNames(TypeDeclaration<?> typeDecl,
                                                String classFqn,
                                                String sourceTypeName,
                                                Map<String, String> typeMap) {
        if (typeDecl == null || classFqn == null || classFqn.isEmpty()) {
            return;
        }
        typeMap.put(typeDecl.getNameAsString(), classFqn);
        typeMap.put(sourceTypeName, classFqn);
        typeMap.put(classFqn.replace('$', '.'), classFqn);
        typeDecl.getMembers().forEach(member -> {
            if (member instanceof TypeDeclaration) {
                TypeDeclaration<?> nested = (TypeDeclaration<?>) member;
                registerSourceTypeNames(nested,
                        classFqn + "$" + nested.getNameAsString(),
                        sourceTypeName + "." + nested.getNameAsString(), typeMap);
            }
        });
    }

    /** 从 AST 节点中收集所有方法调用和构造器调用，写入 callees。 */
    private void collectCallExprs(Node node,
                                  String callerKey,
                                  String currentClass,
                                  Map<String, String> importMap,
                                  Map<String, String> localTypeMap,
                                  Map<String, InjectionBinding> bindingMap,
                                  Set<String> callees,
                                  ReflectionClassContext classContext,
                                  Map<String, Set<String>> callGraph,
                                  LambdaExpr lambdaBoundary) {
        for (MethodCallExpr callExpr : node.findAll(MethodCallExpr.class)) {
            if (isInsideOtherLambda(callExpr, lambdaBoundary)) {
                continue;
            }
            String owner = resolveOwner(callExpr, currentClass, importMap, localTypeMap);
            String desc  = inferCallDescriptor(callExpr, importMap, localTypeMap);
            String dispatchMethod = resolveDeclaredDispatchTarget(owner, callExpr.getNameAsString(),
                    callExpr.getArguments().size(),
                    owner + "." + callExpr.getNameAsString() + desc);
            callees.add(dispatchMethod);
            // TODO-125 补丁：AST 指令式算法是源码项目生产默认路径，此前覆写整套分析链
            // 从未记录调用点行号——全库 sources=["SOURCE"] 的 CALLS 边 rel.line 恒空
            //（BYTECODE 路径由父类 visitLineNumber 覆盖，本路径须在此补齐）。
            recordCallSite(callerKey, dispatchMethod,
                    callExpr.getBegin().map(p -> p.line).orElse(0));
            InjectionBinding binding = resolveCallBinding(callExpr, localTypeMap, bindingMap);
            addImplementationTargets(callerKey, dispatchMethod, owner, callExpr, desc, binding,
                    callees, callGraph);
        }
        for (ObjectCreationExpr ctorExpr : node.findAll(ObjectCreationExpr.class)) {
            if (isInsideOtherLambda(ctorExpr, lambdaBoundary)) {
                continue;
            }
            String owner = resolveTypeFqn(ctorExpr.getType().getNameAsString(), importMap);
            String desc  = inferCtorDescriptor(ctorExpr, importMap, localTypeMap);
            String ctorKey = resolveDeclaredDispatchTarget(owner, "<init>",
                    ctorExpr.getArguments().size(), owner + ".<init>" + desc);
            callees.add(ctorKey);
            recordCallSite(callerKey, ctorKey,
                    ctorExpr.getBegin().map(p -> p.line).orElse(0));
        }
        // 方法引用（Type::name / this::name）调用边（2026-10 lambda/Stream 链断整改）：
        // stream().map(Foo::convert) / forEach(this::sink) 的目标此前无任何边——链在
        // 函数式接口调用处断裂。owner 可解析（类型名/this）时按同名方法全重载扇出；
        // 实例表达式引用（obj::bar）owner 不可知，保守跳过不猜。
        for (com.github.javaparser.ast.expr.MethodReferenceExpr refExpr
                : node.findAll(com.github.javaparser.ast.expr.MethodReferenceExpr.class)) {
            if (isInsideOtherLambda(refExpr, lambdaBoundary)) {
                continue;
            }
            String identifier = refExpr.getIdentifier();
            if (identifier == null || identifier.isEmpty() || "new".equals(identifier)) {
                continue;
            }
            String scope = refExpr.getScope() != null ? refExpr.getScope().toString() : "";
            String ownerFqn = "this".equals(scope) ? currentClass : resolveTypeFqn(scope, importMap);
            if (ownerFqn == null || ownerFqn.isEmpty()) {
                continue;
            }
            for (String target : MethodCallGraphGenerator.methodReferenceTargets(
                    getGlobalDeclarationIndex(), ownerFqn, identifier)) {
                // 索引值已是 AST 节点 id 同形（单一 id 构造路径第 3 步后无返回类型尾巴、
                // byte[] 记 [B——AVUL-SAST-00022003 整改延伸的归一防线已于第 4 步拆除，
                // 一致性由 DescriptorDivergenceLedgerTest 持续锁定），直接入边。
                callees.add(target);
                recordCallSite(callerKey, target,
                        refExpr.getBegin().map(p -> p.line).orElse(0));
            }
        }
        for (LambdaExpr lambdaExpr : node.findAll(LambdaExpr.class)) {
            if (isNestedOutsideBoundary(lambdaExpr, lambdaBoundary)) {
                continue;
            }
            Map<String, String> lambdaLocal = buildLambdaLocalTypeMap(lambdaExpr, importMap, localTypeMap);
            Map<String, InjectionBinding> lambdaBindings =
                    new HashMap<String, InjectionBinding>(bindingMap);
            String lambdaKey = buildLambdaMethodId(currentClass, lambdaExpr, lambdaLocal);
            callees.add(lambdaKey);
            recordCallSite(callerKey, lambdaKey,
                    lambdaExpr.getBegin().map(p -> p.line).orElse(0));
            Set<String> lambdaCallees = callGraph.computeIfAbsent(lambdaKey, k -> new HashSet<>());
            collectCallExprs(lambdaExpr.getBody(), lambdaKey, currentClass, importMap, lambdaLocal,
                    lambdaBindings, lambdaCallees, classContext, callGraph, lambdaExpr);
        }

        // 反射增强目标：索引匹配值与自造兜底 id（纯参数描述符）均已是 AST 节点 id
        // 同形（单一 id 构造路径第 3/4 步），直接入 callees。
        Set<String> reflectionTargets = new HashSet<String>();
        ReflectionCallGraphEnhancer.enhance(
                node,
                callerKey,
                currentClass,
                currentPackageName,
                importMap,
                getGlobalDeclarationIndex(),
                reflectionTargets,
                classContext);
        callees.addAll(reflectionTargets);
    }

    private static boolean isInsideOtherLambda(Node node, LambdaExpr lambdaBoundary) {
        LambdaExpr nearest = nearestLambda(node);
        if (lambdaBoundary == null) {
            return nearest != null;
        }
        return nearest != null && nearest != lambdaBoundary;
    }

    private static boolean isNestedOutsideBoundary(LambdaExpr lambdaExpr, LambdaExpr lambdaBoundary) {
        LambdaExpr parentLambda = nearestParentLambda(lambdaExpr);
        return parentLambda != lambdaBoundary;
    }

    private static LambdaExpr nearestLambda(Node node) {
        Node current = node;
        while (current != null) {
            if (current instanceof LambdaExpr) {
                return (LambdaExpr) current;
            }
            current = current.getParentNode().orElse(null);
        }
        return null;
    }

    private static LambdaExpr nearestParentLambda(LambdaExpr lambdaExpr) {
        Node current = lambdaExpr.getParentNode().orElse(null);
        while (current != null) {
            if (current instanceof LambdaExpr) {
                return (LambdaExpr) current;
            }
            current = current.getParentNode().orElse(null);
        }
        return null;
    }

    private Map<String, String> buildLambdaLocalTypeMap(LambdaExpr lambdaExpr,
                                                         Map<String, String> importMap,
                                                         Map<String, String> parentLocalTypeMap) {
        Map<String, String> local = new HashMap<String, String>();
        if (parentLocalTypeMap != null) {
            local.putAll(parentLocalTypeMap);
        }
        lambdaExpr.getParameters().forEach(parameter -> {
            String type = parameter.getType().asString();
            if (type != null && !type.trim().isEmpty() && !"var".equals(type)) {
                local.put(parameter.getNameAsString(), resolveTypeFqn(type, importMap));
            }
        });
        return local;
    }

    private String buildLambdaMethodId(String currentClass,
                                       LambdaExpr lambdaExpr,
                                       Map<String, String> lambdaLocalTypeMap) {
        int line = lambdaExpr.getBegin().map(pos -> pos.line).orElse(0);
        StringBuilder desc = new StringBuilder("(");
        Set<String> lambdaParamNames = new HashSet<String>();
        lambdaExpr.getParameters().forEach(parameter -> lambdaParamNames.add(parameter.getNameAsString()));
        Set<String> capturedNames = new LinkedHashSet<String>();
        lambdaExpr.getBody().findAll(NameExpr.class).forEach(nameExpr -> {
            String name = nameExpr.getNameAsString();
            if (!lambdaParamNames.contains(name)
                    && lambdaLocalTypeMap != null
                    && lambdaLocalTypeMap.containsKey(name)) {
                capturedNames.add(name);
            }
        });
        for (String captured : capturedNames) {
            desc.append(toJvmDesc(lambdaLocalTypeMap.get(captured)));
        }
        lambdaExpr.getParameters().forEach(parameter -> {
            String type = lambdaLocalTypeMap != null ? lambdaLocalTypeMap.get(parameter.getNameAsString()) : null;
            desc.append(toJvmDesc(type != null ? type : "java.lang.Object"));
        });
        desc.append(")");
        return currentClass + ".lambda$" + line + "$" + lambdaCounter.incrementAndGet() + desc;
    }

    private static String toJvmDesc(String fqn) {
        if (fqn == null || fqn.trim().isEmpty()) {
            return "Ljava/lang/Object;";
        }
        String type = fqn.trim();
        if ("void".equals(type)) return "V";
        if ("boolean".equals(type)) return "Z";
        if ("byte".equals(type)) return "B";
        if ("char".equals(type)) return "C";
        if ("short".equals(type)) return "S";
        if ("int".equals(type)) return "I";
        if ("long".equals(type)) return "J";
        if ("float".equals(type)) return "F";
        if ("double".equals(type)) return "D";
        return "L" + type.replace('.', '/') + ";";
    }

    private void addImplementationTargets(String callerKey,
                                          String dispatchMethod,
                                          String owner,
                                          MethodCallExpr callExpr,
                                          String callDescriptor,
                                          InjectionBinding binding,
                                          Set<String> callees,
                                          Map<String, Set<String>> callGraph) {
        List<String> targets = MethodCallGraphGenerator.findImplementationMethodTargets(
                getGlobalDeclarationIndex(),
                owner,
                callExpr.getNameAsString(),
                callExpr.getArguments().size(),
                callDescriptor,
                MAX_IMPLEMENTATION_EDGE_TARGETS,
                binding != null ? binding.getBeanName() : null,
                binding != null && binding.isStrongName());
        if (binding != null && MethodCallGraphGenerator.isIndexedInterfaceType(
                getGlobalDeclarationIndex(), owner)) {
            recordBindingHint(callerKey, dispatchMethod, binding, !targets.isEmpty());
        }
        for (String target : targets) {
            // 索引值已是 AST 节点 id 同形（单一 id 构造路径第 3/4 步），直接入边
            callees.add(target);
            // 动态分派目标边与调用边同调用点行号（对齐父类 addSourceImplementationTargets 口径）
            recordCallSite(callerKey, target,
                    callExpr.getBegin().map(p -> p.line).orElse(0));
            if (!dispatchMethod.equals(target)) {
                callGraph.computeIfAbsent(dispatchMethod, ignored -> new HashSet<>())
                        .add(target);
                if (binding != null) {
                    recordBindingHint(callerKey, target, binding, true);
                    recordBindingHint(dispatchMethod, target, binding, true);
                }
            }
            callGraph.computeIfAbsent(target, ignored -> new HashSet<>());
        }
    }

    /**
     * 建边目标按全局声明索引回退解析（AVUL-SAST-00022003 幽灵重载整改）。
     *
     * <p>推断描述符在实参类型推断失准时（典型：外部类型 getter 返回值）会拼出
     * 源码中不存在的被调签名——CALLS 边指向"幽灵重载"节点，真实声明方法零入边，
     * 调用链在入口方向断根（FileController.upload→FileStorageService.save 断链，
     * save 链被兜底判定 ASSUMED_SOURCE_ALL_PARAMS）。</p>
     *
     * <p>与旧 JavaParser 算法"方案二"同口径：{@code owner.方法名#实参数} 命中唯一
     * 声明时改用索引登记的声明 id（单一 id 构造路径第 3 步后索引值即 AST 节点 id
     * 同形，无需归一）；重载冲突（null 哨兵）、varargs 参数个数错位或未登记（外部库）
     * 时保持推断 id，不强行猜测。构造器同走此回退：源码索引不登记 {@code <init>}，
     * 字节码索引登记（登记时已去返回类型尾巴）。</p>
     */
    private String resolveDeclaredDispatchTarget(String owner,
                                                 String methodName,
                                                 int argCount,
                                                 String inferredKey) {
        Map<String, String> index = getGlobalDeclarationIndex();
        if (index == null || index.isEmpty() || owner == null || owner.isEmpty()) {
            return inferredKey;
        }
        String declared = index.get(owner + "." + methodName + "#" + argCount);
        return declared != null ? declared : inferredKey;
    }

    // ══════════════════════════════════════════════════════════════════════
    // 方法 ID 构建
    // ══════════════════════════════════════════════════════════════════════

    private String buildMethodId(String ownerClass,
                                 String methodName,
                                 Iterable<Parameter> params,
                                 String returnType,
                                 Map<String, String> importMap) {
        // 单一 id 构造路径迁移第 3 步：委托 JvmMethodIds——与索引侧 buildJavaMethodKey
        // 同一构造路径（含索引解析回调）。返回类型不进 id：AST 解析无法可靠确定返回类型，
        // 省略以避免产生误导性的 Ljava/lang/Object; 占位符。输入形状保持
        // asString()+varargs"[]"，模块对 []/... 统一计维。
        List<String> paramTypes = new ArrayList<String>();
        for (Parameter p : params) {
            paramTypes.add(p.getType().asString() + (p.isVarArgs() ? "[]" : ""));
        }
        // 回调走同包感知解析（2026-11-21 幽灵重载整改延伸）：与索引侧 buildJavaMethodKey
        // 的回调同款（同名异包多候选时按"当前包+索引确认"补全），保证两侧 id 同形。
        return JvmMethodIds.methodNodeId(ownerClass, methodName, paramTypes,
                importMap, type -> MethodCallGraphGenerator.resolveIndexedTypeNameWithSamePackage(
                        getGlobalDeclarationIndex(), type, currentPackageName));
    }

    // ══════════════════════════════════════════════════════════════════════
    // Owner 解析（核心修复）
    // ══════════════════════════════════════════════════════════════════════

    /**
     * 解析方法调用的 owner 全限定类名。
     *
     * <p>解析优先级：
     * <ol>
     *   <li>this / super → currentClass</li>
     *   <li>NameExpr（变量名）→ localTypeMap → importMap → resolveJavaLangFqn</li>
     *   <li>MethodCallExpr（链式）→ 递归获取内层 owner，再 inferMethodReturnType</li>
     *   <li>复杂表达式 → 取字符串首段 identifier → 同 NameExpr 路径</li>
     * </ol>
     */
    private String resolveOwner(MethodCallExpr callExpr,
                                 String currentClass,
                                 Map<String, String> importMap,
                                 Map<String, String> localTypeMap) {
        Optional<Expression> scopeOpt = callExpr.getScope();
        if (!scopeOpt.isPresent()) {
            String methodName = callExpr.getNameAsString();
            int argCount = callExpr.getArguments().size();
            String globalKey = currentClass + "." + methodName + "#" + argCount;
            Map<String, String> globalIdx = getGlobalDeclarationIndex();
            if (globalIdx.containsKey(globalKey) && globalIdx.get(globalKey) != null) {
                return currentClass;
            }
            if (currentImportContext != null) {
                String staticOwner = currentImportContext.resolveStaticCallOwner(methodName);
                if (staticOwner != null) {
                    return staticOwner;
                }
            }
            return currentClass;
        }

        Expression scope = scopeOpt.get();

        if (scope instanceof ThisExpr || scope instanceof SuperExpr) return currentClass;

        // 变量名 / 静态类名
        if (scope instanceof NameExpr) {
            String name = ((NameExpr) scope).getNameAsString();
            return resolveNameToFqn(name, currentClass, importMap, localTypeMap);
        }

        // 链式调用：scope 本身是 MethodCallExpr
        if (scope instanceof MethodCallExpr) {
            MethodCallExpr inner = (MethodCallExpr) scope;
            String innerOwner = resolveOwner(inner, currentClass, importMap, localTypeMap);
            String returnType = inferMethodReturnType(innerOwner, inner.getNameAsString(), importMap);
            // 未知 getter 返回 null（不回退接收者类型）→ owner 落 Object，外层调用保持未解析
            return returnType != null ? returnType : "java.lang.Object";
        }

        // 括号表达式
        if (scope instanceof EnclosedExpr) {
            Expression inner = ((EnclosedExpr) scope).getInner();
            if (inner instanceof NameExpr) {
                return resolveNameToFqn(((NameExpr) inner).getNameAsString(),
                        currentClass, importMap, localTypeMap);
            }
        }

        // 其余复杂表达式：取字符串化后第一个 identifier（变量名 / 类名）
        String raw = scope.toString().trim();
        int lt = raw.indexOf('<'); if (lt != -1) raw = raw.substring(0, lt).trim();
        // 若含 "." 则取第一段（防止 "output.append(line)" 被整体当 owner）
        int dot = raw.indexOf('.');
        String firstPart = (dot > 0) ? raw.substring(0, dot).trim() : raw;
        return resolveNameToFqn(firstPart, currentClass, importMap, localTypeMap);
    }

    /**
     * 将一个简单名（变量名或类名）解析为 FQN，找不到时回退 currentClass。
     *
     * <p>解析优先级：localTypeMap → importMap → resolveJavaLangFqn → 同包类名 → currentClass。
     * 同包推断：名称首字母大写（类名约定）且 currentPackageName 非空时，尝试 {@code packageName.Name}。
     */
    private String resolveNameToFqn(String name,
                                    String currentClass,
                                    Map<String, String> importMap,
                                    Map<String, String> localTypeMap) {
        if (localTypeMap != null && localTypeMap.containsKey(name)) {
            return resolveIndexedTypeName(localTypeMap.get(name));
        }
        if (importMap.containsKey(name)) {
            return resolveIndexedTypeName(importMap.get(name));
        }
        String known = resolveJavaLangFqn(name);
        if (known != null) return known;
        String wildcardImport = resolveWildcardImportType(name);
        if (wildcardImport != null) {
            return wildcardImport;
        }
        // 同包静态/实例类名（PascalCase）：补全 FQN
        if (!currentPackageName.isEmpty() && !name.isEmpty() && Character.isUpperCase(name.charAt(0))) {
            return resolveIndexedTypeName(currentPackageName + "." + name);
        }
        return currentClass;
    }

    // ══════════════════════════════════════════════════════════════════════
    // 方法返回类型推断（启发式，用于链式调用）
    // ══════════════════════════════════════════════════════════════════════

    private String inferMethodReturnType(String ownerFqn,
                                          String methodName,
                                          Map<String, String> importMap) {
        if (ownerFqn == null || ownerFqn.isEmpty()) return "java.lang.Object";
        String s = ownerFqn.contains(".")
                ? ownerFqn.substring(ownerFqn.lastIndexOf('.') + 1)
                : ownerFqn;

        switch (methodName) {
            // ── Builder 模式（返回自身）──────────────────────────────────
            case "append": case "insert": case "delete": case "deleteCharAt":
            case "replace": case "reverse": case "setLength":
                if ("StringBuilder".equals(s) || "StringBuffer".equals(s)) return ownerFqn;
                break;
            // ── java.lang.Object / toString / hashCode ───────────────────
            case "toString":
                return "java.lang.String";
            // ── java.lang.Runtime ────────────────────────────────────────
            case "getRuntime":
                if ("Runtime".equals(s)) return "java.lang.Runtime";
                break;
            case "exec":
                if ("Runtime".equals(s)) return "java.lang.Process";
                break;
            // ── java.lang.Process ────────────────────────────────────────
            case "getInputStream":
                return "java.io.InputStream";
            case "getErrorStream":
                return "java.io.InputStream";
            case "getOutputStream":
                return "java.io.OutputStream";
            // ── java.io.Reader/Stream ────────────────────────────────────
            case "readLine":
                return "java.lang.String";
            // ── java.lang.String ─────────────────────────────────────────
            case "substring": case "trim": case "strip": case "stripLeading":
            case "stripTrailing": case "toLowerCase": case "toUpperCase":
            case "concat": case "intern": case "replaceAll": case "replaceFirst":
                if ("String".equals(s)) return "java.lang.String";
                break;
            case "split":
                if ("String".equals(s)) return "java.lang.String[]";
                break;
            // ── java.util.Optional ───────────────────────────────────────
            case "of": case "ofNullable": case "empty":
                if ("Optional".equals(s)) return "java.util.Optional";
                break;
            case "orElse": case "orElseGet": case "get":
                if ("Optional".equals(s)) return "java.lang.Object";
                break;
            case "map": case "flatMap": case "filter":
                if ("Optional".equals(s)) return "java.util.Optional";
                return "java.util.stream.Stream";     // Stream 的 map/filter
            // ── java.util.Collection/Map ─────────────────────────────────
            case "iterator": return "java.util.Iterator";
            case "keySet": case "entrySet": return "java.util.Set";
            case "values": return "java.util.Collection";
            case "stream": return "java.util.stream.Stream";
            case "parallelStream": return "java.util.stream.Stream";
            // ── java.util.stream.Stream ──────────────────────────────────
            case "collect": return "java.lang.Object";
            case "sorted": case "distinct": case "limit": case "skip": case "peek":
                return "java.util.stream.Stream";
            case "findFirst": case "findAny": return "java.util.Optional";
            // ── ResponseEntity / Spring ──────────────────────────────────
            case "ok": case "badRequest": case "notFound":
                return "org.springframework.http.ResponseEntity";
            case "body": case "header":
                return "org.springframework.http.ResponseEntity";
        }
        // 未知 get/is 前缀方法（getter/判定器）返回接收者自身类型的语义几乎不成立：
        // 回退 ownerFqn 会把接收者类型当作返回类型，进一步拼出源码中不存在的被调签名
        // （幽灵重载，如 save(Long,String,MultipartFile,MultipartFile,MultipartFile)——
        // AVUL-SAST-00022003 调用链断 Controller 的根因）。未知 getter 返回 null，
        // 由调用方回落 java.lang.Object 占位；非 getter 的未知方法维持 ownerFqn 回退
        // （自定义 builder 链 a.b().c() 仍能保持类上下文）。
        if ((methodName.startsWith("get") && methodName.length() > 3)
                || (methodName.startsWith("is") && methodName.length() > 2)) {
            return null;
        }
        return ownerFqn;   // 找不到时保守返回 ownerFqn（不变类型）
    }

    // ══════════════════════════════════════════════════════════════════════
    // 本地变量类型映射构建
    // ══════════════════════════════════════════════════════════════════════

    /**
     * 构建类字段的类型映射：字段名 → FQN。
     * 覆盖普通字段、@Autowired 注入字段、@Value 注入字段等所有字段声明。
     * 作为每个方法 localTypeMap 的公共基础，解决 "字段被当作当前类方法" 的 bug。
     */
    private Map<String, String> buildFieldTypeMap(TypeDeclaration<?> typeDecl,
                                                   Map<String, String> importMap) {
        Map<String, String> fieldMap = new HashMap<>();
        typeDecl.getFields().forEach(field -> {
            String fieldType = field.getElementType().asString();
            int lt = fieldType.indexOf('<'); if (lt != -1) fieldType = fieldType.substring(0, lt).trim();
            String resolved = resolveTypeFqn(fieldType, importMap);
            field.getVariables().forEach(v -> fieldMap.put(v.getNameAsString(), resolved));
        });
        return fieldMap;
    }

    private Map<String, InjectionBinding> buildFieldBindingMap(TypeDeclaration<?> typeDecl,
                                                                Map<String, String> importMap) {
        Map<String, InjectionBinding> bindings = new HashMap<String, InjectionBinding>();
        for (FieldDeclaration field : typeDecl.getFields()) {
            String type = resolveTypeFqn(field.getElementType().asString(), importMap);
            for (com.github.javaparser.ast.body.VariableDeclarator variable : field.getVariables()) {
                InjectionBinding binding = buildInjectionBinding(
                        field, variable.getNameAsString(), type, false);
                if (binding != null) {
                    bindings.put(variable.getNameAsString(), binding);
                }
            }
        }
        return bindings;
    }

    private void applySetterBindings(TypeDeclaration<?> typeDecl,
                                     Map<String, String> fieldTypeMap,
                                     Map<String, InjectionBinding> bindings,
                                     Map<String, String> importMap) {
        for (MethodDeclaration method : typeDecl.getMethods()) {
            if (!method.getNameAsString().startsWith("set")
                    || method.getParameters().size() != 1) {
                continue;
            }
            Parameter parameter = method.getParameter(0);
            String property = method.getNameAsString().substring(3);
            if (property.isEmpty()) {
                continue;
            }
            property = Character.toLowerCase(property.charAt(0)) + property.substring(1);
            String type = resolveTypeFqn(parameter.getType().asString(), importMap);
            InjectionBinding binding = buildInjectionBinding(
                    method, property, type, false);
            if (binding == null) {
                binding = buildInjectionBinding(parameter, property, type, false);
            }
            if (binding != null) {
                bindings.put(property, binding);
                bindings.put(parameter.getNameAsString(), binding);
            }
        }
    }

    private Map<String, InjectionBinding> buildLocalBindingMap(Iterable<Parameter> params,
                                                                Map<String, String> localTypes,
                                                                Map<String, InjectionBinding> fields,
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

    private InjectionBinding resolveCallBinding(MethodCallExpr callExpr,
                                                Map<String, String> localTypeMap,
                                                Map<String, InjectionBinding> bindings) {
        if (!callExpr.getScope().isPresent() || bindings == null) {
            return null;
        }
        Expression scope = callExpr.getScope().get();
        String name = null;
        if (scope instanceof NameExpr) {
            name = ((NameExpr) scope).getNameAsString();
        } else if (scope instanceof FieldAccessExpr) {
            FieldAccessExpr access = (FieldAccessExpr) scope;
            name = access.getNameAsString();
        }
        if (name == null) {
            return null;
        }
        InjectionBinding binding = bindings.get(name);
        if (binding == null) {
            return null;
        }
        if (localTypeMap != null && binding.getDeclaredType() == null) {
            return new InjectionBinding(localTypeMap.get(name), binding.getBeanName(),
                    binding.getSource(), binding.isStrongName());
        }
        return binding;
    }

    /**
     * 构建方法/构造器作用域的局部变量类型映射：varName → FQN。
     * 来源（优先级从低到高）：类字段 → 方法参数 → 方法体局部变量声明 → catch 子句参数。
     * 高优先级条目会覆盖低优先级（如局部变量遮蔽同名字段）。
     */
    private Map<String, String> buildLocalTypeMap(Iterable<Parameter> params,
                                                   Node bodyNode,
                                                   Map<String, String> importMap,
                                                   Map<String, String> fieldTypeMap) {
        // 以字段映射为基础，局部声明可覆盖同名字段
        Map<String, String> local = new HashMap<>(fieldTypeMap);

        // 1. 方法 / 构造器参数（覆盖同名字段）
        for (Parameter p : params) {
            String type = p.getType().asString() + (p.isVarArgs() ? "[]" : "");
            int lt = type.indexOf('<'); if (lt != -1) type = type.substring(0, lt).trim();
            local.put(p.getNameAsString(), resolveTypeFqn(type, importMap));
        }

        // 2. 局部变量声明（putIfAbsent：参数优先，避免被同名局部变量覆盖）
        bodyNode.findAll(VariableDeclarationExpr.class).forEach(varDecl -> {
            String varType = varDecl.getElementType().asString();
            int lt = varType.indexOf('<'); if (lt != -1) varType = varType.substring(0, lt).trim();
            String resolved = resolveTypeFqn(varType, importMap);
            varDecl.getVariables().forEach(v -> local.putIfAbsent(v.getNameAsString(), resolved));
        });

        // 3. catch 子句参数（多 catch 取第一个类型）
        bodyNode.findAll(CatchClause.class).forEach(cc -> {
            String type = cc.getParameter().getType().asString();
            int pipe = type.indexOf('|'); if (pipe != -1) type = type.substring(0, pipe).trim();
            int lt   = type.indexOf('<'); if (lt   != -1) type = type.substring(0, lt).trim();
            local.putIfAbsent(cc.getParameter().getNameAsString(),
                    resolveTypeFqn(type, importMap));
        });

        return local;
    }

    // ══════════════════════════════════════════════════════════════════════
    // 描述符推断
    // ══════════════════════════════════════════════════════════════════════

    private String inferCallDescriptor(MethodCallExpr callExpr,
                                        Map<String, String> importMap,
                                        Map<String, String> localTypeMap) {
        StringBuilder sb = new StringBuilder("(");
        callExpr.getArguments().forEach(arg ->
                sb.append(inferArgType(arg, importMap, localTypeMap)));
        sb.append(")");   // 不追加返回类型（AST 无法可靠推断）
        return sb.toString();
    }

    private String inferCtorDescriptor(ObjectCreationExpr ctorExpr,
                                        Map<String, String> importMap,
                                        Map<String, String> localTypeMap) {
        StringBuilder sb = new StringBuilder("(");
        ctorExpr.getArguments().forEach(arg ->
                sb.append(inferArgType(arg, importMap, localTypeMap)));
        sb.append(")");   // 构造器同样省略返回类型，保持格式一致
        return sb.toString();
    }

    /**
     * 推断单个表达式作为方法参数时的 JVM 类型描述符。
     * 覆盖场景：字面量、变量引用、new 表达式、方法返回值、Cast、括号、二元表达式。
     */
    private String inferArgType(Expression arg,
                                 Map<String, String> importMap,
                                 Map<String, String> localTypeMap) {
        if (arg instanceof StringLiteralExpr)  return "Ljava/lang/String;";
        if (arg instanceof IntegerLiteralExpr) return "I";
        if (arg instanceof LongLiteralExpr)    return "J";
        if (arg instanceof DoubleLiteralExpr)  return "D";
        if (arg instanceof CharLiteralExpr)    return "C";
        if (arg instanceof BooleanLiteralExpr) return "Z";
        if (arg instanceof NullLiteralExpr)    return "Ljava/lang/Object;";

        // 变量引用 → localTypeMap → importMap → resolveJavaLangFqn
        if (arg instanceof NameExpr) {
            String name = ((NameExpr) arg).getNameAsString();
            String type = (localTypeMap != null) ? localTypeMap.get(name) : null;
            // 走 toJvmDesc：原始类型（long/int/…）须得 J/I 等合法描述符——此前直接
            // "L"+type+";" 会把声明为 long 的局部变量包成非法的 Llong;，被调签名错位
            // 断链（PointsService.recordFlow 裂成 4 节点的根因之一，AVUL-SAST-00022003 同族）。
            if (type != null) return toJvmDesc(type, importMap);
            String known = resolveJavaLangFqn(name);
            if (known != null) return "L" + known.replace('.', '/') + ";";
            if (importMap.containsKey(name))
                return "L" + importMap.get(name).replace('.', '/') + ";";
            return "Ljava/lang/Object;";
        }

        // 枚举常量/静态常量（ErrorCode.PARAM_INVALID）：scope 为类型名时按声明类型推断，
        // 否则回落 Object——此前无分支一律 Object，new BizException(ErrorCode.X, "msg")
        // 的构造器边指向 (Object,String) 幽灵（96 个调用方全断，同族）。
        if (arg instanceof FieldAccessExpr) {
            Expression scope = ((FieldAccessExpr) arg).getScope();
            String scopeName = scope instanceof NameExpr
                    ? ((NameExpr) scope).getNameAsString() : null;
            if (scopeName != null && !scopeName.isEmpty()
                    && Character.isUpperCase(scopeName.charAt(0))) {
                String fqn = resolveTypeFqn(scopeName, importMap);
                if (fqn != null && !fqn.isEmpty()) {
                    return "L" + fqn.replace('.', '/') + ";";
                }
            }
            return "Ljava/lang/Object;";
        }

        // Cast → 目标类型
        if (arg instanceof CastExpr) {
            return toJvmDesc(((CastExpr) arg).getType().asString(), importMap);
        }

        // new Foo(...) → Foo 的 JVM 类型
        if (arg instanceof ObjectCreationExpr) {
            return toJvmDesc(((ObjectCreationExpr) arg).getType().getNameAsString(), importMap);
        }

        // 方法调用 → 推断返回类型
        if (arg instanceof MethodCallExpr) {
            MethodCallExpr mce = (MethodCallExpr) arg;
            String owner = resolveOwner(mce, "", importMap, localTypeMap);
            String ret   = inferMethodReturnType(owner, mce.getNameAsString(), importMap);
            // 未知 getter 返回 null：回落 Object 占位，不得把接收者类型当实参类型
            if (ret == null) {
                return "Ljava/lang/Object;";
            }
            if (ret.endsWith("[]")) {
                return "[L" + ret.substring(0, ret.length() - 2).replace('.', '/') + ";";
            }
            if (!ret.contains("/") && !ret.contains(".")) return "Ljava/lang/Object;";
            return "L" + ret.replace('.', '/') + ";";
        }

        // 括号透传
        if (arg instanceof EnclosedExpr) {
            return inferArgType(((EnclosedExpr) arg).getInner(), importMap, localTypeMap);
        }

        // 二元表达式（+号通常是字符串拼接）→ String
        if (arg instanceof BinaryExpr) return "Ljava/lang/String;";

        return "Ljava/lang/Object;";
    }

    // ══════════════════════════════════════════════════════════════════════
    // 类型解析辅助
    // ══════════════════════════════════════════════════════════════════════

    /**
     * 将简单类型名解析为 FQN（不带 L/; 包装）。
     * 优先级：直接含 "." → importMap → resolveJavaLangFqn → 同包推断 → 原样返回。
     *
     * <p>同包推断：若类型名首字母大写且当前包名非空，则补全为 {@code packageName.TypeName}，
     * 解决同包内未显式 import 的类（如字段类型 {@code CommandExecutor}）无法识别的问题。
     */
    private String resolveTypeFqn(String typeName, Map<String, String> importMap) {
        if (typeName == null || typeName.isEmpty()) return "java.lang.Object";
        String raw = typeName.trim();
        int lt = raw.indexOf('<'); if (lt != -1) raw = raw.substring(0, lt).trim();
        String fromImport = importMap.get(raw);
        if (fromImport != null) return resolveIndexedTypeName(fromImport);
        if (raw.contains(".")) return resolveIndexedTypeName(raw);
        String known = resolveJavaLangFqn(raw);
        if (known != null) return known;
        String wildcardImport = resolveWildcardImportType(raw);
        if (wildcardImport != null) {
            return wildcardImport;
        }
        // 同包类：首字母大写 + 有包名 → 补全 FQN
        if (!currentPackageName.isEmpty() && !raw.isEmpty() && Character.isUpperCase(raw.charAt(0))) {
            return resolveIndexedTypeName(currentPackageName + "." + raw);
        }
        // TODO-195：裸简名兜底改为上下文许可绑定——防增量子集索引下同名异包类的伪唯一候选
        return MethodCallGraphGenerator.resolveIndexedTypeNameWithContext(
                getGlobalDeclarationIndex(), raw, importMap, currentPackageName);
    }

    /**
     * 解析普通通配符 import（例如 {@code import com.demo.service.*;}）。
     * 只有唯一已登记的候选才返回，避免同名类型被错误绑定。
     */
    private String resolveWildcardImportType(String simpleTypeName) {
        if (currentImportContext == null
                || simpleTypeName == null
                || simpleTypeName.isEmpty()
                || simpleTypeName.contains(".")) {
            return null;
        }
        String resolved = null;
        for (String packageName : currentImportContext.getTypeWildcardPackages()) {
            String candidate = resolveIndexedTypeName(packageName + "." + simpleTypeName);
            if (!MethodCallGraphGenerator.isIndexedType(getGlobalDeclarationIndex(), candidate)) {
                continue;
            }
            if (resolved != null && !resolved.equals(candidate)) {
                return null;
            }
            resolved = candidate;
        }
        return resolved;
    }

    private String resolveIndexedTypeName(String typeName) {
        return MethodCallGraphGenerator.resolveIndexedTypeName(getGlobalDeclarationIndex(), typeName);
    }

    /**
     * 将 Java 类型（含泛型、数组）转换为 JVM 描述符。
     * 相比旧版，default 分支先查 resolveJavaLangFqn，避免 String/StringBuilder 等被
     * 错误映射为 Ljava/lang/Object;。
     */
    private String toJvmDesc(String javaType, Map<String, String> importMap) {
        String type = (javaType == null) ? "java.lang.Object" : javaType.trim();
        // 处理数组维度
        int arr = 0;
        while (type.endsWith("[]")) { arr++; type = type.substring(0, type.length() - 2); }
        // 去泛型
        int lt = type.indexOf('<'); if (lt != -1) type = type.substring(0, lt).trim();
        if (type.endsWith("...")) {
            arr++;
            type = type.substring(0, type.length() - 3).trim();
        }

        String base;
        switch (type) {
            case "void":    base = "V"; break;
            case "boolean": base = "Z"; break;
            case "byte":    base = "B"; break;
            case "char":    base = "C"; break;
            case "short":   base = "S"; break;
            case "int":     base = "I"; break;
            case "long":    base = "J"; break;
            case "float":   base = "F"; break;
            case "double":  base = "D"; break;
            default: {
                String fqn;
                String fromImport = importMap.get(type);
                if (fromImport != null) {
                    fqn = resolveIndexedTypeName(fromImport);
                } else if (type.contains(".")) {
                    fqn = resolveIndexedTypeName(type);
                } else {
                    String known = resolveJavaLangFqn(type);
                    fqn = (known != null) ? known : resolveIndexedTypeName(type);
                    // 同名异包多候选（或未登记）时简单名解析返回裸名——按"同包 + 索引确认"
                    // 补全 FQN：同包类无需 import，简单名冲突下这是唯一无损消歧来源；
                    // 索引未确认则保持原值（泛型类型参数 T 等非类名不做臆测补全），
                    // 消灭 LResult;/LReceiverAddress; 这类与声明节点错位的裸名描述符
                    //（AVUL-SAST-00022003 幽灵重载整改延伸）。
                    if (fqn.equals(type) && !currentPackageName.isEmpty()
                            && !type.isEmpty() && Character.isUpperCase(type.charAt(0))) {
                        String samePackage = currentPackageName + "." + type;
                        if (MethodCallGraphGenerator.isIndexedType(
                                getGlobalDeclarationIndex(), samePackage)) {
                            fqn = samePackage;
                        }
                    }
                }
                base = "L" + fqn.replace('.', '/') + ";";
            }
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < arr; i++) sb.append('[');
        sb.append(base);
        return sb.toString();
    }

    // ══════════════════════════════════════════════════════════════════════
    // 隐式 java.* 类型表（无需 import，自动解析）
    // ══════════════════════════════════════════════════════════════════════

    /**
     * 将常用 Java 类的简单名解析为 FQN。
     * 覆盖 java.lang / java.io / java.util / java.net / java.nio / javax / Spring 常用类。
     * 不需要出现在 import 语句中。
     *
     * @return FQN 字符串，或 null（未知类型）
     */
    private static String resolveJavaLangFqn(String simpleName) {
        switch (simpleName) {
            // ── java.lang ─────────────────────────────────────────────────
            case "Object":                   return "java.lang.Object";
            case "String":                   return "java.lang.String";
            case "StringBuilder":            return "java.lang.StringBuilder";
            case "StringBuffer":             return "java.lang.StringBuffer";
            case "Integer":                  return "java.lang.Integer";
            case "Long":                     return "java.lang.Long";
            case "Double":                   return "java.lang.Double";
            case "Float":                    return "java.lang.Float";
            case "Boolean":                  return "java.lang.Boolean";
            case "Byte":                     return "java.lang.Byte";
            case "Short":                    return "java.lang.Short";
            case "Character":                return "java.lang.Character";
            case "Number":                   return "java.lang.Number";
            case "Void":                     return "java.lang.Void";
            case "Math":                     return "java.lang.Math";
            case "System":                   return "java.lang.System";
            case "Runtime":                  return "java.lang.Runtime";
            case "Process":                  return "java.lang.Process";
            case "ProcessBuilder":           return "java.lang.ProcessBuilder";
            case "Thread":                   return "java.lang.Thread";
            case "Runnable":                 return "java.lang.Runnable";
            case "Class":                    return "java.lang.Class";
            case "Enum":                     return "java.lang.Enum";
            case "Comparable":               return "java.lang.Comparable";
            case "Iterable":                 return "java.lang.Iterable";
            case "Cloneable":                return "java.lang.Cloneable";
            case "AutoCloseable":            return "java.lang.AutoCloseable";
            case "Exception":                return "java.lang.Exception";
            case "RuntimeException":         return "java.lang.RuntimeException";
            case "Throwable":                return "java.lang.Throwable";
            case "Error":                    return "java.lang.Error";
            case "NullPointerException":     return "java.lang.NullPointerException";
            case "IllegalArgumentException": return "java.lang.IllegalArgumentException";
            case "IllegalStateException":    return "java.lang.IllegalStateException";
            case "UnsupportedOperationException": return "java.lang.UnsupportedOperationException";
            case "IndexOutOfBoundsException": return "java.lang.IndexOutOfBoundsException";
            case "ArrayIndexOutOfBoundsException": return "java.lang.ArrayIndexOutOfBoundsException";
            case "ClassCastException":       return "java.lang.ClassCastException";
            case "NumberFormatException":    return "java.lang.NumberFormatException";
            case "ArithmeticException":      return "java.lang.ArithmeticException";
            case "StackOverflowError":       return "java.lang.StackOverflowError";
            case "OutOfMemoryError":         return "java.lang.OutOfMemoryError";
            case "InterruptedException":     return "java.lang.InterruptedException";
            case "CloneNotSupportedException": return "java.lang.CloneNotSupportedException";
            // ── java.io ───────────────────────────────────────────────────
            case "InputStream":              return "java.io.InputStream";
            case "OutputStream":             return "java.io.OutputStream";
            case "Reader":                   return "java.io.Reader";
            case "Writer":                   return "java.io.Writer";
            case "InputStreamReader":        return "java.io.InputStreamReader";
            case "OutputStreamWriter":       return "java.io.OutputStreamWriter";
            case "BufferedReader":           return "java.io.BufferedReader";
            case "BufferedWriter":           return "java.io.BufferedWriter";
            case "BufferedInputStream":      return "java.io.BufferedInputStream";
            case "BufferedOutputStream":     return "java.io.BufferedOutputStream";
            case "PrintWriter":              return "java.io.PrintWriter";
            case "PrintStream":              return "java.io.PrintStream";
            case "File":                     return "java.io.File";
            case "FileInputStream":          return "java.io.FileInputStream";
            case "FileOutputStream":         return "java.io.FileOutputStream";
            case "FileReader":               return "java.io.FileReader";
            case "FileWriter":               return "java.io.FileWriter";
            case "ByteArrayInputStream":     return "java.io.ByteArrayInputStream";
            case "ByteArrayOutputStream":    return "java.io.ByteArrayOutputStream";
            case "StringWriter":             return "java.io.StringWriter";
            case "StringReader":             return "java.io.StringReader";
            case "DataInputStream":          return "java.io.DataInputStream";
            case "DataOutputStream":         return "java.io.DataOutputStream";
            case "ObjectInputStream":        return "java.io.ObjectInputStream";
            case "ObjectOutputStream":       return "java.io.ObjectOutputStream";
            case "IOException":              return "java.io.IOException";
            case "FileNotFoundException":    return "java.io.FileNotFoundException";
            case "Serializable":             return "java.io.Serializable";
            // ── java.util ─────────────────────────────────────────────────
            case "List":                     return "java.util.List";
            case "ArrayList":                return "java.util.ArrayList";
            case "LinkedList":               return "java.util.LinkedList";
            case "Set":                      return "java.util.Set";
            case "HashSet":                  return "java.util.HashSet";
            case "TreeSet":                  return "java.util.TreeSet";
            case "LinkedHashSet":            return "java.util.LinkedHashSet";
            case "Map":                      return "java.util.Map";
            case "HashMap":                  return "java.util.HashMap";
            case "TreeMap":                  return "java.util.TreeMap";
            case "LinkedHashMap":            return "java.util.LinkedHashMap";
            case "EnumMap":                  return "java.util.EnumMap";
            case "Collection":               return "java.util.Collection";
            case "Collections":              return "java.util.Collections";
            case "Arrays":                   return "java.util.Arrays";
            case "Iterator":                 return "java.util.Iterator";
            case "ListIterator":             return "java.util.ListIterator";
            case "Optional":                 return "java.util.Optional";
            case "Date":                     return "java.util.Date";
            case "Calendar":                 return "java.util.Calendar";
            case "UUID":                     return "java.util.UUID";
            case "Queue":                    return "java.util.Queue";
            case "Deque":                    return "java.util.Deque";
            case "PriorityQueue":            return "java.util.PriorityQueue";
            case "ArrayDeque":               return "java.util.ArrayDeque";
            case "Stack":                    return "java.util.Stack";
            case "Vector":                   return "java.util.Vector";
            case "Scanner":                  return "java.util.Scanner";
            case "Properties":               return "java.util.Properties";
            case "Random":                   return "java.util.Random";
            case "Objects":                  return "java.util.Objects";
            case "StringJoiner":             return "java.util.StringJoiner";
            case "StringTokenizer":          return "java.util.StringTokenizer";
            // ── java.util.stream ──────────────────────────────────────────
            case "Stream":                   return "java.util.stream.Stream";
            case "Collectors":               return "java.util.stream.Collectors";
            case "IntStream":                return "java.util.stream.IntStream";
            case "LongStream":               return "java.util.stream.LongStream";
            // ── java.util.concurrent ──────────────────────────────────────
            case "Callable":                 return "java.util.concurrent.Callable";
            case "Future":                   return "java.util.concurrent.Future";
            case "CompletableFuture":        return "java.util.concurrent.CompletableFuture";
            case "ExecutorService":          return "java.util.concurrent.ExecutorService";
            case "Executors":                return "java.util.concurrent.Executors";
            case "ThreadPoolExecutor":       return "java.util.concurrent.ThreadPoolExecutor";
            case "CountDownLatch":           return "java.util.concurrent.CountDownLatch";
            case "Semaphore":                return "java.util.concurrent.Semaphore";
            case "CyclicBarrier":            return "java.util.concurrent.CyclicBarrier";
            case "ConcurrentHashMap":        return "java.util.concurrent.ConcurrentHashMap";
            case "AtomicInteger":            return "java.util.concurrent.atomic.AtomicInteger";
            case "AtomicLong":               return "java.util.concurrent.atomic.AtomicLong";
            case "AtomicBoolean":            return "java.util.concurrent.atomic.AtomicBoolean";
            case "AtomicReference":          return "java.util.concurrent.atomic.AtomicReference";
            // ── java.net ──────────────────────────────────────────────────
            case "URL":                      return "java.net.URL";
            case "URI":                      return "java.net.URI";
            case "URLConnection":            return "java.net.URLConnection";
            case "HttpURLConnection":        return "java.net.HttpURLConnection";
            case "Socket":                   return "java.net.Socket";
            case "ServerSocket":             return "java.net.ServerSocket";
            case "InetAddress":              return "java.net.InetAddress";
            // ── java.nio ──────────────────────────────────────────────────
            case "Path":                     return "java.nio.file.Path";
            case "Paths":                    return "java.nio.file.Paths";
            case "Files":                    return "java.nio.file.Files";
            case "ByteBuffer":               return "java.nio.ByteBuffer";
            case "CharBuffer":               return "java.nio.CharBuffer";
            case "Charset":                  return "java.nio.charset.Charset";
            case "StandardCharsets":         return "java.nio.charset.StandardCharsets";
            // ── java.time ─────────────────────────────────────────────────
            case "LocalDate":                return "java.time.LocalDate";
            case "LocalTime":                return "java.time.LocalTime";
            case "LocalDateTime":            return "java.time.LocalDateTime";
            case "ZonedDateTime":            return "java.time.ZonedDateTime";
            case "Instant":                  return "java.time.Instant";
            case "Duration":                 return "java.time.Duration";
            case "Period":                   return "java.time.Period";
            // ── javax / jakarta ───────────────────────────────────────────
            case "HttpServletRequest":       return "javax.servlet.http.HttpServletRequest";
            case "HttpServletResponse":      return "javax.servlet.http.HttpServletResponse";
            case "HttpSession":              return "javax.servlet.http.HttpSession";
            case "ServletContext":           return "javax.servlet.ServletContext";
            // ── Spring 常用 ───────────────────────────────────────────────
            case "ResponseEntity":           return "org.springframework.http.ResponseEntity";
            case "HttpStatus":               return "org.springframework.http.HttpStatus";
            case "ModelAndView":             return "org.springframework.web.servlet.ModelAndView";
            case "RestTemplate":             return "org.springframework.web.client.RestTemplate";
            case "ObjectMapper":             return "com.fasterxml.jackson.databind.ObjectMapper";
            default: return null;
        }
    }
}
