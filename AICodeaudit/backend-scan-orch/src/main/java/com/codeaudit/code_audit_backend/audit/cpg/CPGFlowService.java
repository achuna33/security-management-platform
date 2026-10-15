package com.codeaudit.code_audit_backend.audit.cpg;

import com.codeaudit.code_audit_backend.audit.cpg.taint.CallContextKey;
import com.codeaudit.code_audit_backend.audit.cpg.taint.SanitizerInterceptionPolicy;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintBindingCause;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintSanitizerRegistry;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintHopOptions;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.V2TaintSourceInitializer;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.neo4j.service.CPGNeo4jService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.*;

/**
 * CPG Flow Service
 * 基于数据流构建Graph关系图并保存到Neo4j
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class CPGFlowService {

    private final CPGNeo4jService cpgNeo4jService;
    private final com.codeaudit.code_audit_backend.analysis.framework.JavaFrameworkModelPackService frameworkModelPackService;

    private java.util.List<com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry> frameworkSourceEntries() {
        return frameworkModelPackService == null
                ? null
                : frameworkModelPackService.sourceEntriesWithMarkers();
    }

    /** 单方法污点与链首 assumed 判定共用同一份框架包 source 条目。 */
    public java.util.List<com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry> sourceEntriesWithMarkers() {
        return frameworkSourceEntries();
    }

    /**
     * 基于数据流构建Graph关系图并保存到Neo4j（无跨函数上下文）
     */
    public CPGGraph buildFlowGraphFromDataFlow(CodeParser.ParseResult parseResult, Long projectId) {
        return buildFlowGraphFromDataFlow(parseResult, projectId, null, null, null, null);
    }

    /**
     * 兼容旧接口（无跨跳污点索引），委托到 6 参数版本
     */
    public CPGGraph buildFlowGraphFromDataFlow(CodeParser.ParseResult parseResult, Long projectId,
            String fullCode, String methodNameString, String nextEntryName) {
        return buildFlowGraphFromDataFlow(parseResult, projectId, fullCode, methodNameString, nextEntryName, null);
    }

    /**
     * 基于数据流构建Graph关系图并保存到Neo4j
     * 
     * @param parseResult                 解析结果
     * @param projectId                   项目ID
     * @param fullCode                    完整代码字符串
     * @param methodNameString            方法签名字符串用于过滤
     * @param nextEntryName               下一跳的入口名（可为 null）
     * @param incomingTaintedParamIndices 上一跳传来的已污染参数索引（null 表示全部参数都当污点）
     * @return 构建的CPG图
     */
    public CPGGraph buildFlowGraphFromDataFlow(CodeParser.ParseResult parseResult, Long projectId,
            String fullCode, String methodNameString, String nextEntryName,
            Set<Integer> incomingTaintedParamIndices) {
        return buildFlowGraphFromDataFlow(parseResult, projectId, fullCode, methodNameString,
                nextEntryName, incomingTaintedParamIndices, null);
    }

    /**
     * @param hopOptions 为 null 时保持方案 1；{@link TaintHopOptions#v2} 启用方案 2 污点源策略
     */
    public CPGGraph buildFlowGraphFromDataFlow(CodeParser.ParseResult parseResult, Long projectId,
            String fullCode, String methodNameString, String nextEntryName,
            Set<Integer> incomingTaintedParamIndices, TaintHopOptions hopOptions) {
        // 解析 nextEntryName → nextClass / nextMethod
        String nextClass = null;
        String nextMethod = null;
        if (nextEntryName != null) {
            // 先统一剥去括号及其后的参数部分（"Foo.bar(arg)" → "Foo.bar"）
            String base = nextEntryName.contains("(")
                    ? nextEntryName.substring(0, nextEntryName.indexOf("(")).trim()
                    : nextEntryName.trim();
            int lastDot = base.lastIndexOf(".");
            if (lastDot > 0) {
                nextClass  = base.substring(0, lastDot);
                nextMethod = base.substring(lastDot + 1);
            } else if (!base.isEmpty()) {
                // 无点号：仅有方法名（如内部方法），nextClass 留 null，Sink 匹配时退化为方法名匹配
                nextMethod = base;
                log.debug("nextEntryName 仅含方法名（无类前缀）: {}", nextEntryName);
            } else {
                log.warn("nextEntryName 格式异常，清理后为空: {}", nextEntryName);
            }
        }

        log.info("Building flow graph from data flow for project {}", projectId);

        CPGGraph cpgGraph = new CPGGraph();
        cpgGraph.setProjectId(projectId);
        cpgGraph.setProjectName(parseResult.getClassName());
        cpgGraph.setIsContinue(false);

        String className = parseResult.getClassName();

        // TT-01 修复：跨跳 sanitizer 判定。hopOptions 为 null（mid-chain 全参回退跳）时不判定，
        // 该跳的净化拦截缺失已在诊断 fallback 标记中可见。
        final TaintSanitizerRegistry sanitizerRegistry = hopOptions != null
                ? TaintSanitizerRegistry.create(hopOptions.getSanitizerPattern())
                : null;

        // 处理每个方法的数据流
        // Phase A：方法体过滤命中统计（整跳被过滤 → OVERLOAD_SKIP 断因）
        int methodsTotal = parseResult.getMethods() != null ? parseResult.getMethods().size() : 0;
        int methodsMatchedFilter = 0;
        boolean classNameMismatchSeen = false;
        boolean classNameMismatchSoftContinued = false;
        boolean sinkFallbackContinued = false;
        if (parseResult.getMethods() != null) {
            for (CodeParser.MethodInfo method : parseResult.getMethods()) {

                String methodName = method.getName();
                int methodLine = method.getStartLine();
                String belongingMethod = method.getSignature();
                if (methodNameString != null) {
                    String returnType = parseReturnTypeFromSignature(method.getSignature());
                    List<String> paramTypes = parseParameterTypesFromSignature(method.getSignature());
                    String jniSignature = generateJNISignature(className, method.getName(), paramTypes, returnType);
                    // B1：同名方法唯一时允许按 方法名+参数个数 兜底匹配（防描述符漂移整跳 skip）
                    boolean uniqueNameFallback = countMethodsWithName(parseResult.getMethods(), methodName) == 1;
                    if (!matchesMethodFilter(methodNameString, jniSignature, className, method.getName(),
                            paramTypes, uniqueNameFallback)) {
                        continue;
                    }
                    belongingMethod = jniSignature;
                }
                methodsMatchedFilter++;

                // ── 污点表 ──
                // H8 修复：pollutionSourceMap value 语义统一。
                // 有类型信息时 value = FQN 类型字符串；无类型信息时 value = TAINT_UNKNOWN_TYPE（"<unknown>"），
                // 严禁 value="" —— 空串与 getOrDefault(k,"") 的"未污染"降级值无法区分。
                HashMap<String, String> pollutionSourceMap = new HashMap<>();
                final String TAINT_UNKNOWN_TYPE = "<unknown>";
                // D8 修复：pollutionMethod 改用 Set，将 contains() 查找由 O(n) 降为 O(1)
                Set<String> pollutionMethod = new LinkedHashSet<>();
                // D5 修复：节点 ID 序号计数器，防止同行同名变量产生碰撞
                int nodeIdSeq = 0;

                String parameters = "";
                List<CodeParser.ParameterInfo> paramList = method.getParameters();

                CodeParser parser = new com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser();

                if (hopOptions != null && hopOptions.isV2Mode()) {
                    // ── 方案 2：首跳 Web/Request 源；后续跳 incoming ∪ Web ∪ 跨跳变量名 ──
                    V2TaintSourceInitializer.InitialSourceResult initialSources =
                            V2TaintSourceInitializer.applyInitialSources(
                            pollutionSourceMap,
                            paramList,
                            method,
                            fullCode,
                            incomingTaintedParamIndices,
                            hopOptions.safeCrossHopState(),
                            hopOptions.isChainEntryHop(),
                            frameworkSourceEntries());
                    if (initialSources.isAssumedSource()) {
                        cpgGraph.setAssumedTaintSource(true);
                    }
                    if (initialSources.isNameMatchedOnlyBinding()) {
                        // M6 修复：仅变量名兜底命中的跨跳绑定降信，不得据此产出权威 PROVEN
                        cpgGraph.setIncompleteTaintBinding(true);
                    }
                    if (initialSources.getSourceKind() != null) {
                        // 入口层：链首入口分类（taxonomy 多档化基础分）
                        cpgGraph.setSourceKind(initialSources.getSourceKind().name());
                    }
                    if (!initialSources.getSourceCategories().isEmpty()) {
                        // TODO-138：链首 Web 源细档类别（header/cookie/param/body/...）
                        cpgGraph.setSourceCategories(initialSources.getSourceCategories());
                    }
                    for (int i = 0; i < paramList.size(); i++) {
                        CodeParser.ParameterInfo parameterInfo = paramList.get(i);
                        parameters = parameters.equals("")
                                ? parameterInfo.getType() + "." + parameterInfo.getName()
                                : parameters + "," + parameterInfo.getType() + "." + parameterInfo.getName();
                    }
                    syncParamTypesToSourceMap(pollutionSourceMap, paramList);
                } else {
                    // ── 方案 1（原逻辑）──
                    for (int i = 0; i < paramList.size(); i++) {
                        CodeParser.ParameterInfo parameterInfo = paramList.get(i);
                        parameters = parameters.equals("")
                                ? parameterInfo.getType() + "." + parameterInfo.getName()
                                : parameters + "," + parameterInfo.getType() + "." + parameterInfo.getName();

                        if (incomingTaintedParamIndices == null || incomingTaintedParamIndices.contains(i)) {
                            pollutionSourceMap.put(parameterInfo.getName(), parameterInfo.getType());
                        }
                    }
                    Map<String, String> webSources = fullCode != null
                            ? parser.collectWebInputTaintSources(method, fullCode)
                            : Collections.<String, String>emptyMap();
                    for (Map.Entry<String, String> web : webSources.entrySet()) {
                        pollutionSourceMap.put(web.getKey(), web.getValue());
                    }
                    if (incomingTaintedParamIndices == null && !paramList.isEmpty() && webSources.isEmpty()) {
                        cpgGraph.setAssumedTaintSource(true);
                    }
                    syncParamTypesToSourceMap(pollutionSourceMap, paramList);
                }

                // ── 分析数据流 ──
                List<CodeParser.DataFlowRelation> dataFlowRelations;
                if (fullCode != null) {
                    dataFlowRelations = parser.analyzeDataFlow(method, fullCode);
                } else {
                    dataFlowRelations = parser.analyzeDataFlow(method);
                }
                // TT-01：DefaultCodeParser 对 `var x = f(a)` 会额外生成 a→x 的实参直连边（D-IV），
                // 该边绕过方法调用语义，导致净化调用 f=sanitizer 时污点仍直达赋值目标。
                // 此处剔除"流入净化调用的实参"对应的直连边。
                if (sanitizerRegistry != null) {
                    dataFlowRelations = removeSanitizerBypassEdges(dataFlowRelations, sanitizerRegistry);
                }

                log.debug("Data Flow Relations ({} total):", dataFlowRelations.size());
                for (CodeParser.DataFlowRelation relation : dataFlowRelations) {
                    log.debug("  Line {}: {} -> {}", relation.getLine(),
                            relation.getSourceVariable(), relation.getTargetVariable());
                }

                // P1-5: 使用泛型 HashMap<String,String> 替代 raw HashMap
                HashMap<String, String> variableClassMap = new HashMap<>();

                // ── 静态工具类白名单 ──
                // 优化1: 白名单类作为 source 时不计入污点（它们的方法结果污点由参数决定）。
                // Arrays.asList(tainted) 的污点应来自参数 tainted，而非 Arrays 类本身。
                Set<String> taintPassThroughClassWhitelist = new HashSet<>(java.util.Arrays.asList(
                        "Arrays", "java.util.Arrays",
                        "Collections", "java.util.Collections",
                        "Objects", "java.util.Objects",
                        "String", "java.lang.String",
                        "Math", "java.lang.Math"
                ));

                // ── 第一遍：仅传播污点（更新 pollutionSourceMap / pollutionMethod）──
                // 修复问题1: 单遍顺序遍历无法处理"先用后定义"的关系（如 [method]X.<init> → pb 在 command→X.<init> 之前）。
                // 第一遍遍历所有关系，把污点表填满；第二遍再判断每条关系的节点是否被污染。
                for (CodeParser.DataFlowRelation relation : dataFlowRelations) {
                    String sourceVar1 = relation.getSourceVariable().trim();
                    String targetVar1 = relation.getTargetVariable().trim();

                    // 白名单 source 跳过污点传播
                    String sourceVarNoArgs1 = sourceVar1.replace("[method]", "").trim();
                    String sourcePrefix1 = sourceVarNoArgs1.contains(".") ? sourceVarNoArgs1.substring(0, sourceVarNoArgs1.indexOf(".")) : sourceVarNoArgs1;
                    String sourcePrefixClean1 = sourcePrefix1.contains(" ") ? sourcePrefix1.split(" ")[1] : sourcePrefix1;
                    if (taintPassThroughClassWhitelist.contains(sourcePrefixClean1)) {
                        continue;
                    }

                    boolean src1Tainted = false;
                    CPGNode.NodeType srcType1 = sourceVar1.startsWith("[method]") ? CPGNode.NodeType.methodNode : CPGNode.NodeType.variableNode;
                    String srcClean1 = sourceVar1.replace("[method]", "").trim();

                    if (srcType1 == CPGNode.NodeType.variableNode) {
                        String varName1 = srcClean1.contains(" ") ? srcClean1.substring(srcClean1.indexOf(" ") + 1) : srcClean1;
                        src1Tainted = pollutionSourceMap.containsKey(varName1);
                    } else {
                        src1Tainted = pollutionMethod.contains(srcClean1);
                    }

                    if (!src1Tainted) continue;

                    CPGNode.NodeType tgtType1 = targetVar1.startsWith("[method]") ? CPGNode.NodeType.methodNode : CPGNode.NodeType.variableNode;
                    String tgtClean1 = targetVar1.replace("[method]", "").trim();

                    if (tgtType1 == CPGNode.NodeType.methodNode) {
                        // 白名单方法不加入 pollutionMethod
                        String tgtNoArgs1 = tgtClean1.contains("(") ? tgtClean1.substring(0, tgtClean1.indexOf("(")) : tgtClean1;
                        String tgtPrefix1 = tgtNoArgs1.contains(".") ? tgtNoArgs1.substring(0, tgtNoArgs1.indexOf(".")) : tgtNoArgs1;
                        if (!taintPassThroughClassWhitelist.contains(tgtPrefix1)) {
                            // 复用 D-new3 的逻辑：剥去括号后提取 resolvedClass + methodPart
                            String tgtNoArgs1Final = tgtClean1.contains("(") ? tgtClean1.substring(0, tgtClean1.indexOf("(")) : tgtClean1;
                            String candidateKey;
                            String containerVar = null;
                            if (tgtNoArgs1Final.contains(".")) {
                                String vp = tgtNoArgs1Final.substring(0, tgtNoArgs1Final.indexOf("."));
                                String resolved = variableClassMap.getOrDefault(vp, tgtNoArgs1Final.substring(0, tgtNoArgs1Final.lastIndexOf(".")));
                                String mp = tgtNoArgs1Final.substring(tgtNoArgs1Final.lastIndexOf("."));
                                candidateKey = resolved + mp;
                                containerVar = vp;
                            } else {
                                candidateKey = tgtNoArgs1Final;
                            }
                            // TT-01：污点流入净化调用 → 不续链、不容器传播（污点在此中断）
                            if (SanitizerInterceptionPolicy.intercepts(sanitizerRegistry, candidateKey)) {
                                // 证据层：记录 sanitizer 截断事件（供多跳 SANITIZED 判定）
                                cpgGraph.setSanitizerIntercepted(true);
                                continue;
                            }
                            pollutionMethod.add(candidateKey);
                            // 容器传播
                            if (containerVar != null) {
                                pollutionSourceMap.putIfAbsent(containerVar,
                                        variableClassMap.getOrDefault(containerVar, TAINT_UNKNOWN_TYPE));
                            }
                        }
                    } else {
                        // variableNode
                        if (tgtClean1.contains(" ")) {
                            pollutionSourceMap.put(tgtClean1.split(" ")[1], tgtClean1.split(" ")[0]);
                        } else {
                            pollutionSourceMap.put(tgtClean1, TAINT_UNKNOWN_TYPE);
                        }
                    }
                }

                log.debug("第一遍污点传播完成: pollutionSourceMap={}, pollutionMethod={}", pollutionSourceMap.keySet(), pollutionMethod);

                // ── 处理每个数据流关系（第二遍：构建节点/边 + 判断污点状态）──
                for (CodeParser.DataFlowRelation relation : dataFlowRelations) {
                    String sourceVar = relation.getSourceVariable().trim();
                    String targetVar = relation.getTargetVariable().trim();
                    String signature = "";
                    int line = relation.getLine();

                    log.debug("Data flow detected: {} -> {} at line {}", sourceVar, targetVar, line);

                    // D5 修复：ID 追加全局序号，防止同行同名变量产生碰撞（原 ID 仅用 line+class+method+var 极易重复）
                    String sourceNodeId = line + ":" + className + "." + methodName + "."
                            + sourceVar.replace("[method]", "").replaceAll("\\s+", "_") + "#" + (nodeIdSeq++);
                    boolean targetisTainted = false;
                    boolean sourceisTainted = false;

                    String sourceVariableType = extractVariableType(sourceVar);
                    CPGNode.NodeType sourceNodeType = sourceVar.startsWith("[method]") ? CPGNode.NodeType.methodNode
                            : CPGNode.NodeType.variableNode;
                    sourceVar = sourceVar.replace("[method]", "");

                    if (sourceNodeType == CPGNode.NodeType.methodNode) {
                        String objName = sourceVar.contains(".") ? sourceVar.substring(0, sourceVar.indexOf("."))
                                : sourceVar;
                        String resolvedClass = variableClassMap.get(objName);
                        signature = (resolvedClass != null ? resolvedClass : objName) +
                                (sourceVar.contains(".") ? sourceVar.substring(sourceVar.indexOf(".")) : "");
                    } else {
                        if (sourceVar.contains(" ")) {
                            String var1 = sourceVar.split(" ")[1];
                            if (!variableClassMap.containsKey(var1)) {
                                variableClassMap.put(var1, sourceVariableType);
                            }
                        } else {
                            // D4 修复：裸变量名无类型信息时不存入 variableClassMap，
                            // 原代码 put(varName, varName) 导致将变量名自身作为 FQN 类名，
                            // 破坏后续 signature 的类名解析。
                            if (!variableClassMap.containsKey(sourceVar) && !sourceVariableType.isEmpty()) {
                                variableClassMap.put(sourceVar, sourceVariableType);
                            }
                        }
                    }

                    // ── 优化1: 白名单类 source 不计入污点 ──
                    String sourceVarForWhitelist = sourceVar.contains(" ") ? sourceVar.split(" ")[1] : sourceVar;
                    String sourceVarPrefix = sourceVarForWhitelist.contains(".") ? sourceVarForWhitelist.substring(0, sourceVarForWhitelist.indexOf(".")) : sourceVarForWhitelist;
                    boolean sourceIsWhitelisted = taintPassThroughClassWhitelist.contains(sourceVarPrefix);

                    // ── P0-3: 裸变量名也检查 pollutionSourceMap ──
                    if (!sourceIsWhitelisted && sourceNodeType == CPGNode.NodeType.variableNode) {
                        if (sourceVar.contains(" ")) {
                            String variableName = sourceVar.substring(sourceVar.indexOf(" ") + 1);
                            if (pollutionSourceMap.containsKey(variableName)) {
                                sourceisTainted = true;
                                targetisTainted = true;
                            }
                        } else {
                            // P0-3 修复：裸变量名（不含空格/类型声明）也查 pollutionSourceMap
                            if (pollutionSourceMap.containsKey(sourceVar)) {
                                sourceisTainted = true;
                                targetisTainted = true;
                            }
                        }
                    } else if (!sourceIsWhitelisted) {
                        if (pollutionMethod.contains(sourceVar)) {
                            sourceisTainted = true;
                            targetisTainted = true;
                        }
                    }

                    CPGNode sourceNode = CPGNode.builder()
                            .isTainted(sourceisTainted)
                            .id(sourceNodeId)
                            .type(sourceNodeType)
                            .name(sourceVar)
                            .className(className)
                            .typeName(sourceVariableType)
                            .line(line)
                            .projectId(projectId)
                            .belongingMethod(belongingMethod)
                            .signature(signature)
                            .parameters(parameters)
                            .build();
                    cpgGraph.addNode(sourceNode);

                    // D5 修复：目标节点 ID 同样追加序号
                    String targetNodeId = line + ":" + className + "." + methodName + "."
                            + targetVar.replace("[method]", "").replaceAll("\\s+", "_") + "#" + (nodeIdSeq++);

                    String targetVariableType = extractVariableType(targetVar);
                    targetVariableType = targetVariableType.isEmpty() ? "[method]" : targetVariableType;
                    CPGNode.NodeType targetNodeType = targetVar.startsWith("[method]") ? CPGNode.NodeType.methodNode
                            : CPGNode.NodeType.variableNode;
                    targetVar = targetVar.replace("[method]", "");

                    if (targetNodeType == CPGNode.NodeType.methodNode) {
                        if (sourceVar.contains(" ")) {
                            signature = sourceVar.split(" ")[0]
                                    + (targetVar.contains(".") ? targetVar.substring(targetVar.indexOf("."))
                                            : targetVar);
                        } else {
                            try {
                                signature = sourceVar
                                        + (targetVar.contains(".") ? targetVar.substring(targetVar.indexOf("."))
                                                : targetVar);
                            } catch (Exception e) {
                                signature = sourceVar + targetVar;
                            }
                        }
                    } else {
                        if (targetVar.contains(" ")) {
                            String var1 = targetVar.split(" ")[1];
                            if (!variableClassMap.containsKey(var1)) {
                                variableClassMap.put(var1, targetVariableType);
                            }
                        } else {
                            // D4 修复：无类型信息时不存入，避免将变量名自身作为 FQN 类名
                            if (!variableClassMap.containsKey(targetVar) && !targetVariableType.isEmpty()
                                    && !"[method]".equals(targetVariableType)) {
                                variableClassMap.put(targetVar, targetVariableType);
                            }
                        }
                    }

                    if (sourceisTainted) {
                        if (targetNodeType == CPGNode.NodeType.methodNode) {
                            String pollu_Class_method = "";
                            // D-new3: 修复畸形污点方法键 — 先剥去第一个 '(' 及其后内容，
                            // 防止参数字符串内的 '.' 或 '(' 被 lastIndexOf 错误定位，
                            // 导致参数信息混入 pollutionMethod 键（如 "command.split(\".split(\")" ）。
                            String targetVarNoArgs = targetVar.replaceAll("\\((.*?)\\)", "()");
                            if (targetVarNoArgs.contains(" ")) {
                                // 格式："TypeName varName.method"（已去括号）
                                int lastSpace = targetVarNoArgs.lastIndexOf(" ");
                                int lastDot   = targetVarNoArgs.lastIndexOf(".");
                                String classStr  = targetVarNoArgs.substring(0, lastSpace);
                                String methodStr = lastDot > lastSpace
                                        ? targetVarNoArgs.substring(lastDot)
                                        : "." + targetVarNoArgs.substring(lastSpace + 1);
                                pollu_Class_method = classStr + methodStr;
                            } else {
                                if (targetVarNoArgs.contains(".")) {
                                    String varPrefix = targetVarNoArgs.substring(0, targetVarNoArgs.indexOf("."));
                                    String resolvedClass = variableClassMap.get(varPrefix);
                                    if (resolvedClass == null) {
                                        resolvedClass = targetVarNoArgs.substring(0, targetVarNoArgs.lastIndexOf("."));
                                    }
                                    String methodPart = targetVarNoArgs.substring(targetVarNoArgs.lastIndexOf("."));
                                    pollu_Class_method = resolvedClass + methodPart;
                                    // TT-01：污点传入净化调用（如 escapeHtml(input)）时不做容器传播，
                                    // 接收者对象不得因净化调用被整体标污。
                                    if (SanitizerInterceptionPolicy.intercepts(sanitizerRegistry, pollu_Class_method)) {
                                        // 证据层：记录 sanitizer 截断事件（供多跳 SANITIZED 判定）
                                        cpgGraph.setSanitizerIntercepted(true);
                                        pollu_Class_method = "";
                                    } else if (!varPrefix.isEmpty()) {
                                        // D-new: 容器传播修复 — 当污染变量传入 obj.method() 时（如 commands.add(command)），
                                        // 同时将接收者对象 obj（如 commands）标记为污点，防止追踪中断。
                                        // 场景：command(污点) → commands.add() 后，commands → ProcessBuilder 时需继续传播。
                                        pollutionSourceMap.putIfAbsent(varPrefix,
                                                variableClassMap.getOrDefault(varPrefix, TAINT_UNKNOWN_TYPE));
                                        log.debug("容器传播：污点传递到接收者对象 varPrefix={}", varPrefix);
                                    }
                                } else {
                                    pollu_Class_method = targetVarNoArgs;
                                }
                            }
                            // H2 修复：统一 pollutionMethod 键格式为无括号形式（"className.methodName"）。
                            // 第一遍 Pass 已在剥括号后写入；第二遍若 targetVarNoArgs 含 "()"，
                            // 此处再次剥去，保证两遍写入格式一致，避免 collectTaintedArgIndices
                            // 中 sinkSimpleName 提取和 target 比较时因格式差异而漏匹配。
                            if (pollu_Class_method.contains("(")) {
                                pollu_Class_method = pollu_Class_method.substring(0, pollu_Class_method.indexOf("(")).trim();
                            }
                            // TT-01：净化调用不进入 pollutionMethod（污点在净化处中断，不再续链）
                            if (!pollu_Class_method.isEmpty()
                                    && SanitizerInterceptionPolicy.intercepts(sanitizerRegistry, pollu_Class_method)) {
                                // 证据层：记录 sanitizer 截断事件（供多跳 SANITIZED 判定）
                                cpgGraph.setSanitizerIntercepted(true);
                                pollu_Class_method = "";
                            }
                            if (!pollu_Class_method.isEmpty()) {
                                log.debug("pollutionMethod.add: {}", pollu_Class_method);
                                pollutionMethod.add(pollu_Class_method);
                            }
                        } else {
                            if (targetVar.contains(" ")) {
                                String classStr = targetVar.split(" ")[0];
                                String varName = targetVar.split(" ")[1];
                                pollutionSourceMap.put(varName, classStr);
                            } else {
                                pollutionSourceMap.put(targetVar, TAINT_UNKNOWN_TYPE);
                            }
                        }
                    }

                    CPGNode targetNode = CPGNode.builder()
                            .id(targetNodeId)
                            .isTainted(targetisTainted)
                            .type(targetNodeType)
                            .name(targetVar)
                            .className(className)
                            .typeName(targetVariableType)
                            .line(line)
                            .projectId(projectId)
                            .belongingMethod(belongingMethod)
                            .signature(signature)
                            .parameters(parameters)
                            .build();
                    cpgGraph.addNode(targetNode);

                    // 创建数据流边
                    CPGEdge dataFlowEdge = CPGEdge.createDataFlowEdge(sourceNodeId, targetNodeId, line);
                    cpgGraph.addEdge(dataFlowEdge);
                }

                // ── P0-2: Sink 匹配 + 参数级污点索引收集 ──
                if (nextMethod != null) {
                    for (String k : pollutionMethod) {
                        int lastDotInK = k.lastIndexOf(".");

                        String kClass;
                        String kMethod;
                        if (lastDotInK < 0) {
                            // k 无点号，只有方法名（如裸函数或内部方法）
                            kClass  = "";
                            kMethod = k;
                        } else {
                            kClass  = k.substring(0, lastDotInK);
                            kMethod = k.substring(lastDotInK + 1);
                        }

                        // 清理 kMethod：剥去括号及其后的残留参数（如 "execute(sql)" → "execute"）
                        if (kMethod.contains("(")) {
                            kMethod = kMethod.substring(0, kMethod.indexOf("(")).trim();
                        }
                        if (kMethod.isEmpty()) {
                            log.debug("pollutionMethod 条目方法名清理后为空，跳过: k={}", k);
                            continue;
                        }
                        // TT-01 防御：净化调用不得作为 Sink 续链
                        if (SanitizerInterceptionPolicy.intercepts(sanitizerRegistry, k)) {
                            continue;
                        }

                        if (!nextMethod.equals(kMethod)) {
                            continue;
                        }

                        // 无类信息时仅靠方法名匹配（宽松模式）
                        if (kClass.isEmpty() || nextClass == null) {
                            log.debug("Sink 仅方法名匹配（无类信息）: method={}", kMethod);
                            cpgGraph.setIsContinue(true);
                            collectTaintedArgIndices(cpgGraph, dataFlowRelations, k, pollutionSourceMap,
                                    pollutionMethod);
                            continue;
                        }

                        // D9 修复：优先 FQN 完全匹配；仅当 FQN 不一致时才降级到简单名匹配
                        boolean classMatch;
                        String nextClassSimple = nextClass.contains(".")
                                ? nextClass.substring(nextClass.lastIndexOf(".") + 1)
                                : nextClass;
                        if (nextClass.equals(kClass)) {
                            classMatch = true;
                        } else {
                            // 提取末段简单名，清理括号残留后再比较
                            String[] kClassList = kClass.split("\\.");
                            String kClassSimple = "";
                            for (String kClassSimpleList : kClassList) {
                                if (kClassSimpleList.contains("(")) {

                                    break;
                                }else{
                                    kClassSimple += kClassSimpleList + ".";
                                }
                            }
                            // L5 修复：各段均含 "(" 时 kClassSimple 仍为空串，
                            // 原 substring(0, -1) 会抛 StringIndexOutOfBoundsException
                            if (!kClassSimple.isEmpty()) {
                                kClassSimple = kClassSimple.substring(0, kClassSimple.length() - 1);
                            }
                            if (kClassSimple.isEmpty()) {
                                log.debug("kClassSimple 清理后为空，降级为方法名匹配: k={}", k);
                                classMatch = true;  // 无类信息，方法名已匹配，视为通过
                            } else {
                                classMatch = nextClass.equals(kClassSimple)? true : nextClassSimple.equals(kClassSimple.substring(kClassSimple.lastIndexOf(".")+1));
                                if (classMatch) {
                                    log.debug("Sink 回退简单名匹配: kClass={} nextClass={}", kClass, nextClass);
                                }
                            }
                        }

                        // B3：同类内部调用（this.x()/super.x()/未解析裸名）—— kClass 为 this/super/裸类名，
                        // 而 nextClass 与当前类简单名一致时视为命中（此前必失配，只能靠 H11 兜底）
                        if (!classMatch && ("this".equals(kClass) || "super".equals(kClass))
                                && className != null && className.contains(".")
                                && className.substring(className.lastIndexOf(".") + 1).equals(nextClassSimple)) {
                            classMatch = true;
                            log.debug("同类内部调用命中: kClass={} 当前类={} nextClass={}", kClass, className, nextClass);
                        }

                        if (classMatch) {
                            cpgGraph.setIsContinue(true);
                            collectTaintedArgIndices(cpgGraph, dataFlowRelations, k, pollutionSourceMap,
                                    pollutionMethod);
                        } else {
                            // B2 断因跟踪：方法名命中但类名双失配（接口→实现类 / this / 裸静态名）
                            classNameMismatchSeen = true;
                        }
                    }

                    // B2 类名失配软化续链：数据流证明污点实参确实流入了同名方法调用时允许续链，
                    // 但绑定证据降为中等（incompleteTaintBinding → verdict 闸门保持，至多 CANDIDATE，
                    // 除非 Sink 确认命中）。此前这类跳直接断链（仅靠下方 H11 兜底且不降信）。
                    if (!Boolean.TRUE.equals(cpgGraph.getIsContinue()) && classNameMismatchSeen
                            && !SanitizerInterceptionPolicy.intercepts(sanitizerRegistry, nextMethod)) {
                        collectTaintedArgIndicesFromSinkCall(cpgGraph, dataFlowRelations, nextMethod,
                                pollutionSourceMap, pollutionMethod);
                        if (!cpgGraph.getTaintedArgIndices().isEmpty()) {
                            log.debug("类名失配软化续链: nextClass={} method={}（实参数据流证据充分，降信续链）",
                                    nextClass, nextMethod);
                            cpgGraph.setIsContinue(true);
                            cpgGraph.setIncompleteTaintBinding(true);
                            classNameMismatchSoftContinued = true;
                        }
                    }
                }

                // H11：pollutionMethod 类名匹配失败时，若数据流显示污点实参已流入 nextMethod 调用，仍判定可继续
                if (!Boolean.TRUE.equals(cpgGraph.getIsContinue()) && nextMethod != null
                        && !SanitizerInterceptionPolicy.intercepts(sanitizerRegistry, nextMethod)) {
                    if (attemptSinkReachViaTaintedArgs(dataFlowRelations, nextMethod, pollutionSourceMap,
                            pollutionMethod)) {
                        log.debug("Sink 数据流回退命中: method={}", nextMethod);
                        cpgGraph.setIsContinue(true);
                        // B2 保守对齐：数据流回退续链的类名同样未证实，降信（闸门保持）
                        cpgGraph.setIncompleteTaintBinding(true);
                        sinkFallbackContinued = true;
                        collectTaintedArgIndicesFromSinkCall(cpgGraph, dataFlowRelations, nextMethod,
                                pollutionSourceMap, pollutionMethod);
                    }
                }
            }
        }

        // 继续传播却无法绑定具体实参时保留不完整标记；调用方可继续候选召回，但不得据此生成权威结论。
        if (Boolean.TRUE.equals(cpgGraph.getIsContinue()) && cpgGraph.getTaintedArgIndices().isEmpty()) {
            cpgGraph.setIncompleteTaintBinding(true);
            log.debug("Sink 命中但 collectTaintedArgIndices 未收集到具体参数索引，indices=[]，由调用方决定降级策略");
        }

        // TT-05 修复：解析降级（类名未知 = JavaParser 解析失败 / 方法集缺失）时，
        // 该跳的"未继续"是证据缺失而非真实不可达，标记证据不完整 → 引擎最终裁决 INCONCLUSIVE，
        // 不再产生权威 NOT_REACHABLE 阴性。
        if (isParseDegraded(parseResult)) {
            cpgGraph.setIncompleteTaintBinding(true);
            log.warn("当前跳解析降级（className={}），污点结论降级为 INCONCLUSIVE，不产生权威阴性",
                    parseResult.getClassName());
        }

        // Phase A：本跳绑定/续链失败原因归类（供逐跳诊断与扫描级断因分布统计）
        cpgGraph.setBindingFailCause(resolveBindingFailCause(cpgGraph, parseResult, nextMethod,
                classNameMismatchSeen, classNameMismatchSoftContinued, sinkFallbackContinued,
                methodsMatchedFilter, methodsTotal));

        log.info("Built flow graph with {} nodes and {} edges", cpgGraph.getNodeCount(), cpgGraph.getEdgeCount());
        return cpgGraph;
    }

    /** TT-05：识别解析失败降级（DefaultCodeParser 解析失败时类名回落 "UnknownClass"）。 */
    private static boolean isParseDegraded(CodeParser.ParseResult parseResult) {
        if (parseResult == null) {
            return true;
        }
        String className = parseResult.getClassName();
        return className == null || className.trim().isEmpty() || "UnknownClass".equals(className.trim())
                || parseResult.getMethods() == null;
    }

    /**
     * Phase A：按优先级归类本跳绑定/续链失败原因。
     * NONE=正常续链且绑定成功；软化续链（B2/H11）虽继续传播，仍如实报告其根因。
     */
    private static TaintBindingCause resolveBindingFailCause(CPGGraph cpgGraph,
            CodeParser.ParseResult parseResult, String nextMethod,
            boolean classNameMismatchSeen, boolean classNameMismatchSoftContinued,
            boolean sinkFallbackContinued, int methodsMatchedFilter, int methodsTotal) {
        boolean continued = Boolean.TRUE.equals(cpgGraph.getIsContinue());
        if (isParseDegraded(parseResult)) {
            return TaintBindingCause.PARSE_DEGRADED;
        }
        if (!continued && cpgGraph.isSanitizerIntercepted()) {
            return TaintBindingCause.SANITIZER;
        }
        if (!continued && classNameMismatchSeen) {
            return TaintBindingCause.CLASS_NAME_MISMATCH;
        }
        if (!continued && methodsTotal > 0 && methodsMatchedFilter == 0) {
            return TaintBindingCause.OVERLOAD_SKIP;
        }
        if (!continued && nextMethod != null) {
            return TaintBindingCause.LEXICAL_SUFFIX_MISS;
        }
        if (continued && classNameMismatchSoftContinued) {
            return TaintBindingCause.CLASS_NAME_MISMATCH;
        }
        if (continued && sinkFallbackContinued) {
            return TaintBindingCause.LEXICAL_SUFFIX_MISS;
        }
        if (continued && cpgGraph.getTaintedArgIndices().isEmpty()) {
            return TaintBindingCause.EMPTY_INDICES;
        }
        return TaintBindingCause.NONE;
    }

    /** B1：统计同名方法个数（唯一时允许 方法名+参数个数 兜底匹配，消除重载歧义）。 */
    private static int countMethodsWithName(List<CodeParser.MethodInfo> methods, String name) {
        int count = 0;
        for (CodeParser.MethodInfo m : methods) {
            if (name != null && name.equals(m.getName())) {
                count++;
            }
        }
        return count;
    }

    /**
     * TT-01：剔除净化调用的实参直连边。
     * DefaultCodeParser 为 `Type x = f(a)` 生成两类关系：a→[method]f()（真实流入）与 a→x（直连，
     * 对未知方法的过近似）。若 a 实际流入的是净化调用，直连边会让污点绕过净化直达 x，
     * 因此按 (line, source, argIndex) 对齐剔除对应直连边。
     */
    private static List<CodeParser.DataFlowRelation> removeSanitizerBypassEdges(
            List<CodeParser.DataFlowRelation> relations, TaintSanitizerRegistry registry) {
        Set<String> sanitizedArgKeys = new HashSet<String>();
        for (CodeParser.DataFlowRelation relation : relations) {
            String target = relation.getTargetVariable() != null ? relation.getTargetVariable().trim() : "";
            if (!target.startsWith("[method]")) {
                continue;
            }
            String key = target.replace("[method]", "");
            int paren = key.indexOf('(');
            if (paren >= 0) {
                key = key.substring(0, paren).trim();
            }
            if (!SanitizerInterceptionPolicy.intercepts(registry, key)) {
                continue;
            }
            String source = relation.getSourceVariable() != null
                    ? relation.getSourceVariable().trim().replace("[method]", "") : "";
            sanitizedArgKeys.add(relation.getLine() + "|" + source + "|" + relation.getArgIndex());
        }
        if (sanitizedArgKeys.isEmpty()) {
            return relations;
        }
        List<CodeParser.DataFlowRelation> filtered = new ArrayList<CodeParser.DataFlowRelation>(relations.size());
        for (CodeParser.DataFlowRelation relation : relations) {
            String target = relation.getTargetVariable() != null ? relation.getTargetVariable().trim() : "";
            boolean bypassEdge = !target.startsWith("[method]");
            String source = relation.getSourceVariable() != null
                    ? relation.getSourceVariable().trim().replace("[method]", "") : "";
            String edgeKey = relation.getLine() + "|" + source + "|" + relation.getArgIndex();
            if (bypassEdge && sanitizedArgKeys.contains(edgeKey)) {
                continue;
            }
            filtered.add(relation);
        }
        return filtered;
    }

    /**
     * Neo4j logicalId 与解析器 JNI 前缀可能不一致（含返回类型描述符等），多级匹配避免整跳被 skip。
     * B1：前缀均未命中时，若同名方法唯一且参数个数一致，按 方法名+arity 兜底（消除描述符漂移）。
     * TODO-141：前缀兜底升级为「前缀 + 参数个数 + 逐位简单类型名」消歧——混淆类
     * （desreport.b.a 全 a 重载）此前整类同名方法并入同一节点分析，无 Web 入口的
     * 兄弟重载各自触发 ASSUMED 全参降级，涂抹节点级 entryAssumed（污点追踪误报失败）。
     * 描述符不可解析时维持旧前缀口径；内部类构造器允许差一（字节码合成 this$0 首参）。
     */
    static boolean matchesMethodFilter(String methodNameString, String jniSignature, String className,
            String methodName, List<String> paramTypes, boolean uniqueNameFallback) {
        if (methodNameString == null || methodNameString.isEmpty()) {
            return true;
        }
        if (methodNameString.startsWith(jniSignature)) {
            return true;
        }
        if (methodNameString.startsWith(jniSignature + ")")) {
            return true;
        }
        String prefix = className + "." + methodName + "(";
        if (methodNameString.startsWith(prefix)) {
            List<String> wanted = descriptorParamSimpleNames(methodNameString);
            if (wanted == null) {
                return true; // 无参数描述符：维持旧前缀口径
            }
            // 内部类构造器：字节码描述符含合成首参 this$0，源码侧不可见——丢弃后对齐
            if ("<init>".equals(methodName) && wanted.size() == paramTypes.size() + 1) {
                wanted = wanted.subList(1, wanted.size());
            }
            if (wanted.size() != paramTypes.size()) {
                return false;
            }
            for (int i = 0; i < wanted.size(); i++) {
                if (!looseTypeEquals(wanted.get(i), paramTypes.get(i))) {
                    return false;
                }
            }
            return true;
        }
        if (!uniqueNameFallback) {
            return false;
        }
        Integer wantedArity = descriptorArity(methodNameString);
        return wantedArity != null && wantedArity.intValue() == paramTypes.size()
                && methodName.equals(descriptorMethodName(methodNameString));
    }

    /** 从 logicalId（如 com.x.Foo.bar(Ljava/lang/String;[I)V）解析参数简单类型名列表；无描述符/畸形返回 null。 */
    static List<String> descriptorParamSimpleNames(String logicalId) {
        if (logicalId == null) {
            return null;
        }
        int open = logicalId.indexOf('(');
        int close = logicalId.indexOf(')', open + 1);
        if (open < 0 || close < 0) {
            return null;
        }
        String desc = logicalId.substring(open + 1, close);
        List<String> names = new ArrayList<String>();
        int i = 0;
        while (i < desc.length()) {
            int dims = 0;
            while (i < desc.length() && desc.charAt(i) == '[') {
                dims++;
                i++;
            }
            if (i >= desc.length()) {
                return null;
            }
            char c = desc.charAt(i);
            String name;
            if (c == 'L') {
                int semi = desc.indexOf(';', i);
                if (semi < 0) {
                    return null;
                }
                String fqn = desc.substring(i + 1, semi);
                int slash = fqn.lastIndexOf('/');
                name = slash >= 0 ? fqn.substring(slash + 1) : fqn;
                i = semi + 1;
            } else {
                switch (c) {
                    case 'Z': name = "boolean"; break;
                    case 'B': name = "byte"; break;
                    case 'C': name = "char"; break;
                    case 'D': name = "double"; break;
                    case 'F': name = "float"; break;
                    case 'I': name = "int"; break;
                    case 'J': name = "long"; break;
                    case 'S': name = "short"; break;
                    default: return null;
                }
                i++;
            }
            StringBuilder withDims = new StringBuilder(name);
            for (int d = 0; d < dims; d++) {
                withDims.append("[]");
            }
            names.add(withDims.toString());
        }
        return names;
    }

    /** 描述符简单类型名 vs 源码类型（可能含泛型/包前缀/数组/空白）宽松比对。 */
    private static boolean looseTypeEquals(String descriptorSimple, String sourceType) {
        String want = normalizeSourceType(descriptorSimple);
        String have = normalizeSourceType(sourceType);
        return !want.isEmpty() && want.equals(have);
    }

    private static String normalizeSourceType(String type) {
        if (type == null) {
            return "";
        }
        String base = type.split("<")[0].trim();
        int dims = 0;
        while (base.endsWith("[]")) {
            base = base.substring(0, base.length() - 2).trim();
            dims++;
        }
        int dot = base.lastIndexOf('.');
        if (dot >= 0) {
            base = base.substring(dot + 1);
        }
        StringBuilder out = new StringBuilder(base);
        for (int d = 0; d < dims; d++) {
            out.append("[]");
        }
        return out.toString();
    }

    /** 从 logicalId（如 com.x.Foo.bar(Ljava/lang/String;I)V）解析参数个数；无描述符返回 null。 */
    static Integer descriptorArity(String logicalId) {
        if (logicalId == null) {
            return null;
        }
        int open = logicalId.indexOf('(');
        if (open < 0) {
            return null;
        }
        int count = 0;
        boolean inRefType = false;
        for (int i = open + 1; i < logicalId.length(); i++) {
            char c = logicalId.charAt(i);
            if (c == ')') {
                break;
            }
            if (inRefType) {
                if (c == ';') {
                    inRefType = false;
                }
                continue;
            }
            if (c == 'L') {
                inRefType = true;
                count++;
            } else if (c == '[') {
                // 数组前缀挂在下一个类型上，不单独计数
                continue;
            } else {
                count++;
            }
        }
        return Integer.valueOf(count);
    }

    /** 从 logicalId 提取方法名（最后一个 '.' 到 '(' 之间）；无描述符时取最后一段。 */
    static String descriptorMethodName(String logicalId) {
        if (logicalId == null) {
            return null;
        }
        int open = logicalId.indexOf('(');
        String base = open > 0 ? logicalId.substring(0, open) : logicalId;
        int dot = base.lastIndexOf('.');
        return dot >= 0 ? base.substring(dot + 1) : base;
    }

    /**
     * 当 pollutionMethod 键与 Sink 类名匹配失败时，检查 arg→method 数据流上是否存在污点实参。
     */
    private boolean attemptSinkReachViaTaintedArgs(List<CodeParser.DataFlowRelation> dataFlowRelations,
            String nextMethod, HashMap<String, String> pollutionSourceMap, Set<String> pollutionMethod) {
        String sinkSuffix = "." + nextMethod + "(";
        String sinkSuffixNoP = "." + nextMethod;
        String barePrefix = nextMethod + "(";
        for (CodeParser.DataFlowRelation relation : dataFlowRelations) {
            if (relation.getArgIndex() < 0) {
                continue;
            }
            String target = relation.getTargetVariable().trim().replace("[method]", "");
            boolean matched = target.contains(sinkSuffix) || target.endsWith(sinkSuffixNoP)
                    // 同类裸调用 target 无类前缀无点号（如 "doPost()"），补齐第三种形态
                    || (target.indexOf('.') < 0 && target.startsWith(barePrefix));
            if (!matched) {
                continue;
            }
            if (isRelationSourceTainted(relation, pollutionSourceMap, pollutionMethod)) {
                return true;
            }
        }
        return false;
    }

    private boolean isRelationSourceTainted(CodeParser.DataFlowRelation relation,
            HashMap<String, String> pollutionSourceMap, Set<String> pollutionMethod) {
        String source = relation.getSourceVariable().trim().replace("[method]", "");
        String varName = source.contains(" ") ? source.substring(source.indexOf(" ") + 1) : source;
        return pollutionSourceMap.containsKey(varName) || pollutionMethod.contains(source);
    }

    private void collectTaintedArgIndicesFromSinkCall(CPGGraph cpgGraph,
            List<CodeParser.DataFlowRelation> dataFlowRelations, String nextMethod,
            HashMap<String, String> pollutionSourceMap, Set<String> pollutionMethod) {
        collectTaintedArgIndices(cpgGraph, dataFlowRelations, "." + nextMethod, pollutionSourceMap,
                pollutionMethod);
    }

    /**
     * D1 修复：收集调用 sink 方法时各实参位置是否被污染，使用 DataFlowRelation.argIndex 精确定位，
     * 不再硬编码为 0。argIndex 由 DefaultCodeParser.processMethodCall 在生成 arg→method 关系时写入。
     */
    private void collectTaintedArgIndices(CPGGraph cpgGraph,
            List<CodeParser.DataFlowRelation> dataFlowRelations,
            String sinkMethodFQN,
            HashMap<String, String> pollutionSourceMap,
            Set<String> pollutionMethod) {
        // H1 修复：sinkSimpleName 先剥括号，再用精确后缀匹配（".methodName(" 或 ".methodName()"），
        // 防止：① 空串匹配所有 target；② "exec" 误匹配 "execCommand"、"executeRaw" 等。
        String rawSinkPart = sinkMethodFQN.contains(".")
                ? sinkMethodFQN.substring(sinkMethodFQN.lastIndexOf(".") + 1)
                : sinkMethodFQN;
        // 剥去括号及其内容，得到纯方法名
        String sinkSimpleName = rawSinkPart.contains("(")
                ? rawSinkPart.substring(0, rawSinkPart.indexOf("(")).trim()
                : rawSinkPart.trim();
        // 用于精确后缀匹配的两种合法格式（带括号 / 无括号）
        String sinkSuffix     = "." + sinkSimpleName + "(";   // 匹配 ".methodName(" 前缀
        String sinkSuffixNoP  = "." + sinkSimpleName;          // 降级：无括号格式也兼容

        if (sinkSimpleName.isEmpty()) {
            log.debug("collectTaintedArgIndices: sinkSimpleName 为空，跳过索引收集（sinkMethodFQN={}）", sinkMethodFQN);
            return;
        }
        if (CallContextKey.multipleCallSites(dataFlowRelations, sinkSimpleName)) {
            cpgGraph.setIncompleteTaintBinding(true);
            log.debug("同一 callee {} 存在多个调用点，跨调用点污点不作为权威 PROVEN", sinkSimpleName);
        }

        // Set 去重（H6 修复：避免 List.contains O(n²)），最终同步回 cpgGraph.taintedArgIndices
        Set<Integer> collectedIndices = new LinkedHashSet<>(cpgGraph.getTaintedArgIndices());

        // 第一轮：精确模式 — 只处理 argIndex >= 0 的 arg→method 关系
        for (CodeParser.DataFlowRelation relation : dataFlowRelations) {
            if (relation.getArgIndex() < 0) {
                // 非参数关系（scope→call 或 call→result），不参与参数索引收集
                continue;
            }
            String target = relation.getTargetVariable().trim().replace("[method]", "");
            if (!matchesSinkCallTarget(target, sinkSimpleName, sinkSuffix, sinkSuffixNoP)) {
                continue;
            }
            if (isRelationSourceTainted(relation, pollutionSourceMap, pollutionMethod)) {
                int idx = relation.getArgIndex();
                String source = relation.getSourceVariable().trim().replace("[method]", "");
                String varName = source.contains(" ") ? source.substring(source.indexOf(" ") + 1) : source;
                if (collectedIndices.add(idx)) {
                    cpgGraph.getTaintedArgVarNames().put(idx, varName);
                    // B5：携带实参类型（未知为 "<unknown>"），供下一跳弱绑定做类型校验
                    cpgGraph.getTaintedArgVarTypes().put(idx, pollutionSourceMap.get(varName));
                    log.debug("Sink {} 第 {} 号参数被污染（来源变量={}）", sinkSimpleName, idx, varName);
                }
            }
        }

        // 第二轮：降级模式 — 若精确模式未找到任何索引（例如参数是复杂表达式、argIndex 未被记录等），
        // 扫描所有目标包含 sinkSimpleName 的关系（不限 argIndex），标记污染到的第一个参数位置，
        // 保证至少有一个索引传递给下一跳，而不是退化为"全参数污染"。
        if (collectedIndices.isEmpty()) {
            log.debug("Sink {} 精确参数索引未命中，使用降级模式", sinkSimpleName);
            for (CodeParser.DataFlowRelation relation : dataFlowRelations) {
                String target = relation.getTargetVariable().trim().replace("[method]", "");
                if (!matchesSinkCallTarget(target, sinkSimpleName, sinkSuffix, sinkSuffixNoP)) {
                    continue;
                }
                if (isRelationSourceTainted(relation, pollutionSourceMap, pollutionMethod)) {
                    int idx = relation.getArgIndex() >= 0 ? relation.getArgIndex() : 0;
                    String source = relation.getSourceVariable().trim().replace("[method]", "");
                    String varName = source.contains(" ") ? source.substring(source.indexOf(" ") + 1) : source;
                    if (collectedIndices.add(idx)) {
                        cpgGraph.getTaintedArgVarNames().put(idx, varName);
                        // B5：携带实参类型（未知为 "<unknown>"），供下一跳弱绑定做类型校验
                        cpgGraph.getTaintedArgVarTypes().put(idx, pollutionSourceMap.get(varName));
                        log.debug("Sink {} 降级模式：第 {} 号参数被污染（来源变量={}）", sinkSimpleName, idx, varName);
                    }
                }
            }
        }

        // 将 Set 结果同步回 cpgGraph（保持 List 接口不变）
        cpgGraph.getTaintedArgIndices().clear();
        cpgGraph.getTaintedArgIndices().addAll(collectedIndices);
    }

    /**
     * arg→method 关系 target 与 sink 调用的匹配。
     * 三种合法形态：".name("（类前缀带参）、".name"（无括号残留）、以及
     * "name("（同类裸调用 —— arg 关系 target 无类前缀无点号，如 "doPost()"；
     * 此前仅匹配带点后缀导致裸调用实参索引永不收集，EMPTY_INDICES 主因）。
     */
    private static boolean matchesSinkCallTarget(String target, String sinkSimpleName,
            String sinkSuffix, String sinkSuffixNoP) {
        if (target.contains(sinkSuffix) || target.endsWith(sinkSuffixNoP)) {
            return true;
        }
        return target.indexOf('.') < 0 && target.startsWith(sinkSimpleName + "(");
    }

    /**
     * 提取变量类型
     */
    private String extractVariableType(String variable) {
        if (variable.contains(" ")) {
            return variable.substring(0, variable.indexOf(" ")).trim();
        }
        return "";
    }

    /**
     * 无跨函数上下文的构建并保存
     */
    public void buildAndSaveFlowGraph(CodeParser.ParseResult parseResult, Long projectId) {
        buildAndSaveFlowGraph(parseResult, projectId, null, null, null);
    }

    /**
     * 构建Flow Graph并保存到Neo4j（兼容旧接口）
     */
    public Boolean buildAndSaveFlowGraph(CodeParser.ParseResult parseResult, Long projectId,
            String fullCode, String methodNameString, String nextEntryName) {
        return buildAndSaveFlowGraph(parseResult, projectId, fullCode, methodNameString, nextEntryName, null);
    }

    /**
     * 构建Flow Graph并保存到Neo4j，支持跨跳污点传递
     * 
     * @param incomingTaintedParamIndices 上一跳传来的已污染参数索引
     * @return 构建结果（包含 isContinue 和 taintedArgIndices）
     */
    public CPGGraph buildAndSaveFlowGraphFull(CodeParser.ParseResult parseResult, Long projectId,
            String fullCode, String methodNameString, String nextEntryName,
            Set<Integer> incomingTaintedParamIndices) {
        return buildAndSaveFlowGraphFull(parseResult, projectId, fullCode, methodNameString,
                nextEntryName, incomingTaintedParamIndices, null);
    }

    public CPGGraph buildAndSaveFlowGraphFull(CodeParser.ParseResult parseResult, Long projectId,
            String fullCode, String methodNameString, String nextEntryName,
            Set<Integer> incomingTaintedParamIndices, TaintHopOptions hopOptions) {
        CPGGraph cpgGraph = buildFlowGraphFromDataFlow(parseResult, projectId, fullCode, methodNameString,
                nextEntryName, incomingTaintedParamIndices, hopOptions);
        // TT-12 修复：扫描主链路不再把逐跳数据流图写入 Neo4j（污点结论落 MySQL/finding_evidence），
        // 日志不得再谎称 "saved to Neo4j"。
        log.debug("Flow graph built for project {} (Neo4j persistence disabled)", projectId);
        return cpgGraph;
    }

    /**
     * 构建Flow Graph并保存到Neo4j（带跨跳污点索引）
     */
    public Boolean buildAndSaveFlowGraph(CodeParser.ParseResult parseResult, Long projectId,
            String fullCode, String methodNameString, String nextEntryName,
            Set<Integer> incomingTaintedParamIndices) {
        CPGGraph cpgGraph = buildFlowGraphFromDataFlow(parseResult, projectId, fullCode, methodNameString,
                nextEntryName, incomingTaintedParamIndices);
        cpgNeo4jService.saveCPGToNeo4j(cpgGraph, projectId);
        log.info("Flow graph saved to Neo4j for project {}", projectId);
        return cpgGraph.getIsContinue();
    }

    // ─── 签名解析工具方法 ───

    private List<String> parseParameterTypesFromSignature(String signature) {
        List<String> paramTypes = new ArrayList<>();
        int start = signature.indexOf('(');
        int end = signature.indexOf(')');
        if (start != -1 && end != -1 && start < end) {
            String paramsPart = signature.substring(start + 1, end).trim();
            if (!paramsPart.isEmpty()) {
                String[] params = paramsPart.split(",");
                for (String param : params) {
                    param = param.trim();
                    int spaceIndex = param.indexOf(' ');
                    if (spaceIndex != -1) {
                        paramTypes.add(param.substring(0, spaceIndex).trim());
                    }
                }
            }
        }
        return paramTypes;
    }

    private String extractClassNameFromFilePath(String filePath) {
        String pathWithoutExt = filePath.replace(".java", "");
        if (pathWithoutExt.contains("src/main/java")) {
            pathWithoutExt = pathWithoutExt
                    .substring(pathWithoutExt.indexOf("src/main/java") + "src/main/java".length());
        }
        String className = pathWithoutExt.replace('/', '.').replace('\\', '.');
        if (className.startsWith(".")) {
            className = className.substring(1);
        }
        return className;
    }

    private String generateJNISignature(String className, String methodName, List<String> paramTypes,
            String returnType) {
        String jniClassName = className;
        String jniReturnType = convertTypeToJNI(returnType);
        StringBuilder jniParams = new StringBuilder();
        for (String paramType : paramTypes) {
            jniParams.append(convertTypeToJNI(paramType));
        }
        return jniClassName + "." + methodName + "(" + jniParams.toString() + ")";
    }

    private String convertTypeToJNI(String type) {
        switch (type) {
            case "void":
                return "V";
            case "boolean":
                return "Z";
            case "byte":
                return "B";
            case "char":
                return "C";
            case "short":
                return "S";
            case "int":
                return "I";
            case "long":
                return "J";
            case "float":
                return "F";
            case "double":
                return "D";
            default:
                if (type.contains(".")) {
                    return "L" + type.replace('.', '/') + ";";
                } else {
                    return "L" + type + ";";
                }
        }
    }

    /** V1/V2 共用：以解析得到的形参类型覆盖污点表中的类型字符串。 */
    private static void syncParamTypesToSourceMap(
            Map<String, String> pollutionSourceMap,
            List<CodeParser.ParameterInfo> paramList) {
        for (int i = 0; i < paramList.size(); i++) {
            CodeParser.ParameterInfo p = paramList.get(i);
            if (!pollutionSourceMap.containsKey(p.getName())) {
                continue;
            }
            if (p.getType() != null) {
                pollutionSourceMap.put(p.getName(), p.getType());
            }
        }
    }

    private String parseReturnTypeFromSignature(String signature) {
        int end = signature.indexOf('(');
        if (end != -1) {
            String returnPart = signature.substring(0, end).trim();
            int spaceIndex = returnPart.lastIndexOf(' ');
            if (spaceIndex != -1) {
                return returnPart.substring(0, spaceIndex).trim();
            }
        }
        return "void";
    }
}
