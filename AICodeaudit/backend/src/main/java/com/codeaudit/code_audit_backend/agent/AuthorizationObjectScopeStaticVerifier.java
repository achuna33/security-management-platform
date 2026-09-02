package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class AuthorizationObjectScopeStaticVerifier implements SecurityAgentStaticVerifier {

    static final String QUERY_KEY = "AUTHZ_OBJECT_SCOPE_NOT_ENFORCED.STATIC_V0";
    static final String QUERY_VERSION = SecurityAgentVerificationPlanner.QUERY_PACK_VERSION;
    private static final int MAX_SOURCE_ENTRIES = 8000;
    private static final long MAX_SOURCE_BYTES = 2L * 1024L * 1024L;
    private static final Set<String> SOURCE_EXTENSIONS = Collections.unmodifiableSet(
            new LinkedHashSet<String>(Arrays.asList(".java", ".kt", ".groovy")));
    private static final Pattern CALL_PATTERN = Pattern.compile(
            "\\b([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\.\\s*"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(([^)]*)\\)");
    private static final Pattern CLASS_PATTERN = Pattern.compile(
            "\\bclass\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\b");
    private static final Pattern FIELD_PATTERN = Pattern.compile(
            "\\b([A-Za-z_$][A-Za-z0-9_$.<>,?\\[\\]]*)\\s+"
                    + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*(?:=|;|,)");
    private static final String[] SINK_MARKERS = {
            "deletebyid", "updatebyid", "delete", "remove", "update",
            "save", "persist", "insert", "create", "patch"
    };
    private static final String[] RESOURCE_RESOLUTION_MARKERS = {
            "findbyid", "getbyid", "loadbyid", "findbyprojectid", "findbyuserid"
    };
    private static final String[] GUARD_MARKERS = {
            "haspermission", "checkpermission", "authorize", "authorizationservice",
            "accesscontrol", "assertowner", "checkowner", "ensureowner",
            "currenttenant", "tenantcontext", "securitycontextholder",
            "authentication.getname", "@preauthorize", "@rolesallowed",
            "requirepermission", "canaccess", "canread", "canupdate", "candelete"
    };
    private static final String[] FRAMEWORK_AUTH_ANNOTATION_MARKERS = {
            "@preauthorize", "@postauthorize", "@secured", "@rolesallowed",
            "@requirespermissions", "@requiresroles"
    };
    private static final String[] GLOBAL_AUTHZ_COMPONENT_MARKERS = {
            "handlerinterceptor", "onceperrequestfilter", "implementsfilter",
            "@aspect", "@around", "@before", "authorizationmanager",
            "securityfilterchain", "websecurityconfigureradapter"
    };
    private static final String[] RESOURCE_ID_MARKERS = {
            "projectid", "userid", "tenantid", "accountid", "resourceid",
            "findingid", "taskid", "roleid", "ownerid"
    };
    private static final int MAX_SERVICE_CHAIN_DEPTH = 5;

    private final AuthorizationCallGraphFactService callGraphFactService;

    public AuthorizationObjectScopeStaticVerifier() {
        this(null);
    }

    @Autowired
    public AuthorizationObjectScopeStaticVerifier(AuthorizationCallGraphFactService callGraphFactService) {
        this.callGraphFactService = callGraphFactService;
    }

    @Override
    public boolean supports(SecurityAgentCandidate candidate) {
        return candidate != null
                && SecurityAgentModules.AUTHZ.equalsIgnoreCase(candidate.getModule())
                && "AUTHZ_OBJECT_SCOPE_NOT_ENFORCED".equals(candidate.getRuleKey());
    }

    @Override
    public SecurityAgentVerifyResult verify(SecurityAgentAnalysisContext context,
                                            SecurityAgentCandidate candidate) throws Exception {
        EvidenceFacts evidenceFacts = EvidenceFacts.from(candidate);
        if (!StringUtils.hasText(evidenceFacts.methodName)
                || !StringUtils.hasText(evidenceFacts.resourceParameter)
                || context == null
                || context.getArtifactPath() == null) {
            return inconclusive(candidate, "MISSING_AUTHZ_ENTRY_FACTS",
                    "缺少入口方法、资源参数或制品路径，无法建立语义验证任务",
                    Collections.singletonList("method/resourceParameter/artifactPath"));
        }

        List<SecurityAgentSourceReader.SourceFile> sources =
                SecurityAgentSourceReader.read(context.getArtifactPath(),
                        SOURCE_EXTENSIONS, MAX_SOURCE_ENTRIES, MAX_SOURCE_BYTES);
        SecurityAgentSourceReader.SourceFile controllerSource =
                findByPath(sources, candidate.getFilePath());
        if (controllerSource == null) {
            return inconclusive(candidate, "CONTROLLER_SOURCE_NOT_FOUND",
                    "未找到候选入口源码，无法确认 Controller 到危险操作的调用路径",
                    Collections.singletonList(candidate.getFilePath()));
        }
        MethodSlice controller = findMethod(controllerSource,
                evidenceFacts.methodName, evidenceFacts.sinkLine);
        if (controller == null) {
            return inconclusive(candidate, "CONTROLLER_METHOD_NOT_FOUND",
                    "未找到候选入口方法，无法建立调用路径",
                    Collections.singletonList(evidenceFacts.methodName));
        }

        Set<String> controllerAliases = new LinkedHashSet<String>();
        controllerAliases.add(evidenceFacts.resourceParameter);
        List<Map<String, Object>> path = new ArrayList<Map<String, Object>>();
        path.add(pathStep("ENTRY", controllerSource.getPath(), controller.className,
                controller.methodName, controller.methodLine, null));
        AuthorizationCallGraphFactService.CallGraphFacts callGraphFacts =
                resolveCallGraphFacts(context, controller.className, evidenceFacts);
        if (callGraphFacts != null && callGraphFacts.isResolved()) {
            path.addAll(callGraphFacts.pathSteps());
        }

        SinkCall controllerSink = findSink(controller, controllerAliases);
        GuardCall controllerGuard = findGuard(controller, controllerAliases);
        if (controllerSink == null) {
            return inconclusive(candidate, "CONTROLLER_SINK_NOT_FOUND",
                    "入口方法中未找到与资源参数关联的危险操作",
                    Collections.singletonList("resource-id-to-sink"));
        }

        path.add(pathStep("CONTROLLER_CALL", controllerSource.getPath(),
                controller.className, controller.methodName, controllerSink.line,
                controllerSink.methodName));
        GuardCall frameworkControllerGuard =
                findFrameworkObjectGuard(controllerSource, controller, controllerAliases);
        if (controllerGuard == null
                && frameworkControllerGuard != null
                && frameworkControllerGuard.line < controllerSink.line) {
            path.add(pathStep("GUARD", controllerSource.getPath(),
                    controller.className, controller.methodName, frameworkControllerGuard.line,
                    frameworkControllerGuard.marker));
            return result(candidate, SecurityAgentVerificationStatus.DISPROVED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "CONTROLLER_GUARD_BEFORE_SINK",
                    "入口方法中观察到框架级对象权限注解位于危险操作之前，原越权候选被静态路径证据排除",
                    facts(evidenceFacts, controllerSink, frameworkControllerGuard, true, true,
                            callGraphFacts),
                    path, limitations("当前仅证明源码中可见的直线路径", callGraphFacts));
        }
        if (controllerGuard != null && controllerGuard.line < controllerSink.line) {
            if (isFailClosedConditionalGuard(controller, controllerGuard.line, controllerSink.line)) {
                path.add(pathStep("GUARD", controllerSource.getPath(),
                        controller.className, controller.methodName, controllerGuard.line,
                        controllerGuard.marker));
                return result(candidate, SecurityAgentVerificationStatus.DISPROVED.value(),
                        SecurityAgentEvidenceLevel.E3.value(), "CONTROLLER_GUARD_FAIL_CLOSED",
                        "入口方法中的条件授权 Guard 通过抛错或提前返回阻断了后续危险操作",
                        facts(evidenceFacts, controllerSink, controllerGuard, true, true, callGraphFacts),
                        path, limitations("条件内授权语句属于 fail-closed 阻断路径，当前 V0 可视为支配后续危险操作",
                                callGraphFacts));
            }
            if (isGuardConditional(controller, controllerGuard.line, controllerSink.line)) {
                return inconclusive(candidate, "GUARD_NOT_DOMINATING_ALL_PATHS",
                        "入口方法中的授权 Guard 位于条件块内，当前 V0 不能证明其支配后续危险操作",
                        Collections.singletonList("conditional-guard-does-not-dominate-sink"));
            }
            path.add(pathStep("GUARD", controllerSource.getPath(),
                    controller.className, controller.methodName, controllerGuard.line,
                    controllerGuard.marker));
            return result(candidate, SecurityAgentVerificationStatus.DISPROVED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "CONTROLLER_GUARD_BEFORE_SINK",
                    "入口方法中观察到资源相关授权 Guard 位于危险操作之前，原越权候选被静态路径证据排除",
                    facts(evidenceFacts, controllerSink, controllerGuard, true, true, callGraphFacts),
                    path, limitations("当前仅证明源码中可见的直线路径", callGraphFacts));
        }

        String receiverType = resolveFieldType(controllerSource, controllerSink.receiver);
        String serviceMethodName = controllerSink.methodName;
        if (callGraphFacts != null && callGraphFacts.isResolved()
                && StringUtils.hasText(callGraphFacts.firstCalleeClassName())) {
            receiverType = callGraphFacts.firstCalleeClassName();
            if (StringUtils.hasText(callGraphFacts.firstCalleeMethodName())) {
                serviceMethodName = callGraphFacts.firstCalleeMethodName();
            }
        }
        if (!StringUtils.hasText(receiverType)) {
            if (looksLikeRepository(controllerSink.receiver)) {
                GlobalGuardSignal globalGuard = findGlobalObjectGuard(sources, controllerAliases);
                if (globalGuard != null) {
                    return inconclusiveGlobalGuard(candidate, evidenceFacts, path, globalGuard);
                }
                return terminalResult(candidate, evidenceFacts, controllerSink, path,
                        controller, "DIRECT_REPOSITORY_SINK_WITHOUT_GUARD", callGraphFacts);
            }
            return inconclusive(candidate, "CALL_TARGET_TYPE_UNRESOLVED",
                    "无法解析 Controller 调用目标类型，不能沿 Service 路径验证",
                    Collections.singletonList(controllerSink.receiver));
        }

        if (looksLikeRepository(receiverType)) {
            GlobalGuardSignal globalGuard = findGlobalObjectGuard(sources, controllerAliases);
            if (globalGuard != null) {
                return inconclusiveGlobalGuard(candidate, evidenceFacts, path, globalGuard);
            }
            return terminalResult(candidate, evidenceFacts, controllerSink, path,
                    controller, "DIRECT_REPOSITORY_SINK_WITHOUT_GUARD", callGraphFacts);
        }

        SecurityAgentSourceReader.SourceFile serviceSource =
                findClassSource(sources, simpleType(receiverType));
        if (serviceSource == null) {
            ImplementationResolution implementation =
                    resolveImplementationSource(sources, receiverType, serviceMethodName);
            if (implementation.isAmbiguous()) {
                return inconclusive(candidate, "SERVICE_IMPLEMENTATION_AMBIGUOUS",
                        "已识别接口或代理类型，但存在多个可选实现，当前 V0 不能证明实际运行时分派目标",
                        implementation.missingFacts(receiverType, serviceMethodName));
            }
            serviceSource = implementation.source;
        }
        if (serviceSource == null) {
            return inconclusive(candidate, "SERVICE_SOURCE_NOT_FOUND",
                    "已识别 Service 调用，但制品中未找到可分析的 Service 实现",
                    Collections.singletonList(simpleType(receiverType)));
        }
        MethodSlice service = findMethod(serviceSource, serviceMethodName, -1);
        if (service == null) {
            ImplementationResolution implementation =
                    resolveImplementationSource(sources, receiverType, serviceMethodName);
            if (implementation.isAmbiguous()) {
                return inconclusive(candidate, "SERVICE_IMPLEMENTATION_AMBIGUOUS",
                        "已识别接口或代理类型，但存在多个可选实现，当前 V0 不能证明实际运行时分派目标",
                        implementation.missingFacts(receiverType, serviceMethodName));
            }
            if (implementation.source != null && implementation.source != serviceSource) {
                serviceSource = implementation.source;
                service = findMethod(serviceSource, serviceMethodName, -1);
            }
        }
        if (service == null) {
            return inconclusive(candidate, "SERVICE_METHOD_NOT_FOUND",
                    "已识别 Service 类型，但未找到对应方法实现",
                    Collections.singletonList(serviceMethodName));
        }

        String serviceResourceParameter = mapResourceParameter(
                splitCallArguments(controllerSink.arguments), evidenceFacts.resourceParameter, service.parameterNames);
        Set<String> serviceAliases = new LinkedHashSet<String>();
        if (StringUtils.hasText(serviceResourceParameter)) {
            serviceAliases.add(serviceResourceParameter);
        }
        if (hasAuthRelevantComplexControlFlow(controller, controllerAliases, controllerSink.line)) {
            return inconclusive(candidate, "CONTROL_FLOW_REQUIRES_HIGHER_PRECISION",
                    "调用路径存在与资源或授权相关的复杂控制流，当前 V0 不能证明 Guard 覆盖所有可达路径",
                    Collections.singletonList("guard-dominates-all-reachable-sink-paths"));
        }
        return verifyServiceChain(candidate, evidenceFacts, sources, serviceSource, service,
                serviceAliases, serviceResourceParameter, path, 1, callGraphFacts, receiverType);
    }

    private SecurityAgentVerifyResult verifyServiceChain(SecurityAgentCandidate candidate,
                                                         EvidenceFacts evidenceFacts,
                                                         List<SecurityAgentSourceReader.SourceFile> sources,
                                                         SecurityAgentSourceReader.SourceFile serviceSource,
                                                         MethodSlice service,
                                                         Set<String> aliases,
                                                         String resourceParameter,
                                                         List<Map<String, Object>> path,
                                                         int depth,
                                                         AuthorizationCallGraphFactService.CallGraphFacts callGraphFacts,
                                                         String receiverType) {
        if (depth > MAX_SERVICE_CHAIN_DEPTH) {
            return inconclusive(candidate, "SERVICE_CHAIN_DEPTH_EXCEEDED",
                    "Service 调用链超过静态验证深度上限，当前 V0 停止继续推断",
                    Collections.singletonList("service-chain-depth<=" + MAX_SERVICE_CHAIN_DEPTH));
        }
        Set<String> currentAliases = new LinkedHashSet<String>();
        if (aliases != null) {
            currentAliases.addAll(aliases);
        }
        addResolvedResourceAliases(service, currentAliases);
        path.add(pathStep(depth == 1 ? "SERVICE" : "SERVICE_CHAIN",
                serviceSource.getPath(), service.className, service.methodName,
                service.methodLine, receiverType));

        List<SinkCall> sinks = findSinks(service, currentAliases);
        GuardCall guard = findGuard(service, currentAliases);
        GuardCall frameworkGuard = findFrameworkObjectGuard(serviceSource, service, currentAliases);
        SecurityAgentVerifyResult firstInconclusive = null;
        for (SinkCall sink : sinks) {
            GuardCall effectiveGuard = guard;
            if (frameworkGuard != null
                    && (effectiveGuard == null || frameworkGuard.line < effectiveGuard.line)) {
                effectiveGuard = frameworkGuard;
            }
            if (effectiveGuard != null && effectiveGuard.line < sink.line) {
                SecurityAgentVerifyResult guardResult = guardResult(candidate, evidenceFacts,
                        serviceSource, service, sink, effectiveGuard, path, callGraphFacts);
                if (guardResult != null) {
                    return guardResult;
                }
                return inconclusive(candidate, "GUARD_NOT_DOMINATING_ALL_PATHS",
                        "Service 方法中的授权 Guard 位于条件块内，当前 V0 不能证明其支配最终危险操作",
                        Collections.singletonList("conditional-guard-does-not-dominate-sink"));
            }

            String sinkReceiverType = resolveFieldType(serviceSource, sink.receiver);
            if (isSelfReceiver(sink.receiver) && !StringUtils.hasText(sinkReceiverType)) {
                sinkReceiverType = service.className;
            }
            if (isTerminalDataSink(sink, sinkReceiverType)) {
                path.add(pathStep("SINK", serviceSource.getPath(), service.className,
                        service.methodName, sink.line, sink.operation));
                if (hasAuthRelevantComplexControlFlow(service, currentAliases, sink.line)) {
                    return inconclusive(candidate, "CONTROL_FLOW_REQUIRES_HIGHER_PRECISION",
                            "危险操作前存在与资源或授权相关的复杂控制流，当前 V0 不能证明 Guard 覆盖所有可达路径",
                            Collections.singletonList("guard-dominates-all-reachable-sink-paths"));
                }
                GlobalGuardSignal globalGuard = findGlobalObjectGuard(sources, currentAliases);
                if (globalGuard != null) {
                    return inconclusiveGlobalGuard(candidate, evidenceFacts, path, globalGuard);
                }
                return terminalResult(candidate, evidenceFacts, sink, path,
                        service, depth == 1
                                ? "SERVICE_SINK_WITHOUT_RESOURCE_GUARD"
                                : "SERVICE_CHAIN_SINK_WITHOUT_RESOURCE_GUARD",
                        callGraphFacts);
            }

            SecurityAgentVerifyResult chainResult = followServiceCall(candidate, evidenceFacts,
                    sources, serviceSource, service, currentAliases, resourceParameter, sink,
                    path, depth, callGraphFacts, sinkReceiverType);
            if (chainResult == null) {
                continue;
            }
            if (!SecurityAgentVerificationStatus.INCONCLUSIVE.value().equals(chainResult.getStatus())) {
                return chainResult;
            }
            if (firstInconclusive == null) {
                firstInconclusive = chainResult;
            }
        }
        if (firstInconclusive != null) {
            return firstInconclusive;
        }
        return inconclusive(candidate, "SERVICE_SINK_NOT_FOUND",
                "调用已解析到 Service，但未找到资源参数进入最终危险操作的证据",
                Collections.singletonList("service-resource-to-sink"));
    }

    private SecurityAgentVerifyResult followServiceCall(SecurityAgentCandidate candidate,
                                                        EvidenceFacts evidenceFacts,
                                                        List<SecurityAgentSourceReader.SourceFile> sources,
                                                        SecurityAgentSourceReader.SourceFile callerSource,
                                                        MethodSlice caller,
                                                        Set<String> callerAliases,
                                                        String callerResourceParameter,
                                                        SinkCall call,
                                                        List<Map<String, Object>> path,
                                                        int depth,
                                                        AuthorizationCallGraphFactService.CallGraphFacts callGraphFacts,
                                                        String receiverType) {
        String targetType = receiverType;
        SecurityAgentSourceReader.SourceFile targetSource = null;
        if (isSelfReceiver(call.receiver)) {
            targetType = caller.className;
            targetSource = callerSource;
        }
        if (!StringUtils.hasText(targetType)) {
            targetType = call.receiver;
        }
        if (targetSource == null) {
            targetSource = findClassSource(sources, simpleType(targetType));
            if (targetSource == null) {
                ImplementationResolution implementation =
                        resolveImplementationSource(sources, targetType, call.methodName);
                if (implementation.isAmbiguous()) {
                    return inconclusive(candidate, "SERVICE_CHAIN_IMPLEMENTATION_AMBIGUOUS",
                            "资源参数进入接口或代理调用，但存在多个可选实现，当前 V0 不能证明运行时目标",
                            implementation.missingFacts(targetType, call.methodName));
                }
                targetSource = implementation.source;
            }
        }
        if (targetSource == null) {
            return inconclusive(candidate, "SERVICE_CHAIN_TARGET_UNRESOLVED",
                    "资源参数进入下一跳业务调用，但无法解析该调用的实现源码",
                    Collections.singletonList(call.receiver + "." + call.methodName));
        }
        MethodSlice target = findMethod(targetSource, call.methodName, -1);
        if (target == null) {
            ImplementationResolution implementation =
                    resolveImplementationSource(sources, targetType, call.methodName);
            if (implementation.isAmbiguous()) {
                return inconclusive(candidate, "SERVICE_CHAIN_IMPLEMENTATION_AMBIGUOUS",
                        "资源参数进入接口或代理调用，但存在多个可选实现，当前 V0 不能证明运行时目标",
                        implementation.missingFacts(targetType, call.methodName));
            }
            if (implementation.source != null && implementation.source != targetSource) {
                targetSource = implementation.source;
                target = findMethod(targetSource, call.methodName, -1);
            }
        }
        if (target == null) {
            return inconclusive(candidate, "SERVICE_CHAIN_METHOD_NOT_FOUND",
                    "已解析下一跳业务类型，但未找到对应方法实现",
                    Collections.singletonList(call.methodName));
        }
        String targetResourceParameter = mapResourceParameterFromAliases(
                splitCallArguments(call.arguments), callerAliases, target.parameterNames);
        if (!StringUtils.hasText(targetResourceParameter)) {
            targetResourceParameter = callerResourceParameter;
        }
        Set<String> targetAliases = new LinkedHashSet<String>();
        if (StringUtils.hasText(targetResourceParameter)) {
            targetAliases.add(targetResourceParameter);
        }
        path.add(pathStep("SERVICE_CALL", callerSource.getPath(), caller.className,
                caller.methodName, call.line, call.receiver + "." + call.methodName));
        return verifyServiceChain(candidate, evidenceFacts, sources, targetSource, target,
                targetAliases, targetResourceParameter, path, depth + 1, callGraphFacts, targetType);
    }

    private SecurityAgentVerifyResult guardResult(SecurityAgentCandidate candidate,
                                                  EvidenceFacts evidenceFacts,
                                                  SecurityAgentSourceReader.SourceFile source,
                                                  MethodSlice method,
                                                  SinkCall sink,
                                                  GuardCall guard,
                                                  List<Map<String, Object>> path,
                                                  AuthorizationCallGraphFactService.CallGraphFacts callGraphFacts) {
        if (isFailClosedConditionalGuard(method, guard.line, sink.line)) {
            path.add(pathStep("GUARD", source.getPath(), method.className,
                    method.methodName, guard.line, guard.marker));
            path.add(pathStep("SINK", source.getPath(), method.className,
                    method.methodName, sink.line, sink.operation));
            return result(candidate, SecurityAgentVerificationStatus.DISPROVED.value(),
                    SecurityAgentEvidenceLevel.E3.value(), "SERVICE_GUARD_FAIL_CLOSED",
                    "Service 方法中的条件授权 Guard 通过抛错或提前返回阻断了后续危险操作",
                    facts(evidenceFacts, sink, guard, true, true, callGraphFacts),
                    path, limitations("条件内授权语句属于 fail-closed 阻断路径，当前 V0 可视为支配后续危险操作",
                            callGraphFacts));
        }
        if (isGuardConditional(method, guard.line, sink.line)) {
            path.add(pathStep("GUARD", source.getPath(), method.className,
                    method.methodName, guard.line, guard.marker));
            return null;
        }
        path.add(pathStep("GUARD", source.getPath(), method.className,
                method.methodName, guard.line, guard.marker));
        path.add(pathStep("SINK", source.getPath(), method.className,
                method.methodName, sink.line, sink.operation));
        return result(candidate, SecurityAgentVerificationStatus.DISPROVED.value(),
                SecurityAgentEvidenceLevel.E3.value(), "SERVICE_GUARD_BEFORE_SINK",
                "Service 方法中观察到资源相关授权 Guard 位于最终危险操作之前，原越权候选被静态路径证据排除",
                facts(evidenceFacts, sink, guard, true, true, callGraphFacts),
                path, limitations("Guard 支配关系按当前方法内直线顺序近似，复杂分支仍需更高精度分析",
                        callGraphFacts));
    }

    private AuthorizationCallGraphFactService.CallGraphFacts resolveCallGraphFacts(
            SecurityAgentAnalysisContext context,
            String entryClassName,
            EvidenceFacts evidenceFacts) {
        if (callGraphFactService == null || evidenceFacts == null) {
            return null;
        }
        try {
            return callGraphFactService.resolve(context, entryClassName,
                    evidenceFacts.methodName, evidenceFacts.detectedSink);
        } catch (Exception ignored) {
            return null;
        }
    }

    private SecurityAgentVerifyResult terminalResult(SecurityAgentCandidate candidate,
                                                     EvidenceFacts evidenceFacts,
                                                     SinkCall sink,
                                                     List<Map<String, Object>> path,
                                                     MethodSlice method,
                                                     String reasonCode,
                                                     AuthorizationCallGraphFactService.CallGraphFacts callGraphFacts) {
        if (hasAuthRelevantComplexControlFlow(method, aliasesFromEvidence(evidenceFacts), sink.line)) {
            return inconclusive(candidate, "CONTROL_FLOW_REQUIRES_HIGHER_PRECISION",
                    "危险操作前存在与资源或授权相关的复杂控制流，当前 V0 不能证明无授权路径覆盖所有分支",
                    Collections.singletonList("guard-dominates-all-reachable-sink-paths"));
        }
        addPathStepIfDifferent(path, pathStep("SINK", method.path, method.className,
                method.methodName, sink.line, sink.operation));
        return result(candidate, SecurityAgentVerificationStatus.VERIFIED.value(),
                SecurityAgentEvidenceLevel.E3.value(), reasonCode,
                "已解析入口到最终危险操作的静态路径，未观察到资源级授权 Guard",
                facts(evidenceFacts, sink, null, false, true, callGraphFacts), path,
                limitations("当前 V0 基于制品源码和直线路径，未建模全局 Filter/Interceptor、代理和接口分派",
                        callGraphFacts));
    }

    private SecurityAgentVerifyResult inconclusive(SecurityAgentCandidate candidate,
                                                   String reasonCode,
                                                   String reason,
                                                   List<String> missingFacts) {
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("missingFacts", missingFacts);
        return result(candidate, SecurityAgentVerificationStatus.INCONCLUSIVE.value(),
                SecurityAgentEvidenceLevel.E2.value(), reasonCode, reason, facts,
                Collections.<Map<String, Object>>emptyList(),
                Collections.singletonList("当前 V0 无法完成完整跨过程或控制流证明"));
    }

    private SecurityAgentVerifyResult result(SecurityAgentCandidate candidate,
                                             String status,
                                             String evidenceLevel,
                                             String reasonCode,
                                             String reason,
                                             Map<String, Object> facts,
                                             List<Map<String, Object>> path,
                                             List<String> limitations) {
        return SecurityAgentVerifyResult.builder()
                .fingerprint(candidate.getFingerprint())
                .queryKey(QUERY_KEY)
                .queryVersion(QUERY_VERSION)
                .status(status)
                .evidenceLevel(evidenceLevel)
                .reasonCode(reasonCode)
                .reason(reason)
                .facts(facts)
                .path(path)
                .limitations(limitations)
                .build();
    }

    private Map<String, Object> facts(EvidenceFacts evidenceFacts,
                                      SinkCall sink,
                                      GuardCall guard,
                                      boolean guardBeforeSink,
                                      boolean callChainResolved,
                                      AuthorizationCallGraphFactService.CallGraphFacts callGraphFacts) {
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("verificationEntryMethod", evidenceFacts.methodName);
        facts.put("resourceParameter", evidenceFacts.resourceParameter);
        facts.put("sinkLine", sink != null ? sink.line : evidenceFacts.sinkLine);
        facts.put("detectedSink", sink != null ? sink.operation : null);
        facts.put("guardLine", guard != null ? guard.line : null);
        facts.put("guardDominatesSink", guardBeforeSink);
        facts.put("callChainResolved", callChainResolved);
        facts.put("finalResourceIdentityResolved", true);
        if (callGraphFacts != null && callGraphFacts.isResolved()) {
            facts.put("callGraphFactSource", "NEO4J_CALLS");
            facts.put("callGraphDepth", callGraphFacts.depth());
            facts.put("callGraphFirstCallee", callGraphFacts.firstCalleeClassName()
                    + "." + callGraphFacts.firstCalleeMethodName());
            facts.put("callGraphSink", callGraphFacts.sinkClassName()
                    + "." + callGraphFacts.sinkMethodName());
        }
        return facts;
    }

    private List<String> limitations(String sourceLimitation,
                                     AuthorizationCallGraphFactService.CallGraphFacts callGraphFacts) {
        List<String> limitations = new ArrayList<String>();
        limitations.add(sourceLimitation);
        if (callGraphFacts != null && callGraphFacts.isResolved()) {
            limitations.add("已复用 Neo4j CALLS 路径事实，但 Guard 支配仍按源码方法内顺序近似");
        }
        return limitations;
    }

    private Map<String, Object> pathStep(String kind,
                                         String filePath,
                                         String className,
                                         String methodName,
                                         int line,
                                         String operation) {
        Map<String, Object> step = new LinkedHashMap<String, Object>();
        step.put("kind", kind);
        step.put("filePath", filePath);
        step.put("className", className);
        step.put("method", methodName);
        step.put("line", line);
        if (StringUtils.hasText(operation)) {
            step.put("operation", operation);
        }
        return step;
    }

    private SecurityAgentSourceReader.SourceFile findByPath(
            List<SecurityAgentSourceReader.SourceFile> sources, String path) {
        String normalized = SecurityAgentSourceReader.normalizePath(path);
        for (SecurityAgentSourceReader.SourceFile source : sources) {
            if (source.getPath().equals(normalized)
                    || source.getPath().endsWith("/" + normalized)
                    || normalized.endsWith("/" + source.getPath())) {
                return source;
            }
        }
        return null;
    }

    private SecurityAgentSourceReader.SourceFile findClassSource(
            List<SecurityAgentSourceReader.SourceFile> sources, String simpleClassName) {
        Pattern pattern = Pattern.compile("\\bclass\\s+"
                + Pattern.quote(simpleClassName) + "\\b");
        for (SecurityAgentSourceReader.SourceFile source : sources) {
            if (pattern.matcher(source.getContent()).find()) {
                return source;
            }
        }
        return null;
    }

    private MethodSlice findMethod(SecurityAgentSourceReader.SourceFile source,
                                   String methodName,
                                   int preferredLine) {
        List<String> lines = source.getLines();
        for (int i = 0; i < lines.size(); i++) {
            String trimmed = lines.get(i).trim();
            if (!looksLikeMethodDeclaration(trimmed, methodName)) {
                continue;
            }
            int bodyEnd = findBodyEnd(lines, i);
            if (bodyEnd < 0 || (preferredLine > 0
                    && (preferredLine < i + 1 || preferredLine > bodyEnd + 1))) {
                continue;
            }
            String sourceSlice = join(lines, i, bodyEnd);
            return new MethodSlice(source.getPath(), resolveClassName(source),
                    methodName, i + 1, i, bodyEnd, sourceSlice, lines,
                    parameterNames(sourceSlice, methodName));
        }
        return null;
    }

    private boolean looksLikeMethodDeclaration(String line, String methodName) {
        if (!StringUtils.hasText(line) || !StringUtils.hasText(methodName)
                || !line.contains(methodName + "(")
                || line.startsWith("@")
                || line.startsWith("if ") || line.startsWith("if(")
                || line.startsWith("for ") || line.startsWith("for(")
                || line.startsWith("while ") || line.startsWith("while(")) {
            return false;
        }
        return line.contains("public ") || line.contains("private ")
                || line.contains("protected ") || line.contains("static ")
                || line.contains("final ") || line.contains("void " );
    }

    private int findBodyEnd(List<String> lines, int start) {
        int max = Math.min(lines.size() - 1, start + 160);
        int depth = 0;
        boolean started = false;
        for (int i = start; i <= max; i++) {
            String line = stripStringsAndComments(lines.get(i));
            for (int c = 0; c < line.length(); c++) {
                char ch = line.charAt(c);
                if (ch == '{') {
                    depth++;
                    started = true;
                } else if (ch == '}') {
                    depth--;
                    if (started && depth <= 0) {
                        return i;
                    }
                }
            }
        }
        return -1;
    }

    private SinkCall findSink(MethodSlice method, Set<String> aliases) {
        List<SinkCall> sinks = findSinks(method, aliases);
        return sinks.isEmpty() ? null : sinks.get(0);
    }

    private List<SinkCall> findSinks(MethodSlice method, Set<String> aliases) {
        List<SinkCall> sinks = new ArrayList<SinkCall>();
        for (int i = method.startIndex; i <= method.endIndex; i++) {
            String compact = compactCode(method.lines.get(i));
            if (!containsAlias(compact, aliases)) {
                continue;
            }
            Matcher matcher = CALL_PATTERN.matcher(method.lines.get(i));
            while (matcher.find()) {
                String operation = matcher.group(2).toLowerCase(Locale.ROOT);
                if (isSinkOperation(operation)) {
                    sinks.add(new SinkCall(i + 1, matcher.group(1), matcher.group(2),
                            matcher.group(3)));
                }
            }
        }
        return sinks;
    }

    private GuardCall findGuard(MethodSlice method, Set<String> aliases) {
        for (int i = method.startIndex; i <= method.endIndex; i++) {
            String compact = compactCode(method.lines.get(i));
            if (!containsAny(compact, GUARD_MARKERS)
                    || !containsAlias(compact, aliases)) {
                continue;
            }
            return new GuardCall(i + 1, firstMarker(compact, GUARD_MARKERS));
        }
        return null;
    }

    private GuardCall findFrameworkObjectGuard(SecurityAgentSourceReader.SourceFile source,
                                               MethodSlice method,
                                               Set<String> aliases) {
        if (source == null || method == null || method.lines == null) {
            return null;
        }
        List<String> lines = source.getLines();
        int classIndex = findClassDeclarationIndex(lines);
        GuardCall methodGuard = findFrameworkObjectGuardInRange(lines,
                Math.max(classIndex >= 0 ? classIndex + 1 : 0, method.startIndex - 12),
                method.startIndex - 1,
                method,
                aliases);
        if (methodGuard != null) {
            return methodGuard;
        }
        if (classIndex >= 0) {
            return findFrameworkObjectGuardInRange(lines,
                    Math.max(0, classIndex - 12), classIndex - 1, method, aliases);
        }
        return null;
    }

    private GuardCall findFrameworkObjectGuardInRange(List<String> lines,
                                                      int start,
                                                      int end,
                                                      MethodSlice method,
                                                      Set<String> aliases) {
        if (lines == null || lines.isEmpty() || start > end) {
            return null;
        }
        int normalizedStart = Math.max(0, start);
        int normalizedEnd = Math.min(lines.size() - 1, end);
        for (int i = normalizedStart; i <= normalizedEnd; i++) {
            String trimmed = lines.get(i) != null ? lines.get(i).trim() : "";
            String lower = trimmed.toLowerCase(Locale.ROOT);
            if (!trimmed.startsWith("@")
                    || !containsAny(lower, FRAMEWORK_AUTH_ANNOTATION_MARKERS)) {
                continue;
            }
            StringBuilder annotationBlock = new StringBuilder(trimmed);
            for (int j = i + 1; j <= normalizedEnd; j++) {
                String next = lines.get(j) != null ? lines.get(j).trim() : "";
                if (!StringUtils.hasText(next)) {
                    break;
                }
                if (next.startsWith("@") || looksLikeMethodDeclaration(next, method.methodName)) {
                    break;
                }
                annotationBlock.append('\n').append(next);
            }
            String compact = annotationBlock.toString().toLowerCase(Locale.ROOT)
                    .replaceAll("\\s+", "");
            if (!containsAlias(compact, aliases)
                    && !compact.contains("#")
                    && !compact.contains("returnobject")
                    && !compact.contains("filterobject")) {
                continue;
            }
            return new GuardCall(i + 1, firstMarker(compact, FRAMEWORK_AUTH_ANNOTATION_MARKERS));
        }
        return null;
    }

    private GlobalGuardSignal findGlobalObjectGuard(List<SecurityAgentSourceReader.SourceFile> sources,
                                                    Set<String> aliases) {
        if (sources == null || sources.isEmpty()) {
            return null;
        }
        for (SecurityAgentSourceReader.SourceFile source : sources) {
            String content = source.getContent();
            String lower = content != null ? content.toLowerCase(Locale.ROOT) : "";
            if (!looksLikeGlobalAuthComponent(lower)) {
                continue;
            }
            if (!containsAny(lower, GUARD_MARKERS)
                    && !containsAny(lower, FRAMEWORK_AUTH_ANNOTATION_MARKERS)) {
                continue;
            }
            if (!containsAlias(lower, aliases) && !containsAny(lower, RESOURCE_ID_MARKERS)
                    && !looksLikeExplicitGlobalResourceGuard(lower)) {
                continue;
            }
            int line = findFirstGuardLine(source.getLines(), aliases);
            return new GlobalGuardSignal(source.getPath(),
                    resolveClassName(source),
                    line,
                    firstGlobalGuardMarker(lower));
        }
        return null;
    }

    private boolean looksLikeGlobalAuthComponent(String lower) {
        if (!StringUtils.hasText(lower)) {
            return false;
        }
        return lower.contains("implements handlerinterceptor")
                || lower.contains("extends handlerinterceptoradapter")
                || lower.contains("onceperrequestfilter")
                || lower.contains("implements filter")
                || lower.contains("@aspect")
                || lower.contains("@around")
                || lower.contains("@before")
                || lower.contains("authorizationmanager")
                || lower.contains("securityfilterchain")
                || lower.contains("websecurityconfigureradapter");
    }

    private boolean looksLikeExplicitGlobalResourceGuard(String lower) {
        return lower.contains("getparameter(\"projectid\"")
                || lower.contains("getparameter('projectid'")
                || lower.contains("getparameter(\"userid\"")
                || lower.contains("getparameter('userid'")
                || lower.contains("getparameter(\"tenantid\"")
                || lower.contains("getparameter('tenantid'")
                || lower.contains("getattribute(\"projectid\"")
                || lower.contains("getattribute('projectid'")
                || lower.contains("requesturi")
                || lower.contains("pathvariable");
    }

    private int findFirstGuardLine(List<String> lines, Set<String> aliases) {
        if (lines == null) {
            return 0;
        }
        for (int i = 0; i < lines.size(); i++) {
            String compact = compactCode(lines.get(i));
            if ((containsAny(compact, GUARD_MARKERS)
                    || containsAny(compact, FRAMEWORK_AUTH_ANNOTATION_MARKERS)
                    || containsAny(compact, RESOURCE_ID_MARKERS))
                    && (containsAlias(compact, aliases) || containsAny(compact, RESOURCE_ID_MARKERS))) {
                return i + 1;
            }
        }
        return 0;
    }

    private String firstGlobalGuardMarker(String lower) {
        String marker = firstMarker(lower, GUARD_MARKERS);
        if (marker != null) {
            return marker;
        }
        marker = firstMarker(lower, FRAMEWORK_AUTH_ANNOTATION_MARKERS);
        if (marker != null) {
            return marker;
        }
        return firstMarker(lower, RESOURCE_ID_MARKERS);
    }

    private SecurityAgentVerifyResult inconclusiveGlobalGuard(SecurityAgentCandidate candidate,
                                                             EvidenceFacts evidenceFacts,
                                                             List<Map<String, Object>> path,
                                                             GlobalGuardSignal signal) {
        List<Map<String, Object>> enrichedPath = new ArrayList<Map<String, Object>>(path);
        enrichedPath.add(pathStep("GLOBAL_GUARD", signal.filePath, signal.className,
                null, signal.line, signal.marker));
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("missingFacts", Collections.singletonList("global-object-authorization-dominates-sink"));
        facts.put("globalGuardFile", signal.filePath);
        facts.put("globalGuardClass", signal.className);
        facts.put("globalGuardLine", signal.line);
        facts.put("globalGuardMarker", signal.marker);
        facts.put("verificationEntryMethod", evidenceFacts.methodName);
        facts.put("resourceParameter", evidenceFacts.resourceParameter);
        return result(candidate, SecurityAgentVerificationStatus.INCONCLUSIVE.value(),
                SecurityAgentEvidenceLevel.E2.value(), "GLOBAL_OBJECT_GUARD_POSSIBLE",
                "源码中发现疑似全局对象权限入口，但当前 V0 不能证明其对候选 sink 的注册与支配关系",
                facts, enrichedPath,
                Collections.singletonList("当前 V0 未建模 Filter/Interceptor/AOP 注册顺序与执行上下文"));
    }

    private void addResolvedResourceAliases(MethodSlice method, Set<String> aliases) {
        for (int i = method.startIndex; i <= method.endIndex; i++) {
            String compact = compactCode(method.lines.get(i));
            if (!containsAlias(compact, aliases)
                    || !containsAny(compact, RESOURCE_RESOLUTION_MARKERS)) {
                continue;
            }
            int equals = compact.indexOf('=');
            if (equals > 0) {
                String left = compact.substring(0, equals)
                        .replaceAll("[^A-Za-z0-9_$]", "");
                if (StringUtils.hasText(left)) {
                    int lastSeparator = Math.max(left.lastIndexOf("return"),
                            Math.max(left.lastIndexOf("final"), left.lastIndexOf("val")));
                    if (lastSeparator >= 0) {
                        left = left.substring(lastSeparator + 6);
                    }
                    aliases.add(left);
                }
            }
        }
    }

    private String mapResourceParameter(List<String> arguments,
                                        String controllerParameter,
                                        List<String> serviceParameters) {
        if (serviceParameters == null || serviceParameters.isEmpty()) {
            return controllerParameter;
        }
        if (arguments != null) {
            for (int i = 0; i < arguments.size() && i < serviceParameters.size(); i++) {
                if (containsAlias(compactCode(arguments.get(i)),
                        Collections.singleton(controllerParameter))) {
                    return serviceParameters.get(i);
                }
            }
        }
        return controllerParameter;
    }

    private String mapResourceParameterFromAliases(List<String> arguments,
                                                   Set<String> aliases,
                                                   List<String> serviceParameters) {
        if (serviceParameters == null || serviceParameters.isEmpty()) {
            return firstAlias(aliases);
        }
        if (arguments != null) {
            for (int i = 0; i < arguments.size() && i < serviceParameters.size(); i++) {
                if (containsAlias(compactCode(arguments.get(i)), aliases)) {
                    return serviceParameters.get(i);
                }
            }
        }
        return firstAlias(aliases);
    }

    private String firstAlias(Set<String> aliases) {
        if (aliases == null) {
            return null;
        }
        for (String alias : aliases) {
            if (StringUtils.hasText(alias)) {
                return alias;
            }
        }
        return null;
    }

    private List<String> splitCallArguments(String arguments) {
        if (!StringUtils.hasText(arguments)) {
            return Collections.emptyList();
        }
        List<String> result = new ArrayList<String>();
        StringBuilder current = new StringBuilder();
        int depth = 0;
        boolean inSingleQuote = false;
        boolean inDoubleQuote = false;
        for (int i = 0; i < arguments.length(); i++) {
            char ch = arguments.charAt(i);
            if (ch == '\'' && !inDoubleQuote) {
                inSingleQuote = !inSingleQuote;
            } else if (ch == '"' && !inSingleQuote) {
                inDoubleQuote = !inDoubleQuote;
            } else if (!inSingleQuote && !inDoubleQuote) {
                if (ch == '(') {
                    depth++;
                } else if (ch == ')' && depth > 0) {
                    depth--;
                } else if (ch == ',' && depth == 0) {
                    result.add(current.toString().trim());
                    current.setLength(0);
                    continue;
                }
            }
            current.append(ch);
        }
        if (current.length() > 0) {
            result.add(current.toString().trim());
        }
        return result;
    }

    private boolean hasAuthRelevantComplexControlFlow(MethodSlice method, Set<String> aliases, int sinkLine) {
        int end = Math.min(method.endIndex, Math.max(method.startIndex, sinkLine - 1));
        for (int i = method.startIndex; i <= end; i++) {
            String line = method.lines.get(i).trim().toLowerCase(Locale.ROOT);
            if (!isControlHeaderLine(line)) {
                continue;
            }
            String compact = line.replaceAll("\\s+", "");
            if (containsAlias(compact, aliases)
                    || containsAny(compact, GUARD_MARKERS)
                    || compact.contains("permission")
                    || compact.contains("authorization")
                    || compact.contains("auth")
                    || compact.contains("owner")
                    || compact.contains("tenant")
                    || compact.contains("role")
                    || compact.contains("access")) {
                return true;
            }
        }
        return false;
    }

    private Set<String> aliasesFromEvidence(EvidenceFacts evidenceFacts) {
        Set<String> aliases = new LinkedHashSet<String>();
        if (evidenceFacts != null && StringUtils.hasText(evidenceFacts.resourceParameter)) {
            aliases.add(evidenceFacts.resourceParameter);
        }
        return aliases;
    }

    private boolean isGuardConditional(MethodSlice method, int guardLine, int sinkLine) {
        if (method == null || guardLine <= 0 || sinkLine <= 0 || guardLine >= sinkLine) {
            return false;
        }
        int guardIndex = guardLine - 1;
        int headerIndex = findControlHeaderIndex(method, guardIndex);
        if (headerIndex < 0) {
            return false;
        }
        int closeIndex = findBlockCloseIndex(method, headerIndex, sinkLine - 1);
        return closeIndex >= 0 && closeIndex < sinkLine - 1;
    }

    private boolean isFailClosedConditionalGuard(MethodSlice method, int guardLine, int sinkLine) {
        if (method == null || guardLine <= 0 || sinkLine <= 0 || guardLine >= sinkLine) {
            return false;
        }
        int guardIndex = guardLine - 1;
        int headerIndex = findControlHeaderIndex(method, guardIndex);
        if (headerIndex < 0) {
            return false;
        }
        int closeIndex = findBlockCloseIndex(method, headerIndex, sinkLine - 1);
        if (closeIndex < 0) {
            return false;
        }
        if (!isNegativeGuardCondition(method, headerIndex, guardIndex)) {
            return false;
        }
        for (int i = guardIndex; i <= closeIndex && i < method.lines.size(); i++) {
            String line = stripStringsAndComments(method.lines.get(i)).trim().toLowerCase(Locale.ROOT);
            if (line.startsWith("return")
                    || line.startsWith("throw")
                    || line.startsWith("continue")
                    || line.startsWith("break")) {
                return true;
            }
        }
        return false;
    }

    private boolean isNegativeGuardCondition(MethodSlice method, int headerIndex, int guardIndex) {
        StringBuilder condition = new StringBuilder();
        for (int i = headerIndex; i <= guardIndex && i < method.lines.size(); i++) {
            condition.append(stripStringsAndComments(method.lines.get(i))
                    .trim().toLowerCase(Locale.ROOT));
        }
        String compact = condition.toString().replaceAll("\\s+", "");
        if (!StringUtils.hasText(compact)) {
            return false;
        }
        return compact.contains("!(")
                || compact.contains("!authorization")
                || compact.contains("!accesscontrol")
                || compact.contains("!can")
                || compact.contains("!has")
                || compact.contains("!check")
                || compact.contains("==false")
                || compact.contains("false==")
                || compact.contains("equals(false)")
                || compact.contains("boolean.false");
    }

    private int findControlHeaderIndex(MethodSlice method, int guardIndex) {
        int start = Math.max(method.startIndex, guardIndex - 12);
        for (int i = guardIndex; i >= start; i--) {
            String line = stripStringsAndComments(method.lines.get(i)).trim().toLowerCase(Locale.ROOT);
            if (!isControlHeaderLine(line)) {
                continue;
            }
            if (line.contains("{")) {
                return i;
            }
            for (int j = i + 1; j <= Math.min(guardIndex, i + 2); j++) {
                String next = stripStringsAndComments(method.lines.get(j)).trim();
                if (!StringUtils.hasText(next)) {
                    continue;
                }
                return next.contains("{") ? i : -1;
            }
        }
        return -1;
    }

    private int findBlockCloseIndex(MethodSlice method, int headerIndex, int sinkIndex) {
        int depth = 0;
        boolean started = false;
        for (int i = headerIndex; i <= sinkIndex && i < method.lines.size(); i++) {
            String line = stripStringsAndComments(method.lines.get(i));
            for (int c = 0; c < line.length(); c++) {
                char ch = line.charAt(c);
                if (ch == '{') {
                    depth++;
                    started = true;
                } else if (ch == '}') {
                    depth--;
                    if (started && depth <= 0) {
                        return i;
                    }
                }
            }
        }
        return -1;
    }

    private boolean isControlHeaderLine(String line) {
        if (!StringUtils.hasText(line)) {
            return false;
        }
        return line.matches(".*\\b(if|switch|for|while|try|catch)\\s*\\(?.*");
    }

    private String resolveFieldType(SecurityAgentSourceReader.SourceFile source,
                                    String variable) {
        Matcher matcher = FIELD_PATTERN.matcher(source.getContent());
        while (matcher.find()) {
            if (variable.equals(matcher.group(2))) {
                return matcher.group(1);
            }
        }
        return null;
    }

    private boolean looksLikeRepository(String value) {
        return StringUtils.hasText(value)
                && (value.toLowerCase(Locale.ROOT).contains("repository")
                || value.toLowerCase(Locale.ROOT).endsWith("mapper")
                || value.toLowerCase(Locale.ROOT).endsWith("dao")
                || value.toLowerCase(Locale.ROOT).contains("entitymanager")
                || value.toLowerCase(Locale.ROOT).contains("jdbctemplate")
                || value.toLowerCase(Locale.ROOT).contains("mongotemplate")
                || value.toLowerCase(Locale.ROOT).contains("redistemplate"));
    }

    private boolean isTerminalDataSink(SinkCall sink, String receiverType) {
        if (sink == null) {
            return false;
        }
        return looksLikeRepository(sink.receiver)
                || looksLikeRepository(receiverType);
    }

    private boolean isSelfReceiver(String receiver) {
        return "this".equals(receiver) || "self".equals(receiver);
    }

    private void addPathStepIfDifferent(List<Map<String, Object>> path,
                                        Map<String, Object> step) {
        if (path == null || step == null) {
            return;
        }
        if (path.isEmpty()) {
            path.add(step);
            return;
        }
        Map<String, Object> last = path.get(path.size() - 1);
        if (!String.valueOf(last.get("kind")).equals(String.valueOf(step.get("kind")))
                || !String.valueOf(last.get("filePath")).equals(String.valueOf(step.get("filePath")))
                || !String.valueOf(last.get("className")).equals(String.valueOf(step.get("className")))
                || !String.valueOf(last.get("method")).equals(String.valueOf(step.get("method")))
                || !String.valueOf(last.get("line")).equals(String.valueOf(step.get("line")))
                || !String.valueOf(last.get("operation")).equals(String.valueOf(step.get("operation")))) {
            path.add(step);
        }
    }

    private ImplementationResolution resolveImplementationSource(
            List<SecurityAgentSourceReader.SourceFile> sources,
            String declaredType,
            String methodName) {
        String simple = simpleType(declaredType);
        if (!StringUtils.hasText(simple) || sources == null || sources.isEmpty()) {
            return ImplementationResolution.none();
        }
        List<SecurityAgentSourceReader.SourceFile> matches =
                new ArrayList<SecurityAgentSourceReader.SourceFile>();
        List<SecurityAgentSourceReader.SourceFile> assignableMatches =
                new ArrayList<SecurityAgentSourceReader.SourceFile>();
        for (SecurityAgentSourceReader.SourceFile source : sources) {
            if (!isConcreteClassSource(source.getContent())) {
                continue;
            }
            if (!declaresAssignableType(source.getContent(), simple)) {
                continue;
            }
            assignableMatches.add(source);
            if (methodName == null) {
                matches.add(source);
            } else if (findMethod(source, methodName, -1) != null) {
                matches.add(source);
            }
        }
        if (matches.size() == 1) {
            return ImplementationResolution.single(matches.get(0), matches);
        }
        if (matches.size() > 1) {
            return ImplementationResolution.ambiguous(matches);
        }
        if (assignableMatches.size() == 1) {
            return ImplementationResolution.single(assignableMatches.get(0), assignableMatches);
        }
        if (assignableMatches.size() > 1) {
            return ImplementationResolution.ambiguous(assignableMatches);
        }
        return ImplementationResolution.none();
    }

    private boolean isConcreteClassSource(String content) {
        if (!StringUtils.hasText(content)) {
            return false;
        }
        return CLASS_PATTERN.matcher(content).find()
                && !content.contains(" interface ")
                && !content.contains("\ninterface ")
                && !content.contains(" abstract class ")
                && !content.contains("\nabstract class ");
    }

    private boolean declaresAssignableType(String content, String simpleType) {
        if (!StringUtils.hasText(content) || !StringUtils.hasText(simpleType)) {
            return false;
        }
        Pattern implementsPattern = Pattern.compile(
                "\\b(implements|extends)\\b[^\\{;\\n]*\\b" + Pattern.quote(simpleType) + "\\b");
        if (implementsPattern.matcher(content).find()) {
            return true;
        }
        Pattern classNamePattern = Pattern.compile(
                "\\bclass\\s+([A-Za-z_$][A-Za-z0-9_$]*" + Pattern.quote(simpleType) + "[A-Za-z0-9_$]*)\\b");
        return classNamePattern.matcher(content).find();
    }

    private String simpleType(String type) {
        String value = type == null ? "" : type;
        int generic = value.indexOf('<');
        if (generic >= 0) {
            value = value.substring(0, generic);
        }
        value = value.replace("[]", "").trim();
        int dot = value.lastIndexOf('.');
        return dot >= 0 ? value.substring(dot + 1) : value;
    }

    private String resolveClassName(SecurityAgentSourceReader.SourceFile source) {
        Matcher matcher = CLASS_PATTERN.matcher(source.getContent());
        return matcher.find() ? matcher.group(1) : "";
    }

    private int findClassDeclarationIndex(List<String> lines) {
        if (lines == null) {
            return -1;
        }
        for (int i = 0; i < lines.size(); i++) {
            String line = stripStringsAndComments(lines.get(i));
            if (line.matches(".*\\b(class|interface|record)\\s+[A-Za-z_$][A-Za-z0-9_$]*\\b.*")) {
                return i;
            }
        }
        return -1;
    }

    private List<String> parameterNames(String signature, String methodName) {
        int methodIndex = signature.indexOf(methodName + "(");
        if (methodIndex < 0) {
            return Collections.emptyList();
        }
        int start = methodIndex + methodName.length() + 1;
        int end = signature.indexOf(')', start);
        if (end < 0) {
            return Collections.emptyList();
        }
        String raw = signature.substring(start, end);
        if (!StringUtils.hasText(raw)) {
            return Collections.emptyList();
        }
        List<String> names = new ArrayList<String>();
        for (String parameter : raw.split(",")) {
            String normalized = parameter.replaceAll("@[A-Za-z0-9_$.()=\", -]+", "")
                    .trim();
            String[] tokens = normalized.split("\\s+");
            if (tokens.length > 0) {
                names.add(tokens[tokens.length - 1].replace("...", ""));
            }
        }
        return names;
    }

    private boolean isSinkOperation(String operation) {
        if (operation == null) {
            return false;
        }
        String normalized = operation.toLowerCase(Locale.ROOT);
        if (isGuardLikeOperation(normalized)) {
            return false;
        }
        for (String marker : SINK_MARKERS) {
            if (normalized.equals(marker) || normalized.endsWith(marker)) {
                return true;
            }
        }
        return false;
    }

    private boolean isGuardLikeOperation(String operation) {
        return operation.startsWith("can")
                || operation.startsWith("check")
                || operation.startsWith("has")
                || operation.startsWith("assert")
                || operation.startsWith("ensure")
                || operation.startsWith("authorize")
                || operation.startsWith("require");
    }

    private boolean containsAny(String value, String[] markers) {
        if (value == null) {
            return false;
        }
        for (String marker : markers) {
            if (value.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    private String firstMarker(String value, String[] markers) {
        for (String marker : markers) {
            if (value.contains(marker)) {
                return marker;
            }
        }
        return null;
    }

    private boolean containsAlias(String value, Set<String> aliases) {
        if (value == null || aliases == null) {
            return false;
        }
        for (String alias : aliases) {
            if (StringUtils.hasText(alias)
                    && value.contains(alias.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private String compactCode(String line) {
        return stripStringsAndComments(line)
                .replaceAll("\\s+", "")
                .toLowerCase(Locale.ROOT);
    }

    private String join(List<String> lines, int start, int end) {
        StringBuilder builder = new StringBuilder();
        for (int i = Math.max(0, start); i <= end && i < lines.size(); i++) {
            builder.append(lines.get(i)).append('\n');
        }
        return builder.toString();
    }

    private String stripStringsAndComments(String line) {
        if (line == null) {
            return "";
        }
        return line.replaceAll("\"(?:\\\\.|[^\"\\\\])*\"", "\"\"")
                .replaceAll("'(?:\\\\.|[^'\\\\])*'", "''")
                .replaceAll("//.*$", "");
    }

    private static final class EvidenceFacts {
        private final String methodName;
        private final String resourceParameter;
        private final String detectedSink;
        private final int sinkLine;

        private EvidenceFacts(String methodName,
                              String resourceParameter,
                              String detectedSink,
                              int sinkLine) {
            this.methodName = methodName;
            this.resourceParameter = resourceParameter;
            this.detectedSink = detectedSink;
            this.sinkLine = sinkLine;
        }

        static EvidenceFacts from(SecurityAgentCandidate candidate) {
            try {
                JSONObject bundle = JSON.parseObject(candidate.getEvidenceJson());
                JSONObject facts = bundle != null ? bundle.getJSONObject("facts") : null;
                String method = facts != null ? facts.getString("method") : null;
                String resource = facts != null ? facts.getString("resourceParameter") : null;
                String detectedSink = facts != null ? facts.getString("detectedSink") : null;
                int line = facts != null
                        ? facts.getIntValue("sinkLine")
                        : (candidate.getLineNumber() != null ? candidate.getLineNumber() : 0);
                return new EvidenceFacts(method, resource, detectedSink, line);
            } catch (Exception ignored) {
                return new EvidenceFacts(null, null, null,
                        candidate.getLineNumber() != null ? candidate.getLineNumber() : 0);
            }
        }
    }

    private static final class MethodSlice {
        private final String path;
        private final String className;
        private final String methodName;
        private final int methodLine;
        private final int startIndex;
        private final int endIndex;
        private final String body;
        private final List<String> parameterNames;
        private final List<String> lines;

        private MethodSlice(String path,
                            String className,
                            String methodName,
                            int methodLine,
                            int startIndex,
                            int endIndex,
                            String body,
                            List<String> sourceLines,
                            List<String> parameterNames) {
            this.path = path;
            this.className = className;
            this.methodName = methodName;
            this.methodLine = methodLine;
            this.startIndex = startIndex;
            this.endIndex = endIndex;
            this.body = body;
            this.parameterNames = parameterNames;
            this.lines = sourceLines;
        }
    }

    private static final class SinkCall {
        private final int line;
        private final String receiver;
        private final String methodName;
        private final String arguments;
        private final String operation;

        private SinkCall(int line, String receiver, String methodName, String arguments) {
            this.line = line;
            this.receiver = receiver;
            this.methodName = methodName;
            this.arguments = arguments;
            this.operation = methodName;
        }
    }

    private static final class GuardCall {
        private final int line;
        private final String marker;

        private GuardCall(int line, String marker) {
            this.line = line;
            this.marker = marker;
        }
    }

    private static final class GlobalGuardSignal {
        private final String filePath;
        private final String className;
        private final int line;
        private final String marker;

        private GlobalGuardSignal(String filePath, String className, int line, String marker) {
            this.filePath = filePath;
            this.className = className;
            this.line = line;
            this.marker = marker;
        }
    }

    private static final class ImplementationResolution {
        private final SecurityAgentSourceReader.SourceFile source;
        private final List<SecurityAgentSourceReader.SourceFile> candidates;

        private ImplementationResolution(SecurityAgentSourceReader.SourceFile source,
                                         List<SecurityAgentSourceReader.SourceFile> candidates) {
            this.source = source;
            this.candidates = candidates != null
                    ? new ArrayList<SecurityAgentSourceReader.SourceFile>(candidates)
                    : Collections.<SecurityAgentSourceReader.SourceFile>emptyList();
        }

        static ImplementationResolution none() {
            return new ImplementationResolution(null, Collections.<SecurityAgentSourceReader.SourceFile>emptyList());
        }

        static ImplementationResolution single(SecurityAgentSourceReader.SourceFile source,
                                               List<SecurityAgentSourceReader.SourceFile> candidates) {
            return new ImplementationResolution(source, candidates);
        }

        static ImplementationResolution ambiguous(List<SecurityAgentSourceReader.SourceFile> candidates) {
            return new ImplementationResolution(null, candidates);
        }

        boolean isAmbiguous() {
            return source == null && candidates != null && candidates.size() > 1;
        }

        List<String> missingFacts(String declaredType, String methodName) {
            List<String> facts = new ArrayList<String>();
            facts.add("declaredType=" + declaredType);
            if (StringUtils.hasText(methodName)) {
                facts.add("method=" + methodName);
            }
            facts.add("candidateImplementations=" + (candidates != null ? candidates.size() : 0));
            return facts;
        }
    }
}
