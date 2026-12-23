package com.codeaudit.code_audit_backend.audit.inspect;

import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.PhpAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.WorkerCapabilitiesResponse;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 代码审计页交互能力聚合：Worker capabilities ∪ Server 平台能力 → supportedTabs。
 * 见 docs/language-analysis-inspect-spi-design.md。
 */
@Service
@RequiredArgsConstructor
public class LanguageInspectService {

    public static final String CAP_AST_DUMP = "ast.dump";
    public static final String CAP_SYMBOL_AT = "symbol.at";
    public static final String CAP_ANALYSIS_RUNS = "analysis.runs";
    public static final String CAP_CALLGRAPH_FILE_READ = "callgraph.file.read";
    /** PHP 引擎 inspect.*（worker-v2）：结构树/语法树/属性图/调用链路同步检视。 */
    public static final String CAP_INSPECT_AST = "inspect.ast";
    public static final String CAP_INSPECT_SYNTAX_TREE = "inspect.syntax_tree";
    public static final String CAP_INSPECT_CALL_GRAPH = "inspect.call_graph";
    public static final String CAP_INSPECT_CPG = "inspect.cpg";

    private final ProjectConfigService projectConfigService;
    private final GoDeepWorkerClient goDeepWorkerClient;
    private final PhpAnalysisWorkerClient phpAnalysisWorkerClient;
    private final com.codeaudit.code_audit_backend.analysis.worker.PythonAnalysisWorkerClient pythonAnalysisWorkerClient;
    private final JavaDeepWorkerClient javaDeepWorkerClient;

    public Map<String, Object> resolve(Long projectId, String languageHint) {
        String language = LanguageCodes.normalize(languageHint);
        String engine = null;
        if (projectId != null) {
            try {
                ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
                if (config != null) {
                    if (StringUtils.hasText(config.getLanguage())) {
                        language = LanguageCodes.normalize(config.getLanguage());
                    }
                    engine = config.getEngine();
                }
            } catch (Exception ignored) {
                // 无配置时退回 languageHint / 默认 java
            }
        }
        if (!StringUtils.hasText(language)) {
            language = LanguageCodes.JAVA;
        }

        Set<String> capabilities = new LinkedHashSet<String>();
        boolean workerReachable = false;
        String workerEngine = engine;
        String workerLanguage = language;

        if (LanguageCodes.isGo(language)) {
            WorkerCapabilitiesResponse workerCaps = goDeepWorkerClient.capabilities();
            if (workerCaps != null) {
                workerReachable = true;
                if (StringUtils.hasText(workerCaps.getEngine())) {
                    workerEngine = workerCaps.getEngine();
                }
                if (StringUtils.hasText(workerCaps.getLanguage())) {
                    workerLanguage = workerCaps.getLanguage();
                }
                mergeCapabilities(capabilities, workerCaps);
            }
            // Server 侧图读：Go 项目已支持 by-file（不依赖 Worker 可达）
            capabilities.add(CAP_CALLGRAPH_FILE_READ);
        } else if (LanguageCodes.isPhp(language)) {
            // PHP 引擎 inspect.*（worker-v2）：结构树/语法树/属性图同步检视 +
            // 按需单文件调用图（Neo4j 图未命中时的兜底）；调用图 by-file 图读始终可用
            WorkerCapabilitiesResponse workerCaps = phpAnalysisWorkerClient.capabilities();
            if (workerCaps != null) {
                workerReachable = true;
                if (StringUtils.hasText(workerCaps.getEngine())) {
                    workerEngine = workerCaps.getEngine();
                }
                if (StringUtils.hasText(workerCaps.getLanguage())) {
                    workerLanguage = workerCaps.getLanguage();
                }
                mergeCapabilities(capabilities, workerCaps);
            }
            capabilities.add(CAP_CALLGRAPH_FILE_READ);
        } else if (LanguageCodes.isPython(language)) {
            // PYTHON_SAST：worker ast.dump/symbol.at 同步检视（EngineInspectService python 分支）+
            // Method/CALLS 已按文件落 Neo4j（callGraph by-file 图读不依赖 Worker 可达）
            WorkerCapabilitiesResponse workerCaps = pythonAnalysisWorkerClient.capabilities();
            if (workerCaps != null) {
                workerReachable = true;
                if (StringUtils.hasText(workerCaps.getEngine())) {
                    workerEngine = workerCaps.getEngine();
                }
                if (StringUtils.hasText(workerCaps.getLanguage())) {
                    workerLanguage = workerCaps.getLanguage();
                }
                mergeCapabilities(capabilities, workerCaps);
            }
            capabilities.add(CAP_CALLGRAPH_FILE_READ);
        } else if (LanguageCodes.isJavaScript(language)) {
            capabilities.add(CAP_CALLGRAPH_FILE_READ);
        } else if (LanguageCodes.isCsharp(language)) {
            // C# M4：Method/CALLS 已按文件落 Neo4j；AST/ANTLR/CPG/跳转定义不走 JVM 门面
            capabilities.add(CAP_CALLGRAPH_FILE_READ);
        } else if (LanguageCodes.isJavaFamily(language)) {
            capabilities.add(CAP_CALLGRAPH_FILE_READ);
            if (javaDeepWorkerClient != null && javaDeepWorkerClient.inspectAvailable()) {
                workerReachable = true;
                workerEngine = StringUtils.hasText(workerEngine) ? workerEngine : "JAVA_DEEP";
                capabilities.add(CAP_INSPECT_AST);
                capabilities.add(CAP_INSPECT_SYNTAX_TREE);
                capabilities.add(CAP_INSPECT_CPG);
            }
        }

        boolean php = LanguageCodes.isPhp(language);
        boolean ast = (LanguageCodes.isGo(language) || LanguageCodes.isPython(language))
                ? (workerReachable && capabilities.contains(CAP_AST_DUMP))
                : php
                ? (workerReachable && capabilities.contains(CAP_INSPECT_AST))
                : LanguageCodes.isJavaFamily(language);
        boolean callGraph = capabilities.contains(CAP_CALLGRAPH_FILE_READ);
        // 语法树（前端字段名沿用 antlr）：Java 走 JVM 门面；PHP 走引擎 inspect.syntax_tree
        boolean antlr = php
                ? (workerReachable && capabilities.contains(CAP_INSPECT_SYNTAX_TREE))
                : LanguageCodes.isJavaFamily(language);
        // 属性图（CPG）：Java 走 JVM 门面；PHP 走引擎 inspect.cpg
        boolean cpg = php
                ? (workerReachable && capabilities.contains(CAP_INSPECT_CPG))
                : LanguageCodes.isJavaFamily(language);
        // 跳转到定义：Java 走既有 javaSymbolNavigate；Go / Python 需 Worker symbol.at + Server 门面消歧
        // （/api/files/go-definition、/api/files/python-definition；两者 declLine 口径不同，见各自 Service）
        boolean goToDefinition = (LanguageCodes.isGo(language) || LanguageCodes.isPython(language))
                ? (workerReachable && capabilities.contains(CAP_SYMBOL_AT))
                : LanguageCodes.isJavaFamily(language);

        Map<String, Object> supportedTabs = new LinkedHashMap<String, Object>();
        supportedTabs.put("code", true);
        supportedTabs.put("ast", ast);
        supportedTabs.put("antlr", antlr);
        supportedTabs.put("cpg", cpg);
        supportedTabs.put("callGraph", callGraph);
        supportedTabs.put("goToDefinition", goToDefinition);

        List<String> capabilityList = new ArrayList<String>(capabilities);
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("language", workerLanguage);
        body.put("engine", workerEngine);
        body.put("workerReachable", workerReachable);
        body.put("capabilities", capabilityList);
        body.put("supportedTabs", supportedTabs);
        return body;
    }

    private static void mergeCapabilities(Set<String> sink, WorkerCapabilitiesResponse workerCaps) {
        if (workerCaps.getCapabilities() == null) {
            return;
        }
        for (WorkerCapabilitiesResponse.Capability capability : workerCaps.getCapabilities()) {
            if (capability != null && StringUtils.hasText(capability.getId())) {
                sink.add(capability.getId());
            }
        }
    }
}
