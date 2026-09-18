package com.codeaudit.code_audit_backend.audit.inspect;

import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerClient;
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

    private final ProjectConfigService projectConfigService;
    private final GoDeepWorkerClient goDeepWorkerClient;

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
                if (workerCaps.getCapabilities() != null) {
                    for (WorkerCapabilitiesResponse.Capability capability : workerCaps.getCapabilities()) {
                        if (capability != null && StringUtils.hasText(capability.getId())) {
                            capabilities.add(capability.getId());
                        }
                    }
                }
            }
            // Server 侧图读：Go 项目已支持 by-file（不依赖 Worker 可达）
            capabilities.add(CAP_CALLGRAPH_FILE_READ);
        } else if (LanguageCodes.isPhp(language)) {
            // PHP（M2 起）：调用图已按文件落 Neo4j（php-analysis-worker facts），
            // 支持 by-file 图读；AST/跳转定义等 Worker 交互能力暂未开放
            capabilities.add(CAP_CALLGRAPH_FILE_READ);
        } else if (LanguageCodes.isJavaScript(language)) {
            capabilities.add(CAP_CALLGRAPH_FILE_READ);
        } else if (LanguageCodes.isCsharp(language)) {
            // C# M4：Method/CALLS 已按文件落 Neo4j；AST/ANTLR/CPG/跳转定义不走 JVM 门面
            capabilities.add(CAP_CALLGRAPH_FILE_READ);
        } else if (LanguageCodes.isJavaFamily(language)) {
            // Java 交互 AST 仍走 JVM 门面；图读仍按 className（Phase 1）
            capabilities.add(CAP_CALLGRAPH_FILE_READ);
            // 不宣称 ast.dump（Worker 能力）；前端用 jar-file-ast 的 Java 分支
        }

        boolean ast = LanguageCodes.isGo(language)
                ? (workerReachable && capabilities.contains(CAP_AST_DUMP))
                : LanguageCodes.isJavaFamily(language);
        boolean callGraph = capabilities.contains(CAP_CALLGRAPH_FILE_READ);
        boolean antlr = LanguageCodes.isJavaFamily(language);
        boolean cpg = LanguageCodes.isJavaFamily(language);
        // 跳转到定义：Java 走既有 javaSymbolNavigate；Go 需 Worker symbol.at + Server 图消歧
        boolean goToDefinition = LanguageCodes.isGo(language)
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
}
