package com.codeaudit.code_audit_backend.service;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditModelSnapshot;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.Yaml;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.Writer;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

@Service
@RequiredArgsConstructor
@Slf4j
public class DifyWorkflowSyncService {

    public static final String KEY_DIFY_DSL_APP_ID = "DIFY_DSL_APP_ID";
    public static final String DEFAULT_DSL_RELATIVE_PATH = "src/main/resources/AI代码审计应用.yml";

    private final EnvVariableRepository envRepo;
    private final ProjectRepository projectRepository;
    private final SystemRepository systemRepository;

    private volatile String cachedConsoleToken;
    private volatile long cachedConsoleTokenExpireAt;
    private volatile String cachedConsoleCookieHeader;

    public Map<String, Object> importDslAndPublish(String yamlContent, String appIdKey, String fallbackAppIdKey) {
        return importDslAndPublish(yamlContent, appIdKey, fallbackAppIdKey, null);
    }

    /** @param persistProjectId 非空时将 API Key 写入 projects.dify_api_key，不写入 env_variables */
    public Map<String, Object> importDslAndPublish(String yamlContent, String appIdKey, String fallbackAppIdKey, Long persistProjectId) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        if (yamlContent == null || yamlContent.trim().isEmpty()) {
            result.put("attempted", false);
            result.put("message", "yaml_content 为空");
            return result;
        }
        String apiUrl = read("DIFY_API_URL", "http://localhost:80/v1/chat-messages");
        String baseUrl = extractBase(apiUrl);
        AuthContext auth = getConsoleAuth(baseUrl);
        if (auth == null) {
            result.put("attempted", false);
            result.put("success", false);
            result.put("message", "未获取到 Dify Console 登录态");
            return result;
        }
        String endpoint = baseUrl + "/console/api/apps/imports";
        try {
            Map<String, Object> body = new LinkedHashMap<String, Object>();
            body.put("mode", "yaml-content");
            body.put("yaml_content", yamlContent);

            String appId = read(appIdKey, "");
            if ((appId == null || appId.trim().isEmpty()) && fallbackAppIdKey != null && !fallbackAppIdKey.trim().isEmpty()) {
                appId = read(fallbackAppIdKey, "");
            }
            boolean hasConfiguredAppId = appId != null && !appId.trim().isEmpty();
            if (hasConfiguredAppId) {
                body.put("app_id", appId.trim());
            }

            JSONObject importResp = postConsoleJson(endpoint, auth, body);
            if (importResp == null) {
                result.put("attempted", true);
                result.put("success", false);
                result.put("message", "导入接口无响应");
                return result;
            }
            String status = importResp.getString("status");
            result.put("attempted", true);
            result.put("response", importResp);
            result.put("status", status == null ? "" : status);

            JSONObject finalResp = importResp;
            if ("pending".equalsIgnoreCase(status)) {
                String importId = importResp.getString("id");
                if (importId != null && !importId.isEmpty()) {
                    JSONObject confirmResp = postConsoleJson(baseUrl + "/console/api/apps/imports/" + importId + "/confirm",
                            auth, Collections.<String, Object>emptyMap());
                    result.put("confirmResponse", confirmResp);
                    if (confirmResp != null) {
                        finalResp = confirmResp;
                    }
                    String confirmStatus = confirmResp != null ? confirmResp.getString("status") : "";
                    result.put("success", "completed".equalsIgnoreCase(confirmStatus)
                            || "completed_with_warnings".equalsIgnoreCase(confirmStatus));
                } else {
                    result.put("success", false);
                }
            } else {
                result.put("success", "completed".equalsIgnoreCase(status)
                        || "completed_with_warnings".equalsIgnoreCase(status));
            }

            String effectiveAppId = hasConfiguredAppId ? appId.trim() : "";
            if (!hasConfiguredAppId && Boolean.TRUE.equals(result.get("success"))) {
                String createdAppId = extractAppIdFromImportResponse(finalResp, importResp);
                if (createdAppId != null && !createdAppId.isEmpty()) {
                    write(appIdKey, createdAppId, "Dify DSL 导入目标应用ID");
                    result.put("createdAppId", createdAppId);
                    result.put("dslAppIdSaved", true);
                    effectiveAppId = createdAppId;
                } else {
                    result.put("dslAppIdSaved", false);
                    result.put("dslAppIdSaveMessage", "导入成功但未从响应中解析到 app_id");
                }
            }

            if (effectiveAppId != null && !effectiveAppId.isEmpty() && Boolean.TRUE.equals(result.get("success"))) {
                Map<String, Object> publishAndKey = publishWorkflowAndSyncApiKey(baseUrl, auth, effectiveAppId, persistProjectId);
                result.put("publishAndApiKey", publishAndKey);
            } else {
                result.put("publishAndApiKey", Collections.singletonMap("attempted", false));
            }
            result.put("effectiveAppId", effectiveAppId);
            return result;
        } catch (Exception e) {
            result.put("attempted", true);
            result.put("success", false);
            result.put("message", "导入 DSL 到 Dify 失败: " + e.getMessage());
            return result;
        }
    }

    public Map<String, Object> syncProjectDatasetDsl(Long projectId, Long systemId, String datasetId) {
        return syncProjectDatasetDsl(projectId, systemId, datasetId, null);
    }

    public Map<String, Object> syncProjectDatasetDsl(Long projectId, Long systemId, String datasetId,
                                                     HitDefectAuditModelSnapshot modelSnapshot) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        if (projectId == null || systemId == null || datasetId == null || datasetId.trim().isEmpty()) {
            result.put("attempted", false);
            result.put("success", false);
            result.put("message", "projectId/systemId/datasetId 不能为空");
            return result;
        }
        String normalizedDatasetId = datasetId.trim();
        String apiUrl = read("DIFY_API_URL", "http://localhost:80/v1/chat-messages");
        String baseUrl = extractBase(apiUrl);
        AuthContext auth = getConsoleAuth(baseUrl);
        if (auth == null) {
            result.put("attempted", false);
            result.put("success", false);
            result.put("message", "未获取到 Dify Console 登录态，无法校验知识库");
            return result;
        }
        Map<String, Object> datasetCheck = verifyDatasetAccessible(baseUrl, auth, normalizedDatasetId);
        result.put("datasetCheck", datasetCheck);
        if (!Boolean.TRUE.equals(datasetCheck.get("exists"))) {
            result.put("attempted", true);
            result.put("success", false);
            result.put("message", String.valueOf(datasetCheck.getOrDefault("message", "dataset 不存在或不可访问")));
            return result;
        }
        Path dslPath = locateDslFile();
        if (dslPath == null) {
            result.put("attempted", false);
            result.put("success", false);
            result.put("message", "未找到 DSL 文件: " + DEFAULT_DSL_RELATIVE_PATH);
            return result;
        }
        try {
            Yaml yamlReader = new Yaml();
            Object loaded;
            try (BufferedReader br = Files.newBufferedReader(dslPath, StandardCharsets.UTF_8)) {
                loaded = yamlReader.load(br);
            }
            if (!(loaded instanceof Map)) {
                result.put("attempted", true);
                result.put("success", false);
                result.put("message", "DSL 结构非法");
                return result;
            }
            Map<String, Object> root = (Map<String, Object>) loaded;
            patchAppName(root, projectId, systemId);
            patchLlmModels(root, modelSnapshot);
            PatchKnowledgeResult patchResult = patchKnowledgeRetrievalDatasetIds(root, normalizedDatasetId);
            if (patchResult.patchedNodes <= 0) {
                result.put("attempted", true);
                result.put("success", false);
                result.put("message", "未找到 knowledge-retrieval 节点");
                result.put("diagnostics", patchResult.diagnostics);
                return result;
            }

            Path projectDslPath = dslPath.getParent().resolve("AI代码审计应用.project-" + projectId + ".yml");
            DumperOptions options = new DumperOptions();
            options.setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK);
            options.setPrettyFlow(true);
            options.setAllowUnicode(true);
            Yaml yamlWriter = new Yaml(options);
            try (Writer writer = Files.newBufferedWriter(projectDslPath, StandardCharsets.UTF_8)) {
                yamlWriter.dump(root, writer);
            }
            String projectYaml = readFileAsString(projectDslPath);
            // 项目级强隔离：项目信息仅保存到 projects 表，禁止落入 env_variables。
            String projectAppId = getProjectDslAppId(projectId);
            Map<String, Object> importResult = importDslAndPublishWithAppId(projectYaml, projectAppId, projectId);
            result.put("attempted", true);
            result.put("success", Boolean.TRUE.equals(importResult.get("success")));
            result.put("projectId", projectId);
            result.put("systemId", systemId);
            result.put("datasetId", normalizedDatasetId);
            result.put("patchedNodes", patchResult.patchedNodes);
            result.put("autoCreatedBranch", patchResult.autoCreatedBranch);
            result.put("diagnostics", patchResult.diagnostics);
            result.put("dslPath", projectDslPath.toString());
            result.put("appIdStorage", "projects.difyDslAppId");
            result.put("apiKeyStorage", "projects.difyApiKey");
            result.put("difyImport", importResult);
            String appId = extractAppIdFromImportResult(importResult);
            if (appId != null && !appId.isEmpty()) {
                saveProjectDslAppId(projectId, appId);
                result.put("projectAppIdSaved", true);
            } else {
                result.put("projectAppIdSaved", false);
            }
            String apiToken = extractApiTokenFromImportResult(importResult);
            if (apiToken != null && !apiToken.isEmpty()) {
                saveProjectApiKey(projectId, apiToken);
                result.put("projectApiKeySaved", true);
            } else {
                result.put("projectApiKeySaved", false);
            }
            return result;
        } catch (Exception e) {
            result.put("attempted", true);
            result.put("success", false);
            result.put("message", "项目 DSL 回填失败: " + e.getMessage());
            return result;
        }
    }

    /**
     * 无知识库时创建/更新项目工作流：从 DSL 移除 knowledge-retrieval，条件分支 false 直连代码审计大模型。
     */
    public Map<String, Object> syncProjectBareDsl(Long projectId, Long systemId) {
        return syncProjectBareDsl(projectId, systemId, null);
    }

    public Map<String, Object> syncProjectBareDsl(Long projectId, Long systemId,
                                                  HitDefectAuditModelSnapshot modelSnapshot) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        if (projectId == null || systemId == null) {
            result.put("attempted", false);
            result.put("success", false);
            result.put("message", "projectId/systemId 不能为空");
            return result;
        }
        String apiUrl = read("DIFY_API_URL", "http://localhost:80/v1/chat-messages");
        String baseUrl = extractBase(apiUrl);
        AuthContext auth = getConsoleAuth(baseUrl);
        if (auth == null) {
            result.put("attempted", false);
            result.put("success", false);
            result.put("message", "未获取到 Dify Console 登录态，无法创建工作流");
            return result;
        }
        Path dslPath = locateDslFile();
        if (dslPath == null) {
            result.put("attempted", false);
            result.put("success", false);
            result.put("message", "未找到 DSL 文件: " + DEFAULT_DSL_RELATIVE_PATH);
            return result;
        }
        try {
            Yaml yamlReader = new Yaml();
            Object loaded;
            try (BufferedReader br = Files.newBufferedReader(dslPath, StandardCharsets.UTF_8)) {
                loaded = yamlReader.load(br);
            }
            if (!(loaded instanceof Map)) {
                result.put("attempted", true);
                result.put("success", false);
                result.put("message", "DSL 结构非法");
                return result;
            }
            Map<String, Object> root = (Map<String, Object>) loaded;
            patchAppName(root, projectId, systemId);
            patchLlmModels(root, modelSnapshot);
            Object workflowObj = root.get("workflow");
            if (!(workflowObj instanceof Map)) {
                result.put("attempted", true);
                result.put("success", false);
                result.put("message", "DSL 缺少 workflow");
                return result;
            }
            Map<String, Object> workflow = (Map<String, Object>) workflowObj;
            Object graphObj = workflow.get("graph");
            if (!(graphObj instanceof Map)) {
                result.put("attempted", true);
                result.put("success", false);
                result.put("message", "DSL 缺少 workflow.graph");
                return result;
            }
            Map<String, Object> graph = (Map<String, Object>) graphObj;
            int stripped = stripKnowledgeRetrievalFromGraph(graph, result);
            if (stripped <= 0) {
                result.put("attempted", true);
                result.put("success", false);
                result.put("message", "无法从 DSL 剥离知识检索节点（缺少条件分支或代码审计大模型）");
                return result;
            }

            Path projectDslPath = dslPath.getParent().resolve("AI代码审计应用.project-" + projectId + ".yml");
            DumperOptions options = new DumperOptions();
            options.setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK);
            options.setPrettyFlow(true);
            options.setAllowUnicode(true);
            Yaml yamlWriter = new Yaml(options);
            try (Writer writer = Files.newBufferedWriter(projectDslPath, StandardCharsets.UTF_8)) {
                yamlWriter.dump(root, writer);
            }
            String projectYaml = readFileAsString(projectDslPath);
            String projectAppId = getProjectDslAppId(projectId);
            Map<String, Object> importResult = importDslAndPublishWithAppId(projectYaml, projectAppId, projectId);
            result.put("attempted", true);
            result.put("success", Boolean.TRUE.equals(importResult.get("success")));
            result.put("bareWorkflow", true);
            result.put("projectId", projectId);
            result.put("systemId", systemId);
            result.put("strippedKnowledgeNodes", stripped);
            result.put("dslPath", projectDslPath.toString());
            result.put("appIdStorage", "projects.difyDslAppId");
            result.put("apiKeyStorage", "projects.difyApiKey");
            result.put("difyImport", importResult);
            String appId = extractAppIdFromImportResult(importResult);
            if (appId != null && !appId.isEmpty()) {
                saveProjectDslAppId(projectId, appId);
                result.put("projectAppIdSaved", true);
            } else {
                result.put("projectAppIdSaved", false);
            }
            String apiToken = extractApiTokenFromImportResult(importResult);
            if (apiToken != null && !apiToken.isEmpty()) {
                saveProjectApiKey(projectId, apiToken);
                result.put("projectApiKeySaved", true);
            } else {
                result.put("projectApiKeySaved", false);
            }
            if (!Boolean.TRUE.equals(result.get("success"))) {
                Object msg = importResult.get("message");
                if (msg != null && !String.valueOf(msg).trim().isEmpty()) {
                    result.put("message", String.valueOf(msg));
                } else {
                    result.put("message", "无知识库工作流导入 Dify 失败");
                }
            }
            return result;
        } catch (Exception e) {
            result.put("attempted", true);
            result.put("success", false);
            result.put("message", "无知识库工作流创建失败: " + e.getMessage());
            return result;
        }
    }

    /**
     * 移除 knowledge-retrieval 节点，并将 if-else 的 false 分支直连「代码审计大模型」。
     */
    private int stripKnowledgeRetrievalFromGraph(Map<String, Object> graph, Map<String, Object> diagnostics) {
        Object nodesObj = graph.get("nodes");
        Object edgesObj = graph.get("edges");
        if (!(nodesObj instanceof List) || !(edgesObj instanceof List)) {
            diagnostics.put("stripReason", "nodes_or_edges_not_list");
            return 0;
        }
        List<Object> nodes = (List<Object>) nodesObj;
        List<Object> edges = (List<Object>) edgesObj;

        Set<String> krIds = new LinkedHashSet<String>();
        Iterator<Object> nodeIt = nodes.iterator();
        while (nodeIt.hasNext()) {
            Object nodeObj = nodeIt.next();
            if (!(nodeObj instanceof Map)) continue;
            Map<String, Object> node = (Map<String, Object>) nodeObj;
            Object dataObj = node.get("data");
            if (!(dataObj instanceof Map)) continue;
            Map<String, Object> data = (Map<String, Object>) dataObj;
            if (!"knowledge-retrieval".equals(String.valueOf(data.getOrDefault("type", "")))) continue;
            String id = String.valueOf(node.get("id"));
            if (id != null && !id.isEmpty() && !"null".equals(id)) {
                krIds.add(id);
            }
            nodeIt.remove();
        }
        if (krIds.isEmpty()) {
            diagnostics.put("stripReason", "no_knowledge_retrieval_nodes");
            return 0;
        }

        Iterator<Object> edgeIt = edges.iterator();
        while (edgeIt.hasNext()) {
            Object edgeObj = edgeIt.next();
            if (!(edgeObj instanceof Map)) continue;
            Map<String, Object> edge = (Map<String, Object>) edgeObj;
            String source = String.valueOf(edge.get("source"));
            String target = String.valueOf(edge.get("target"));
            Object dataObj = edge.get("data");
            String sourceType = "";
            String targetType = "";
            if (dataObj instanceof Map) {
                Map<String, Object> data = (Map<String, Object>) dataObj;
                sourceType = String.valueOf(data.getOrDefault("sourceType", ""));
                targetType = String.valueOf(data.getOrDefault("targetType", ""));
            }
            if (krIds.contains(source) || krIds.contains(target)
                    || "knowledge-retrieval".equals(sourceType) || "knowledge-retrieval".equals(targetType)) {
                edgeIt.remove();
            }
        }

        String ifElseId = findNodeIdByType(nodes, "if-else");
        String auditLlmId = findNodeIdByTitle(nodes, "代码审计大模型");
        diagnostics.put("ifElseId", ifElseId);
        diagnostics.put("auditLlmId", auditLlmId);
        diagnostics.put("removedKrIds", new ArrayList<String>(krIds));
        if (ifElseId == null || auditLlmId == null) {
            diagnostics.put("stripReason", "missing_ifelse_or_audit_llm");
            return 0;
        }
        for (String krId : krIds) {
            removeEdge(edges, ifElseId, "false", krId);
            removeEdgesTouchingNode(edges, krId);
        }
        removeEdge(edges, ifElseId, "false", auditLlmId);
        addEdge(edges, ifElseId, "false", auditLlmId, "if-else", "llm");
        return krIds.size();
    }

    private void removeEdgesTouchingNode(List<Object> edges, String nodeId) {
        Iterator<Object> it = edges.iterator();
        while (it.hasNext()) {
            Object edgeObj = it.next();
            if (!(edgeObj instanceof Map)) continue;
            Map<String, Object> edge = (Map<String, Object>) edgeObj;
            if (nodeId.equals(String.valueOf(edge.get("source")))
                    || nodeId.equals(String.valueOf(edge.get("target")))) {
                it.remove();
            }
        }
    }

    private PatchKnowledgeResult patchKnowledgeRetrievalDatasetIds(Map<String, Object> root, String datasetId) {
        PatchKnowledgeResult result = new PatchKnowledgeResult();
        Object workflowObj = root.get("workflow");
        if (!(workflowObj instanceof Map)) {
            result.diagnostics.put("reason", "workflow_not_map");
            return result;
        }
        Map<String, Object> workflow = (Map<String, Object>) workflowObj;
        Object graphObj = workflow.get("graph");
        if (!(graphObj instanceof Map)) {
            result.diagnostics.put("reason", "graph_not_map");
            return result;
        }
        Map<String, Object> graph = (Map<String, Object>) graphObj;
        Object nodesObj = graph.get("nodes");
        if (!(nodesObj instanceof List)) {
            result.diagnostics.put("reason", "nodes_not_list");
            return result;
        }
        List<?> nodes = (List<?>) nodesObj;
        List<String> nodeTypes = new ArrayList<String>();
        int changed = 0;
        for (Object nodeObj : nodes) {
            if (!(nodeObj instanceof Map)) continue;
            Map<String, Object> node = (Map<String, Object>) nodeObj;
            Object dataObj = node.get("data");
            if (!(dataObj instanceof Map)) continue;
            Map<String, Object> data = (Map<String, Object>) dataObj;
            String type = String.valueOf(data.getOrDefault("type", ""));
            if (!type.isEmpty()) nodeTypes.add(type);
            if (!"knowledge-retrieval".equals(type)) continue;
            List<String> ids = new ArrayList<String>();
            ids.add(datasetId);
            data.put("dataset_ids", ids);
            // 兼容不同 Dify 版本字段命名，避免导入后知识库选择被清空
            data.put("datasetIds", ids);
            data.put("dataset_id", datasetId);
            changed++;
        }
        result.diagnostics.put("nodeTypes", nodeTypes);
        if (changed <= 0) {
            boolean created = ensureKnowledgeRetrievalBranch(graph, datasetId, result.diagnostics);
            result.autoCreatedBranch = created;
            if (created) {
                changed = 1;
            }
        }
        result.patchedNodes = changed;
        return result;
    }

    private void patchAppName(Map<String, Object> root, Long projectId, Long systemId) {
        if (root == null) return;
        Object appObj = root.get("app");
        if (!(appObj instanceof Map)) return;
        String systemName = "";
        String version = "";
        try {
            com.codeaudit.code_audit_backend.entity.System sys = systemRepository.findById(systemId).orElse(null);
            if (sys != null && sys.getSystemName() != null) {
                systemName = sys.getSystemName().trim();
            }
        } catch (Exception e) {
            log.warn("读取系统名称失败 systemId={} err={}", systemId, e.getMessage());
        }
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            if (p != null && p.getVersion() != null) {
                version = p.getVersion().trim();
            }
        } catch (Exception e) {
            log.warn("读取项目版本失败 projectId={} err={}", projectId, e.getMessage());
        }
        String appName = buildAppName(systemName, version);
        if (appName.isEmpty()) return;
        Map<String, Object> app = (Map<String, Object>) appObj;
        app.put("name", appName);
    }

    private void patchLlmModels(Map<String, Object> root, HitDefectAuditModelSnapshot modelSnapshot) {
        if (root == null || modelSnapshot == null) {
            return;
        }
        Object workflowObj = root.get("workflow");
        if (!(workflowObj instanceof Map)) {
            return;
        }
        Object graphObj = ((Map<?, ?>) workflowObj).get("graph");
        if (!(graphObj instanceof Map)) {
            return;
        }
        Object nodesObj = ((Map<?, ?>) graphObj).get("nodes");
        if (!(nodesObj instanceof List)) {
            return;
        }
        for (Object nodeObj : (List<?>) nodesObj) {
            if (!(nodeObj instanceof Map)) {
                continue;
            }
            Object dataObj = ((Map<?, ?>) nodeObj).get("data");
            if (!(dataObj instanceof Map)) {
                continue;
            }
            Map<String, Object> data = (Map<String, Object>) dataObj;
            if (!"llm".equals(String.valueOf(data.getOrDefault("type", "")))) {
                continue;
            }
            String title = String.valueOf(data.getOrDefault("title", ""));
            Object modelObj = data.get("model");
            if (!(modelObj instanceof Map)) {
                continue;
            }
            Map<String, Object> model = (Map<String, Object>) modelObj;
            if ("代码审计大模型".equals(title)) {
                if (hasText(modelSnapshot.getLlmModelAudit())) {
                    model.put("name", modelSnapshot.getLlmModelAudit().trim());
                }
                if (hasText(modelSnapshot.getLlmModelAuditProvider())) {
                    model.put("provider", modelSnapshot.getLlmModelAuditProvider().trim());
                }
            } else if ("知识库生成大模型".equals(title)) {
                if (hasText(modelSnapshot.getLlmModelRag())) {
                    model.put("name", modelSnapshot.getLlmModelRag().trim());
                }
                if (hasText(modelSnapshot.getLlmModelRagProvider())) {
                    model.put("provider", modelSnapshot.getLlmModelRagProvider().trim());
                }
            }
        }
    }

    private String buildAppName(String systemName, String version) {
        String s = systemName == null ? "" : systemName.trim();
        String v = version == null ? "" : version.trim();
        if (s.isEmpty() && v.isEmpty()) return "";
        if (s.isEmpty()) return "系统-" + v;
        if (v.isEmpty()) return s;
        return s + " " + v;
    }

    private Map<String, Object> verifyDatasetAccessible(String baseUrl, AuthContext auth, String datasetId) {
        Map<String, Object> check = new LinkedHashMap<String, Object>();
        check.put("datasetId", datasetId);
        JSONObject detail = getConsoleJson(baseUrl + "/console/api/datasets/" + datasetId, auth);
        if (detail == null) {
            check.put("exists", false);
            check.put("message", "未获取到 dataset 详情，可能不存在或无权限");
            return check;
        }
        String id = firstNonBlank(
                detail.getString("id"),
                detail.getJSONObject("data") != null ? detail.getJSONObject("data").getString("id") : null
        );
        if (id == null || id.isEmpty()) {
            String errCode = firstNonBlank(detail.getString("code"), detail.getString("error_code"));
            String errMsg = firstNonBlank(detail.getString("message"), detail.getString("error"));
            check.put("exists", false);
            check.put("code", errCode == null ? "" : errCode);
            check.put("message", errMsg == null ? "dataset 不存在或不可访问" : errMsg);
            check.put("raw", detail);
            return check;
        }
        check.put("exists", true);
        check.put("name", firstNonBlank(
                detail.getString("name"),
                detail.getJSONObject("data") != null ? detail.getJSONObject("data").getString("name") : null
        ));
        return check;
    }

    private boolean ensureKnowledgeRetrievalBranch(Map<String, Object> graph, String datasetId, Map<String, Object> diagnostics) {
        Object nodesObj = graph.get("nodes");
        if (!(nodesObj instanceof List)) return false;
        Object edgesObj = graph.get("edges");
        if (!(edgesObj instanceof List)) return false;
        List<Object> nodes = (List<Object>) nodesObj;
        List<Object> edges = (List<Object>) edgesObj;

        String ifElseId = findNodeIdByType(nodes, "if-else");
        String auditLlmId = findNodeIdByTitle(nodes, "代码审计大模型");
        if (ifElseId == null || auditLlmId == null) {
            diagnostics.put("autoCreateFailed", "missing_ifelse_or_audit_llm");
            return false;
        }
        String retrievalId = "kr-auto-" + System.currentTimeMillis();
        Map<String, Object> krData = new LinkedHashMap<String, Object>();
        krData.put("dataset_ids", Collections.singletonList(datasetId));
        krData.put("multiple_retrieval_config", defaultRetrievalConfig());
        krData.put("query_attachment_selector", new ArrayList<Object>());
        krData.put("query_variable_selector", Arrays.asList("1773044270007", "sys.query"));
        krData.put("retrieval_mode", "multiple");
        krData.put("selected", false);
        krData.put("title", "知识检索");
        krData.put("type", "knowledge-retrieval");
        Map<String, Object> krNode = new LinkedHashMap<String, Object>();
        krNode.put("data", krData);
        krNode.put("id", retrievalId);
        krNode.put("type", "custom");
        krNode.put("position", new LinkedHashMap<String, Object>());
        krNode.put("positionAbsolute", new LinkedHashMap<String, Object>());
        krNode.put("sourcePosition", "right");
        krNode.put("targetPosition", "left");
        krNode.put("width", 242);
        krNode.put("height", 90);
        nodes.add(krNode);

        removeEdge(edges, ifElseId, "false", auditLlmId);
        addEdge(edges, ifElseId, "false", retrievalId, "if-else", "knowledge-retrieval");
        addEdge(edges, retrievalId, "source", auditLlmId, "knowledge-retrieval", "llm");
        diagnostics.put("autoCreatedRetrievalNodeId", retrievalId);
        return true;
    }

    private Map<String, Object> defaultRetrievalConfig() {
        Map<String, Object> keywordSetting = new LinkedHashMap<String, Object>();
        keywordSetting.put("keyword_weight", 0);
        Map<String, Object> vectorSetting = new LinkedHashMap<String, Object>();
        vectorSetting.put("embedding_model_name", "embedding-3");
        vectorSetting.put("embedding_provider_name", "langgenius/zhipuai/zhipuai");
        vectorSetting.put("vector_weight", 1);
        Map<String, Object> weights = new LinkedHashMap<String, Object>();
        weights.put("keyword_setting", keywordSetting);
        weights.put("vector_setting", vectorSetting);
        weights.put("weight_type", "customized");
        Map<String, Object> config = new LinkedHashMap<String, Object>();
        config.put("reranking_enable", false);
        config.put("reranking_mode", "weighted_score");
        config.put("top_k", 4);
        config.put("weights", weights);
        return config;
    }

    private String findNodeIdByType(List<Object> nodes, String expectedType) {
        for (Object nodeObj : nodes) {
            if (!(nodeObj instanceof Map)) continue;
            Map<String, Object> node = (Map<String, Object>) nodeObj;
            Object dataObj = node.get("data");
            if (!(dataObj instanceof Map)) continue;
            Map<String, Object> data = (Map<String, Object>) dataObj;
            String type = String.valueOf(data.getOrDefault("type", ""));
            if (expectedType.equals(type)) {
                return String.valueOf(node.get("id"));
            }
        }
        return null;
    }

    private String findNodeIdByTitle(List<Object> nodes, String expectedTitle) {
        for (Object nodeObj : nodes) {
            if (!(nodeObj instanceof Map)) continue;
            Map<String, Object> node = (Map<String, Object>) nodeObj;
            Object dataObj = node.get("data");
            if (!(dataObj instanceof Map)) continue;
            Map<String, Object> data = (Map<String, Object>) dataObj;
            String title = String.valueOf(data.getOrDefault("title", ""));
            if (expectedTitle.equals(title)) {
                return String.valueOf(node.get("id"));
            }
        }
        return null;
    }

    private void removeEdge(List<Object> edges, String source, String sourceHandle, String target) {
        Iterator<Object> it = edges.iterator();
        while (it.hasNext()) {
            Object edgeObj = it.next();
            if (!(edgeObj instanceof Map)) continue;
            Map<String, Object> edge = (Map<String, Object>) edgeObj;
            if (source.equals(String.valueOf(edge.get("source")))
                    && sourceHandle.equals(String.valueOf(edge.get("sourceHandle")))
                    && target.equals(String.valueOf(edge.get("target")))) {
                it.remove();
            }
        }
    }

    private void addEdge(List<Object> edges, String source, String sourceHandle, String target,
                         String sourceType, String targetType) {
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("isInIteration", false);
        data.put("isInLoop", false);
        data.put("sourceType", sourceType);
        data.put("targetType", targetType);
        Map<String, Object> edge = new LinkedHashMap<String, Object>();
        edge.put("data", data);
        edge.put("id", source + "-" + sourceHandle + "-" + target + "-target");
        edge.put("source", source);
        edge.put("sourceHandle", sourceHandle);
        edge.put("target", target);
        edge.put("targetHandle", "target");
        edge.put("type", "custom");
        edge.put("zIndex", 0);
        edges.add(edge);
    }

    private static class PatchKnowledgeResult {
        int patchedNodes;
        boolean autoCreatedBranch;
        final Map<String, Object> diagnostics = new LinkedHashMap<String, Object>();
    }

    /** 发布工作流并将 API Key 持久化到 projects 表（不使用 env_variables） */
    private Map<String, Object> publishWorkflowAndSyncApiKey(String baseUrl, AuthContext auth, String appId,
                                                           Long persistProjectId) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("attempted", true);
        result.put("appId", appId);
        try {
            JSONObject publishResp = postConsoleJson(
                    baseUrl + "/console/api/apps/" + appId + "/workflows/publish",
                    auth,
                    Collections.<String, Object>emptyMap()
            );
            boolean publishSuccess = publishResp != null && "success".equalsIgnoreCase(publishResp.getString("result"));
            result.put("publishSuccess", publishSuccess);
            result.put("publishResponse", publishResp);
            if (!publishSuccess) {
                result.put("apiKeySynced", false);
                result.put("message", "工作流发布失败，跳过 API Key 同步");
                return result;
            }
            JSONObject keysResp = getConsoleJson(baseUrl + "/console/api/apps/" + appId + "/api-keys", auth);
            String apiToken = extractFirstApiToken(keysResp);
            JSONObject createdKeyResp = null;
            if (apiToken == null || apiToken.isEmpty()) {
                createdKeyResp = postConsoleJson(baseUrl + "/console/api/apps/" + appId + "/api-keys", auth, Collections.<String, Object>emptyMap());
                apiToken = createdKeyResp != null ? createdKeyResp.getString("token") : "";
            }
            if (apiToken != null && !apiToken.isEmpty()) {
                result.put("apiToken", apiToken);
                if (persistProjectId != null && persistProjectId > 0) {
                    saveProjectApiKey(persistProjectId, apiToken);
                    result.put("projectApiKeyPersisted", true);
                    result.put("persistProjectId", persistProjectId);
                    result.put("apiKeyStorage", "projects.difyApiKey");
                    result.put("apiKeySynced", true);
                } else {
                    result.put("apiKeySynced", false);
                    result.put("message", "未指定 projectId，API Key 未持久化");
                }
            } else {
                result.put("apiKeySynced", false);
                result.put("message", "未获取到应用 API Key");
            }
            result.put("apiKeysResponse", keysResp);
            result.put("createdApiKeyResponse", createdKeyResp);
            return result;
        } catch (Exception e) {
            result.put("publishSuccess", false);
            result.put("apiKeySynced", false);
            result.put("message", "发布并同步 API Key 失败: " + e.getMessage());
            return result;
        }
    }

    private String extractApiTokenFromImportResult(Map<String, Object> importResult) {
        if (importResult == null) return "";
        Object publishObj = importResult.get("publishAndApiKey");
        if (!(publishObj instanceof Map)) return "";
        Object tokenObj = ((Map<?, ?>) publishObj).get("apiToken");
        return tokenObj == null ? "" : String.valueOf(tokenObj).trim();
    }

    private String extractAppIdFromImportResult(Map<String, Object> importResult) {
        if (importResult == null) return "";
        Object appId = importResult.get("effectiveAppId");
        if (appId != null && !String.valueOf(appId).trim().isEmpty()) {
            return String.valueOf(appId).trim();
        }
        Object created = importResult.get("createdAppId");
        if (created != null && !String.valueOf(created).trim().isEmpty()) {
            return String.valueOf(created).trim();
        }
        return "";
    }

    private String getProjectDslAppId(Long projectId) {
        if (projectId == null || projectId <= 0) return "";
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            return p == null || p.getDifyDslAppId() == null ? "" : p.getDifyDslAppId().trim();
        } catch (Exception e) {
            log.warn("读取项目级 Dify AppId 失败 projectId={} err={}", projectId, e.getMessage());
            return "";
        }
    }

    private void saveProjectDslAppId(Long projectId, String appId) {
        if (projectId == null || projectId <= 0 || appId == null || appId.trim().isEmpty()) return;
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            if (p == null) return;
            String normalized = appId.trim();
            if (!normalized.equals(p.getDifyDslAppId())) {
                p.setDifyDslAppId(normalized);
                projectRepository.save(p);
            }
        } catch (Exception e) {
            log.warn("保存项目级 Dify AppId 失败 projectId={} err={}", projectId, e.getMessage());
        }
    }

    private Map<String, Object> importDslAndPublishWithAppId(String yamlContent, String appId, Long persistProjectId) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        if (yamlContent == null || yamlContent.trim().isEmpty()) {
            result.put("attempted", false);
            result.put("message", "yaml_content 为空");
            return result;
        }
        String apiUrl = read("DIFY_API_URL", "http://localhost:80/v1/chat-messages");
        String baseUrl = extractBase(apiUrl);
        AuthContext auth = getConsoleAuth(baseUrl);
        if (auth == null) {
            result.put("attempted", false);
            result.put("success", false);
            result.put("message", "未获取到 Dify Console 登录态");
            return result;
        }
        String endpoint = baseUrl + "/console/api/apps/imports";
        try {
            Map<String, Object> body = new LinkedHashMap<String, Object>();
            body.put("mode", "yaml-content");
            body.put("yaml_content", yamlContent);
            if (appId != null && !appId.trim().isEmpty()) {
                body.put("app_id", appId.trim());
            }
            JSONObject importResp = postConsoleJson(endpoint, auth, body);
            if (importResp == null) {
                result.put("attempted", true);
                result.put("success", false);
                result.put("message", "导入接口无响应");
                return result;
            }
            String status = importResp.getString("status");
            result.put("attempted", true);
            result.put("response", importResp);
            result.put("status", status == null ? "" : status);
            JSONObject finalResp = importResp;
            if ("pending".equalsIgnoreCase(status)) {
                String importId = importResp.getString("id");
                if (importId != null && !importId.isEmpty()) {
                    JSONObject confirmResp = postConsoleJson(baseUrl + "/console/api/apps/imports/" + importId + "/confirm",
                            auth, Collections.<String, Object>emptyMap());
                    result.put("confirmResponse", confirmResp);
                    if (confirmResp != null) {
                        finalResp = confirmResp;
                    }
                    String confirmStatus = confirmResp != null ? confirmResp.getString("status") : "";
                    result.put("success", "completed".equalsIgnoreCase(confirmStatus)
                            || "completed_with_warnings".equalsIgnoreCase(confirmStatus));
                } else {
                    result.put("success", false);
                }
            } else {
                result.put("success", "completed".equalsIgnoreCase(status)
                        || "completed_with_warnings".equalsIgnoreCase(status));
            }
            String effectiveAppId = appId == null ? "" : appId.trim();
            if (effectiveAppId.isEmpty() && Boolean.TRUE.equals(result.get("success"))) {
                effectiveAppId = extractAppIdFromImportResponse(finalResp, importResp);
            }
            result.put("effectiveAppId", effectiveAppId);
            if (persistProjectId != null && persistProjectId > 0
                    && effectiveAppId != null && !effectiveAppId.isEmpty()) {
                saveProjectDslAppId(persistProjectId, effectiveAppId);
            }
            if (effectiveAppId != null && !effectiveAppId.isEmpty() && Boolean.TRUE.equals(result.get("success"))) {
                Map<String, Object> publishAndKey = publishWorkflowAndSyncApiKey(baseUrl, auth, effectiveAppId, persistProjectId);
                result.put("publishAndApiKey", publishAndKey);
            } else {
                result.put("publishAndApiKey", Collections.singletonMap("attempted", false));
            }
            return result;
        } catch (Exception e) {
            result.put("attempted", true);
            result.put("success", false);
            result.put("message", "导入调用异常: " + e.getMessage());
            return result;
        }
    }

    private void saveProjectApiKey(Long projectId, String apiToken) {
        if (projectId == null || projectId <= 0 || apiToken == null || apiToken.trim().isEmpty()) return;
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            if (p == null) return;
            String normalized = apiToken.trim();
            if (!normalized.equals(p.getDifyApiKey())) {
                p.setDifyApiKey(normalized);
                projectRepository.save(p);
            }
        } catch (Exception e) {
            log.warn("保存项目级 Dify API Key 失败 projectId={} err={}", projectId, e.getMessage());
        }
    }

    private String extractFirstApiToken(JSONObject keysResp) {
        if (keysResp == null) return "";
        JSONArray data = keysResp.getJSONArray("data");
        if (data == null || data.isEmpty()) return "";
        JSONObject first = data.getJSONObject(0);
        if (first == null) return "";
        return first.getString("token");
    }

    private String extractAppIdFromImportResponse(JSONObject... responses) {
        if (responses == null) return "";
        for (JSONObject resp : responses) {
            if (resp == null) continue;
            String appId = firstNonBlank(resp.getString("app_id"), resp.getString("appId"));
            if (appId != null && !appId.isEmpty()) return appId;
            JSONObject data = resp.getJSONObject("data");
            if (data != null) {
                appId = firstNonBlank(data.getString("app_id"), data.getString("appId"), data.getString("id"));
                if (appId != null && !appId.isEmpty()) return appId;
            }
        }
        return "";
    }

    private boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }

    private JSONObject postConsoleJson(String endpoint, AuthContext auth, Map<String, Object> body) {
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            if (auth.authorization != null && !auth.authorization.isEmpty()) {
                conn.setRequestProperty("Authorization", auth.authorization);
            }
            if (auth.cookie != null && !auth.cookie.isEmpty()) {
                conn.setRequestProperty("Cookie", auth.cookie);
            }
            if (auth.csrfToken != null && !auth.csrfToken.isEmpty()) {
                conn.setRequestProperty("X-CSRF-Token", auth.csrfToken);
            }
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(15000);

            byte[] payload = JSON.toJSONString(body).getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload);
            }
            int code = conn.getResponseCode();
            String raw = readBody(code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream());
            if (code < 200 || code >= 300) {
                log.warn("调用 Dify console 接口失败 endpoint={} http={} body={}", endpoint, code, raw);
                return raw == null || raw.isEmpty() ? null : JSON.parseObject(raw);
            }
            return raw == null || raw.isEmpty() ? new JSONObject() : JSON.parseObject(raw);
        } catch (Exception e) {
            log.warn("调用 Dify console 接口异常 endpoint={} err={}", endpoint, e.getMessage());
            return null;
        }
    }

    private JSONObject getConsoleJson(String endpoint, AuthContext auth) {
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            if (auth.authorization != null && !auth.authorization.isEmpty()) {
                conn.setRequestProperty("Authorization", auth.authorization);
            }
            if (auth.cookie != null && !auth.cookie.isEmpty()) {
                conn.setRequestProperty("Cookie", auth.cookie);
            }
            if (auth.csrfToken != null && !auth.csrfToken.isEmpty()) {
                conn.setRequestProperty("X-CSRF-Token", auth.csrfToken);
            }
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(15000);
            int code = conn.getResponseCode();
            String raw = readBody(code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream());
            if (code < 200 || code >= 300) {
                log.warn("调用 Dify console GET 接口失败 endpoint={} http={} body={}", endpoint, code, raw);
                return raw == null || raw.isEmpty() ? null : JSON.parseObject(raw);
            }
            return raw == null || raw.isEmpty() ? new JSONObject() : JSON.parseObject(raw);
        } catch (Exception e) {
            log.warn("调用 Dify console GET 接口异常 endpoint={} err={}", endpoint, e.getMessage());
            return null;
        }
    }

    private AuthContext getConsoleAuth(String baseUrl) {
        long now = System.currentTimeMillis();
        if ((cachedConsoleToken != null || cachedConsoleCookieHeader != null) && now < cachedConsoleTokenExpireAt) {
            return new AuthContext("console_login_cached",
                    cachedConsoleToken != null ? "Bearer " + cachedConsoleToken : null,
                    cachedConsoleCookieHeader,
                    extractCookieToken(cachedConsoleCookieHeader, "csrf_token"));
        }
        synchronized (this) {
            now = System.currentTimeMillis();
            if ((cachedConsoleToken != null || cachedConsoleCookieHeader != null) && now < cachedConsoleTokenExpireAt) {
                return new AuthContext("console_login_cached",
                        cachedConsoleToken != null ? "Bearer " + cachedConsoleToken : null,
                        cachedConsoleCookieHeader,
                        extractCookieToken(cachedConsoleCookieHeader, "csrf_token"));
            }
            String username = read("Dify_UserName", read("DIFY_USERNAME", "")).trim();
            String email = read("Dify_Email", read("DIFY_EMAIL", "")).trim();
            if (email.isEmpty() && username.contains("@")) {
                email = username;
            }
            String password = read("Dify_Password", read("DIFY_PASSWORD", "")).trim();
            if (email.isEmpty() || password.isEmpty()) {
                return null;
            }
            LoginAuthResult auth = loginConsoleAndGetAuth(baseUrl, email, password);
            if (auth != null && (auth.accessToken != null || auth.cookieHeader != null)) {
                cachedConsoleToken = auth.accessToken;
                cachedConsoleCookieHeader = auth.cookieHeader;
                cachedConsoleTokenExpireAt = System.currentTimeMillis() + 45 * 60 * 1000L;
                return new AuthContext("console_login",
                        auth.accessToken != null ? "Bearer " + auth.accessToken : null,
                        auth.cookieHeader,
                        auth.csrfToken);
            }
            return null;
        }
    }

    private LoginAuthResult loginConsoleAndGetAuth(String baseUrl, String email, String password) {
        String endpoint = baseUrl + "/console/api/login";
        String encodedPassword = Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8));
        LoginAuthResult token = loginConsoleAndGetTokenOnce(endpoint, email, encodedPassword, true);
        if (token != null && token.hasAnyAuth()) return token;
        return loginConsoleAndGetTokenOnce(endpoint, email, password, false);
    }

    private LoginAuthResult loginConsoleAndGetTokenOnce(String endpoint, String email, String passwordValue, boolean encoded) {
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(8000);

            Map<String, Object> body = new LinkedHashMap<String, Object>();
            body.put("email", email);
            body.put("password", passwordValue);
            body.put("remember_me", false);
            byte[] payload = JSON.toJSONString(body).getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload);
            }

            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                log.debug("Dify console 登录失败 HTTP {}，endpoint={}，passwordEncoded={}", code, endpoint, encoded);
                return null;
            }
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) sb.append(line);
            }
            JSONObject resp = JSON.parseObject(sb.toString());
            String tokenInBody = firstNonBlank(
                    resp.getString("access_token"),
                    resp.getString("token"),
                    resp.getJSONObject("data") != null ? resp.getJSONObject("data").getString("access_token") : null,
                    resp.getJSONObject("data") != null ? resp.getJSONObject("data").getString("token") : null
            );
            LoginAuthResult result = new LoginAuthResult();
            if (tokenInBody != null && !tokenInBody.isEmpty()) {
                result.accessToken = tokenInBody;
            }
            Map<String, List<String>> headerFields = conn.getHeaderFields();
            List<String> setCookies = new ArrayList<String>();
            for (Map.Entry<String, List<String>> entry : headerFields.entrySet()) {
                String k = entry.getKey();
                if (k != null && "set-cookie".equalsIgnoreCase(k) && entry.getValue() != null) {
                    setCookies.addAll(entry.getValue());
                }
            }
            String cookieHeader = buildCookieHeader(setCookies);
            String accessTokenInCookie = extractCookieToken(cookieHeader, "access_token");
            if (result.accessToken == null && accessTokenInCookie != null && !accessTokenInCookie.isEmpty()) {
                result.accessToken = accessTokenInCookie;
            }
            result.cookieHeader = cookieHeader;
            result.csrfToken = extractCookieToken(cookieHeader, "csrf_token");
            if (result.hasAnyAuth()) return result;

            String authHeader = conn.getHeaderField("Authorization");
            if (authHeader != null && authHeader.toLowerCase(Locale.ROOT).startsWith("bearer ")) {
                result.accessToken = authHeader.substring("bearer ".length()).trim();
                return result;
            }
            return null;
        } catch (Exception e) {
            log.debug("Dify console 登录异常 endpoint={} passwordEncoded={} err={}", endpoint, encoded, e.getMessage());
            return null;
        }
    }

    private String buildCookieHeader(List<String> setCookies) {
        if (setCookies == null || setCookies.isEmpty()) return null;
        List<String> kvs = new ArrayList<String>();
        for (String row : setCookies) {
            if (row == null || row.isEmpty()) continue;
            String[] parts = row.split(";", 2);
            if (parts.length == 0) continue;
            String kv = parts[0].trim();
            if (!kv.contains("=")) continue;
            kvs.add(kv);
        }
        if (kvs.isEmpty()) return null;
        return String.join("; ", kvs);
    }

    private String extractCookieToken(String cookieHeader, String key) {
        if (cookieHeader == null || cookieHeader.isEmpty() || key == null || key.isEmpty()) return null;
        String[] parts = cookieHeader.split(";");
        for (String part : parts) {
            String trimmed = part.trim();
            if (trimmed.startsWith(key + "=")) {
                String value = trimmed.substring((key + "=").length()).trim();
                return value.isEmpty() ? null : value;
            }
        }
        return null;
    }

    private String extractBase(String apiUrl) {
        if (apiUrl == null) return "http://localhost:80";
        int idx = apiUrl.indexOf("/v1/");
        return idx > 0 ? apiUrl.substring(0, idx) : "http://localhost:80";
    }

    private Path locateDslFile() {
        Path cwd = Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath();
        List<Path> candidates = Arrays.asList(
                cwd.resolve(DEFAULT_DSL_RELATIVE_PATH),
                cwd.resolve("../" + DEFAULT_DSL_RELATIVE_PATH),
                cwd.resolve("../../" + DEFAULT_DSL_RELATIVE_PATH)
        );
        for (Path p : candidates) {
            if (Files.exists(p) && Files.isRegularFile(p)) return p.normalize();
        }
        return null;
    }

    private String readFileAsString(Path path) throws Exception {
        byte[] bytes = Files.readAllBytes(path);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private String readBody(InputStream inputStream) {
        if (inputStream == null) return "";
        try (BufferedReader br = new BufferedReader(new InputStreamReader(inputStream, StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private String firstNonBlank(String... values) {
        if (values == null) return null;
        for (String v : values) {
            if (v != null && !v.trim().isEmpty()) return v.trim();
        }
        return null;
    }

    private String read(String key, String defaultVal) {
        return envRepo.findByVarName(key)
                .filter(e -> e.isEnabled() && e.getVarValue() != null && !e.getVarValue().isEmpty())
                .map(EnvVariable::getVarValue)
                .orElse(defaultVal);
    }

    private void write(String key, String value, String desc) {
        EnvVariable ev = envRepo.findByVarName(key).orElse(new EnvVariable());
        ev.setVarName(key);
        ev.setVarValue(value == null ? "" : value.trim());
        ev.setVarType("STRING");
        ev.setEnabled(true);
        if (ev.getVarDescription() == null || ev.getVarDescription().isEmpty()) {
            ev.setVarDescription(desc);
        }
        envRepo.save(ev);
    }

    private static class LoginAuthResult {
        String accessToken;
        String cookieHeader;
        String csrfToken;

        boolean hasAnyAuth() {
            return (accessToken != null && !accessToken.isEmpty())
                    || (cookieHeader != null && !cookieHeader.isEmpty());
        }
    }

    private static class AuthContext {
        final String name;
        final String authorization;
        final String cookie;
        final String csrfToken;

        AuthContext(String name, String authorization, String cookie, String csrfToken) {
            this.name = name;
            this.authorization = authorization;
            this.cookie = cookie;
            this.csrfToken = csrfToken;
        }
    }
}
