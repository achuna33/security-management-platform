package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.AgentConversationLogRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Token 消耗使用统计（TODO-124）：OpsMonitor「Token 用量」面板数据源。
 * 数据取 agent_conversation_log 的 assistant 消息（全场景 LLM 调用均落此表，
 * 含 AI 审计 / 对话 / 报告；ai-mem 引擎用量在 analysis_runs.metrics_json，本期不并入）。
 * 鉴权与 SystemMonitorController 现状对齐（JWT；菜单键约束当前为前端侧）。
 */
@RestController
@RequestMapping("/api/system-monitor/token-usage")
public class TokenUsageController {

    private static final Logger log = LoggerFactory.getLogger(TokenUsageController.class);

    private final AgentConversationLogRepository conversationLogRepository;
    private final ProjectRepository projectRepository;

    public TokenUsageController(AgentConversationLogRepository conversationLogRepository,
                                ProjectRepository projectRepository) {
        this.conversationLogRepository = conversationLogRepository;
        this.projectRepository = projectRepository;
    }

    @GetMapping
    public ResponseEntity<Map<String, Object>> getTokenUsage(
            @RequestParam(value = "days", required = false, defaultValue = "30") int days) {
        int capped = Math.max(1, Math.min(days, 365));
        // [from, to) 按自然日对齐：days=N 覆盖最近 N 天（含今天）
        LocalDateTime to = LocalDate.now().plusDays(1).atStartOfDay();
        LocalDateTime from = to.minusDays(capped);

        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("days", Integer.valueOf(capped));
        body.put("from", from.toLocalDate().toString());
        body.put("to", to.toLocalDate().minusDays(1).toString());

        // 按场景聚合（同时给出全局 summary）
        long llmCalls = 0;
        long promptTokens = 0;
        long completionTokens = 0;
        long durationMs = 0;
        List<Map<String, Object>> byScene = new ArrayList<Map<String, Object>>();
        try {
            for (Object[] row : conversationLogRepository.aggregateTokenUsageByScene(from, to)) {
                String scene = String.valueOf(row[0]);
                Map<String, Object> s = new LinkedHashMap<String, Object>();
                s.put("scene", scene);
                s.put("sceneLabel", "audit".equals(scene) ? "AI 审计" : "对话 / 报告");
                long calls = asLong(row[1]);
                long p = asLong(row[2]);
                long c = asLong(row[3]);
                s.put("llmCalls", Long.valueOf(calls));
                s.put("promptTokens", Long.valueOf(p));
                s.put("completionTokens", Long.valueOf(c));
                s.put("totalTokens", Long.valueOf(p + c));
                s.put("durationMs", asLong(row[4]));
                byScene.add(s);
                llmCalls += calls;
                promptTokens += p;
                completionTokens += c;
                durationMs += asLong(row[4]);
            }
        } catch (Exception e) {
            log.warn("token 用量场景聚合失败: {}", e.getMessage());
        }
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("llmCalls", Long.valueOf(llmCalls));
        summary.put("promptTokens", Long.valueOf(promptTokens));
        summary.put("completionTokens", Long.valueOf(completionTokens));
        summary.put("totalTokens", Long.valueOf(promptTokens + completionTokens));
        summary.put("durationMs", Long.valueOf(durationMs));
        body.put("summary", summary);
        body.put("byScene", byScene);

        // 按日趋势（缺失日补零，前端图表连续）
        Map<String, long[]> dailyMap = new LinkedHashMap<String, long[]>();
        for (int i = capped - 1; i >= 0; i--) {
            dailyMap.put(to.minusDays(i + 1).toLocalDate().toString(), new long[3]);
        }
        try {
            for (Object[] row : conversationLogRepository.aggregateTokenUsageDaily(from, to)) {
                String date = toLocalDateString(row[0]);
                long[] slot = dailyMap.get(date);
                if (slot != null) {
                    slot[0] = asLong(row[1]);
                    slot[1] = asLong(row[2]);
                    slot[2] = asLong(row[3]);
                }
            }
        } catch (Exception e) {
            log.warn("token 用量按日聚合失败: {}", e.getMessage());
        }
        List<Map<String, Object>> daily = new ArrayList<Map<String, Object>>();
        for (Map.Entry<String, long[]> entry : dailyMap.entrySet()) {
            Map<String, Object> d = new LinkedHashMap<String, Object>();
            d.put("date", entry.getKey());
            d.put("llmCalls", Long.valueOf(entry.getValue()[0]));
            d.put("promptTokens", Long.valueOf(entry.getValue()[1]));
            d.put("completionTokens", Long.valueOf(entry.getValue()[2]));
            daily.add(d);
        }
        body.put("daily", daily);

        // 按模型（totalTokens 降序）
        List<Map<String, Object>> byModel = new ArrayList<Map<String, Object>>();
        try {
            for (Object[] row : conversationLogRepository.aggregateTokenUsageByModel(from, to)) {
                Map<String, Object> m = new LinkedHashMap<String, Object>();
                m.put("model", row[0] != null ? String.valueOf(row[0]) : "未知模型");
                m.put("llmCalls", asLong(row[1]));
                m.put("promptTokens", asLong(row[2]));
                m.put("completionTokens", asLong(row[3]));
                m.put("totalTokens", Long.valueOf(asLong(row[2]) + asLong(row[3])));
                m.put("durationMs", asLong(row[4]));
                byModel.add(m);
            }
            byModel.sort(Comparator.comparingLong(m -> -((Long) m.get("totalTokens")).longValue()));
        } catch (Exception e) {
            log.warn("token 用量按模型聚合失败: {}", e.getMessage());
        }
        summary.put("models", Integer.valueOf(byModel.size()));
        body.put("byModel", byModel);

        // 按项目（totalTokens 降序；项目名经 projects 表补齐，已删项目显示 #id）
        List<Map<String, Object>> byProject = new ArrayList<Map<String, Object>>();
        List<Long> projectIds = new ArrayList<Long>();
        try {
            for (Object[] row : conversationLogRepository.aggregateTokenUsageByProject(from, to)) {
                Map<String, Object> p = new LinkedHashMap<String, Object>();
                Long projectId = (Long) row[0];
                p.put("projectId", projectId);
                p.put("llmCalls", asLong(row[1]));
                p.put("promptTokens", asLong(row[2]));
                p.put("completionTokens", asLong(row[3]));
                p.put("totalTokens", Long.valueOf(asLong(row[2]) + asLong(row[3])));
                byProject.add(p);
                if (projectId != null) {
                    projectIds.add(projectId);
                }
            }
        } catch (Exception e) {
            log.warn("token 用量按项目聚合失败: {}", e.getMessage());
        }
        Map<Long, String> projectNames = new HashMap<Long, String>();
        try {
            for (Project project : projectRepository.findAllById(projectIds)) {
                projectNames.put(project.getId(), project.getName());
            }
        } catch (Exception e) {
            log.warn("项目名补齐失败: {}", e.getMessage());
        }
        for (Map<String, Object> p : byProject) {
            Long projectId = (Long) p.get("projectId");
            String name = projectId == null ? null : projectNames.get(projectId);
            p.put("projectName", name != null ? name : (projectId != null ? "#" + projectId : "无项目归因"));
        }
        byProject.sort(Comparator.comparingLong(p -> -((Long) p.get("totalTokens")).longValue()));
        summary.put("projects", Integer.valueOf(byProject.size()));
        body.put("byProject", byProject);

        return ResponseEntity.ok(body);
    }

    private static long asLong(Object value) {
        if (value == null) {
            return 0L;
        }
        if (value instanceof Number) {
            return ((Number) value).longValue();
        }
        try {
            return Long.parseLong(String.valueOf(value));
        } catch (NumberFormatException e) {
            return 0L;
        }
    }

    /** MySQL DATE() 经 Hibernate 透出为 java.sql.Date；H2 等其它方言可能直接给 LocalDate/String。 */
    private static String toLocalDateString(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof LocalDate) {
            return value.toString();
        }
        if (value instanceof Date) {
            return new java.sql.Date(((Date) value).getTime()).toLocalDate().toString();
        }
        return String.valueOf(value);
    }
}
