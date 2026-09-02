package com.codeaudit.code_audit_backend.audit.report;

import com.codeaudit.code_audit_backend.model.Vulnerability;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@Component
public class ReportContextBuilder {

    public ReportContext build(Long projectId, String projectName, List<Vulnerability> vulns) {
        List<Vulnerability> audited = vulns.stream()
                .filter(v -> v.getAiAuditResult() != null && !v.getAiAuditResult().isEmpty())
                .collect(Collectors.toList());

        Map<String, Long> bySeverity = vulns.stream()
                .collect(Collectors.groupingBy(
                        v -> v.getSeverity() != null ? v.getSeverity().toUpperCase() : "UNKNOWN",
                        Collectors.counting()
                ));

        StringBuilder sb = new StringBuilder();
        sb.append("项目名称：").append(projectName != null ? projectName : "未知项目").append("\n");
        sb.append("项目ID：").append(projectId).append("\n");
        sb.append("漏洞总数：").append(vulns.size()).append("\n");
        sb.append("已AI审计：").append(audited.size()).append("\n");

        bySeverity.forEach((sev, cnt) ->
                sb.append(sev).append("：").append(cnt).append("个\n"));

        sb.append("\n=== 漏洞详情 ===\n");
        for (int i = 0; i < audited.size(); i++) {
            Vulnerability v = audited.get(i);
            sb.append("\n--- 漏洞 ").append(i + 1).append(" ---\n");
            sb.append("漏洞ID：").append(v.getId()).append("\n");
            sb.append("类型：").append(nullSafe(v.getType())).append("\n");
            sb.append("严重级别：").append(nullSafe(v.getSeverity())).append("\n");
            sb.append("文件：").append(nullSafe(v.getFile())).append("\n");
            sb.append("行号：").append(nullSafe(v.getLine())).append("\n");
            sb.append("方法：").append(nullSafe(v.getMethodName())).append("\n");
            sb.append("描述：").append(nullSafe(v.getDescription())).append("\n");
            sb.append("AI结论：").append(nullSafe(v.getAiAuditConclusion())).append("\n");
            sb.append("AI分析：").append(truncate(v.getAiAuditResult(), 800)).append("\n");
            if (v.getCallGraph() != null && !v.getCallGraph().isEmpty()) {
                sb.append("调用链：").append(truncate(v.getCallGraph(), 400)).append("\n");
            }
            if (v.getRecommendation() != null && !v.getRecommendation().isEmpty()) {
                sb.append("建议：").append(truncate(v.getRecommendation(), 400)).append("\n");
            }
        }

        String contextText = sb.toString();
        String summary = buildSummary(projectName, vulns.size(), audited.size(), bySeverity);

        return new ReportContext(contextText, summary, audited.size(), vulns.size());
    }

    private String buildSummary(String projectName, int total, int audited,
                                 Map<String, Long> bySeverity) {
        StringBuilder sb = new StringBuilder();
        sb.append("项目「").append(projectName != null ? projectName : "未知").append("」");
        sb.append("共检测到 ").append(total).append(" 个漏洞，");
        sb.append("其中 ").append(audited).append(" 个已完成AI审计。");
        long high = bySeverity.getOrDefault("HIGH", 0L) + bySeverity.getOrDefault("CRITICAL", 0L);
        long medium = bySeverity.getOrDefault("MEDIUM", 0L);
        long low = bySeverity.getOrDefault("LOW", 0L);
        sb.append("高危 ").append(high).append(" 个，");
        sb.append("中危 ").append(medium).append(" 个，");
        sb.append("低危 ").append(low).append(" 个。");
        return sb.toString();
    }

    private String nullSafe(String s) {
        return s != null ? s : "";
    }

    private String truncate(String s, int maxLen) {
        if (s == null) return "";
        return s.length() <= maxLen ? s : s.substring(0, maxLen) + "...[截断]";
    }

    public static class ReportContext {
        private final String fullContext;
        private final String summary;
        private final int auditedCount;
        private final int totalCount;

        public ReportContext(String fullContext, String summary, int auditedCount, int totalCount) {
            this.fullContext = fullContext;
            this.summary = summary;
            this.auditedCount = auditedCount;
            this.totalCount = totalCount;
        }

        public String getFullContext() { return fullContext; }
        public String getSummary() { return summary; }
        public int getAuditedCount() { return auditedCount; }
        public int getTotalCount() { return totalCount; }
    }
}
