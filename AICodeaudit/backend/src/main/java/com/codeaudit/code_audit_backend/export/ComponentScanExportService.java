package com.codeaudit.code_audit_backend.export;

import com.codeaudit.code_audit_backend.component.ComponentScanQueryService;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class ComponentScanExportService {

    private final ComponentScanQueryService componentScanQueryService;
    private final AuditTaskRepository auditTaskRepository;

    public ExportPayload export(Long projectId, Long taskId, String format, String ecosystem) {
        if (projectId == null) {
            throw new ComponentScanExportException(400, "请提供 projectId");
        }
        if (taskId != null) {
            AuditTask task = auditTaskRepository.findById(taskId)
                    .orElseThrow(() -> new ComponentScanExportException(404, "任务不存在: " + taskId));
            if (task.getStatus() != AuditTask.TaskStatus.success) {
                throw new ComponentScanExportException(
                        409, "任务尚未成功完成，当前状态: " + task.getStatus());
            }
            if (task.getProject() != null && !projectId.equals(task.getProject().getId())) {
                throw new ComponentScanExportException(400, "taskId 与 projectId 不匹配");
            }
        }

        Map<String, Object> scan = componentScanQueryService.getProjectComponentScan(projectId, taskId, ecosystem);
        String normalizedFormat = format == null ? "csv" : format.trim().toLowerCase();
        String fileName = "component-vulns-" + System.currentTimeMillis();

        if ("json".equals(normalizedFormat)) {
            byte[] body = com.alibaba.fastjson2.JSON.toJSONBytes(scan, com.alibaba.fastjson2.JSONWriter.Feature.PrettyFormat);
            return new ExportPayload(body, MediaType.APPLICATION_JSON, fileName + ".json");
        }

        StringBuilder csv = new StringBuilder();
        csv.append("ecosystem,packageName,version,scope,direct,versionResolved,resolutionSource,sourcePath,reachable,vulnId,severity,cvssScore,summary,dataSource,matchConfidence,status,detailsUrl\n");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> components = (List<Map<String, Object>>) scan.get("components");
        if (components != null) {
            for (Map<String, Object> component : components) {
                @SuppressWarnings("unchecked")
                List<Map<String, Object>> findings = (List<Map<String, Object>>) component.get("findings");
                if (findings == null || findings.isEmpty()) {
                    appendCsvRow(csv, component, null);
                    continue;
                }
                for (Map<String, Object> finding : findings) {
                    appendCsvRow(csv, component, finding);
                }
            }
        }
        return new ExportPayload(
                csv.toString().getBytes(StandardCharsets.UTF_8),
                new MediaType("text", "csv", StandardCharsets.UTF_8),
                fileName + ".csv");
    }

    private void appendCsvRow(StringBuilder csv, Map<String, Object> component, Map<String, Object> finding) {
        csv.append(safeCsv(component.get("ecosystem")))
                .append(",").append(safeCsv(component.get("packageName")))
                .append(",").append(safeCsv(component.get("version")))
                .append(",").append(safeCsv(component.get("scope")))
                .append(",").append(safeCsv(component.get("direct")))
                .append(",").append(safeCsv(component.get("versionResolved")))
                .append(",").append(safeCsv(component.get("resolutionSource")))
                .append(",").append(safeCsv(component.get("sourcePath")))
                .append(",").append(safeCsv(resolveReachable(component, finding)));
        if (finding == null) {
            csv.append(",,,,,,,\n");
            return;
        }
        csv.append(",").append(safeCsv(finding.get("vulnId")))
                .append(",").append(safeCsv(finding.get("severity")))
                .append(",").append(safeCsv(finding.get("cvssScore")))
                .append(",").append(safeCsv(finding.get("summary")))
                .append(",").append(safeCsv(finding.get("dataSource")))
                .append(",").append(safeCsv(finding.get("matchConfidence")))
                .append(",").append(safeCsv(finding.get("status")))
                .append(",").append(safeCsv(finding.get("detailsUrl")))
                .append("\n");
    }

    private Object resolveReachable(Map<String, Object> component, Map<String, Object> finding) {
        if (finding != null && finding.get("reachable") != null) {
            return finding.get("reachable");
        }
        return component.get("reachable");
    }

    private String safeCsv(Object value) {
        if (value == null) {
            return "";
        }
        String text = String.valueOf(value);
        if (!StringUtils.hasText(text)) {
            return "";
        }
        if (text.contains(",") || text.contains("\"") || text.contains("\n")) {
            return "\"" + text.replace("\"", "\"\"") + "\"";
        }
        return text;
    }

    public static class ExportPayload {
        private final byte[] body;
        private final MediaType mediaType;
        private final String fileName;

        public ExportPayload(byte[] body, MediaType mediaType, String fileName) {
            this.body = body;
            this.mediaType = mediaType;
            this.fileName = fileName;
        }

        public byte[] getBody() {
            return body;
        }

        public MediaType getMediaType() {
            return mediaType;
        }

        public String getFileName() {
            return fileName;
        }
    }

    public static class ComponentScanExportException extends RuntimeException {
        private final int status;

        public ComponentScanExportException(int status, String message) {
            super(message);
            this.status = status;
        }

        public int getStatus() {
            return status;
        }
    }
}
