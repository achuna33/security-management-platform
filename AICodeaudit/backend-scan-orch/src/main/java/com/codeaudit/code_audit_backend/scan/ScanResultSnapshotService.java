package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.annotation.PostConstruct;
import javax.persistence.EntityManager;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 重扫结果快照（backup → delete → restore/cleanup）：
 * 全量/覆盖重扫在 PREPARE 阶段删光项目漏洞与组件快照，分析中途失败即历史结果丢失
 * （2026-10 整改：原流程无补偿）。本服务在删除前把行序列化为 JSONL 落盘，
 * 扫描成功收尾清理；失败/超时/取消/中断时恢复——恢复幂等，可安全重试。
 *
 * 崩溃与重试安全：快照文件存在即视为"删除前历史的权威副本"——backupProject 直接
 * 复用不再覆盖（DB 已被上一轮清空，重新备份只会备份到空集），直到某轮扫描成功
 * 走 cleanup 才消费。写入先落临时文件再原子 rename。
 *
 * 已知取舍：恢复经 JPA saveAll，IDENTITY 主键可能重新生成（原 id 不保证保留）。
 * 台账（ProjectFinding）按指纹关联、AI 结论按 TODO-089 指纹回填，均不受 id 变化影响；
 * finding_evidence 的 vulnerability_id 悬挂在原重扫流程中已存在，本服务不使其恶化。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ScanResultSnapshotService {

    private static final String SNAPSHOT_DIR = "scan-result-snapshots";
    private static final String SNAPSHOT_FILE = "snapshot.jsonl";
    private static final String KEY_PROJECT_ID = "__projectId";
    private static final String KEY_TASK_ID = "__taskId";
    private static final String KEY_COMPONENT_ID = "__componentId";
    private static final String KEY_ROW_TYPE = "__rowType";

    private static final String TYPE_VULNERABILITY = "vulnerability";
    private static final String TYPE_COMPONENT = "component";
    private static final String TYPE_COMPONENT_VULN = "componentVuln";

    /** 关联实体（project/auditTask/component）平展为 id，恢复时以 EntityManager 引用重挂。 */
    @JsonIgnoreProperties({"project", "auditTask", "component"})
    private static abstract class RelationHidingMixin {
    }

    private final VulnerabilityRepository vulnerabilityRepository;
    private final ProjectComponentRepository projectComponentRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final EntityManager entityManager;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    private final ObjectMapper mapper = new ObjectMapper();

    @PostConstruct
    void initMapper() {
        mapper.registerModule(new JavaTimeModule());
        mapper.disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        mapper.addMixIn(Vulnerability.class, RelationHidingMixin.class);
        mapper.addMixIn(ProjectComponent.class, RelationHidingMixin.class);
        mapper.addMixIn(ComponentVulnerability.class, RelationHidingMixin.class);
    }

    /**
     * 删除前备份；快照文件已存在时为 no-op（复用权威历史，见类注释）。
     * 返回本次实际写入的行数（复用时返回 0）。
     */
    public int backupProject(Long projectId) {
        if (projectId == null) {
            return 0;
        }
        Path target = snapshotFile(projectId);
        if (Files.exists(target)) {
            log.info("[重扫快照] 存在未消费快照，复用（不覆盖）projectId={} file={}", projectId, target);
            return 0;
        }
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        int vulnCount = 0;
        int componentCount = 0;
        int componentVulnCount = 0;
        try {
            for (Vulnerability row : vulnerabilityRepository.findByProjectId(projectId)) {
                rows.add(flatten(TYPE_VULNERABILITY, row,
                        row.getProject() != null ? row.getProject().getId() : null,
                        row.getAuditTask() != null ? row.getAuditTask().getId() : null));
                vulnCount++;
            }
            for (ProjectComponent row : projectComponentRepository.findByProject_Id(projectId)) {
                rows.add(flatten(TYPE_COMPONENT, row, projectId,
                        row.getAuditTask() != null ? row.getAuditTask().getId() : null));
                componentCount++;
            }
            for (ComponentVulnerability row : componentVulnerabilityRepository.findByProject_Id(projectId)) {
                Map<String, Object> flat = flatten(TYPE_COMPONENT_VULN, row, projectId,
                        row.getAuditTask() != null ? row.getAuditTask().getId() : null);
                flat.put(KEY_COMPONENT_ID, row.getComponent() != null ? row.getComponent().getId() : null);
                rows.add(flat);
                componentVulnCount++;
            }
        } catch (Exception e) {
            log.warn("[重扫快照] 读取项目行失败，跳过备份 projectId={}: {}", projectId, e.getMessage());
            return 0;
        }
        try {
            writeAtomically(target, rows);
        } catch (IOException e) {
            log.warn("[重扫快照] 快照写盘失败，跳过备份 projectId={}: {}", projectId, e.getMessage());
            return 0;
        }
        log.info("[重扫快照] 已备份 projectId={} 漏洞={} 组件={} 组件漏洞={} file={}",
                projectId, vulnCount, componentCount, componentVulnCount, target);
        return rows.size();
    }

    /**
     * 失败恢复：清掉本轮可能已插入的新行，从快照重插历史行。无快照时 no-op。
     * 事务内执行；恢复后快照文件保留（下一轮覆盖重扫的 backupProject 仍复用它）。
     */
    @Transactional
    public int restoreProject(Long projectId) {
        if (projectId == null) {
            return 0;
        }
        Path source = snapshotFile(projectId);
        if (!Files.exists(source)) {
            return 0;
        }
        List<Map<String, Object>> rows;
        try {
            rows = readSnapshot(source);
        } catch (IOException e) {
            log.error("[重扫快照] 快照读取失败，历史结果无法恢复 projectId={}: {}", projectId, e.getMessage());
            return 0;
        }
        // 对齐删除面：先清本轮新行，再恢复历史
        vulnerabilityRepository.deleteByProjectId(projectId);
        componentVulnerabilityRepository.deleteByProject_Id(projectId);
        projectComponentRepository.deleteByProject_Id(projectId);
        int restored = 0;
        int failed = 0;
        for (Map<String, Object> row : rows) {
            try {
                persistRow(projectId, row);
                restored++;
            } catch (Exception e) {
                failed++;
                log.warn("[重扫快照] 单行恢复失败 projectId={} row={}: {}",
                        projectId, row.get("id"), e.getMessage());
            }
        }
        log.info("[重扫快照] 恢复完成 projectId={} restored={} failed={} total={}",
                projectId, restored, failed, rows.size());
        return restored;
    }

    /** 扫描成功收尾：快照使命完成，删除文件。 */
    public void cleanupProject(Long projectId) {
        if (projectId == null) {
            return;
        }
        try {
            Files.deleteIfExists(snapshotFile(projectId));
        } catch (IOException e) {
            log.warn("[重扫快照] 清理失败 projectId={}: {}", projectId, e.getMessage());
        }
    }

    Path snapshotFile(Long projectId) {
        Path base = Paths.get(uploadFilePath == null || uploadFilePath.isEmpty()
                ? System.getProperty("java.io.tmpdir") : uploadFilePath);
        return base.resolve(SNAPSHOT_DIR).resolve("project-" + projectId).resolve(SNAPSHOT_FILE);
    }

    private void persistRow(Long projectId, Map<String, Object> row) {
        Long rowProjectId = asLong(row.remove(KEY_PROJECT_ID));
        Long rowTaskId = asLong(row.remove(KEY_TASK_ID));
        Long rowComponentId = asLong(row.remove(KEY_COMPONENT_ID));
        String rowType = String.valueOf(row.remove(KEY_ROW_TYPE));
        Long effectiveProjectId = rowProjectId != null ? rowProjectId : projectId;
        if (TYPE_COMPONENT_VULN.equals(rowType)) {
            ComponentVulnerability entity = mapper.convertValue(row, ComponentVulnerability.class);
            entity.setProject(reference(Project.class, effectiveProjectId));
            if (rowTaskId != null) {
                entity.setAuditTask(reference(AuditTask.class, rowTaskId));
            }
            if (rowComponentId != null) {
                entity.setComponent(reference(ProjectComponent.class, rowComponentId));
            }
            componentVulnerabilityRepository.save(entity);
            return;
        }
        if (TYPE_COMPONENT.equals(rowType)) {
            ProjectComponent entity = mapper.convertValue(row, ProjectComponent.class);
            entity.setProject(reference(Project.class, effectiveProjectId));
            if (rowTaskId != null) {
                entity.setAuditTask(reference(AuditTask.class, rowTaskId));
            }
            projectComponentRepository.save(entity);
            return;
        }
        Vulnerability entity = mapper.convertValue(row, Vulnerability.class);
        entity.setProject(reference(Project.class, effectiveProjectId));
        if (rowTaskId != null) {
            entity.setAuditTask(reference(AuditTask.class, rowTaskId));
        }
        // severity 大小写归一 + detected_time NOT NULL 兜底（快照行缺失时防 500）
        String normalizedSeverity = com.codeaudit.code_audit_backend.finding.FindingSeverity
                .lenient(entity.getSeverity());
        if (normalizedSeverity != null) {
            entity.setSeverity(normalizedSeverity);
        }
        if (entity.getDetectedTime() == null) {
            entity.setDetectedTime(java.time.LocalDateTime.now());
        }
        vulnerabilityRepository.save(entity);
    }

    private Map<String, Object> flatten(String rowType, Object row, Long projectId, Long taskId) {
        Map<String, Object> map = mapper.convertValue(row,
                mapper.getTypeFactory().constructMapType(HashMap.class, String.class, Object.class));
        map.put(KEY_ROW_TYPE, rowType);
        map.put(KEY_PROJECT_ID, projectId);
        map.put(KEY_TASK_ID, taskId);
        return map;
    }

    private <T> T reference(Class<T> type, Long id) {
        return id != null ? entityManager.getReference(type, id) : null;
    }

    private void writeAtomically(Path target, List<Map<String, Object>> rows) throws IOException {
        Files.createDirectories(target.getParent());
        Path temp = target.resolveSibling(target.getFileName() + ".tmp");
        try (BufferedWriter writer = Files.newBufferedWriter(temp, StandardCharsets.UTF_8)) {
            for (Map<String, Object> row : rows) {
                writer.write(mapper.writeValueAsString(row));
                writer.write('\n');
            }
        }
        Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    private List<Map<String, Object>> readSnapshot(Path source) throws IOException {
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        try (BufferedReader reader = Files.newBufferedReader(source, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.trim().isEmpty()) {
                    continue;
                }
                rows.add(mapper.readValue(line,
                        mapper.getTypeFactory().constructMapType(HashMap.class, String.class, Object.class)));
            }
        }
        return rows;
    }

    private static Long asLong(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Number) {
            return Long.valueOf(((Number) value).longValue());
        }
        try {
            return Long.valueOf(String.valueOf(value));
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
