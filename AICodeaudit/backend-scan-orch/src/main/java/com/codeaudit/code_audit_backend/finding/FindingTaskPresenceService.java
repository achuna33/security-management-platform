package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.FindingTaskPresence;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.FindingTaskPresenceRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 任务-台账出现记录的读写入口（TODO-235）。JSON 编解码集中在这里，
 * 台账上的位置快照列与出现记录共用同一套方法。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class FindingTaskPresenceService {

    private static final TypeReference<Map<String, Object>> MAP_TYPE =
            new TypeReference<Map<String, Object>>() {
            };

    private final FindingTaskPresenceRepository repository;
    private final ObjectMapper objectMapper;

    public Set<Long> findingIdsPresentIn(Long taskId) {
        if (taskId == null) {
            return Collections.emptySet();
        }
        return new LinkedHashSet<Long>(repository.findFindingIdsByTaskId(taskId));
    }

    public boolean hasRecords(Long taskId) {
        return taskId != null && repository.existsByTaskId(taskId);
    }

    /** 某任务的全部出现记录（发现行已被后续扫描清理时，版本间差异从这里取数）。 */
    public List<FindingTaskPresence> records(Long taskId) {
        return taskId == null ? Collections.<FindingTaskPresence>emptyList() : repository.findByTaskId(taskId);
    }

    @Transactional
    public void record(Long projectId, AuditTask task, ProjectFinding finding, Map<String, Object> location) {
        if (projectId == null || task == null || task.getId() == null
                || finding == null || finding.getId() == null) {
            return;
        }
        FindingTaskPresence presence = new FindingTaskPresence();
        presence.setProjectId(projectId);
        presence.setFindingId(finding.getId());
        presence.setTaskId(task.getId());
        presence.setBranchName(task.getBranchName() != null ? task.getBranchName().trim() : null);
        presence.setEngine(task.getEngine());
        presence.setLocationJson(toJson(location));
        repository.save(presence);
    }

    public String toJson(Map<String, Object> value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(value);
        } catch (Exception ex) {
            log.warn("序列化台账位置/证据 JSON 失败: {}", ex.getMessage());
            return null;
        }
    }

    /** 解析失败或空串返回空 Map，调用方按「证据未知」处理。 */
    public Map<String, Object> readMap(String json) {
        if (!StringUtils.hasText(json)) {
            return Collections.emptyMap();
        }
        try {
            Map<String, Object> parsed = objectMapper.readValue(json, MAP_TYPE);
            return parsed != null ? parsed : Collections.<String, Object>emptyMap();
        } catch (Exception ex) {
            return Collections.emptyMap();
        }
    }

    public static String text(Map<String, Object> map, String key) {
        if (map == null) {
            return null;
        }
        Object value = map.get(key);
        return value != null ? String.valueOf(value) : null;
    }
}
