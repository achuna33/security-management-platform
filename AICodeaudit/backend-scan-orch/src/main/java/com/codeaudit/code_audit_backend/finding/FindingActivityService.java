package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.FindingActivityLog;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class FindingActivityService {

    private final FindingActivityLogRepository findingActivityLogRepository;
    private final ObjectMapper objectMapper;

    @Transactional
    public void log(ProjectFinding finding,
                    String action,
                    Map<String, Object> before,
                    Map<String, Object> after,
                    String operator,
                    Long auditTaskId) {
        logAndReturn(finding, action, before, after, operator, auditTaskId);
    }

    /**
     * 同 {@link #log}，但把落库的流水行返回给调用方——「不认同 AI」「提交复测」这类只记流水的动作
     * 需要把这条流水回给前端就地渲染（结果体验重做）。
     */
    @Transactional
    public FindingActivityLog logAndReturn(ProjectFinding finding,
                                           String action,
                                           Map<String, Object> before,
                                           Map<String, Object> after,
                                           String operator,
                                           Long auditTaskId) {
        FindingActivityLog row = new FindingActivityLog();
        row.setFinding(finding);
        row.setAction(action);
        row.setBeforeJson(toJson(before));
        row.setAfterJson(toJson(after));
        row.setOperatorUsername(operator != null ? operator : "system");
        row.setAuditTaskId(auditTaskId);
        row.setCreatedAt(LocalDateTime.now());
        return findingActivityLogRepository.save(row);
    }

    public Map<String, Object> snapshotFinding(ProjectFinding finding) {
        Map<String, Object> map = new HashMap<String, Object>();
        if (finding == null) {
            return map;
        }
        map.put("status", finding.getStatus());
        map.put("severity", finding.getSeverity());
        map.put("assigneeUserId", finding.getAssigneeUserId());
        map.put("dueDate", finding.getDueDate() != null ? finding.getDueDate().toString() : null);
        map.put("remark", finding.getRemark());
        map.put("aiSuggestedStatus", finding.getAiSuggestedStatus());
        return map;
    }

    private String toJson(Map<String, Object> data) {
        if (data == null || data.isEmpty()) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(data);
        } catch (Exception ex) {
            return null;
        }
    }
}
