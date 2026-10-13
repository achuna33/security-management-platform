package com.codeaudit.code_audit_backend.alert.rule;

import com.codeaudit.code_audit_backend.alert.AlertSignal;
import com.codeaudit.code_audit_backend.entity.CodeStoreImportState;
import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * TODO-128 L1（R4）：内容库导入失败告警规则——FAILED 即 breach（warning），
 * READY/RUNNING 发恢复信号，导入状态语义与去抖 1 轮（AlertProperties.debounceRoundsFor）。
 */
class CodeStoreImportFailedRuleTest {

    private CodeStoreImportStateRepository importStateRepository;
    private CodeStoreImportFailedRule rule;

    @BeforeEach
    void setUp() {
        importStateRepository = mock(CodeStoreImportStateRepository.class);
        rule = new CodeStoreImportFailedRule(importStateRepository);
    }

    private CodeStoreImportState state(Long projectId, String status, String error) {
        CodeStoreImportState s = new CodeStoreImportState();
        s.setProjectId(projectId);
        s.setFileUuid("uuid-" + projectId + ".zip");
        s.setStatus(status);
        s.setBlobBackend("object");
        s.setErrorMessage(error);
        s.setEntryCount(0);
        return s;
    }

    @Test
    void failed导入_breach且带错误信息() {
        when(importStateRepository.findAll()).thenReturn(Collections.singletonList(
                state(69L, CodeStoreImportState.STATUS_FAILED, "object store put io error: Connection refused")));
        List<AlertSignal> signals = rule.collect();
        assertEquals(1, signals.size());
        AlertSignal signal = signals.get(0);
        assertEquals(AlertRecord.RULE_CODESTORE_IMPORT_FAILED, signal.getRuleKey());
        assertTrue(signal.isBreach());
        assertEquals(AlertRecord.SEVERITY_WARNING, signal.getSeverity());
        assertEquals("codestore-import:p69", signal.getDedupKey());
        assertTrue(signal.getSummaryText().contains("69"));
        assertTrue(signal.getSummaryText().contains("Connection refused"));
    }

    @Test
    void ready导入_发恢复信号不带告警文案() {
        when(importStateRepository.findAll()).thenReturn(Collections.singletonList(
                state(69L, CodeStoreImportState.STATUS_READY, null)));
        List<AlertSignal> signals = rule.collect();
        assertEquals(1, signals.size());
        assertFalse(signals.get(0).isBreach());
        assertNull(signals.get(0).getSummaryText());
    }

    @Test
    void 无导入记录_不发信号() {
        when(importStateRepository.findAll()).thenReturn(Collections.<CodeStoreImportState>emptyList());
        assertTrue(rule.collect().isEmpty());
    }

    @Test
    void 混合状态_逐项目独立判定() {
        when(importStateRepository.findAll()).thenReturn(Arrays.asList(
                state(61L, CodeStoreImportState.STATUS_FAILED, "boom"),
                state(63L, CodeStoreImportState.STATUS_READY, null)));
        List<AlertSignal> signals = rule.collect();
        assertEquals(2, signals.size());
        assertTrue(signals.get(0).isBreach());
        assertFalse(signals.get(1).isBreach());
    }

    @Test
    void 去抖轮数为1_事实性状态立即触发() {
        assertEquals(1, new com.codeaudit.code_audit_backend.alert.AlertProperties()
                .debounceRoundsFor(AlertRecord.RULE_CODESTORE_IMPORT_FAILED));
    }
}
