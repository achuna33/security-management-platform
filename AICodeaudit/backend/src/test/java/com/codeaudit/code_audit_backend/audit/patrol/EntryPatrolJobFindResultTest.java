package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.finding.CrossStreamMergeService;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 跨页反查的非 V2 路径（工作台整改第 27 条）：PHP 入口的逻辑键是「类名@方法」，按「文件#方法#」做前缀匹配
 * 永远对不上；现在先按结果行自带的「文件路径 + 方法名」精确找一行，找不到再退回原来的前缀匹配。
 */
@ExtendWith(MockitoExtension.class)
class EntryPatrolJobFindResultTest {

    @Mock private EntryPatrolJobRepository jobRepository;
    @Mock private EntryPatrolResultRepository resultRepository;
    @Mock private EntryPatrolOrchestrator entryPatrolOrchestrator;
    @Mock private EntryPatrolSettingsService entryPatrolSettingsService;
    @Mock private AiChatSessionService aiChatSessionService;
    @Mock private EntryInventoryService entryInventoryService;
    @Mock private CrossStreamMergeService crossStreamMergeService;
    @Mock private FindingMergeService findingMergeService;
    @Mock private EntryPatrolDeepAuditService entryPatrolDeepAuditService;

    private EntryPatrolJobService service;

    @BeforeEach
    void setUp() {
        service = new EntryPatrolJobService(jobRepository, resultRepository, entryPatrolOrchestrator,
                entryPatrolSettingsService, aiChatSessionService, entryInventoryService,
                crossStreamMergeService, findingMergeService, entryPatrolDeepAuditService);
    }

    @AfterEach
    void tearDown() {
        service.shutdownJobExecutor();
    }

    private static EntryPatrolResult row(long id, String logicalId, String filePath, String methodName, String verdict) {
        EntryPatrolResult row = new EntryPatrolResult();
        row.setId(id);
        row.setProjectId(196L);
        row.setLogicalId(logicalId);
        row.setFilePath(filePath);
        row.setMethodName(methodName);
        row.setVerdict(verdict);
        return row;
    }

    @Test
    void PHP入口按文件加方法名能反查到_不再依赖前缀匹配() {
        when(jobRepository.findFirstByProjectIdOrderByCreatedAtDescIdDesc(196L)).thenReturn(Optional.<com.codeaudit.code_audit_backend.model.EntryPatrolJob>empty());
        when(resultRepository.findLatestByProjectFileAndMethod(
                196L, "shopxo-2.0.0/application/admin/controller/Useraddress.php", "Save"))
                .thenReturn(row(9L, "UserAddress@Save",
                        "shopxo-2.0.0/application/admin/controller/Useraddress.php", "Save", "confirmed"));

        Map<String, Object> result = service.findResult(196L,
                " shopxo-2.0.0/application/admin/controller/Useraddress.php ", "Save");

        assertEquals("confirmed", result.get("verdict"));
        assertEquals("UserAddress@Save", result.get("logicalId"));
        verify(resultRepository, never()).findLatestByProjectAndPrefix(anyLong(), anyString());
    }

    @Test
    void 同名另一个文件的入口不会被当成它() {
        when(jobRepository.findFirstByProjectIdOrderByCreatedAtDescIdDesc(196L)).thenReturn(Optional.<com.codeaudit.code_audit_backend.model.EntryPatrolJob>empty());
        when(resultRepository.findLatestByProjectFileAndMethod(
                196L, "shopxo-2.0.0/application/api/controller/Useraddress.php", "Save"))
                .thenReturn(row(12L, "UserAddress@Save",
                        "shopxo-2.0.0/application/api/controller/Useraddress.php", "Save", "review"));

        Map<String, Object> result = service.findResult(196L,
                "shopxo-2.0.0/application/api/controller/Useraddress.php", "Save");

        assertEquals("review", result.get("verdict"));
        assertEquals(12L, result.get("id"));
    }

    @Test
    void 精确匹配不到时退回原来的前缀匹配() {
        when(jobRepository.findFirstByProjectIdOrderByCreatedAtDescIdDesc(7L)).thenReturn(Optional.<com.codeaudit.code_audit_backend.model.EntryPatrolJob>empty());
        when(resultRepository.findLatestByProjectFileAndMethod(7L, "Orders.java", "load")).thenReturn(null);
        when(resultRepository.findLatestByProjectAndPrefix(7L, "Orders.java#load#"))
                .thenReturn(row(3L, "Orders.java#load#12", "Orders.java", "load", "review"));

        Map<String, Object> result = service.findResult(7L, "Orders.java", "load");

        assertEquals("review", result.get("verdict"));
        assertEquals(3L, result.get("id"));
    }

    @Test
    void 两种匹配都没有时返回空() {
        when(jobRepository.findFirstByProjectIdOrderByCreatedAtDescIdDesc(7L)).thenReturn(Optional.<com.codeaudit.code_audit_backend.model.EntryPatrolJob>empty());

        assertNull(service.findResult(7L, "Missing.java", "none"));
        verify(resultRepository).findLatestByProjectAndPrefix(7L, "Missing.java#none#");
    }
}
