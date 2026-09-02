package com.codeaudit.code_audit_backend.service;

import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DifyWorkflowSyncServiceStaleAppTest {

    @Test
    void isAppNotFoundImportFailure_detectsFailedImport() {
        JSONObject resp = new JSONObject();
        resp.put("status", "failed");
        resp.put("error", "App not found");
        assertTrue(DifyWorkflowSyncService.isAppNotFoundImportFailure(resp));
    }

    @Test
    void isAppNotFoundImportFailure_ignoresCompleted() {
        JSONObject resp = new JSONObject();
        resp.put("status", "completed");
        resp.put("error", "App not found");
        assertFalse(DifyWorkflowSyncService.isAppNotFoundImportFailure(resp));
    }

    @Test
    void isAppNotFoundImportFailure_checksConfirmResponse() {
        JSONObject importResp = new JSONObject();
        importResp.put("status", "pending");
        JSONObject confirm = new JSONObject();
        confirm.put("status", "failed");
        confirm.put("error", "App not found");
        assertTrue(DifyWorkflowSyncService.isAppNotFoundImportFailure(importResp, confirm));
    }
}
