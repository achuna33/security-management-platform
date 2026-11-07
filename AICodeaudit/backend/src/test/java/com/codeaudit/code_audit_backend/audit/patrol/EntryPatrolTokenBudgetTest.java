package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.alibaba.fastjson2.JSON;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 巡检 Token 预算（设计 2026-11-07 §4.4）：判定三态（null/0/正数）、设置归一化、
 * resultSummary budgetUsed/budgetLimit、optionsJson 快照还原。
 */
class EntryPatrolTokenBudgetTest {

    // ── §2.3 熔断判定三态 ──────────────────────────────────────────────────────

    @Test
    void nullBudgetNeverTrips() {
        assertFalse(EntryPatrolOrchestrator.tokenBudgetExceeded(null, 0));
        assertFalse(EntryPatrolOrchestrator.tokenBudgetExceeded(null, Long.MAX_VALUE));
    }

    @Test
    void zeroBudgetMeansUnlimited() {
        assertFalse(EntryPatrolOrchestrator.tokenBudgetExceeded(0L, 0));
        assertFalse(EntryPatrolOrchestrator.tokenBudgetExceeded(0L, 9_999_999L));
    }

    @Test
    void negativeBudgetMeansUnlimited() {
        assertFalse(EntryPatrolOrchestrator.tokenBudgetExceeded(-5L, 100));
    }

    @Test
    void positiveBudgetTripsAtOrAboveLimit() {
        assertFalse(EntryPatrolOrchestrator.tokenBudgetExceeded(1_000_000L, 999_999));
        assertTrue(EntryPatrolOrchestrator.tokenBudgetExceeded(1_000_000L, 1_000_000));
        assertTrue(EntryPatrolOrchestrator.tokenBudgetExceeded(1_000_000L, 1_000_001));
    }

    // ── §2.3 resultSummary 可解释性 ────────────────────────────────────────────

    @Test
    void summaryCarriesBudgetUsedAndLimit() {
        String json = EntryPatrolOrchestrator.summary(86, 40, 5, 2, 22, 17,
                "token 预算熔断收尾", 1_000_000, 1_000_000L);
        Map<String, Object> parsed = (Map<String, Object>) JSON.parse(json);
        assertEquals("token 预算熔断收尾", parsed.get("state"));
        assertEquals(1_000_000, ((Number) parsed.get("budgetUsed")).intValue());
        assertEquals(1_000_000, ((Number) parsed.get("budgetLimit")).intValue());
        assertEquals(22, ((Number) parsed.get("skipped")).intValue());
    }

    @Test
    void summaryUnlimitedBudgetHasNullLimit() {
        String json = EntryPatrolOrchestrator.summary(10, 3, 4, 1, 1, 1, "完成", 500_000, null);
        Map<String, Object> parsed = (Map<String, Object>) JSON.parse(json);
        assertEquals("完成", parsed.get("state"));
        assertEquals(500_000, ((Number) parsed.get("budgetUsed")).intValue());
        assertNull(parsed.get("budgetLimit"));
    }

    // ── §2.2 快照注入：optionsJson 写入与还原（旧批次无键 → null=不限量） ───────

    @Test
    void optionsJsonSnapshotRoundTrip() {
        EntryPatrolJob job = new EntryPatrolJob();
        com.alibaba.fastjson2.JSONObject opts = new com.alibaba.fastjson2.JSONObject();
        opts.put("tokenBudget", 2_000_000L);
        job.setOptionsJson(opts.toJSONString());
        assertEquals(Long.valueOf(2_000_000L), EntryPatrolJobService.snapshotTokenBudget(job));
    }

    @Test
    void optionsJsonSnapshotLegacyJobWithoutKeyIsUnlimited() {
        EntryPatrolJob legacy = new EntryPatrolJob();
        legacy.setOptionsJson("{\"concurrency\":3}");
        assertNull(EntryPatrolJobService.snapshotTokenBudget(legacy));
        assertNull(EntryPatrolJobService.snapshotTokenBudget(new EntryPatrolJob()));
    }

    // ── §2.1 设置归一化：读取（空/0/非法/禁用 → 不限量）与写入（0/负数/正数） ────

    private static EnvVariableRepository repoWithValue(String value, boolean enabled) {
        EnvVariableRepository repo = mock(EnvVariableRepository.class);
        if (value == null) {
            when(repo.findByVarName(EntryPatrolSettingsService.KEY_TOKEN_BUDGET_PER_JOB))
                    .thenReturn(Optional.empty());
            return repo;
        }
        EnvVariable ev = new EnvVariable();
        ev.setVarName(EntryPatrolSettingsService.KEY_TOKEN_BUDGET_PER_JOB);
        ev.setVarValue(value);
        ev.setEnabled(enabled);
        when(repo.findByVarName(EntryPatrolSettingsService.KEY_TOKEN_BUDGET_PER_JOB))
                .thenReturn(Optional.of(ev));
        return repo;
    }

    @Test
    void parseBudgetNormalizesBlankZeroAndInvalidToUnlimited() {
        assertNull(EntryPatrolSettingsService.parseBudget(null));
        assertNull(EntryPatrolSettingsService.parseBudget(""));
        assertNull(EntryPatrolSettingsService.parseBudget("  "));
        assertNull(EntryPatrolSettingsService.parseBudget("0"));
        assertNull(EntryPatrolSettingsService.parseBudget("-1"));
        assertNull(EntryPatrolSettingsService.parseBudget("abc"));
        assertEquals(Long.valueOf(1_500_000L), EntryPatrolSettingsService.parseBudget("1500000"));
        assertEquals(Long.valueOf(1_500_000L), EntryPatrolSettingsService.parseBudget(" 1500000 "));
    }

    @Test
    void resolveTreatsAbsentDisabledOrUnlimitedRowsAsUnlimited() {
        assertNull(new EntryPatrolSettingsService(repoWithValue(null, true)).resolveTokenBudgetPerJob());
        assertNull(new EntryPatrolSettingsService(repoWithValue("500", false)).resolveTokenBudgetPerJob());
        assertNull(new EntryPatrolSettingsService(repoWithValue("", true)).resolveTokenBudgetPerJob());
        assertNull(new EntryPatrolSettingsService(repoWithValue("0", true)).resolveTokenBudgetPerJob());
        assertEquals(Long.valueOf(500L),
                new EntryPatrolSettingsService(repoWithValue("500", true)).resolveTokenBudgetPerJob());
    }

    @Test
    void updateNormalizesZeroAndNullToUnlimitedAndPersists() {
        EnvVariableRepository repo = mock(EnvVariableRepository.class);
        when(repo.findByVarName(anyString())).thenReturn(Optional.empty());
        EntryPatrolSettingsService service = new EntryPatrolSettingsService(repo);

        Map<String, Object> result = service.updateTokenBudgetPerJob(0L);
        Map<String, Object> saved = (Map<String, Object>) result.get("settings");
        assertNull(saved.get("tokenBudgetPerJob"));
        // 0 归一存空串（不限量）
        verify(repo).save(Mockito.argThat(ev -> ev.getVarValue().isEmpty()));

        Map<String, Object> unlimited = service.updateTokenBudgetPerJob(null);
        assertTrue((Boolean) unlimited.get("success"));
        verify(repo, Mockito.times(2)).save(any(EnvVariable.class));

        Map<String, Object> limited = service.updateTokenBudgetPerJob(2_000_000L);
        assertTrue((Boolean) limited.get("success"));
        verify(repo).save(Mockito.argThat(ev -> "2000000".equals(ev.getVarValue())));

        assertThrows(IllegalArgumentException.class, () -> service.updateTokenBudgetPerJob(-1L));
    }

    // ── §1 熔断原因常量：前端「熔断 W」计数的前缀锚点 ──────────────────────────

    @Test
    void circuitBreakReasonIsStablePrefix() {
        String detail = EntryPatrolOrchestrator.TOKEN_BUDGET_CIRCUIT_BREAK + ": 累计 token 达预算上限";
        assertTrue(detail.startsWith(EntryPatrolOrchestrator.TOKEN_BUDGET_CIRCUIT_BREAK));
        assertEquals("TOKEN_BUDGET_CIRCUIT_BREAK", EntryPatrolOrchestrator.TOKEN_BUDGET_CIRCUIT_BREAK);
    }
}
